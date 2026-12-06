"""Read and control an enrolled Keloray lamp over Windows BLE using a Demo backup."""

import argparse
from contextlib import contextmanager
import getpass
import hashlib
import json
import os
from pathlib import Path
from queue import Empty
import subprocess
import sys

from Crypto.Cipher import AES

from decode_keloray_hci import Pairing
from usb_ble_demo import (
    DEFAULT_STATE as USB_STATE, READ_OPERATIONS, LampLink, RadioError, ReadStream, add_lamp_commands, bitmap_summary,
    print_result, read_status, run_lamp_command, slots_from_reply, status_result_lines, unpack_events,
)


RADIO = Path(__file__).with_name("windows_ble_radio.ps1")
STATE = USB_STATE.with_name("windows-probe-state.json")
MAGIC = b"KELORAY1"


def read_backup(path, password):
    with path.open("rb") as stream:
        backup = stream.read(101)
    if len(backup) != 100 or backup[:8] != MAGIC:
        raise ValueError("文件不是当前 Demo 导出的 .klr 加密备份")
    key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), backup[8:24], 600_000, 32)
    cipher = AES.new(key, AES.MODE_GCM, nonce=backup[24:36])
    cipher.update(MAGIC)
    try:
        profile = cipher.decrypt_and_verify(backup[36:-16], backup[-16:])
    except ValueError as error:
        raise ValueError("备份密码错误或文件已损坏") from error

    mac = profile[:6]
    owner = int.from_bytes(profile[6:8], "big")
    lamp = int.from_bytes(profile[8:10], "big")
    iv = int.from_bytes(profile[10:15], "big")
    network = profile[15]
    if not 0x6800 <= owner < 0x7000 or not lamp or owner == lamp or network > 127:
        raise ValueError("备份中的灯具配置无效")

    reserved = {owner, lamp}
    if USB_STATE.exists():
        reserved.update(row["source"] for row in json.loads(USB_STATE.read_text(encoding="utf-8")).values())
    fingerprint = hashlib.sha256(b"Keloray Windows BLE" + profile[16:]).hexdigest()
    return mac, Pairing(profile[16:32], profile[32:48], owner, lamp, iv, network, fingerprint, frozenset(reserved))


def radio_command(mac):
    powershell = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    return [str(powershell), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
            "-File", str(RADIO), "-Mac", mac.hex()]


def exchange(mac, frames, listen_ms):
    command = radio_command(mac) + ["-ListenMs", str(listen_ms)]
    if frames:
        command.extend(["-Frames", ",".join(frame.hex() for frame in frames)])
    process = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=25)
    if process.returncode:
        raise ValueError("Windows 蓝牙收发失败。" + process.stderr.strip()[:600])
    return json.loads(process.stdout.strip())


@contextmanager
def windows_read_stream(mac, pairing):
    process = subprocess.Popen(radio_command(mac) + ["-Stream"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, text=True, encoding="utf-8", errors="replace")

    def send(request, frame, detail):
        process.stdin.write(f"SEND {request} {frame.hex()}\n")
        process.stdin.flush()

    stream = ReadStream(process, send, pairing, platform="Windows")
    try:
        try:
            stream.wait_ready(8)
        except Empty as error:
            raise ValueError("Windows 连续蓝牙扫描未能启动") from error
        yield stream
    finally:
        try:
            process.stdin.write("STOP\n")
            process.stdin.close()
        except OSError:
            pass
        stream.close()


class WindowsLink(LampLink):
    def __init__(self, args, mac, pairing, stream=None):
        super().__init__(args, mac, pairing)
        self.stream = stream

    def exchange(self, frames, listen_ms, *, complete=None):
        if self.stream is not None:
            return self.stream.exchange(frames, listen_ms, complete=complete)
        result = exchange(self.mac, frames, listen_ms)
        sent = result["publishers"].count("Started")
        print(f"Windows scan callbacks: {result['reports']}.")
        if result["watcher"] != "Started" or (frames and not sent):
            if result["publisherError"]:
                print(result["publisherError"], file=sys.stderr)
            raise RadioError("radio_timeout", sent, platform="Windows")
        if sent < len(frames):
            print(f"Windows 仅发出 {sent}/{len(frames)} 帧。{result['publisherError']}", file=sys.stderr)
        events = [f"DONE {sent}"] + [f"RX 0 {frame}" for frame in result["samples"]]
        return unpack_events(events, self.pairing)


def probe(link):
    lines = []
    failed = False
    for label, read in (
        ("总亮度", lambda: status_result_lines(read_status(link, "master"))),
        ("定时位图", lambda: [bitmap_summary(*slots_from_reply(link.read("timers")))]),
    ):
        try:
            lines.extend(read())
        except (ValueError, OSError, subprocess.SubprocessError) as error:
            failed = True
            lines.append(f"{label}读取失败 · {error}")
    print_result("查询结果", *lines)
    return 1 if failed else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backup", type=Path, help="phone Demo .klr backup")
    parser.add_argument("--state", type=Path, default=STATE)
    parser.add_argument("--listen-ms", type=int, default=3150)
    parser.add_argument("--attempts", type=int, choices=range(1, 6), default=3,
                        help="maximum attempts for reads and immediate controls")
    modes = parser.add_subparsers(dest="operation")
    modes.add_parser("probe", help="read overall brightness and the timer bitmap (default)")
    add_lamp_commands(modes, default_status_tag="master")
    args = parser.parse_args()
    try:
        if os.name != "nt":
            raise ValueError("该工具仅支持 Windows 本机蓝牙")
        if not 500 <= args.listen_ms <= 7000:
            raise ValueError("预期 500–7000 ms 的监听时间")
        password = os.environ.get("KELORAY_BACKUP_PASSWORD")
        if password is None:
            password = getpass.getpass("备份密码：") if sys.stdin.isatty() else sys.stdin.readline().rstrip("\r\n")
        mac, pairing = read_backup(args.backup, password)
        del password
        if args.operation in READ_OPERATIONS or args.operation in (None, "probe"):
            with windows_read_stream(mac, pairing) as stream:
                link = WindowsLink(args, mac, pairing, stream)
                if args.operation in (None, "probe"):
                    return probe(link)
                return run_lamp_command(link, args)
        return run_lamp_command(WindowsLink(args, mac, pairing), args)
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
