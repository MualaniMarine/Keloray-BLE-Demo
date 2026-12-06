"""Read and control a paired Keloray light through the Android demo over USB."""

import argparse
from base64 import urlsafe_b64decode, urlsafe_b64encode
from datetime import time as wall_time
from hashlib import sha256
import json
import os
from pathlib import Path
from queue import Empty, Queue
import re
import secrets
import subprocess
import tempfile
from threading import Thread
import time

from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA1, SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature.pss import MGF1

from decode_keloray_hci import (
    NetworkPdu, access_samples, capture_frames, open_network_pdu, read_pairing, read_phone, seal_network_pdu,
)
from keloray_timer import (
    DELETE, GET, GET_ALL_BITMAP, RESULT, SET, STATUS, STATUS_ALL_BITMAP, TIMER_COMMAND, WeeklyTimer, wire_payloads,
)
from protocol_demo import DAYS, describe_actions, exact_transition, make_weekly, percent_byte, set_request


PACKAGE = "dev.betterkeloray.demo"
LOG_TAG = "BetterKelorayBle"
READ_TAG = 0x15
STATUS_TAG = 0x19
WRITE_TAG = 0x16
STATUS_FIELDS = {"power": (0x10, b"\x10"), "master": (0x11, b"\x11"), "channels": (0x83, b"\x83\xc0")}
MAX_SEQUENCE = 0xFFFFF
DEFAULT_STATE = Path(__file__).resolve().parents[1] / "android-demo" / "build" / "probe-state.json"
HCI_DIRECTORY = "/data/misc/bluetooth/logs"
HCI_FILE = re.compile(r"btsnoop_hci(?:_[0-9]+)*\.log(?:\.last)?")


class RadioError(ValueError):
    def __init__(self, code, sent=0, *, platform="Android"):
        super().__init__(f"{platform} radio: {code}, after starting {sent} advertisements")
        self.code = code

    @property
    def retryable(self):
        return self.code in {"radio_busy", "radio_timeout", "scan_2", "scan_3", "scan_5", "scan_6",
                             "advertise_2", "advertise_3", "advertise_4"}


def adb(serial, *arguments, timeout=12):
    command = ["adb"] + (["-s", serial] if serial else []) + list(arguments)
    return subprocess.run(command, capture_output=True, text=True, encoding="utf-8",
                          errors="replace", check=True, timeout=timeout).stdout


def phone_note(serial, stage, attempt=0, limit=0, *, detail=""):
    encoded = urlsafe_b64encode(detail.encode("utf-8")).decode("ascii").rstrip("=")
    extras = ["--es", "detail", encoded] if encoded else []
    try:
        adb(serial, "shell", "am", "broadcast", "-a", PACKAGE + ".NOTE", "-n", PACKAGE + "/.UsbReceiver",
            "--es", "stage", stage, "--ei", "attempt", str(attempt), "--ei", "limit", str(limit), *extras, timeout=3)
    except (OSError, subprocess.SubprocessError):
        # Progress reporting must not turn a successful lamp operation into an error.
        pass


def latest_hci_log(serial):
    try:
        listed = adb(serial, "shell", "su", "-c", f"ls -1t {HCI_DIRECTORY}", timeout=5)
    except (OSError, subprocess.SubprocessError):
        return None
    return next((f"{HCI_DIRECTORY}/{line}" for line in listed.splitlines() if HCI_FILE.fullmatch(line)), None)


def setup_standalone(serial, mac, pairing):
    command = ("shell", "am", "broadcast", "-a", PACKAGE + ".PROFILE", "-n", PACKAGE + "/.UsbReceiver")
    response = adb(serial, *command, "--es", "mode", "key")
    match = re.search(r'data="([A-Za-z0-9_-]{300,512})"', response)
    if match is None:
        raise ValueError("The phone did not provide a provisioning key. Open Keloray BLE Demo 0.1.6 or newer.")
    encoded = match[1]
    public_key = urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
    # Keep the phone's read-only sender separate from the USB probe's address range.
    addresses = [address for address in range(0x6800, 0x7000) if address not in pairing.known_addresses]
    if not addresses:
        raise ValueError("No address available for the phone's standalone reader")
    identity = sha256(public_key + bytes.fromhex(pairing.network_fingerprint)).digest()
    source = addresses[int.from_bytes(identity[:4], "big") % len(addresses)]
    profile = (mac + source.to_bytes(2, "big") + pairing.lamp.to_bytes(2, "big")
               + pairing.iv_index.to_bytes(5, "big") + bytes([pairing.network_id])
               + pairing.privacy_key + pairing.transport_key)
    rsa = PKCS1_OAEP.new(RSA.import_key(public_key), hashAlgo=SHA256,
                        mgfunc=lambda seed, length: MGF1(seed, length, SHA1))
    encrypted = urlsafe_b64encode(rsa.encrypt(profile)).decode("ascii").rstrip("=")
    response = adb(serial, *command, "--es", "mode", "install", "--es", "profile", encrypted)
    if 'data="installed"' not in response:
        raise ValueError("The phone could not save the encrypted lamp profile. End any running refresh and try again.")
    print("Lamp configured. Open Keloray BLE Demo and tap 从灯具刷新. USB is no longer required for timer reads.")
    return 0


def reserve_sequence(path, pairing, count):
    """Keep a distinct test sender and advance its counters before using the radio."""
    path.parent.mkdir(parents=True, exist_ok=True)
    lock = path.with_suffix(path.suffix + ".lock")
    try:
        descriptor = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    except FileExistsError as error:
        raise ValueError(f"Another USB probe is reserving counters: {lock}") from error
    try:
        if path.exists():
            state = json.loads(path.read_text(encoding="utf-8"))
        else:
            state = {}
        row = state.get(pairing.network_fingerprint)
        if row is None:
            addresses = [address for address in range(0x7000, 0x8000)
                         if address not in pairing.known_addresses]
            if not addresses:
                raise ValueError("No separate diagnostic source address is available")
            row = {"source": secrets.choice(addresses), "iv": pairing.iv_index, "next": 1}
        source = row["source"]
        if not 0x7000 <= source < 0x8000 or source in pairing.known_addresses:
            raise ValueError("Diagnostic address conflicts with a provisioned address")
        if row["iv"] > pairing.iv_index:
            raise ValueError("The phone's IV index is older than the previous diagnostic session")
        if row["iv"] < pairing.iv_index:
            row.update(iv=pairing.iv_index, next=1)
        sequence = row["next"]
        if sequence < 1 or sequence + count - 1 > MAX_SEQUENCE:
            raise ValueError("Diagnostic sequence range exhausted at this IV index")
        row["next"] = sequence + count
        state[pairing.network_fingerprint] = row
        temporary = path.with_suffix(path.suffix + ".tmp")
        with temporary.open("w", encoding="utf-8") as stream:
            json.dump(state, stream)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(path)
        return source, sequence
    finally:
        os.close(descriptor)
        lock.unlink()


def make_query(operation, session, slot=None):
    if operation == "status":
        return bytes([session, 0xC0 | READ_TAG, 0])
    if operation == "timers":
        return bytes([session, 0xC0 | TIMER_COMMAND, GET_ALL_BITMAP])
    if operation == "read-slot" and slot is not None and 0 <= slot < 40:
        return bytes([session, 0xC0 | TIMER_COMMAND, GET, slot])
    raise ValueError("Expected status, timers or a slot between 0 and 39")


def make_frames(pairing, source, initial_seq, data, repetitions=1):
    segmented, payloads = wire_payloads(data, initial_seq % 32)
    frames = []
    for offset, payload in enumerate(payloads * repetitions):
        # V2 header stores a two-part IV hint, a segment flag, TTL and sequence.
        word = ((pairing.iv_index & 1) << 31) | (segmented << 30) | (10 << 20) | (initial_seq + offset)
        header = word.to_bytes(4, "big") + source.to_bytes(2, "big")
        pdu = NetworkPdu(pairing.network_id, pairing.iv_index, header, pairing.lamp, payload)
        frames.append(seal_network_pdu(pdu, pairing.privacy_key, pairing.transport_key))
    return frames


def collect_radio(serial, mac, frames, listen_ms, wide_scan=False):
    token = secrets.token_hex(8)
    address = ":".join(f"{value:02X}" for value in mac)
    args = ["shell", "am", "broadcast", "--receiver-foreground", "-a", PACKAGE + ".RUN",
            "-n", PACKAGE + "/.UsbReceiver", "--es", "token", token, "--es", "mac", address,
            "--ei", "listen_ms", str(listen_ms)]
    if frames:
        args.extend(["--es", "wire", ",".join(frame.hex() for frame in frames)])
    if wide_scan:
        args.extend(["--ez", "wide_scan", "true"])
    prefix = token + " "
    messages = Queue()
    events = []
    command = ["adb"] + (["-s", serial] if serial else [])
    logs = subprocess.Popen(command + ["logcat", "-T", "1", "-v", "raw", "-s", f"{LOG_TAG}:I", "*:S"],
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, encoding="utf-8",
                            errors="replace")

    def forward_logs():
        for line in logs.stdout:
            if line.startswith(prefix):
                messages.put(line[len(prefix):].strip())

    reader = Thread(target=forward_logs, daemon=True)
    reader.start()
    deadline = time.monotonic() + 11
    try:
        command_result = adb(serial, *args)
        while time.monotonic() < deadline:
            try:
                event = messages.get(timeout=0.25)
            except Empty:
                if logs.poll() is not None:
                    break
                continue
            events.append(event)
            if event.startswith(("DONE ", "ERROR ")):
                return events
    finally:
        if logs.poll() is None:
            logs.terminate()
        logs.wait(timeout=5)
        reader.join(timeout=1)
        logs.stdout.close()
    if "SecurityException" in command_result or "Permission Denial" in command_result:
        raise ValueError("Android did not authorize delivery of the ADB diagnostic command")
    raise ValueError("No Android demo completion event. Check that the APK is installed, opened and permitted to use Bluetooth.")


def unpack_events(events, pairing):
    accepted = []
    seen = set()
    received = 0
    sent = 0
    for index, entry in enumerate(events):
        if entry.startswith("TX "):
            sent += 1
        elif entry.startswith("DONE "):
            sent = int(entry.split()[1])
        elif entry.startswith("SCAN "):
            print(f"Android scan callbacks: {int(entry.split()[1])}.")
        elif entry.startswith("RX "):
            received += 1
            _, _, body = entry.split()
            if body in seen:
                continue
            seen.add(body)
            frame = open_network_pdu(bytes.fromhex(body), pairing.privacy_key,
                                     pairing.transport_key, pairing.iv_index)
            if frame and frame.source == pairing.lamp and frame.network_id == pairing.network_id:
                accepted.append((index, "light", frame))
        elif entry.startswith("ERROR "):
            raise RadioError(entry[6:], sent)
    return sent, received, accepted


def hci_replies(serial, path, mac, sent_frames, pairing, source, listen_ms):
    """Use the exact query bytes to bound a fallback HCI read to this USB transaction."""
    with tempfile.TemporaryDirectory() as directory:
        capture = Path(directory) / "readback.log"
        capture.write_bytes(read_phone(serial, path))
        frames = list(capture_frames(capture, mac))
    first = next((ts for ts, origin, wire in frames if origin == "phone" and wire == sent_frames[0]), None)
    if first is None:
        print("HCI fallback could not locate this query in the supplied log.")
        return []
    duration = (listen_ms + 700 * len(sent_frames) + 500) * 1000
    matching = []
    for ts, origin, wire in frames:
        if origin != "light" or not first <= ts <= first + duration:
            continue
        frame = open_network_pdu(wire, pairing.privacy_key, pairing.transport_key, pairing.iv_index)
        if frame and (frame.source, frame.destination, frame.network_id) == (pairing.lamp, source, pairing.network_id):
            matching.append((ts, "light", frame))
    print(f"HCI fallback: {len(matching)} authenticated frames addressed to the diagnostic source.")
    return matching


def find_reply(operation, slot, session, events):
    for _, _, _, data in events:
        if len(data) < 3 or data[0] != session:
            continue
        command, subcommand = data[1] & 0x3F, data[2]
        if operation == "status" and command == STATUS_TAG:
            return data
        if operation == "control" and command == STATUS_TAG:
            return data
        if operation == "timers" and command == TIMER_COMMAND and subcommand == STATUS_ALL_BITMAP:
            return data
        if (operation == "read-slot" and command == TIMER_COMMAND and subcommand == STATUS
                and len(data) >= 4 and data[3] == slot):
            return data
        if (operation in ("timers", "read-slot", "timer-result") and command == TIMER_COMMAND
                and subcommand == RESULT and len(data) >= 4):
            return data
    return None


def slots_from_reply(reply):
    if len(reply) < 4 or reply[2] != STATUS_ALL_BITMAP:
        raise ValueError("Lamp did not return a timer bitmap")
    capacity = reply[3]
    bitmap_size = (capacity + 7) // 8
    bitmap = reply[4:4 + bitmap_size]
    if not capacity or len(bitmap) != bitmap_size:
        raise ValueError("Incomplete slot bitmap")
    occupied = [slot for slot in range(capacity) if bitmap[slot // 8] & (0x80 >> (slot % 8))]
    return capacity, occupied


def display_bitmap(reply):
    capacity, occupied = slots_from_reply(reply)
    print("Authenticated timer bitmap reply:", reply[3:].hex(" "))
    print(f"Timer capacity: {capacity}. Occupied slots: {occupied}.")
    return capacity, occupied


def display_timer(reply):
    print(f"Authenticated slot {reply[3]} reply:", reply[3:].hex(" "))
    try:
        item = WeeklyTimer.unpack(reply[3:])
    except ValueError:
        return
    print(item.when, "/".join(DAYS[day] for day in item.weekdays), describe_actions(item.action_data))


def phone_timer(raw):
    if len(raw) >= 6 and not any(raw[1:]):
        return f"槽位 {raw[0]} 为空"
    try:
        item = WeeklyTimer.unpack(raw)
    except ValueError:
        return "暂时无法解析槽位记录"
    days = "每天" if len(item.weekdays) == 7 else "、".join("周" + "一二三四五六日"[i] for i in item.weekdays)
    actions = describe_actions(item.action_data, chinese=True) if item.action_command == WRITE_TAG else "动作未识别"
    return f"槽位 {item.slot}，{days or '未指定星期'} {item.when}，{actions or '无已识别动作'}"


def phone_request(operation, data):
    if operation == "status":
        fields = {0x10: "开关状态", 0x11: "总亮度", 0x83: "四通道亮度"}
        return "读取" + fields.get(data[2] if len(data) > 2 else None, "灯具状态")
    if operation == "control":
        action = describe_actions(data[2:], chinese=True)
        return action if action in ("开灯", "关灯") else "设置" + action
    if operation == "timers":
        return "读取定时位图"
    if operation == "read-slot":
        return f"读取定时槽位 {data[3]}"
    if operation == "timer-result":
        if data[2] == SET:
            return "写入定时 · " + phone_timer(data[3:])
        if data[2] == DELETE:
            return f"删除定时槽位 {data[3]}"
    return "向灯具发起请求"


def phone_reply(data):
    if len(data) < 3:
        return ""
    command = data[1] & 0x3F
    if command == STATUS_TAG:
        return describe_actions(data[2:], chinese=True)
    if command != TIMER_COMMAND:
        return ""
    if data[2] == STATUS_ALL_BITMAP:
        try:
            capacity, occupied = slots_from_reply(data)
        except ValueError:
            return "定时位图不完整"
        slots = "、".join(map(str, occupied))
        return f"共 {capacity} 槽，已占用 {len(occupied)} 槽" + (f"（{slots}）" if slots else "")
    if data[2] == STATUS:
        return phone_timer(data[3:])
    if data[2] == RESULT and len(data) >= 4:
        return f"灯具返回错误码 0x{data[3]:02X}" if data[3] else "灯具已接受，等待读回核对"
    return ""


def radio_counts(sent, received, radio_frames):
    decoded = list(access_samples(radio_frames))
    print(f"Advertisements started: {sent}. Received candidates: {received}. Authenticated lamp messages: {len(decoded)}.")
    return decoded


class LampLink:
    def __init__(self, args, mac, pairing):
        self.args, self.mac, self.pairing = args, mac, pairing

    def note(self, stage, attempt=0, limit=0, *, detail=""):
        pass

    def exchange(self, frames, listen_ms):
        raise NotImplementedError

    def recover(self, frames, source, listen_ms):
        return ()

    def request(self, operation, make_data, slot=None, attempts=None, match=None):
        args, pairing = self.args, self.pairing
        if attempts is None:
            attempts = 1 if operation == "timer-result" else args.attempts
        template = make_data(0)
        _, payloads = wire_payloads(template, 0)
        repetitions = 2 if operation == "timer-result" and len(payloads) == 2 else 1
        listen_ms = min(args.listen_ms, 5800) if repetitions > 1 else args.listen_ms
        detail = phone_request(operation, template)
        for attempt in range(1, attempts + 1):
            source, sequence = reserve_sequence(args.state, pairing, len(payloads) * repetitions)
            session = sequence % 128
            data = make_data(session)
            if operation == "control" and attempt > 1:
                data = data[:1] + bytes([0x80 | WRITE_TAG]) + data[2:]
            # Repeat the same two access segments with fresh network sequence numbers.
            frames = make_frames(pairing, source, sequence, data, repetitions)
            self.note("START", attempt, attempts, detail=detail)
            print(f"Attempt {attempt}/{attempts}, source 0x{source:04X}, session 0x{session:02X}: {data.hex(' ')}",
                  flush=True)

            def matched(frames):
                events = access_samples(frames)
                if match is not None:
                    events = (event for event in events if match(event[3]))
                return find_reply(operation, slot, session, events)

            radio_error = None
            try:
                sent, received, radio_frames = self.exchange(frames, listen_ms)
            except RadioError as error:
                if not error.retryable:
                    raise
                radio_error = error
                print(error)
                radio_frames = []
            else:
                radio_counts(sent, received, radio_frames)
            reply = matched(event for event in radio_frames if event[2].destination == source)
            if reply is not None:
                self.note("AUTH_OK", detail=phone_reply(reply))
                return reply
            reply = matched(self.recover(frames, source, listen_ms))
            if reply is not None:
                self.note("HCI_OK", detail=phone_reply(reply))
                return reply
            if attempt < attempts:
                self.note("RETRY", detail=detail)
                print("No verified reply yet; retrying with a fresh sequence number.", flush=True)
                delay = 6 if radio_error and radio_error.code == "scan_6" else 0.75 * attempt
                time.sleep(delay)
        self.note("TIMEOUT", detail=detail)
        return None

    def read(self, operation, slot=None):
        reply = self.request(operation, lambda session: make_query(operation, session, slot), slot)
        if reply is None:
            raise ValueError(f"No matching authenticated reply to {operation}")
        if operation != "status" and reply[2] == RESULT:
            raise ValueError(f"Lamp returned result 0x{reply[3]:02X} instead of timer data")
        return reply


class Link(LampLink):
    def note(self, stage, attempt=0, limit=0, *, detail=""):
        phone_note(self.args.serial, stage, attempt, limit, detail=detail)

    def exchange(self, frames, listen_ms):
        events = collect_radio(self.args.serial, self.mac, frames, listen_ms, self.args.wide_scan)
        return unpack_events(events, self.pairing)

    def recover(self, frames, source, listen_ms):
        args = self.args
        if args.no_hci:
            return ()
        path = args.hci_log or latest_hci_log(args.serial)
        if not path:
            return ()
        try:
            return hci_replies(args.serial, path, self.mac, frames, self.pairing, source, listen_ms)
        except (ValueError, OSError, subprocess.SubprocessError) as error:
            print(f"HCI fallback unavailable: {error}")
            return ()


def record_matches(response, expected):
    record = response[3:]
    return record.startswith(expected) and not any(record[len(expected):])


def status_has_value(reply, expected):
    data = reply[2:]
    while data:
        if data.startswith(b"\x83\xc0"):
            size = 8
        elif data[0] in (0x10, 0x11, 0x41):
            size = 2
        else:
            break
        if len(data) < size:
            break
        if data[:size] == expected:
            return True
        data = data[size:]
    return False


def list_timers(link):
    _, occupied = display_bitmap(link.read("timers"))
    failed = []
    for slot in occupied:
        try:
            display_timer(link.read("read-slot", slot))
        except ValueError as error:
            failed.append(slot)
            print(f"Slot {slot} was listed as occupied, but could not be read: {error}")
    if failed:
        print(f"Incomplete list. Device records not read: {failed}.")
        return 2
    return 0


def timer_record(args, slot):
    days = tuple(DAYS.index(day) for day in args.days)
    if args.time.tzinfo is not None or args.time.microsecond:
        raise ValueError("use the lamp's local time as HH:MM or HH:MM:SS")
    power = b"" if args.power is None else bytes([0x10, int(args.power == "on")])
    master = b"" if args.master is None else bytes([0x11, percent_byte(args.master)])
    fade = b"" if args.fade is None else bytes([0x41, exact_transition(args.fade)])
    if args.channels is not None:
        if sum(bool(action) for action in (power, master, fade)) > 1:
            raise ValueError("For four channels, choose at most one of power, master brightness or fade")
        return make_weekly(slot, args.time, days, args.channels, power + master + fade)
    if not (master or power):
        raise ValueError("The timer needs a power, master brightness or four-channel action")
    # Keep the tag order seen in the original app's fade-to-off timers.
    actions = fade + master + power if args.power == "off" and fade else power + master + fade
    return WeeklyTimer(slot, args.time, days, WRITE_TAG, actions)


def write_timer(link, args):
    capacity, occupied = display_bitmap(link.read("timers"))
    supported = range(min(40, capacity))
    if args.slot is None:
        slot = max((candidate for candidate in supported if candidate not in occupied), default=None)
        if slot is None:
            raise ValueError("没有空槽。请用 --slot 指定要覆盖的槽位")
    else:
        slot = args.slot
        if slot not in supported:
            raise ValueError(f"槽位 {slot} 超出灯具支持的范围")
    timer = timer_record(args, slot)
    expected = timer.pack()
    original = None
    if slot in occupied:
        original = link.read("read-slot", slot)[3:]
        if not any(original[1:]):
            raise ValueError(f"槽位 {slot} 的内容与占用位图不一致，未发送写入")
        print(f"已有定时 · {phone_timer(original)}")
        print(f"拟写入 · {phone_timer(expected)}")
        while True:
            try:
                answer = input(f"覆盖槽位 {slot}？[y/N] ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                answer = ""
                print()
            if answer in ("", "n", "no"):
                print("已取消覆盖。")
                return 1
            if answer in ("y", "yes"):
                break
            print("请输入 y 或 n。")
        _, current = slots_from_reply(link.read("timers"))
        if slot not in current or link.read("read-slot", slot)[3:] != original:
            raise ValueError(f"等待确认期间槽位 {slot} 已变化，未发送写入，请重新检查")
    print(f"Device slot: {slot}. Expected record: {expected.hex()}", flush=True)
    for attempt in (1, 2):
        reply = link.request("timer-result", lambda session: set_request(timer, session))
        if reply is not None and reply[3] != 0:
            raise ValueError(f"Timer write rejected with lamp result 0x{reply[3]:02X}")
        if reply is None:
            link.note("VERIFY", detail=f"核对定时槽位 {slot} 是否已保存")
            print("No write acknowledgement; checking the stored record before reporting a result.")
        verification = link.read("read-slot", slot)
        display_timer(verification)
        if record_matches(verification, expected):
            link.note("VERIFIED", detail=f"已核对定时写入 · {phone_timer(verification[3:])}")
            print("Timer write verified by independent readback.")
            print(f"Saved in device slot {slot}. Use list-timers to see the lamp's stored records.")
            return 0
        if reply is not None or attempt == 2:
            raise ValueError("Readback differs from the proposed record")
        unchanged = verification[3:] == original if original is not None else not any(verification[4:])
        if not unchanged:
            raise ValueError("Readback differs from the proposed record; slot contents changed")
        _, occupied = slots_from_reply(link.read("timers"))
        if (slot in occupied) != (original is not None):
            raise ValueError(f"Slot {slot} occupancy changed; no second write sent")
        state = "仍是已确认的原定时" if original is not None else "仍为空"
        link.note("RETRY", detail=f"槽位 {slot} {state}，再尝试写入一次")
        print(f"槽位 {slot} {state}，再尝试写入一次。")


def delete_timer(link, args):
    _, occupied = display_bitmap(link.read("timers"))
    if args.slot not in occupied:
        link.note("VERIFIED", detail=f"定时槽位 {args.slot} 原本为空")
        print(f"Slot {args.slot} is already empty.")
        return 0
    original = link.read("read-slot", args.slot)
    if not any(original[4:]):
        raise ValueError("Slot record appears empty but its bitmap is occupied; no delete sent")
    if args.expect_record is not None:
        expected = bytes.fromhex(args.expect_record)
        if not expected or expected[0] != args.slot:
            raise ValueError("Expected record is missing or belongs to a different slot")
        if not record_matches(original, expected):
            raise ValueError("Current slot record differs from the expected record; no delete sent")
    for attempt in (1, 2):
        response = link.request("timer-result", lambda session: bytes([session, 0xC0 | TIMER_COMMAND, DELETE, args.slot]))
        if response is not None and response[3] != 0:
            raise ValueError(f"Delete rejected with lamp result 0x{response[3]:02X}")
        if response is None:
            link.note("VERIFY", detail=f"核对定时槽位 {args.slot} 是否已删除")
        _, after = display_bitmap(link.read("timers"))
        if args.slot not in after:
            link.note("VERIFIED", detail=f"已核对定时槽位 {args.slot} 删除成功")
            print(f"Deletion verified: slot {args.slot} is empty.")
            return 0
        if response is not None or attempt == 2:
            raise ValueError(f"Slot {args.slot} still appears occupied after delete")
        if link.read("read-slot", args.slot)[3:] != original[3:]:
            raise ValueError("Slot contents changed; no second delete sent")
        link.note("RETRY", detail=f"槽位 {args.slot} 仍是原记录，再尝试删除一次")
        print("The same record remains after a missed acknowledgement; retrying the delete once.")


def add_lamp_commands(modes, *, default_status_tag=None):
    for operation in ("listen", "status", "timers"):
        command = modes.add_parser(operation)
        if operation == "status":
            command.add_argument("--tag", choices=(*STATUS_FIELDS, "all"), default=default_status_tag,
                                 help="read one status field or request the full status")
    slot_parser = modes.add_parser("read-slot")
    slot_parser.add_argument("slot", type=int, choices=range(40), metavar="SLOT")
    modes.add_parser("list-timers", help="read the timers stored on the lamp, without using the app's cache")
    write = modes.add_parser("write-slot", help="write a timer, asking before overwriting an occupied slot")
    write.add_argument("--slot", type=int, choices=range(40), metavar="SLOT",
                       help="select a slot explicitly; otherwise use the highest empty slot")
    write.add_argument("--time", type=wall_time.fromisoformat, required=True)
    write.add_argument("--days", nargs="+", choices=DAYS, required=True)
    write.add_argument("--channels", type=int, nargs=4, metavar="PERCENT")
    write.add_argument("--power", choices=("on", "off"))
    write.add_argument("--master", type=int, metavar="PERCENT")
    write.add_argument("--fade", metavar="SECONDS")
    delete = modes.add_parser("delete-slot", help="delete a timer and verify its bitmap entry is clear")
    delete.add_argument("slot", type=int, choices=range(40), metavar="SLOT")
    delete.add_argument("--expect-record", help="only delete if the stored record matches these hex bytes")
    power = modes.add_parser("power", help="turn the paired light on or off")
    power.add_argument("value", choices=("on", "off"))
    master = modes.add_parser("master", help="set overall brightness in percent")
    master.add_argument("percent", type=int)
    channels = modes.add_parser("channels", help="set all four channels in percent")
    channels.add_argument("percent", type=int, nargs=4)


def read_status(link, tag=None):
    if tag in (None, "all"):
        return link.read("status")
    field, marker = STATUS_FIELDS[tag]
    reply = link.request("status", lambda session: bytes([session, 0xC0 | READ_TAG, field]),
                         match=lambda response: response[2:].startswith(marker))
    if reply is None:
        raise ValueError(f"No authenticated {tag} status value was returned")
    return reply


def run_lamp_command(link, args):
    if args.operation == "listen":
        link.note("START", 1, 1, detail="监听目标灯具广播")
        decoded = radio_counts(*link.exchange([], args.listen_ms))
        summaries = dict.fromkeys(filter(None, (phone_reply(data) for _, _, _, data in decoded)))
        for summary in list(summaries)[:4]:
            link.note("OBSERVED", detail=summary)
        for _, _, _, data in decoded[:4]:
            print(data.hex(" "))
        return 0 if decoded else 2
    if args.operation == "write-slot":
        return write_timer(link, args)
    if args.operation == "list-timers":
        return list_timers(link)
    if args.operation == "delete-slot":
        return delete_timer(link, args)
    if args.operation in ("power", "master", "channels"):
        if args.operation == "power":
            action = bytes([0x10, int(args.value == "on")])
        elif args.operation == "master":
            action = bytes([0x11, percent_byte(args.percent)])
        else:
            action = b"\x83\xc0" + bytes(map(percent_byte, args.percent)) + b"\0\0"
        reply = link.request("control", lambda session: bytes([session, 0xC0 | WRITE_TAG]) + action,
                             match=lambda response: status_has_value(response, action))
        if reply is None:
            raise ValueError("The lamp did not return the requested control value")
        print("Authenticated control response:", reply[2:].hex(" "))
        print(describe_actions(reply[2:]))
        return 0
    if args.operation == "status":
        reply = read_status(link, args.tag)
        print("Authenticated lamp status:", reply[2:].hex(" "))
        print(describe_actions(reply[2:]))
    elif args.operation == "timers":
        display_bitmap(link.read("timers"))
    else:
        display_timer(link.read("read-slot", args.slot))
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", help="ADB serial when multiple devices are connected")
    parser.add_argument("--mac", required=True, help="MAC of the light paired on the connected phone")
    parser.add_argument("--listen-ms", type=int, default=4000)
    parser.add_argument("--attempts", type=int, choices=range(1, 6), default=3,
                        help="maximum attempts for reads and immediate controls")
    parser.add_argument("--wide-scan", action="store_true", help="diagnose Android scanning without a controller MAC filter")
    hci = parser.add_mutually_exclusive_group()
    hci.add_argument("--hci-log", help="use this specific full HCI log instead of discovering the latest one")
    hci.add_argument("--no-hci", action="store_true", help="use only Android scan callbacks")
    parser.add_argument("--state", type=Path, default=DEFAULT_STATE)
    modes = parser.add_subparsers(dest="operation", required=True)
    add_lamp_commands(modes)
    modes.add_parser("setup-standalone", help="import the paired lamp into the phone demo once over USB")
    args = parser.parse_args()
    try:
        mac = bytes.fromhex(args.mac.lower().removeprefix("0x").replace(":", ""))
        if len(mac) != 6 or not 500 <= args.listen_ms <= 7000:
            raise ValueError("Expected a six-byte lamp MAC and a 500–7000 ms listen window")
        pairing = read_pairing(args.serial, mac)
        if args.operation == "setup-standalone":
            return setup_standalone(args.serial, mac, pairing)
        return run_lamp_command(Link(args, mac, pairing), args)
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Demo error: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
