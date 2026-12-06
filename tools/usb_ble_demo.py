"""Read and control a paired Keloray light through the Android demo over USB."""

import argparse
from base64 import urlsafe_b64decode, urlsafe_b64encode
from contextlib import ExitStack, contextmanager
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
from unicodedata import east_asian_width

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
from protocol_demo import DAYS, describe_action_fields, describe_actions, exact_transition, make_weekly, percent_byte, set_request


PACKAGE = "dev.betterkeloray.demo"
LOG_TAG = "BetterKelorayBle"
READ_TAG = 0x15
STATUS_TAG = 0x19
WRITE_TAG = 0x16
STATUS_FIELDS = {"power": (0x10, b"\x10"), "master": (0x11, b"\x11"), "channels": (0x83, b"\x83\xc0")}
READ_OPERATIONS = {"status", "timers", "read-slot", "list-timers"}
WRITE_OPERATIONS = {"write-slot", "delete-slot", "clear-timers", "power", "master", "channels"}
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


def authenticated_lamp_frame(body, pairing):
    frame = open_network_pdu(bytes.fromhex(body), pairing.privacy_key, pairing.transport_key, pairing.iv_index)
    if frame and frame.source == pairing.lamp and frame.network_id == pairing.network_id:
        return frame
    return None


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
            frame = authenticated_lamp_frame(body, pairing)
            if frame is not None:
                accepted.append((index, "light", frame))
        elif entry.startswith("ERROR "):
            raise RadioError(entry[6:], sent)
    return sent, received, accepted


class ReadStream:
    """Consume live advertising events and stop a request as soon as it has a valid reply."""
    def __init__(self, process, send, pairing, *, platform, prefix="", send_many=None):
        self.process, self.send, self.pairing = process, send, pairing
        self.platform, self.prefix = platform, prefix
        self.send_many = send_many
        self.messages = Queue()
        self.notes = []
        self.request = 0
        self.last_send = time.monotonic()
        self.reader = Thread(target=self.forward, daemon=True)
        self.reader.start()

    def forward(self):
        try:
            for line in self.process.stdout:
                if line.startswith(self.prefix):
                    self.messages.put(line[len(self.prefix):].strip())
        finally:
            self.messages.put(None)

    def next_event(self, deadline):
        event = self.messages.get(timeout=max(0, deadline - time.monotonic()))
        if event is None:
            self.messages.put(None)
            raise RadioError("stream_closed", platform=self.platform)
        if event.startswith("ERROR "):
            raise RadioError(event[6:], platform=self.platform)
        return event

    def wait_ready(self, seconds):
        deadline = time.monotonic() + seconds
        while self.next_event(deadline) != "READY":
            pass

    def take_notes(self):
        detail = "\n".join(self.notes[-5:])
        self.notes.clear()
        return detail

    def exchange(self, frames, listen_ms, *, complete=None):
        multiple = len(frames) > 1
        if multiple and self.send_many is None:
            raise ValueError("The radio stream accepts one frame at a time")
        self.request += 1
        request = f"{self.request}"
        if frames:
            self.last_send = time.monotonic()
            if multiple:
                self.send_many(self.request, frames, self.take_notes())
            else:
                self.send(self.request, frames[0], self.take_notes())
        listen_seconds = listen_ms / 1000
        # Allow the queued fragments to air before timing the response to the last one.
        airtime_budget = 0.9 * len(frames) if multiple else 0
        deadline = time.monotonic() + airtime_budget + listen_seconds
        received = sent = 0
        accepted = []
        seen = set()
        while time.monotonic() < deadline:
            try:
                event = self.next_event(deadline)
            except Empty:
                break
            if event == f"TX {request}":
                sent += 1
                if multiple and sent == len(frames):
                    deadline = time.monotonic() + listen_seconds
            elif event.startswith(f"TX_ERROR {request} "):
                raise RadioError(event.split(maxsplit=2)[2], sent, platform=self.platform)
            elif event.startswith("RX "):
                received += 1
                body = event.split()[-1]
                if body in seen:
                    continue
                seen.add(body)
                frame = authenticated_lamp_frame(body, self.pairing)
                if frame is None:
                    continue
                accepted.append((time.monotonic_ns() // 1000, "light", frame))
                if complete is not None and complete(accepted) is not None:
                    return max(1, sent), received, accepted
        if frames and not sent:
            raise RadioError("radio_timeout", platform=self.platform)
        return sent, received, accepted

    def close(self):
        try:
            self.process.wait(timeout=0.6)
        except subprocess.TimeoutExpired:
            self.process.terminate()
            try:
                self.process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=2)
        self.reader.join(timeout=1)
        self.process.stdout.close()


@contextmanager
def android_read_stream(serial, mac, pairing, wide_scan, *, require_batch=False):
    token = secrets.token_hex(8)
    address = ":".join(f"{value:02X}" for value in mac)
    command = ["adb"] + (["-s", serial] if serial else [])
    process = subprocess.Popen(command + ["logcat", "-T", "1", "-v", "raw", "-s", f"{LOG_TAG}:I", "*:S"],
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               text=True, encoding="utf-8", errors="replace")

    def broadcast(mode, *extra, detail=""):
        args = ["shell", "am", "broadcast", "--receiver-foreground", "-a", PACKAGE + ".STREAM",
                "-n", PACKAGE + "/.UsbReceiver", "--es", "token", token, "--es", "mode", mode, *extra]
        if detail:
            encoded = urlsafe_b64encode(detail.encode("utf-8")).decode("ascii").rstrip("=")
            args.extend(["--es", "detail", encoded])
        return adb(serial, *args, timeout=6)

    def send_many(request, frames, detail):
        wire = ",".join(frame.hex() for frame in frames)
        broadcast("send", "--ei", "request", str(request), "--es", "wire", wire, detail=detail)

    def send(request, frame, detail):
        send_many(request, (frame,), detail)

    stream = ReadStream(process, send, pairing, platform="Android", prefix=token + " ")
    try:
        result = broadcast("open", "--es", "mac", address, "--ez", "wide_scan", str(wide_scan).lower())
        if "SecurityException" in result or "Permission Denial" in result:
            raise ValueError("Android did not authorize the ADB fast read command")
        if 'data="keloray_stream_batch"' in result:
            stream.send_many = send_many
        if not require_batch or stream.send_many is not None:
            try:
                stream.wait_ready(2.5)
            except Empty:
                pass
            else:
                yield stream
                return
    finally:
        try:
            broadcast("stop", detail=stream.take_notes())
        except (OSError, subprocess.SubprocessError):
            pass
        stream.close()
    print("手机 Demo 未提供本操作所需的连续收发，使用兼容模式。", flush=True)
    yield None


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


def bitmap_summary(capacity, occupied):
    slots = "、".join(map(str, occupied))
    return f"共 {capacity} 槽，已占用 {len(occupied)} 槽" + (f"（{slots}）" if slots else "")


def display_timer(reply):
    print(f"Authenticated slot {reply[3]} reply:", reply[3:].hex(" "))
    try:
        item = WeeklyTimer.unpack(reply[3:])
    except ValueError:
        return
    print(item.when, "/".join(DAYS[day] for day in item.weekdays), describe_actions(item.action_data))


def weekday_label(days):
    if len(days) == 7:
        return "每天"
    return "、".join("周" + "一二三四五六日"[i] for i in days) or "未指定星期"


def phone_timer(raw):
    if len(raw) >= 6 and not any(raw[1:]):
        return f"槽位 {raw[0]} 为空"
    try:
        item = WeeklyTimer.unpack(raw)
    except ValueError:
        return "暂时无法解析槽位记录"
    actions = describe_actions(item.action_data, chinese=True) if item.action_command == WRITE_TAG else "动作未识别"
    return f"槽位 {item.slot}，{weekday_label(item.weekdays)} {item.when}，{actions or '无已识别动作'}"


def print_result(title, *lines):
    print("\n".join(("", title, *lines)), flush=True)


def status_result_lines(reply):
    return [label for _, label in describe_action_fields(reply[2:], chinese=True)] or ["无可解析的状态字段"]


def timer_row(reply):
    raw = reply[3:]
    slot = str(raw[0])
    if len(raw) >= 6 and not any(raw[1:]):
        return slot, "—", "—", "空槽", "—"
    try:
        timer = WeeklyTimer.unpack(raw)
    except ValueError:
        return slot, "—", "—", "记录格式未识别", "—"

    if timer.action_command == WRITE_TAG:
        fields = list(describe_action_fields(timer.action_data, chinese=True))
        actions = "，".join(label for tag, label in fields if tag != 0x41)
        fade = "，".join(label.removeprefix("渐变").strip() for tag, label in fields if tag == 0x41)
    else:
        actions, fade = "动作未识别", ""
    when = timer.when.isoformat(timespec="seconds" if timer.when.second else "minutes")
    return slot, when, weekday_label(timer.weekdays), actions or "—", fade or "—"


def timer_table(rows):
    header = ("槽位", "时间", "重复", "动作", "渐变")

    def width(value):
        return sum(2 if east_asian_width(char) in "FW" else 1 for char in value)

    widths = [max(map(width, column)) for column in zip(header, *rows)]

    def line(cells):
        return "  ".join(value + " " * (size - width(value)) for value, size in zip(cells, widths)).rstrip()

    return [line(header), "  ".join("-" * size for size in widths), *(line(row) for row in rows)]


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
        return bitmap_summary(capacity, occupied)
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

    def exchange(self, frames, listen_ms, *, complete=None):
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
                events = access_samples(event for event in frames if event[2].destination == source)
                if match is not None:
                    events = (event for event in events if match(event[3]))
                return find_reply(operation, slot, session, events)

            radio_error = None
            try:
                sent, received, radio_frames = self.exchange(frames, listen_ms, complete=matched)
            except RadioError as error:
                if not error.retryable:
                    raise
                radio_error = error
                print(error)
                radio_frames = []
            else:
                radio_counts(sent, received, radio_frames)
            reply = matched(radio_frames)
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
    def __init__(self, args, mac, pairing, stream=None):
        super().__init__(args, mac, pairing)
        self.stream = stream
        self._stream_stack = None

    @contextmanager
    def fast_requests(self, *, require_batch=False):
        with ExitStack() as stack:
            self._stream_stack = stack
            self._require_batch = require_batch
            try:
                self._open_stream()
                yield self
            finally:
                self.stream = None
                self._stream_stack = None

    def _open_stream(self):
        self.stream = self._stream_stack.enter_context(android_read_stream(
            self.args.serial, self.mac, self.pairing, self.args.wide_scan, require_batch=self._require_batch,
        ))

    def note(self, stage, attempt=0, limit=0, *, detail=""):
        if self.stream is not None:
            labels = {"START": f"第 {attempt}/{limit} 次尝试", "AUTH_OK": "已认证灯具回包",
                      "HCI_OK": "已从 HCI 日志认证灯具回包", "RETRY": "等待后自动重试",
                      "TIMEOUT": "未收到可确认的灯具回包", "OBSERVED": "监听到已认证广播",
                      "VERIFY": "回包未确认", "VERIFIED": "读回核对成功"}
            if stage in labels:
                self.stream.notes.append(" · ".join(filter(None, (labels[stage], detail))))
            return
        phone_note(self.args.serial, stage, attempt, limit, detail=detail)

    def exchange(self, frames, listen_ms, *, complete=None):
        # The phone closes an idle scan after 20 seconds. Renew it if a user took time to confirm an overwrite.
        if self.stream is not None and self._stream_stack is not None and time.monotonic() - self.stream.last_send >= 15:
            self._stream_stack.close()
            self._open_stream()
        if self.stream is not None:
            return self.stream.exchange(frames, listen_ms, complete=complete)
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
    capacity, occupied = display_bitmap(link.read("timers"))
    rows = []
    failed = []
    for slot in occupied:
        try:
            rows.append(timer_row(link.read("read-slot", slot)))
        except (ValueError, OSError, subprocess.SubprocessError) as error:
            failed.append(slot)
            rows.append((str(slot), "—", "—", "读取失败", "—"))
            print(f"Slot {slot} was listed as occupied, but could not be read: {error}")
    lines = ([f"共 {capacity} 槽 · 已读回 {len(occupied) - len(failed)}/{len(occupied)} 个占用槽", *timer_table(rows)]
             if rows else [bitmap_summary(capacity, occupied), "灯具暂无定时"])
    if failed:
        lines.append("列表不完整，未读到槽位 " + "、".join(map(str, failed)))
    print_result("定时列表", *lines)
    return 2 if failed else 0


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


def confirm(question):
    while True:
        try:
            answer = input(f"{question}[y/N] ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return False
        if answer in ("", "n", "no"):
            return False
        if answer in ("y", "yes"):
            return True
        print("请输入 y 或 n。")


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
        force = getattr(args, "force", False)
        if force:
            print(f"已指定 --force，直接覆盖槽位 {slot}。")
        elif not confirm(f"覆盖槽位 {slot}？"):
            print_result("定时写入结果", f"已取消覆盖槽位 {slot}。")
            return 1
        _, current = slots_from_reply(link.read("timers"))
        if slot not in current or link.read("read-slot", slot)[3:] != original:
            stage = "重新检查时" if force else "等待确认期间"
            raise ValueError(f"{stage}槽位 {slot} 已变化，未发送写入，请重新检查")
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
            print_result("定时写入结果", "写入成功，已从灯具读回核对。", *timer_table([timer_row(verification)]),
                         f"核对记录（用于 --expect-record） {expected.hex()}")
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


def request_timer_delete(link, slot):
    response = link.request("timer-result", lambda session: bytes([session, 0xC0 | TIMER_COMMAND, DELETE, slot]))
    if response is not None and response[3] != 0:
        raise ValueError(f"Delete rejected with lamp result 0x{response[3]:02X}")
    return response


def delete_timer(link, args):
    _, occupied = display_bitmap(link.read("timers"))
    if args.slot not in occupied:
        link.note("VERIFIED", detail=f"定时槽位 {args.slot} 原本为空")
        print(f"Slot {args.slot} is already empty.")
        print_result("定时删除结果", f"槽位 {args.slot} 原本为空。")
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
        response = request_timer_delete(link, args.slot)
        if response is None:
            link.note("VERIFY", detail=f"核对定时槽位 {args.slot} 是否已删除")
        capacity, after = display_bitmap(link.read("timers"))
        if args.slot not in after:
            link.note("VERIFIED", detail=f"已核对定时槽位 {args.slot} 删除成功")
            print(f"Deletion verified: slot {args.slot} is empty.")
            print_result("定时删除结果", f"槽位 {args.slot} 已删除，读回确认为空。", bitmap_summary(capacity, after))
            return 0
        if response is not None or attempt == 2:
            raise ValueError(f"Slot {args.slot} still appears occupied after delete")
        if link.read("read-slot", args.slot)[3:] != original[3:]:
            raise ValueError("Slot contents changed; no second delete sent")
        link.note("RETRY", detail=f"槽位 {args.slot} 仍是原记录，再尝试删除一次")
        print("The same record remains after a missed acknowledgement; retrying the delete once.")


def clear_timers(link, args):
    capacity, occupied = display_bitmap(link.read("timers"))
    first, last = args.slot_range or (0, capacity - 1)
    if last >= capacity:
        raise ValueError(f"槽位 {last} 超出灯具支持的范围 0–{capacity - 1}")
    scope = "所有定时槽" if args.slot_range is None else f"槽位 {first}–{last}"

    def in_scope(slots):
        return [slot for slot in slots if first <= slot <= last]

    selected = in_scope(occupied)
    if not selected:
        print_result("清空定时结果", f"读回确认{scope}已为空。", bitmap_summary(capacity, occupied))
        return 0

    print(f"待清空槽位 · {'、'.join(map(str, selected))}")
    if not args.force and not confirm(f"清空{scope}中的 {len(selected)} 个定时？"):
        print_result("清空定时结果", "已取消清空。")
        return 1

    current_capacity, current = slots_from_reply(link.read("timers"))
    current = in_scope(current)
    if current_capacity != capacity or not set(current).issubset(selected):
        print_result("清空定时结果", "待清空的槽位已变化，未发送删除，请重新运行命令。")
        return 2

    issues = {}
    for slot in current:
        try:
            if request_timer_delete(link, slot) is None:
                issues[slot] = "未收到删除确认"
        except (ValueError, OSError, subprocess.SubprocessError) as error:
            issues[slot] = str(error)

    try:
        final_capacity, occupied = display_bitmap(link.read("timers"))
        if final_capacity != capacity:
            raise ValueError("定时槽容量发生变化")
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print_result("清空定时结果", f"{scope}的最终状态未确认。{error}")
        return 2

    remaining = in_scope(occupied)
    if remaining:
        pending = "、".join(map(str, remaining))
        details = [f"槽位 {slot} · {issues[slot]}" for slot in remaining if slot in issues]
        print_result("清空定时结果", f"{scope}未全部清空。仍占用的槽位 {pending}", *details)
        return 2
    print_result("清空定时结果", f"读回确认{scope}已为空。", bitmap_summary(capacity, occupied))
    return 0


def parse_slot_range(value):
    bounds = re.fullmatch(r"([0-9]{1,3})-([0-9]{1,3})", value)
    if not bounds:
        raise argparse.ArgumentTypeError("槽位范围格式为 起始-结束，例如 3-8")
    first, last = map(int, bounds.groups())
    if not 0 <= first <= last <= 254:
        raise argparse.ArgumentTypeError("槽位范围须按升序指定，编号在 0–254 之间")
    return first, last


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
    write.add_argument("--force", action="store_true", help="overwrite an occupied --slot without prompting")
    write.add_argument("--time", type=wall_time.fromisoformat, required=True)
    write.add_argument("--days", nargs="+", choices=DAYS, required=True)
    write.add_argument("--channels", type=int, nargs=4, metavar="PERCENT")
    write.add_argument("--power", choices=("on", "off"))
    write.add_argument("--master", type=int, metavar="PERCENT")
    write.add_argument("--fade", metavar="SECONDS")
    delete = modes.add_parser("delete-slot", help="delete a timer and verify its bitmap entry is clear")
    delete.add_argument("slot", type=int, choices=range(40), metavar="SLOT")
    delete.add_argument("--expect-record", help="only delete if the stored record matches these hex bytes")
    clear = modes.add_parser("clear-timers", help="clear all timers or a selected range, then verify the lamp bitmap")
    clear.add_argument("--range", dest="slot_range", type=parse_slot_range, metavar="FIRST-LAST",
                       help="clear only the inclusive slot range (default: all slots)")
    clear.add_argument("--force", action="store_true", help="clear the selected timer slots without prompting")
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
        print_result("监听结果", f"收到 {len(decoded)} 条通过认证的灯具报文。", *list(summaries)[:4])
        return 0 if decoded else 2
    if args.operation == "write-slot":
        return write_timer(link, args)
    if args.operation == "list-timers":
        return list_timers(link)
    if args.operation == "delete-slot":
        return delete_timer(link, args)
    if args.operation == "clear-timers":
        return clear_timers(link, args)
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
        print_result("控制结果", *status_result_lines(reply))
        return 0
    if args.operation == "status":
        reply = read_status(link, args.tag)
        print("Authenticated lamp status:", reply[2:].hex(" "))
        print(describe_actions(reply[2:]))
        print_result("灯具状态", *status_result_lines(reply))
    elif args.operation == "timers":
        capacity, occupied = display_bitmap(link.read("timers"))
        print_result("定时位图", bitmap_summary(capacity, occupied))
    else:
        reply = link.read("read-slot", args.slot)
        display_timer(reply)
        print_result("定时槽位", *timer_table([timer_row(reply)]))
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
        link = Link(args, mac, pairing)
        if args.operation in READ_OPERATIONS or args.operation in WRITE_OPERATIONS:
            with link.fast_requests(require_batch=args.operation in WRITE_OPERATIONS):
                return run_lamp_command(link, args)
        return run_lamp_command(link, args)
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Demo error: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
