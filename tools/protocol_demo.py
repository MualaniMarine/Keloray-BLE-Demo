"""Compile a Keloray timer offline and verify requests against BLE captures."""

import argparse
from dataclasses import dataclass
from datetime import datetime, time, timedelta, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path
import subprocess
import tempfile

from keloray_timer import (
    DELETE, GET, GET_ALL_BITMAP, RESULT, SET, STATUS, STATUS_ALL_BITMAP, TIMER_COMMAND,
    Segment, WeeklyTimer, reassemble, transition_ms, verified_access_data, wire_payloads,
)


DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
MAX_REQUEST_GAP = 10_000_000  # microseconds, for correlating prior captured messages
REPLY_TYPES = {SET: RESULT, DELETE: RESULT, GET: STATUS, GET_ALL_BITMAP: STATUS_ALL_BITMAP}


@dataclass
class Transaction:
    timestamp: int
    session: int
    method: int
    layout: str
    body: bytes
    reply: bytes | None = None


def percent_byte(percent):
    if not 0 <= percent <= 100:
        raise ValueError("brightness must be between 0 and 100 percent")
    return (percent * 255 + 50) // 100


def exact_transition(seconds):
    try:
        ms = Decimal(seconds) * 1000
    except InvalidOperation as error:
        raise ValueError("fade duration must be a number of seconds") from error
    if not ms.is_finite():
        raise ValueError("fade duration must be finite")
    for code in range(255):
        if transition_ms(code) == ms:
            return code
    raise ValueError("fade duration is not exactly representable; try 1.5, 30, 300 or 1800 seconds")


def make_weekly(slot, wall_time, days, channels, extra=b""):
    if not 0 <= slot < 40:
        raise ValueError("slot must be between 0 and 39 for the tested lamp")
    if wall_time.tzinfo is not None or wall_time.microsecond:
        raise ValueError("use the lamp's local time as HH:MM or HH:MM:SS")
    if len(channels) != 4:
        raise ValueError("exactly four channels are required")
    actions = b"\x83\xc0" + bytes(map(percent_byte, channels)) + b"\0\0" + extra
    return WeeklyTimer(slot, wall_time, days, 0x16, actions)


def set_request(timer, session):
    if not 0 <= session < 128:
        raise ValueError("session must be between 0 and 127")
    return bytes([session, 0xC0 | TIMER_COMMAND, SET]) + timer.pack()


def correlate(events):
    """Pair echoed session IDs within a bounded time window, deduplicating repeats."""
    requests = []
    recent = {}
    for ts, direction, layout, data in events:
        if len(data) < 3:
            continue
        session, _, method = data[:3]
        if direction == "phone" and method in REPLY_TYPES:
            last = recent.get(session)
            if last and last.method == method and last.body == data[3:] and ts - last.timestamp <= MAX_REQUEST_GAP:
                continue
            request = Transaction(ts, session, method, layout, data[3:])
            recent[session] = request
            requests.append(request)
        elif direction == "light":
            request = recent.get(session)
            if request and request.reply is None and REPLY_TYPES[request.method] == method:
                if 0 <= ts - request.timestamp <= MAX_REQUEST_GAP and len(data) >= 4:
                    request.reply = data[3:]
    return requests


def describe_action_fields(data, *, chinese=False):
    """Yield each known tag with its description, and flag any trailing unknown data."""
    while data and any(data):
        if data.startswith(b"\x83\xc0") and len(data) >= 8:
            values = [(v * 100 + 127) // 255 for v in data[2:6]]
            if chinese:
                text = "、".join(f"通道 {i} {value}%" for i, value in enumerate(values, 1))
            else:
                text = "channels " + "/".join(map(str, values)) + "%"
            yield 0x83, text
            data = data[8:]
            continue
        if len(data) < 2:
            yield None, "有未识别字段" if chinese else f"other bytes {data.hex(' ')}"
            break
        tag, value = data[:2]
        if tag == 0x10 and value in (0, 1):
            text = ("关灯", "开灯")[value] if chinese else ("off", "on")[value]
        elif tag == 0x11:
            text = (f"总亮度 {(value * 100 + 127) // 255}%" if chinese
                    else f"master {value * 100 / 255:.1f}% (0x{value:02X})")
        elif tag == 0x41:
            ms = transition_ms(value)
            if chinese:
                text = f"渐变 {ms / 1000:g} 秒" if ms is not None else "渐变时长未指定"
            else:
                text = f"fade {ms / 1000:g} s" if ms is not None else "fade unspecified"
        else:
            yield None, "有未识别字段" if chinese else f"other bytes {data.hex(' ')}"
            break
        yield tag, text
        data = data[2:]


def describe_actions(data, *, chinese=False):
    return ("，" if chinese else ", ").join(text for _, text in describe_action_fields(data, chinese=chinese))


def description(request):
    if request.method == SET:
        try:
            record = WeeklyTimer.unpack(request.body)
        except ValueError:
            return "SET " + request.body.hex(" ")
        days = "/".join(DAYS[day] for day in record.weekdays)
        actions = describe_actions(record.action_data) if record.action_command == 0x16 else record.action_data.hex(" ")
        return f"SET slot {record.slot}, {days} {record.when}, {actions}"
    if request.method == GET_ALL_BITMAP:
        return "GET_ALL_BITMAP"
    name = "GET" if request.method == GET else "DELETE"
    return f"{name} slot {request.body[0]}" if request.body else name


def report_capture(path, mac, material, offset):
    from decode_keloray_hci import capture_frames, open_network_pdu, seal_network_pdu, timer_samples
    from hci_summary import SNOOP_UNIX_OFFSET_US

    privacy, network, controller, lamp, iv_index = material
    records = []
    for ts, direction, wire in capture_frames(path, mac):
        frame = open_network_pdu(wire, privacy, network, iv_index)
        pair = (controller, lamp) if direction == "phone" else (lamp, controller)
        if frame and (frame.source, frame.destination) == pair:
            if seal_network_pdu(frame, privacy, network) != wire:
                raise ValueError("authenticated frame did not reproduce the captured wire bytes")
            records.append((ts, direction, frame))
    transactions = correlate(timer_samples(sorted(records, key=lambda record: record[0])))
    print(f"Authenticated and reproduced {len(records)} unicast frames between controller and lamp.")
    for item in transactions:
        clock = datetime.fromtimestamp((item.timestamp - SNOOP_UNIX_OFFSET_US) / 1_000_000, timezone.utc)
        clock = (clock + timedelta(hours=offset)).strftime("%H:%M:%S.%f")[:-3]
        if item.reply is None:
            result = "no matched response"
        elif item.method in (SET, DELETE):
            result = "accepted" if item.reply[0] == 0 else f"rejected 0x{item.reply[0]:02X}"
        else:
            result = f"device readback {item.reply.hex(' ')}"
        print(f"{clock} {item.session:02X} {description(item)} [{item.layout}] -> {result}")
    writes = [item for item in transactions if item.method in (SET, DELETE) and item.reply is not None]
    accepted = sum(item.reply[0] == 0 for item in writes)
    reads = sum(item.reply is not None for item in transactions if item.method in (GET, GET_ALL_BITMAP))
    print(f"Write/delete results: {accepted} accepted, {len(writes) - accepted} rejected.")
    print(f"Matched device readbacks: {reads}. Unmatched requests: {len(transactions) - len(writes) - reads}.")
    return 0 if writes or reads else 2


def selftest():
    # Plain application and segment bytes from authenticated real captures. No network secrets.
    short = WeeklyTimer(4, time(19), tuple(range(7)), 0x16, bytes.fromhex("41 57 10 00"))
    known_single = bytes.fromhex("56 cd 01 04 ff 13 00 00 16 41 57 10 00")
    timer = WeeklyTimer(5, time(18, 45), tuple(range(7)), 0x16,
                        bytes.fromhex("41 57 10 01 11 1a"))
    known_segments = tuple(map(bytes.fromhex, (
        "58 01 4d cd 01 05 ff 12 2d 00 16 41 57", "58 21 10 01 11 1a 00 00 00 00 00 d5 90",
    )))
    if wire_payloads(set_request(short, 0x56), 0) != (False, (known_single,)):
        raise ValueError("single-frame sample differs from capture")
    if wire_payloads(set_request(timer, 0x4D), 22) != (True, known_segments):
        raise ValueError("two-segment sample differs from capture")
    merged = reassemble(Segment.unpack(payload) for payload in reversed(known_segments))
    if not verified_access_data(merged).startswith(set_request(timer, 0x4D)):
        raise ValueError("segment reassembly differs from capture")
    corrupted = merged[:-1] + bytes([merged[-1] ^ 1])
    try:
        verified_access_data(corrupted)
    except ValueError:
        pass
    else:
        raise ValueError("corrupted transport CRC was accepted")
    friday = make_weekly(1, time(18, 57), (4,), (20, 40, 60, 80), bytes.fromhex("11 66"))
    expected = bytes.fromhex("2c cd 01 01 90 12 39 00 16 83 c0 33 66 99 cc 00 00 11 66")
    if set_request(friday, 0x2C) != expected or exact_transition("300") != 0x87:
        raise ValueError("weekday, brightness or fade differs from the captured settings")
    events = [(0, "phone", "capture", expected), (1, "light", "capture", bytes.fromhex("2d cd 00 00")),
              (2, "light", "capture", bytes.fromhex("2c cd 00 00"))]
    if [item.reply for item in correlate(events)] != [b"\0"]:
        raise ValueError("reply correlation did not match the captured session ID")
    print("PASS: captured single/two-segment writes, CRC rejection, Friday record and reply matching.")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    modes.add_parser("self-test", help="compare against known captured application bytes")
    compile_cmd = modes.add_parser("compile", help="preview a four-channel timer without sending it")
    compile_cmd.add_argument("--slot", type=int, required=True)
    compile_cmd.add_argument("--time", type=time.fromisoformat, required=True)
    compile_cmd.add_argument("--days", nargs="+", choices=DAYS, required=True)
    compile_cmd.add_argument("--channels", type=int, nargs=4, metavar="PERCENT", required=True)
    extras = compile_cmd.add_mutually_exclusive_group()
    extras.add_argument("--on", action="store_true")
    extras.add_argument("--master", type=int)
    extras.add_argument("--fade", metavar="SECONDS")
    audit = modes.add_parser("audit", help="authenticate and correlate existing device traffic")
    sources = audit.add_mutually_exclusive_group(required=True)
    sources.add_argument("--capture", type=Path)
    sources.add_argument("--phone-log")
    audit.add_argument("--mac", required=True)
    audit.add_argument("--serial")
    audit.add_argument("--time-offset", type=int, default=0, help="hours to add to the log clock")
    args = parser.parse_args()
    try:
        if args.mode == "self-test":
            return selftest()
        if args.mode == "compile":
            extra = b""
            if args.on:
                extra = b"\x10\x01"
            elif args.master is not None:
                extra = bytes([0x11, percent_byte(args.master)])
            elif args.fade is not None:
                extra = bytes([0x41, exact_transition(args.fade)])
            timer = make_weekly(args.slot, args.time, tuple(DAYS.index(day) for day in args.days), args.channels, extra)
            data = set_request(timer, 1)
            _, frames = wire_payloads(data, 1)
            print(f"Offline preview, slot {timer.slot}, {timer.when}, {describe_actions(timer.action_data)}")
            print(f"Access data ({len(data)} bytes): {data.hex(' ')}")
            for index, frame in enumerate(frames, 1):
                print(f"Payload {index}/{len(frames)}: {frame.hex(' ')}")
            return 0
        try:
            from decode_keloray_hci import paired_network, read_phone
        except ModuleNotFoundError as error:
            if error.name and error.name.split(".")[0] == "Crypto":
                raise ValueError("capture audit requires PyCryptodome for this Python installation") from error
            raise
        mac = bytes.fromhex(args.mac.removeprefix("0x").replace(":", ""))
        if len(mac) != 6:
            raise ValueError("expected a six-byte lamp MAC address")
        material = paired_network(args.serial, mac)
        if args.capture:
            return report_capture(args.capture, mac, material, args.time_offset)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capture.log"
            path.write_bytes(read_phone(args.serial, args.phone_log))
            return report_capture(path, mac, material, args.time_offset)
    except subprocess.CalledProcessError as error:
        parser.exit(1, f"ADB read failed (exit {error.returncode}). Check USB connection, root access and log path.\n")
    except (ValueError, OSError) as error:
        parser.exit(1, f"Error: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
