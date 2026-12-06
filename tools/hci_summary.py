"""Summarize Android btsnoop H4 captures without printing device addresses."""

from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
import struct
import sys


SNOOP_UNIX_OFFSET_US = 0x00DC_DDB3_0F2F_8000


def records(path: Path):
    data = path.read_bytes()
    if len(data) < 16 or data[:8] != b"btsnoop\0":
        raise ValueError(f"{path}: not a btsnoop file")
    version, datalink = struct.unpack_from(">II", data, 8)
    if version != 1 or datalink != 1002:
        raise ValueError(f"{path}: unsupported version/datalink {version}/{datalink}")
    offset = 16
    while offset + 24 <= len(data):
        original, included, flags, drops, timestamp = struct.unpack_from(">IIIIQ", data, offset)
        offset += 24
        if offset + included > len(data):
            print(f"Warning: {path.name} ends with a truncated record at {offset}", file=sys.stderr)
            return
        packet = data[offset : offset + included]
        offset += included
        yield original, included, flags, drops, timestamp, packet
    if offset != len(data):
        print(f"Warning: {path.name} has {len(data) - offset} trailing bytes", file=sys.stderr)


def summarize(path: Path):
    types = Counter()
    commands = Counter()
    events = Counter()
    le_events = Counter()
    att = Counter()
    l2cap = Counter()
    direction = Counter()
    timestamps = []
    total = 0
    for original, included, flags, drops, timestamp, packet in records(path):
        total += 1
        timestamps.append(timestamp)
        direction[flags & 1] += 1
        if not packet:
            continue
        kind = packet[0]
        types[kind] += 1
        if kind == 1 and len(packet) >= 4:
            commands[int.from_bytes(packet[1:3], "little")] += 1
        elif kind == 4 and len(packet) >= 3:
            events[packet[1]] += 1
            if packet[1] == 0x3E and len(packet) >= 4:
                le_events[packet[3]] += 1
        elif kind == 2 and len(packet) >= 9:
            handle_flags = int.from_bytes(packet[1:3], "little")
            pb = (handle_flags >> 12) & 3
            if pb in (0, 2):
                cid = int.from_bytes(packet[7:9], "little")
                l2cap[cid] += 1
                if cid == 4 and len(packet) >= 10:
                    att[packet[9]] += 1
    print(f"{path.name}: {total} records, {path.stat().st_size} bytes")
    if timestamps:
        first = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(
            microseconds=min(timestamps) - SNOOP_UNIX_OFFSET_US
        )
        last = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(
            microseconds=max(timestamps) - SNOOP_UNIX_OFFSET_US
        )
        print(f"  UTC: {first.isoformat()} .. {last.isoformat()}")
    print(f"  H4 types: {dict(types)}; directions: {dict(direction)}")
    print(f"  commands: {dict(commands.most_common(20))}")
    print(f"  events: {dict(events.most_common(20))}; LE: {dict(le_events.most_common(20))}")
    print(f"  L2CAP CIDs (top 10): {dict(l2cap.most_common(10))}; ATT ops: {dict(att)}")


if __name__ == "__main__":
    for name in sys.argv[1:]:
        summarize(Path(name))
