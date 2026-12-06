"""List BLE extended advertisement fingerprints from a btsnoop file.

Addresses are replaced with local short hashes. This is for protocol research,
not a general HCI decoder.
"""

from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import sys

from hci_summary import records


def parse_ad_structures(data: bytes):
    pos = 0
    while pos < len(data):
        length = data[pos]
        if length == 0:
            break
        end = pos + length + 1
        if end > len(data):
            break
        yield data[pos + 1], data[pos + 2 : end]
        pos = end


def extended_reports(path: Path):
    for _, _, _, _, timestamp, packet in records(path):
        if len(packet) < 5 or packet[:2] != b"\x04\x3e" or packet[3] != 0x0D:
            continue
        pos = 5
        for _ in range(packet[4]):
            if pos + 24 > len(packet):
                break
            address = packet[pos + 3 : pos + 9]
            rssi = int.from_bytes(packet[pos + 13 : pos + 14], "little", signed=True)
            length = packet[pos + 23]
            data = packet[pos + 24 : pos + 24 + length]
            if len(data) != length:
                break
            yield timestamp, sha256(address).hexdigest()[:8], rssi, data
            pos += 24 + length


def summarize(path: Path):
    devices = Counter()
    rssi_by_device = defaultdict(list)
    payloads = defaultdict(Counter)
    ad_types = Counter()
    for timestamp, device, rssi, data in extended_reports(path):
        devices[device] += 1
        rssi_by_device[device].append(rssi)
        payloads[device][data] += 1
        for kind, value in parse_ad_structures(data):
            ad_types[kind] += 1
    print(path.name, "reports", sum(devices.values()), "devices", len(devices))
    print("AD types", {hex(k): v for k, v in ad_types.most_common()})
    for device, count in devices.most_common(20):
        print("device", device, "count", count, "RSSI", min(rssi_by_device[device]),
              max(rssi_by_device[device]), "unique payloads", len(payloads[device]))
        for data, n in payloads[device].most_common(3):
            print(" ", n, data.hex()[:100])
            for kind, value in parse_ad_structures(data):
                if kind in (0x08, 0x09):
                    print("   name", value.decode("utf-8", "replace"))
                elif kind == 0xFF and len(value) >= 2:
                    print("   manufacturer", hex(int.from_bytes(value[:2], "little")))


if __name__ == "__main__":
    for name in sys.argv[1:]:
        summarize(Path(name))
