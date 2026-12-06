"""Verify and decode Keloray V2 broadcasts from a paired Android phone.

Requires PyCryptodome and ADB. Reads the pairing data into memory. The only
payloads printed are short samples from the phone and the selected light.
"""

import argparse
import base64
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path
import shlex
import sqlite3
import subprocess
import tempfile

from Crypto.Cipher import AES
from Crypto.Hash import CMAC

from hci_advertisements import extended_reports, parse_ad_structures
from hci_summary import SNOOP_UNIX_OFFSET_US, records
from keloray_timer import SEGMENT_SIZE, TIMER_COMMAND, Segment, reassemble, verified_access_data


APP_DB = "/data/user/0/com.oecore.custom.jc_keloray/databases/main.db"
AD_HEADER = bytes.fromhex("0201011bff")


@dataclass(frozen=True)
class NetworkPdu:
    network_id: int
    iv_index: int
    header: bytes
    destination: int
    payload: bytes

    @property
    def source(self):
        return int.from_bytes(self.header[4:6], "big")

    @property
    def segmented(self):
        return bool(self.header[0] & 0x40)

    @property
    def sequence_low(self):
        return int.from_bytes(self.header[1:4], "big") & 0xFFFFF


@dataclass(frozen=True)
class Pairing:
    privacy_key: bytes = field(repr=False)
    transport_key: bytes = field(repr=False)
    controller: int
    lamp: int
    iv_index: int
    network_id: int
    network_fingerprint: str
    known_addresses: frozenset[int]


def cmac(key, data):
    return CMAC.new(key, msg=data, ciphermod=AES).digest()


def xor(left, right):
    return bytes(a ^ b for a, b in zip(left, right))


def read_phone(serial, path):
    command = ["adb"] + (["-s", serial] if serial else [])
    encoded = subprocess.check_output(command + ["exec-out", "su", "-c", "base64 " + shlex.quote(path)])
    return base64.b64decode(encoded)


def read_pairing(serial, mac):
    conn = sqlite3.connect(":memory:")
    try:
        conn.deserialize(read_phone(serial, APP_DB))
        devices = [row for row in conn.execute("SELECT id, networkId, shortId FROM DeviceConfig")
                   if mac in row[0]]
        if len(devices) != 1:
            raise ValueError("Expected one paired device matching the specified address")
        _, network_id, device = devices[0]
        network = conn.execute("SELECT key1 FROM KeyStore WHERE networkId=? AND keyId=?",
                               (network_id, b"GLK1")).fetchone()
        provisioner = conn.execute("SELECT shortId, ivIndex FROM ProvisionerConfig WHERE networkId=?",
                                   (network_id,)).fetchall()
        if network is None or len(network[0]) < 16 or len(provisioner) != 1:
            raise ValueError("Expected network material and one local provisioner record")
        source, iv_index = provisioner[0]
        key = cmac(network[0][:16], b"RNK1" + network_id)
        salt = cmac(bytes(16), b"nkpk")
        network_hash = cmac(key, b"nkid-id64")
        folded = xor(network_hash[:8], network_hash[8:])
        nid = int.from_bytes(xor(folded[:4], folded[4:]), "big") % 111 + 16
        addresses = frozenset(
            addr & 0xFFFF for table in ("DeviceConfig", "ProvisionerConfig", "GroupConfig")
            for (addr,) in conn.execute(f"SELECT shortId FROM {table} WHERE networkId=?", (network_id,))
            if isinstance(addr, int)
        )
        return Pairing(cmac(cmac(salt, key), b"id128\x01"), cmac(key, b"nkek-id128"),
                       source & 0xFFFF, device & 0xFFFF, int(iv_index), nid,
                       sha256(network_id).hexdigest(), addresses)
    finally:
        conn.close()


def paired_network(serial, mac):
    paired = read_pairing(serial, mac)
    return paired.privacy_key, paired.transport_key, paired.controller, paired.lamp, paired.iv_index


def open_network_pdu(frame, privacy_key, transport_key, current_iv):
    if len(frame) != 26:
        return None
    iv_bits = (frame[0] >> 7) * 2 + (frame[1] >> 7)
    iv_index = current_iv - (current_iv - iv_bits) % 4
    if iv_index < 0:
        return None
    iv = iv_index.to_bytes(5, "big")
    mask = AES.new(privacy_key, AES.MODE_ECB).encrypt(bytes(4) + iv + frame[7:14])
    raw = xor(frame[1:7], mask)
    header = bytes([(raw[0] & 0x7F) | ((iv_index & 1) << 7)]) + raw[1:]
    nonce = b"\x00" + header + b"\x00" + iv
    try:
        plaintext = AES.new(transport_key, AES.MODE_CCM, nonce=nonce, mac_len=4).decrypt_and_verify(
            frame[7:-4], frame[-4:]
        )
    except ValueError:
        return None
    return NetworkPdu(frame[0] & 0x7F, iv_index, header, int.from_bytes(plaintext[:2], "big"),
                      plaintext[2:])


def seal_network_pdu(pdu, privacy_key, transport_key):
    """Generate the captured V2 wire format in memory from an established header."""
    if len(pdu.header) != 6 or len(pdu.payload) != 13 or not 0 <= pdu.network_id <= 127:
        raise ValueError("Expected the fixed-size V2 broadcast format")
    iv = pdu.iv_index.to_bytes(5, "big")
    iv_high = (pdu.iv_index & 2) << 6
    iv_low = (pdu.iv_index & 1) << 7
    header = bytes([(pdu.header[0] & 0x7F) | iv_low]) + pdu.header[1:]
    nonce = b"\x00" + header + b"\x00" + iv
    data = pdu.destination.to_bytes(2, "big") + pdu.payload
    ciphertext, mic = AES.new(transport_key, AES.MODE_CCM, nonce=nonce, mac_len=4).encrypt_and_digest(data)
    mask = AES.new(privacy_key, AES.MODE_ECB).encrypt(bytes(4) + iv + ciphertext[:7])
    masked = xor(header, mask)
    return bytes([iv_high | pdu.network_id, iv_low | (masked[0] & 0x7F)]) + masked[1:] + ciphertext + mic


def decode_pdu(frame, privacy_key, transport_key, current_iv):
    pdu = open_network_pdu(frame, privacy_key, transport_key, current_iv)
    return (pdu.source, pdu.destination, pdu.payload) if pdu is not None else None


def capture_frames(path, mac):
    address_hash = sha256(mac[::-1]).hexdigest()[:8]
    for *_, timestamp, packet in records(path):
        if len(packet) == 39 and packet[:3] == b"\x01\x37\x20" and packet[8:13] == AD_HEADER:
            yield timestamp, "phone", packet[13:]
    for timestamp, sender, _, ad in extended_reports(path):
        if sender == address_hash:
            for kind, payload in parse_ad_structures(ad):
                if kind == 0xFF and len(payload) == 26:
                    yield timestamp, "light", payload


def access_samples(samples):
    pending = {}
    for timestamp, direction, pdu in samples:
        if not pdu.segmented:
            yield timestamp, direction, "single", pdu.payload
            continue
        try:
            segment = Segment.unpack(pdu.payload)
        except ValueError:
            continue
        key = (pdu.iv_index, pdu.source, pdu.destination, segment.sequence_zero)
        previous_at, chunks = pending.get(key, (timestamp, {}))
        # A five-bit sequence identifier can be reused. Use a bounded capture window
        # and reset when an incompatible segment appears for the same key.
        old = chunks.get(segment.index)
        if timestamp - previous_at > 10_000_000 or (old is not None and old != segment):
            chunks = {}
        first_chunk = next(iter(chunks.values()), segment)
        if (segment.last_index, segment.ack_requested) != (first_chunk.last_index, first_chunk.ack_requested):
            chunks = {}
        chunks[segment.index] = segment
        pending[key] = (timestamp, chunks)
        assembled = reassemble(chunks.values())
        if assembled is not None:
            del pending[key]
            try:
                body = verified_access_data(assembled)
            except ValueError:
                continue
            if len(body) < 2:
                continue
            size = f"{len(chunks)} × {SEGMENT_SIZE} bytes, CRC OK"
            yield timestamp, direction, size, body


def timer_samples(samples):
    for event in access_samples(samples):
        if event[3][1] & 0x3F == TIMER_COMMAND:
            yield event


def summarize(path, mac, material, offset, event_limit, timers=False):
    privacy_key, transport_key, phone, light, current_iv = material
    candidates = Counter()
    verified = Counter()
    groups = Counter()
    samples = []
    for timestamp, direction, frame in capture_frames(path, mac):
        candidates[direction] += 1
        pdu = open_network_pdu(frame, privacy_key, transport_key, current_iv)
        if pdu is None:
            continue
        if pdu.source != (phone if direction == "phone" else light):
            continue
        verified[direction] += 1
        groups[direction, "segmented" if pdu.segmented else f"{pdu.payload[1]:02x}"] += 1
        if pdu.destination in (phone, light):
            samples.append((timestamp, direction, pdu))
    print("Candidate frames", dict(candidates))
    print("Authenticated matching sender", dict(verified))
    print("Frame counts by direction and message byte", dict(groups))
    samples.sort(key=lambda sample: sample[0])
    events = timer_samples(samples) if timers else (
        (ts, direction, layout, data) for ts, direction, layout, data in access_samples(samples)
        if direction == "light" or data[1] in (0x96, 0xD6)
    )
    seen = set()
    for timestamp, direction, layout, data in events:
        key = (direction, data)
        if key in seen:
            continue
        seen.add(key)
        captured = datetime.fromtimestamp((timestamp - SNOOP_UNIX_OFFSET_US) / 1_000_000,
                                         timezone.utc) + timedelta(hours=offset)
        print(captured.strftime("%H:%M:%S.%f")[:-3], direction, layout, data.hex(" "))
        if len(seen) == event_limit:
            break


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sources = parser.add_mutually_exclusive_group(required=True)
    sources.add_argument("--capture", type=Path, help="local HCI btsnoop file")
    sources.add_argument("--phone-log", help="HCI btsnoop path on the paired phone")
    parser.add_argument("--serial", help="ADB device serial if more than one is connected")
    parser.add_argument("--mac", required=True, help="paired light address in display order")
    parser.add_argument("--time-offset", type=int, default=0, help="hours to add to capture timestamps")
    parser.add_argument("--limit", type=int, default=24, help="maximum number of unique samples")
    parser.add_argument("--timers", action="store_true", help="show timer commands and responses, joining segments")
    args = parser.parse_args()
    mac = bytes.fromhex(args.mac.replace(":", "").removeprefix("0x"))
    if len(mac) != 6 or args.limit < 1:
        parser.error("expected a six-byte MAC and a positive sample limit")
    material = paired_network(args.serial, mac)
    if args.capture:
        summarize(args.capture, mac, material, args.time_offset, args.limit, args.timers)
    else:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capture.log"
            path.write_bytes(read_phone(args.serial, args.phone_log))
            summarize(path, mac, material, args.time_offset, args.limit, args.timers)


if __name__ == "__main__":
    main()
