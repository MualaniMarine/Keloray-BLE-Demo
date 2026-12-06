"""Read app keys in memory and test standard Mesh network-PDU authentication.

This only attempts decryption of an existing capture; it never sends to a device
or writes key material to disk. It is a hypothesis test, not a protocol decoder.
Requires pycryptodome on PYTHONPATH and a root-enabled connected Android phone.
"""

import base64
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import zipfile

from Crypto.Cipher import AES
from Crypto.Hash import CMAC
from hci_summary import records


APP_DB = "/data/user/0/com.oecore.custom.jc_keloray/databases/main.db"


def load_keys():
    encoded = subprocess.check_output(["adb", "exec-out", "su", "-c", "base64 " + APP_DB])
    conn = sqlite3.connect(":memory:")
    conn.deserialize(base64.b64decode(encoded))
    return conn.execute("select keyType, key1 from KeyStore").fetchall()


def load_frames(archive: Path):
    with zipfile.ZipFile(archive) as zf:
        entry = next(name for name in zf.namelist() if "btsnoop_hci_20261205_132300" in name)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "capture.log"
            path.write_bytes(zf.read(entry))
            return [
                packet[13:]
                for _, _, _, _, _, packet in records(path)
                if len(packet) == 39
                and packet[0] == 1
                and int.from_bytes(packet[1:3], "little") == 0x2037
                and packet[8:13] == bytes.fromhex("0201011bff")
                and packet[13] == 0x77
            ]


def try_standard_mesh(pdu: bytes, key: bytes, iv_index: int, mic_size: int):
    if len(pdu) < 7 + 7 + mic_size:
        return None
    privacy_random = pdu[7:14]
    pecb = AES.new(key[16:], AES.MODE_ECB).encrypt(
        bytes(5) + iv_index.to_bytes(4, "big") + privacy_random
    )
    header = bytes(a ^ b for a, b in zip(pdu[1:7], pecb[:6]))
    nonce = b"\x00" + header + bytes(2) + iv_index.to_bytes(4, "big")
    cipher = AES.new(key[:16], AES.MODE_CCM, nonce=nonce, mac_len=mic_size)
    try:
        plaintext = cipher.decrypt_and_verify(pdu[7:-mic_size], pdu[-mic_size:])
        return header + plaintext
    except ValueError:
        return None


def aes_cmac(key: bytes, data: bytes) -> bytes:
    mac = CMAC.new(key, ciphermod=AES)
    mac.update(data)
    return mac.digest()


def mesh_k2(netkey: bytes, p: bytes) -> tuple[int, bytes]:
    salt = aes_cmac(bytes(16), b"smk2")
    t = aes_cmac(salt, netkey)
    t1 = aes_cmac(t, p + b"\x01")
    t2 = aes_cmac(t, t1 + p + b"\x02")
    t3 = aes_cmac(t, t2 + p + b"\x03")
    return t1[-1] & 0x7F, t2 + t3


def main(archive: Path):
    keys = load_keys()
    frames = load_frames(archive)
    attempts = 0
    matches = []
    for frame_index, pdu in enumerate(frames):
        for key_index, (kind, material) in enumerate(keys):
            if len(material) != 32:
                continue
            for order in (material, material[16:] + material[:16]):
                for iv_index in range(5):
                    for mic_size in (4, 8):
                        attempts += 1
                        decoded = try_standard_mesh(pdu, order, iv_index, mic_size)
                        if decoded is not None:
                            matches.append((frame_index, key_index, kind, iv_index, mic_size, decoded.hex()))
    derived_nid_matches = []
    for key_index, (kind, material) in enumerate(keys):
        if len(material) != 32:
            continue
        for half_index, netkey in enumerate((material[:16], material[16:])):
            for p_value in range(4):
                nid, derived = mesh_k2(netkey, bytes([p_value]))
                if frames and nid == (frames[0][0] & 0x7F):
                    derived_nid_matches.append((key_index, half_index, p_value))
                for frame_index, frame in enumerate(frames):
                    for iv_index in range(5):
                        for mic_size in (4, 8):
                            attempts += 1
                            decoded = try_standard_mesh(frame, derived, iv_index, mic_size)
                            if decoded is not None:
                                matches.append((frame_index, key_index, kind, iv_index, mic_size,
                                                decoded.hex()))
    print("frames", len(frames), "key records", len(keys), "attempts", attempts)
    print("derived NID matches", derived_nid_matches)
    print("authenticated matches", len(matches))
    for frame_index, key_index, kind, iv_index, mic_size, decoded in matches[:10]:
        print("frame", frame_index, "key", key_index, kind, "iv", iv_index, "mic", mic_size,
              "decoded", decoded)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
