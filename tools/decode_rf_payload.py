"""Decode the two whitening passes used by KelorayOrigin's libble.so.

This removes the optional BLE RF wrapper only. It does not decrypt the
application PDU. The captured 0x77 frames do not match this wrapper and must
not be passed to unwrap_rf_data. The bit equations follow libble.so's
whitening_init/whitenging_encode routines.
"""


def whitening(data: bytes, seed: int) -> bytes:
    state = [1] + [((seed >> shift) & 1) for shift in (5, 4, 3, 2, 1, 0)]
    result = bytearray()
    for value in data:
        a, b, c, d, e, f, g = state
        key = (
            g
            | (f << 1)
            | (e << 2)
            | ((g ^ d) << 3)
            | ((f ^ c) << 4)
            | ((e ^ b) << 5)
            | ((g ^ d ^ a) << 6)
            | ((f ^ c ^ g) << 7)
        )
        result.append(value ^ key)
        state = [
            f ^ c ^ g,
            g ^ d ^ a,
            e ^ b,
            f ^ c,
            f ^ c ^ d,
            g ^ d ^ a ^ e,
            e ^ b ^ f,
        ]
    return bytes(result)


def unwrap_rf_data(raw: bytes, prefix_size: int) -> tuple[bytes, bytes]:
    """Return outer-decoded bytes and inner-decoded address+PDU+CRC bytes."""
    outer = whitening(bytes(prefix_size) + raw, 0x25)[prefix_size:]
    if outer[:3] != b"\x71\x0f\x55":
        raise ValueError(f"bad RF header after outer whitening: {outer[:3].hex()}")
    inner = whitening(outer[3:], 0x3F)
    return outer, inner
