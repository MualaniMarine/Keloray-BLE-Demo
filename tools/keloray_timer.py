"""Serialize weekly timer records and reassemble authenticated V2 segments."""

from binascii import crc_hqx
from dataclasses import dataclass
from datetime import time


TIMER_COMMAND = 0x0D
SET = 0x01
RESULT = 0x00
GET = 0x02
STATUS = 0x03
DELETE = 0x05
GET_ALL_BITMAP = 0x09
STATUS_ALL_BITMAP = 0x0A
SEGMENT_SIZE = 11
SINGLE_PAYLOAD_SIZE = 13
TRANSITION_SCALES = ((0, 100), (7, 1_000), (3, 30_000), (4, 600_000))


def transition_ms(code):
    """Decode the byte carried by the TransTime tag (0x41)."""
    if not 0 <= code <= 255:
        raise ValueError("Expected a transition byte")
    if code == 0xFF:
        return None
    offset, step = TRANSITION_SCALES[code >> 6]
    return (offset + (code & 63)) * step


def weekly_clock(when, weekdays):
    """Return clock bytes for a local wall time. Weekday 0 is Monday."""
    days = set(weekdays)
    if not days or any(day not in range(7) for day in days):
        raise ValueError("Expected one or more weekdays numbered Monday=0 through Sunday=6")
    return bytes([0x80 | sum(1 << day for day in days), when.hour, when.minute, when.second])


@dataclass(frozen=True)
class WeeklyTimer:
    slot: int
    when: time
    weekdays: tuple[int, ...]
    action_command: int
    action_data: bytes

    def pack(self):
        return (bytes([self.slot]) + weekly_clock(self.when, self.weekdays)
                + bytes([self.action_command]) + self.action_data)

    @classmethod
    def unpack(cls, raw):
        """Parse a record whose transport length has been resolved by the caller."""
        if len(raw) < 6 or not raw[1] & 0x80:
            raise ValueError("Expected a weekly clock record")
        days = tuple(day for day in range(7) if raw[1] & (1 << day))
        return cls(raw[0], time(*raw[2:5]), days, raw[5], raw[6:])


@dataclass(frozen=True)
class Segment:
    sequence_zero: int
    index: int
    last_index: int
    ack_requested: bool
    data: bytes

    def pack(self):
        if not 0 <= self.sequence_zero < 32 or not 0 <= self.index <= self.last_index < 32:
            raise ValueError("Invalid segment identifier or index")
        if not self.data or len(self.data) > SEGMENT_SIZE:
            raise ValueError("Invalid V2 segment size")
        flags = 0 if self.ack_requested else 0x80
        return bytes([flags | self.sequence_zero << 2 | self.index >> 3,
                      (self.index & 7) << 5 | self.last_index]) + self.data

    @classmethod
    def unpack(cls, payload):
        if not 2 < len(payload) <= SEGMENT_SIZE + 2:
            raise ValueError("Invalid V2 segment size")
        first, second = payload[:2]
        index = ((first & 3) << 3) | (second >> 5)
        last_index = second & 31
        if index > last_index:
            raise ValueError("Segment index exceeds last index")
        return cls((first >> 2) & 31, index, last_index, not bool(first & 0x80), payload[2:])


def reassemble(segments):
    """Join one group, retaining the original bytes including any transport padding."""
    chunks = {}
    common = None
    for segment in segments:
        key = (segment.sequence_zero, segment.last_index, segment.ack_requested)
        if common is None:
            common = key
        if key != common:
            raise ValueError("Segments belong to different groups")
        prior = chunks.setdefault(segment.index, segment.data)
        if prior != segment.data:
            raise ValueError("Conflicting data for segment index")
    if common is None or len(chunks) != common[1] + 1:
        return None
    return b"".join(chunks[index] for index in range(common[1] + 1))


def wire_payloads(access_data, sequence_zero, ack_requested=True):
    """Return the V2 network payloads, before encryption, for one access message."""
    if not access_data:
        raise ValueError("Empty access message")
    if len(access_data) <= SINGLE_PAYLOAD_SIZE:
        return False, (access_data.ljust(SINGLE_PAYLOAD_SIZE, b"\0"),)
    count = (len(access_data) + 2 + SEGMENT_SIZE - 1) // SEGMENT_SIZE
    if count > 32:
        raise ValueError("Access message exceeds 32 V2 segments")
    padded = access_data.ljust(count * SEGMENT_SIZE - 2, b"\0")
    framed = padded + crc_hqx(padded, 0xFFFF).to_bytes(2, "big")
    return True, tuple(
        Segment(sequence_zero, index, count - 1, ack_requested,
                framed[index * SEGMENT_SIZE:(index + 1) * SEGMENT_SIZE]).pack()
        for index in range(count)
    )


def verified_access_data(reassembled):
    """Verify the CRC of a reassembled message and return its still-padded body."""
    if len(reassembled) < 2 or crc_hqx(reassembled[:-2], 0xFFFF) != int.from_bytes(reassembled[-2:], "big"):
        raise ValueError("Reassembled access message failed CRC-16 verification")
    return reassembled[:-2]
