import contextlib
from datetime import time
import io
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import call, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import usb_ble_demo as demo
from decode_keloray_hci import NetworkPdu, Pairing


def bitmap(slots):
    mask = bytearray(5)
    for slot in slots:
        mask[slot // 8] |= 0x80 >> (slot % 8)
    return bytes.fromhex("01 cd 0a 28") + mask


class FakeLamp:
    def __init__(self, slot_record=None, lost_writes=()):
        self.record = slot_record
        self.lost_writes = list(lost_writes)
        self.requests = []

    def note(self, stage, *, detail=""):
        pass

    def read(self, kind, slot=None):
        if kind == "timers":
            return bitmap([39] if self.record else [])
        return bytes.fromhex("01 cd 03") + (self.record if self.record is not None else bytes([slot]) + bytes(9))

    def request(self, kind, make_data):
        data = make_data(1)
        self.requests.append(data)
        effect = self.lost_writes.pop(0) if self.lost_writes else "ack"
        if effect == "drop":
            return None
        if effect == "replace":
            self.record = bytes.fromhex("27 ff 05 00 00 16 10 00")
            return None
        self.record = data[3:] if data[2] == 1 else None
        return None if effect == "saved_without_ack" else bytes.fromhex("01 cd 00 00")


class ReliabilityTests(unittest.TestCase):
    def setUp(self):
        quiet = contextlib.redirect_stdout(io.StringIO())
        quiet.__enter__()
        self.addCleanup(quiet.__exit__, None, None, None)
        self.write_args = SimpleNamespace(slot=39, days=["sun"], time=time(5, 16), channels=[10, 20, 30, 40],
                                          power=None, master=None, fade="10")
        self.record = demo.timer_record(self.write_args, 39).pack()

    def test_read_retries_with_a_fresh_sequence(self):
        pairing = Pairing(bytes(16), bytes(range(16)), 1, 0x1234, 1, 0x77, "fixture", frozenset())
        args = SimpleNamespace(attempts=3, listen_ms=700, state=None, serial=None, no_hci=True,
                               wide_scan=False, hci_log=None)
        link = demo.Link(args, bytes(6), pairing)
        result = bytes.fromhex("02 cd 0a 28 b4 00 00 00 00 00 00 00 00")
        reply = NetworkPdu(0x77, 1, bytes.fromhex("80 a0 00 01 12 34"), 0x7001, result)
        with patch.object(link, "note") as progress, patch.object(demo.time, "sleep"), \
             patch.object(demo, "reserve_sequence", side_effect=[(0x7001, 1), (0x7001, 2)]) as sequence, \
             patch.object(demo, "collect_radio", return_value=[]), \
             patch.object(demo, "unpack_events", side_effect=[(1, 0, []), (1, 1, [(0, "light", reply)])]):
            self.assertEqual(link.read("timers"), result)
        self.assertEqual(sequence.call_count, 2)
        self.assertIn(call("RETRY", detail="读取定时位图"), progress.call_args_list)
        self.assertIn(call("AUTH_OK", detail="共 40 槽，已占用 4 槽（0、2、3、5）"), progress.call_args_list)

    def test_phone_log_describes_weekly_timer_and_control(self):
        request = demo.set_request(demo.timer_record(self.write_args, 39), 1)
        description = "槽位 39，周日 05:16:00，通道 1 10%、通道 2 20%、通道 3 30%、通道 4 40%，渐变 10 秒"
        self.assertEqual(demo.phone_request("timer-result", request), "写入定时 · " + description)
        self.assertEqual(demo.phone_reply(bytes.fromhex("01 cd 03") + request[3:]), description)
        self.assertEqual(demo.phone_request("control", bytes.fromhex("01 d6 10 00")), "关灯")
        self.assertEqual(demo.phone_reply(bytes.fromhex("01 d9 11 66")), "总亮度 40%")
        self.assertEqual(demo.phone_reply(bytes.fromhex("01 cd 00 02")), "灯具返回错误码 0x02")
        self.assertEqual(demo.phone_reply(bytes.fromhex("01 cd 03 27") + bytes(9)), "槽位 39 为空")

    def test_saved_write_with_missing_ack_is_not_sent_again(self):
        lamp = FakeLamp(lost_writes=["saved_without_ack"])
        self.assertEqual(demo.write_timer(lamp, self.write_args), 0)
        self.assertEqual(lamp.record, self.record)
        self.assertEqual(len(lamp.requests), 1)

    def test_lost_write_is_retried_only_when_still_empty(self):
        lamp = FakeLamp(lost_writes=["drop"])
        self.assertEqual(demo.write_timer(lamp, self.write_args), 0)
        self.assertEqual(len(lamp.requests), 2)

        occupied = FakeLamp(lost_writes=["replace"])
        with self.assertRaisesRegex(ValueError, "Readback differs"):
            demo.write_timer(occupied, self.write_args)
        self.assertEqual(len(occupied.requests), 1)

    def test_occupied_write_waits_for_explicit_confirmation(self):
        original = bytes.fromhex("27 ff 06 1e 00 16 11 66")
        for response in ("", "n", EOFError()):
            with self.subTest(response=response):
                lamp = FakeLamp(original)
                with patch("builtins.input", side_effect=[response]) as confirmation:
                    self.assertEqual(demo.write_timer(lamp, self.write_args), 1)
                confirmation.assert_called_once_with("覆盖槽位 39？[y/N] ")
                self.assertEqual(lamp.requests, [])
                self.assertEqual(lamp.record, original)

        lamp = FakeLamp(original)
        with patch("builtins.input", return_value=" Y "):
            self.assertEqual(demo.write_timer(lamp, self.write_args), 0)
        self.assertEqual(len(lamp.requests), 1)
        self.assertEqual(lamp.record, self.record)

    def test_occupied_write_cancels_if_record_changes_during_confirmation(self):
        lamp = FakeLamp(bytes.fromhex("27 ff 06 1e 00 16 11 66"))

        def change_timer(_prompt):
            lamp.record = bytes.fromhex("27 ff 06 1f 00 16 11 66")
            return "y"

        with patch("builtins.input", side_effect=change_timer):
            with self.assertRaisesRegex(ValueError, "等待确认期间槽位 39 已变化"):
                demo.write_timer(lamp, self.write_args)
        self.assertEqual(lamp.requests, [])

    def test_occupied_write_retries_only_while_confirmed_record_remains(self):
        original = bytes.fromhex("27 ff 06 1e 00 16 11 66")
        lamp = FakeLamp(original, lost_writes=["drop"])
        with patch("builtins.input", return_value="y"):
            self.assertEqual(demo.write_timer(lamp, self.write_args), 0)
        self.assertEqual(len(lamp.requests), 2)
        self.assertEqual(lamp.record, self.record)

        replaced = FakeLamp(original, lost_writes=["replace"])
        with patch("builtins.input", return_value="y"):
            with self.assertRaisesRegex(ValueError, "slot contents changed"):
                demo.write_timer(replaced, self.write_args)
        self.assertEqual(len(replaced.requests), 1)

    def test_lost_delete_ack_does_not_delete_a_replacement(self):
        lamp = FakeLamp(self.record, lost_writes=["replace"])
        with self.assertRaisesRegex(ValueError, "contents changed"):
            demo.delete_timer(lamp, SimpleNamespace(slot=39, expect_record=self.record.hex()))
        self.assertEqual(len(lamp.requests), 1)
        self.assertNotEqual(lamp.record, self.record)


if __name__ == "__main__":
    unittest.main()
