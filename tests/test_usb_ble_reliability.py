import contextlib
from datetime import time
import io
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import usb_ble_demo as demo
import windows_ble_demo as windows
from decode_keloray_hci import NetworkPdu, Pairing, open_network_pdu, seal_network_pdu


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


class FakeTimerSlots:
    def __init__(self, occupied, *, rejected=(), missing_ack=()):
        self.occupied = set(occupied)
        self.rejected = set(rejected)
        self.missing_ack = set(missing_ack)
        self.deleted = []
        self.bitmap_reads = 0

    def read(self, operation):
        assert operation == "timers"
        self.bitmap_reads += 1
        return bitmap(self.occupied)

    def request(self, operation, make_data):
        assert operation == "timer-result"
        data = make_data(1)
        assert data[:3] == bytes.fromhex("01 cd 05") and len(data) == 4
        slot = data[3]
        self.deleted.append(slot)
        if slot in self.rejected:
            return bytes.fromhex("01 cd 00 02")
        self.occupied.discard(slot)
        return None if slot in self.missing_ack else bytes.fromhex("01 cd 00 00")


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

    def test_windows_sends_both_timer_segments_twice_in_one_exchange(self):
        pairing = Pairing(bytes(16), bytes(range(16)), 1, 0x1234, 1, 0x77, "fixture", frozenset())
        args = SimpleNamespace(attempts=3, state=None, listen_ms=3150)
        link = windows.WindowsLink(args, bytes(6), pairing)
        timer = demo.timer_record(self.write_args, 39)
        result = bytes.fromhex("11 cd 00 00").ljust(13, b"\0")
        reply = NetworkPdu(0x77, 1, bytes.fromhex("80 a0 00 01 12 34"), 0x7001, result)
        sample = seal_network_pdu(reply, pairing.privacy_key, pairing.transport_key).hex()
        completed = SimpleNamespace(returncode=0, stdout=json.dumps({
            "watcher": "Started", "publishers": ["Started"] * 4, "publisherError": "",
            "reports": 1, "samples": [sample],
        }))
        with patch.object(demo, "reserve_sequence", return_value=(0x7001, 17)) as reserve, \
             patch.object(windows.subprocess, "run", return_value=completed) as radio:
            self.assertEqual(link.request("timer-result", lambda session: demo.set_request(timer, session)), result)
        reserve.assert_called_once_with(None, pairing, 4)
        radio.assert_called_once()
        command = radio.call_args.args[0]
        frames = command[command.index("-Frames") + 1].split(",")
        decoded = [open_network_pdu(bytes.fromhex(frame), pairing.privacy_key, pairing.transport_key, pairing.iv_index)
                   for frame in frames]
        self.assertEqual([frame.sequence_low for frame in decoded], [17, 18, 19, 20])
        self.assertTrue(all(frame.segmented and frame.destination == pairing.lamp for frame in decoded))
        self.assertEqual([frame.payload for frame in decoded[:2]], [frame.payload for frame in decoded[2:]])

    def test_continuous_scan_keeps_next_slot_for_next_request(self):
        pairing = Pairing(bytes(16), bytes(range(16)), 1, 0x1234, 1, 0x77, "fixture", frozenset())

        def radio_lines(access_data, sequence):
            segmented, payloads = demo.wire_payloads(access_data, sequence % 32)
            lines = []
            for index, payload in enumerate(payloads):
                header = ((1 << 31) | (segmented << 30) | (10 << 20) | (sequence + index)).to_bytes(4, "big")
                frame = NetworkPdu(pairing.network_id, pairing.iv_index, header + b"\x12\x34", 0x7001, payload)
                lines.append("RX -50 " + seal_network_pdu(frame, pairing.privacy_key, pairing.transport_key).hex())
            return lines

        wanted = bytes.fromhex("11 cd 03") + self.record
        next_reply = bytes.fromhex("12 cd 0a 28 00 00 00 00 01")
        events = ["READY", "TX 1", *radio_lines(bitmap([]), 5), *radio_lines(wanted, 6),
                  "TX 2", *radio_lines(next_reply, 8)]
        process = SimpleNamespace(stdout=io.StringIO("\n".join(events)))
        sent = []
        stream = demo.ReadStream(process, lambda number, frame, note: sent.append(number), pairing, platform="test")
        stream.wait_ready(0.5)

        def complete(operation, slot, session):
            return lambda frames: demo.find_reply(operation, slot, session, demo.access_samples(frames))

        matcher = complete("read-slot", 39, 0x11)
        _, received, frames = stream.exchange([bytes(26)], 500, complete=matcher)
        self.assertEqual(received, 3)
        self.assertTrue(matcher(frames).startswith(wanted))

        matcher = complete("timers", None, 0x12)
        _, received, frames = stream.exchange([bytes(26)], 500, complete=matcher)
        self.assertEqual(received, 1)
        self.assertTrue(matcher(frames).startswith(next_reply))
        self.assertEqual(sent, [1, 2])

    def test_adb_batched_write_accepts_reply_before_repeated_frames(self):
        pairing = Pairing(bytes(16), bytes(range(16)), 1, 0x1234, 1, 0x77, "fixture", frozenset())
        reply = bytes.fromhex("11 cd 00 00").ljust(13, b"\0")
        pdu = NetworkPdu(0x77, 1, bytes.fromhex("80 a0 00 01 12 34"), 0x7001, reply)
        sample = seal_network_pdu(pdu, pairing.privacy_key, pairing.transport_key).hex()
        process = SimpleNamespace(stdout=io.StringIO(f"READY\nTX 1\nTX 1\nRX -50 {sample}\nTX 1\nTX 1\n"))
        send_one, send_many = Mock(), Mock()
        stream = demo.ReadStream(process, send_one, pairing, platform="Android", send_many=send_many)
        link = demo.Link(SimpleNamespace(state=None, listen_ms=500, attempts=3), bytes(6), pairing, stream)
        timer = demo.timer_record(self.write_args, 39)
        stream.wait_ready(0.5)
        with patch.object(demo, "reserve_sequence", return_value=(0x7001, 17)) as reserve:
            self.assertEqual(link.request("timer-result", lambda session: demo.set_request(timer, session)), reply)
        reserve.assert_called_once_with(None, pairing, 4)
        send_one.assert_not_called()
        send_many.assert_called_once()
        request, frames, note = send_many.call_args.args
        self.assertEqual(request, 1)
        self.assertEqual(len(frames), 4)
        self.assertIn("写入定时", note)
        self.assertEqual(stream.messages.get_nowait(), "TX 1")

    def test_adb_renews_expired_stream_after_waiting_for_confirmation(self):
        pairing = Pairing(bytes(16), bytes(range(16)), 1, 0x1234, 1, 0x77, "fixture", frozenset())
        args = SimpleNamespace(serial="phone", wide_scan=False)
        expired = SimpleNamespace(last_send=demo.time.monotonic() - 30, exchange=Mock())
        renewed = SimpleNamespace(exchange=Mock(return_value=(1, 0, [])))
        link = demo.Link(args, bytes(6), pairing)
        with patch.object(demo, "android_read_stream", side_effect=[contextlib.nullcontext(expired),
                                                                 contextlib.nullcontext(renewed)]) as open_:
            with link.fast_requests(require_batch=True):
                self.assertEqual(link.exchange([bytes(26)], 4000), (1, 0, []))
        self.assertEqual(open_.call_args_list, [call("phone", bytes(6), pairing, False, require_batch=True)] * 2)
        expired.exchange.assert_not_called()
        renewed.exchange.assert_called_once_with([bytes(26)], 4000, complete=None)

    def test_timer_list_prints_one_final_table_even_when_a_slot_fails(self):
        daily = demo.WeeklyTimer(2, time(6, 59), tuple(range(7)), demo.WRITE_TAG, bytes.fromhex("10 01 11 66"))
        replies = {2: daily.pack(), 39: self.record}

        def read(operation, slot=None):
            print(f"radio frame {operation} {slot}")
            if operation == "timers":
                return bitmap([2, 8, 39])
            if slot == 8:
                raise ValueError("timeout")
            return bytes.fromhex("01 cd 03") + replies[slot]

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(demo.list_timers(SimpleNamespace(read=read)), 2)
        logs, table = output.getvalue().split("\n定时列表\n")
        self.assertIn("radio frame read-slot 39", logs)
        self.assertNotIn("radio frame", table)
        self.assertIn("已读回 2/3", table)
        rows = {line.split()[0]: line for line in table.splitlines() if line and line[0].isdigit()}
        self.assertEqual(list(rows), ["2", "8", "39"])
        self.assertIn("06:59", rows["2"])
        self.assertIn("每天", rows["2"])
        self.assertIn("读取失败", rows["8"])
        self.assertIn("通道 4 40%", rows["39"])
        self.assertTrue(rows["39"].endswith("10 秒"))
        self.assertTrue(table.rstrip().endswith("未读到槽位 8"))

    def test_empty_timer_list_has_a_final_summary(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(demo.list_timers(SimpleNamespace(read=lambda operation: bitmap([]))), 0)
        self.assertTrue(output.getvalue().rstrip().endswith("灯具暂无定时"))

    def test_windows_probe_keeps_the_successful_read_in_the_final_summary(self):
        def read_timers(operation):
            print("timer radio frame")
            raise ValueError("timeout")

        link = SimpleNamespace(read=read_timers)
        output = io.StringIO()
        with patch.object(windows, "read_status", return_value=bytes.fromhex("01 d9 11 66")), \
             contextlib.redirect_stdout(output):
            self.assertEqual(windows.probe(link), 1)
        self.assertTrue(output.getvalue().endswith("查询结果\n总亮度 40%\n定时位图读取失败 · timeout\n"))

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

    def test_force_overwrites_occupied_slot_without_prompting(self):
        self.write_args.force = True
        lamp = FakeLamp(bytes.fromhex("27 ff 06 1e 00 16 11 66"))
        with patch("builtins.input") as confirmation:
            self.assertEqual(demo.write_timer(lamp, self.write_args), 0)
        confirmation.assert_not_called()
        self.assertEqual(len(lamp.requests), 1)
        self.assertEqual(lamp.record, self.record)

    def test_force_still_checks_that_the_previous_record_has_not_changed(self):
        self.write_args.force = True
        lamp = FakeLamp(bytes.fromhex("27 ff 06 1e 00 16 11 66"))
        replacement = bytes.fromhex("27 ff 06 1f 00 16 11 66")
        original_read = lamp.read
        reads = 0

        def read(operation, slot=None):
            nonlocal reads
            if operation == "read-slot":
                reads += 1
                if reads == 2:
                    lamp.record = replacement
            return original_read(operation, slot)

        with patch.object(lamp, "read", side_effect=read), patch("builtins.input") as confirmation:
            with self.assertRaisesRegex(ValueError, "重新检查时槽位 39 已变化"):
                demo.write_timer(lamp, self.write_args)
        confirmation.assert_not_called()
        self.assertEqual(lamp.requests, [])
        self.assertEqual(lamp.record, replacement)

    def test_clear_timers_defaults_to_all_and_confirms_once(self):
        lamp = FakeTimerSlots([0, 2, 39], missing_ack=[2])
        output = io.StringIO()
        with patch("builtins.input", return_value="y") as confirmation, contextlib.redirect_stdout(output):
            self.assertEqual(demo.clear_timers(lamp, SimpleNamespace(force=False, slot_range=None)), 0)
        confirmation.assert_called_once()
        self.assertEqual(lamp.deleted, [0, 2, 39])
        self.assertEqual(lamp.bitmap_reads, 3)
        self.assertFalse(lamp.occupied)
        self.assertIn("读回确认所有定时槽已为空", output.getvalue())

    def test_clear_timers_force_only_clears_the_inclusive_range(self):
        lamp = FakeTimerSlots([2, 3, 5, 8, 9])
        options = SimpleNamespace(force=True, slot_range=demo.parse_slot_range("3-8"))
        with patch("builtins.input") as confirmation:
            self.assertEqual(demo.clear_timers(lamp, options), 0)
        confirmation.assert_not_called()
        self.assertEqual(lamp.deleted, [3, 5, 8])
        self.assertEqual(lamp.occupied, {2, 9})

    def test_clear_timers_reports_partial_failure_and_the_remaining_slot(self):
        lamp = FakeTimerSlots([2, 3, 5, 8, 9], rejected=[5])
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(demo.clear_timers(lamp, SimpleNamespace(force=True, slot_range=(3, 8))), 2)
        self.assertEqual(lamp.deleted, [3, 5, 8])
        self.assertEqual(lamp.occupied, {2, 5, 9})
        self.assertIn("槽位 3–8未全部清空。仍占用的槽位 5", output.getvalue())

    def test_clear_timers_will_not_add_an_unconfirmed_slot(self):
        lamp = FakeTimerSlots([3, 8])

        def accept(_prompt):
            lamp.occupied.add(5)
            return "y"

        with patch("builtins.input", side_effect=accept):
            self.assertEqual(demo.clear_timers(lamp, SimpleNamespace(force=False, slot_range=(3, 8))), 2)
        self.assertEqual(lamp.deleted, [])

    def test_clear_timers_cannot_succeed_without_final_readback(self):
        lamp = FakeTimerSlots([3])
        output = io.StringIO()
        with patch.object(lamp, "read", side_effect=[bitmap([3]), bitmap([3]), OSError("offline")]), \
             contextlib.redirect_stdout(output):
            self.assertEqual(demo.clear_timers(lamp, SimpleNamespace(force=True, slot_range=None)), 2)
        self.assertEqual(lamp.deleted, [3])
        self.assertIn("最终状态未确认", output.getvalue())

    def test_clear_timers_rejects_invalid_ranges_before_sending(self):
        for value in ("8-3", "3..8", "-1-2", "0-255"):
            with self.subTest(value=value), self.assertRaises(demo.argparse.ArgumentTypeError):
                demo.parse_slot_range(value)
        lamp = FakeTimerSlots([3])
        with self.assertRaisesRegex(ValueError, "超出灯具支持的范围"):
            demo.clear_timers(lamp, SimpleNamespace(force=True, slot_range=(3, 40)))
        self.assertEqual(lamp.deleted, [])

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
