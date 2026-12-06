package dev.betterkeloray.demo;

import java.util.Arrays;
import java.util.List;

final class TimerProtocolTest {
    // Synthetic keys and vectors encoded by the existing Python protocol implementation.
    public static void main(String[] args) throws Exception {
        TimerProtocol protocol = new TimerProtocol(0x55, 3, 0x682a, 0x1245,
                hex("000102030405060708090a0b0c0d0e0f"), hex("101112131415161718191a1b1c1d1e1f"));
        byte[] query = hex("d5ac3dfb2ac2b7c634f73790ce8b3f6d8fc16029e11a39e28edf");
        require(Arrays.equals(query, protocol.query(0x123, 2)), "request encoding");

        byte[] bitmap = hex("d5b38639bcdb2dc194c45f14e34ccb72b1279ad95dc7aa1c2a55");
        TimerProtocol.Reply bitmapReply = protocol.new Reply(0x123, -1);
        require(TimerProtocol.slots(bitmapReply.accept(bitmap)).equals(Arrays.asList(0, 2, 39)), "bitmap decoding");
        require(protocol.new Reply(0x124, -1).accept(bitmap) == null, "different transaction");
        bitmap[25] ^= 1;
        require(bitmapReply.accept(bitmap) == null, "invalid authentication tag");

        byte[] first = hex("d597c4139570ad56bcbd894e0d2e4cc39d4e2508210ecd9fbf32");
        byte[] second = hex("d5a57d57113c845ed6cd363ebeacdd9ac9b05fe41f60c04b5e02");
        TimerProtocol.Reply timerReply = protocol.new Reply(0x123, 2);
        require(timerReply.accept(second) == null, "partial segmented reply");
        TimerProtocol.Entry entry = TimerProtocol.Entry.parse(timerReply.accept(first));
        require(entry.slot == 2 && entry.time.equals("05:16") && entry.days.equals("周日"), "weekly time");
        require(!entry.warning && entry.action.equals("通道 1 10%、通道 2 20%、通道 3 30%、通道 4 40% · 渐变 10 秒"),
                "channel brightness and fade");
        byte[] edited = entry.schedule.record(2);
        require(TimerProtocol.recordMatches(entry.reply, edited), "editable schedule keeps wire values");
        byte[] command = TimerProtocol.timerWrite(edited);
        List<byte[]> writes = protocol.frames(0x123, 0x123, command);
        writes.addAll(protocol.frames(0x125, 0x123, 0x123, command));
        String[] expected = {
                "d5db9d2f7a8be536a9f857005d82e8137dba93124a5894e79f96",
                "d5b5a6a8aedc793f85daad1d108438c6c3194495d26d32e3fdd9",
                "d5ab124b3f1c7a9893f019d095156a614d92fbf6239b0bd43abc",
                "d59ce24c8039ca916fa3fd5a9d6cc846de874e6b10b613087334"
        };
        require(writes.size() == expected.length, "segmented timer write with retransmission");
        for (int i = 0; i < expected.length; i++) require(Arrays.equals(writes.get(i), hex(expected[i])), "write frame " + i);
        require(Arrays.equals(TimerProtocol.timerDelete(2), hex("cd0502")), "timer delete request");
        require(Arrays.equals(TimerProtocol.lightWrite(TimerProtocol.scalar(0x10, 1)), hex("d61001")), "power write");
        require(Arrays.equals(TimerProtocol.lightQuery(0x83), hex("d583")), "individual channel query");
        TimerProtocol.Actions status = TimerProtocol.Actions.parse(hex("a0d91001116683c01a334d660000"), 2);
        require(status.contains(hex("1001")) && status.contains(hex("1166")) && status.contains(hex("83c01a334d660000"))
                && !status.contains(hex("1000")), "status must match the requested value");
        TimerProtocol.Actions fadeOff = new TimerProtocol.Actions();
        fadeOff.power = 0;
        fadeOff.fade = TimerProtocol.fadeCode("30");
        require(Arrays.equals(fadeOff.encodeTimer(), hex("41571000")), "original fade-to-off order");
        require(TimerProtocol.fadeCode("1.5") == 0x0f && TimerProtocol.fadeCode("90") == 0x80, "exact fade encoding");
        try {
            TimerProtocol.fadeCode("6.5");
            throw new AssertionError("unsupported fade was accepted");
        } catch (IllegalArgumentException expectedError) {
            // Between the 6.3 s and 7 s protocol steps.
        }

        entry.schedule.actions.power = 1;
        try {
            entry.schedule.record(2);
            throw new AssertionError("unsupported timer combination was accepted");
        } catch (IllegalArgumentException expectedError) {
            // The lamp rejected channel + fade + power in the original captures.
        }

        byte[] badCrc = hex("d5a57d57113c845ed6cd363ebeacdd9ac9b05fe41f611271fc0a");
        require(timerReply.accept(first) == null && timerReply.accept(badCrc) == null, "invalid CRC in authenticated reply");
        System.out.println("PASS: authenticated queries, segmented writes and readback, delete, controls, fade and CRC.");
    }

    private static byte[] hex(String value) {
        byte[] output = new byte[value.length() / 2];
        for (int i = 0; i < output.length; i++) output[i] = (byte) Integer.parseInt(value.substring(i * 2, i * 2 + 2), 16);
        return output;
    }

    private static void require(boolean satisfied, String field) {
        if (!satisfied) throw new AssertionError(field);
    }
}
