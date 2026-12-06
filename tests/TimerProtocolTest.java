package dev.betterkeloray.demo;

import java.util.Arrays;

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

        byte[] badCrc = hex("d5a57d57113c845ed6cd363ebeacdd9ac9b05fe41f611271fc0a");
        require(timerReply.accept(first) == null && timerReply.accept(badCrc) == null, "invalid CRC in authenticated reply");
        System.out.println("PASS: V2 request, bitmap, reply authentication, segmented timer, week mask and CRC rejection.");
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
