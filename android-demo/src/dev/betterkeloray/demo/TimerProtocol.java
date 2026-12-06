package dev.betterkeloray.demo;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

final class TimerProtocol {
    private static final int TIMER = 0x0d;
    private static final int GET = 0x02;
    private static final int STATUS = 0x03;
    private static final int GET_BITMAP = 0x09;
    private static final int STATUS_BITMAP = 0x0a;
    private static final int DATA_BYTES = 15;
    private static final int MIC_BYTES = 4;

    private final int network;
    private final long iv;
    private final int source;
    private final int lamp;
    private final Cipher privacy;
    private final Cipher transport;

    TimerProtocol(int network, long iv, int source, int lamp, byte[] privacyKey, byte[] transportKey)
            throws GeneralSecurityException {
        this.network = network;
        this.iv = iv;
        this.source = source;
        this.lamp = lamp;
        privacy = aes(privacyKey);
        transport = aes(transportKey);
    }

    byte[] query(int sequence, int slot) throws GeneralSecurityException {
        int flags = (int) ((iv & 1) << 31) | (10 << 20) | sequence;
        byte[] header = new byte[]{(byte) (flags >>> 24), (byte) (flags >>> 16), (byte) (flags >>> 8),
                (byte) flags, (byte) (source >>> 8), (byte) source};
        byte[] data = new byte[DATA_BYTES];
        data[0] = (byte) (lamp >>> 8);
        data[1] = (byte) lamp;
        data[2] = (byte) (sequence & 127);
        data[3] = (byte) (0xc0 | TIMER);
        data[4] = (byte) (slot < 0 ? GET_BITMAP : GET);
        if (slot >= 0) data[5] = (byte) slot;

        byte[] nonce = nonce(header, iv);
        byte[] encrypted = xor(data, stream(nonce, 1));
        byte[] tag = tag(nonce, data);
        byte[] mask = privacyMask(iv, encrypted);
        byte[] frame = new byte[26];
        frame[0] = (byte) (network | ((iv & 2) << 6));
        for (int i = 0; i < header.length; i++) frame[i + 1] = (byte) (header[i] ^ mask[i]);
        frame[1] = (byte) ((frame[1] & 127) | ((iv & 1) << 7));
        System.arraycopy(encrypted, 0, frame, 7, DATA_BYTES);
        System.arraycopy(tag, 0, frame, 22, MIC_BYTES);
        return frame;
    }

    private byte[] open(byte[] frame) throws GeneralSecurityException {
        if (frame.length != 26 || (frame[0] & 127) != network) return null;
        int hint = ((frame[0] & 128) >>> 6) | ((frame[1] & 128) >>> 7);
        long messageIv = iv - ((iv - hint) & 3);
        if (messageIv < 0) return null;
        byte[] encrypted = Arrays.copyOfRange(frame, 7, 22);
        byte[] header = xor(Arrays.copyOfRange(frame, 1, 7), privacyMask(messageIv, encrypted));
        header[0] = (byte) ((header[0] & 127) | ((messageIv & 1) << 7));
        if (word(header, 4) != lamp) return null;
        byte[] nonce = nonce(header, messageIv);
        byte[] data = xor(encrypted, stream(nonce, 1));
        if (word(data, 0) != source || !MessageDigest.isEqual(tag(nonce, data), Arrays.copyOfRange(frame, 22, 26))) {
            return null;
        }
        data[1] = (byte) (header[0] & 0x40);
        return data;
    }

    final class Reply {
        private final int session;
        private final int slot;
        private final Segments[] groups = new Segments[32];

        Reply(int sequence, int slot) {
            session = sequence & 127;
            this.slot = slot;
        }

        byte[] accept(byte[] frame) throws GeneralSecurityException {
            byte[] data = open(frame);
            if (data == null) return null;
            byte[] body = (data[1] == 0) ? Arrays.copyOfRange(data, 2, data.length) : reassemble(data);
            if (body == null || body.length < 4 || (body[0] & 255) != session || (body[1] & 63) != TIMER) return null;
            if (body[2] == 0) return body;
            if (slot < 0 && body[2] == STATUS_BITMAP) return body;
            if (slot >= 0 && body[2] == STATUS && (body[3] & 255) == slot) return body;
            return null;
        }

        private byte[] reassemble(byte[] data) {
            int group = (data[2] >>> 2) & 31;
            int flags = data[2] & 0x80;
            int index = ((data[2] & 3) << 3) | ((data[3] & 255) >>> 5);
            int count = (data[3] & 31) + 1;
            if (index >= count) return null;
            byte[] chunk = Arrays.copyOfRange(data, 4, data.length);
            Segments segments = groups[group];
            if (segments == null || segments.chunks.length != count || segments.flags != flags
                    || (segments.chunks[index] != null && !Arrays.equals(segments.chunks[index], chunk))) {
                groups[group] = segments = new Segments(count, flags);
            }
            if (segments.chunks[index] == null) {
                segments.chunks[index] = chunk;
                if (++segments.received < count) return null;
            } else {
                return null;
            }
            groups[group] = null;
            byte[] joined = new byte[count * chunk.length];
            for (int i = 0; i < count; i++) System.arraycopy(segments.chunks[i], 0, joined, i * chunk.length, chunk.length);
            int length = joined.length - 2;
            return crc(joined, length) == word(joined, length) ? Arrays.copyOf(joined, length) : null;
        }
    }

    private static final class Segments {
        final byte[][] chunks;
        final int flags;
        int received;

        Segments(int count, int flags) {
            this.chunks = new byte[count][];
            this.flags = flags;
        }
    }

    static List<Integer> slots(byte[] bitmap) {
        int capacity = bitmap[3] & 255;
        if (capacity == 0 || bitmap.length - 4 < (capacity + 7) / 8) {
            throw new IllegalArgumentException("定时位图不完整");
        }
        List<Integer> slots = new ArrayList<>();
        for (int i = 0; i < capacity; i++) {
            if ((bitmap[4 + i / 8] & (0x80 >>> (i & 7))) != 0) slots.add(i);
        }
        return slots;
    }

    static final class Entry {
        final int slot;
        final String time;
        final String days;
        final String action;
        final boolean warning;

        Entry(int slot, String time, String days, String action, boolean warning) {
            this.slot = slot;
            this.time = time;
            this.days = days;
            this.action = action;
            this.warning = warning;
        }

        static Entry unread(int slot, String reason) {
            return new Entry(slot, "未读到记录", "", reason, true);
        }

        static Entry parse(byte[] reply) {
            int slot = reply[3] & 255;
            if (reply.length < 9) return unread(slot, "回包数据不完整，可刷新重试");
            int mask = reply[4] & 255;
            int hour = reply[5] & 255;
            int minute = reply[6] & 255;
            int second = reply[7] & 255;
            if ((mask & 128) == 0 || hour >= 24 || minute >= 60 || second >= 60) {
                return unread(slot, "灯具回报了暂不支持的定时格式，可刷新核对");
            }
            List<String> days = new ArrayList<>();
            for (int i = 0; i < 7; i++) {
                if ((mask & (1 << i)) != 0) days.add("周" + "一二三四五六日".charAt(i));
            }
            String when = second == 0 ? String.format(Locale.ROOT, "%02d:%02d", hour, minute)
                    : String.format(Locale.ROOT, "%02d:%02d:%02d", hour, minute, second);
            String repeat = days.size() == 7 ? "每天" : days.isEmpty() ? "星期未指定" : String.join("、", days);
            if ((reply[8] & 255) != 0x16) return new Entry(slot, when, repeat, "暂不支持的定时动作", true);
            List<String> actions = new ArrayList<>();
            int offset = 9;
            while (offset + 1 < reply.length && reply[offset] != 0) {
                int tag = reply[offset] & 255;
                int value = reply[offset + 1] & 255;
                if (tag == 0x83 && value == 0xc0 && offset + 8 <= reply.length) {
                    List<String> channels = new ArrayList<>();
                    for (int i = 0; i < 4; i++) channels.add("通道 " + (i + 1) + " " + percent(reply[offset + 2 + i]) + "%");
                    actions.add(String.join("、", channels));
                    offset += 8;
                    continue;
                }
                if (tag == 0x10 && value <= 1) actions.add(value == 1 ? "开灯" : "关灯");
                else if (tag == 0x11) actions.add("总亮度 " + percent(reply[offset + 1]) + "%");
                else if (tag == 0x41) actions.add(duration(value));
                else break;
                offset += 2;
            }
            boolean unknown = offset < reply.length && reply[offset] != 0;
            if (unknown) actions.add("有未识别动作");
            return new Entry(slot, when, repeat, actions.isEmpty() ? "无已识别动作" : String.join(" · ", actions),
                    unknown || actions.isEmpty());
        }
    }

    private static int percent(byte value) {
        return ((value & 255) * 100 + 127) / 255;
    }

    private static String duration(int value) {
        if (value == 255) return "渐变时长未指定";
        int[] base = {0, 7, 3, 4};
        int[] units = {100, 1000, 30000, 600000};
        int ms = (base[value >>> 6] + (value & 63)) * units[value >>> 6];
        if (ms >= 3600000 && ms % 3600000 == 0) return "渐变 " + ms / 3600000 + " 小时";
        if (ms >= 60000 && ms % 60000 == 0) return "渐变 " + ms / 60000 + " 分钟";
        return "渐变 " + (ms % 1000 == 0 ? Integer.toString(ms / 1000) : (ms / 1000.0)) + " 秒";
    }

    private static int word(byte[] data, int start) {
        return ((data[start] & 255) << 8) | (data[start + 1] & 255);
    }

    private static int crc(byte[] bytes, int length) {
        int value = 0xffff;
        for (int i = 0; i < length; i++) {
            value ^= (bytes[i] & 255) << 8;
            for (int bit = 0; bit < 8; bit++) value = ((value << 1) ^ ((value & 0x8000) != 0 ? 0x1021 : 0)) & 0xffff;
        }
        return value;
    }

    private static Cipher aes(byte[] key) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/ECB/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"));
        return cipher;
    }

    // The V2 envelope uses CCM with a 13-byte nonce, no associated data and one 15-byte data block.
    private byte[] tag(byte[] nonce, byte[] plain) throws GeneralSecurityException {
        byte[] macStart = counterBlock(nonce, 0x09, DATA_BYTES);
        byte[] mac = transport.doFinal(xor(transport.doFinal(macStart), Arrays.copyOf(plain, 16)));
        return Arrays.copyOf(xor(mac, stream(nonce, 0)), MIC_BYTES);
    }

    private byte[] stream(byte[] nonce, int count) throws GeneralSecurityException {
        return transport.doFinal(counterBlock(nonce, 0x01, count));
    }

    private static byte[] counterBlock(byte[] nonce, int flags, int number) {
        byte[] block = new byte[16];
        block[0] = (byte) flags;
        System.arraycopy(nonce, 0, block, 1, nonce.length);
        block[14] = (byte) (number >>> 8);
        block[15] = (byte) number;
        return block;
    }

    private static byte[] nonce(byte[] header, long iv) {
        byte[] nonce = new byte[13];
        System.arraycopy(header, 0, nonce, 1, header.length);
        putIv(nonce, 8, iv);
        return nonce;
    }

    private byte[] privacyMask(long iv, byte[] encrypted) throws GeneralSecurityException {
        byte[] block = new byte[16];
        putIv(block, 4, iv);
        System.arraycopy(encrypted, 0, block, 9, 7);
        return privacy.doFinal(block);
    }

    private static void putIv(byte[] data, int start, long iv) {
        for (int i = 0; i < 5; i++) data[start + i] = (byte) (iv >>> (8 * (4 - i)));
    }

    private static byte[] xor(byte[] data, byte[] mask) {
        byte[] result = new byte[data.length];
        for (int i = 0; i < data.length; i++) result[i] = (byte) (data[i] ^ mask[i]);
        return result;
    }
}
