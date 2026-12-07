package dev.betterkeloray.demo;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.function.Predicate;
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
        return frames(sequence, sequence, timerQuery(slot)).get(0);
    }

    static byte[] timerQuery(int slot) {
        return slot < 0 ? new byte[]{(byte) 0xcd, GET_BITMAP} : new byte[]{(byte) 0xcd, GET, (byte) slot};
    }

    static Predicate<byte[]> timerReply(int slot) {
        return body -> (body[1] & 63) == TIMER && (body[2] == 0
                || (slot < 0 ? body[2] == STATUS_BITMAP : body[2] == STATUS && (body[3] & 255) == slot));
    }

    static boolean timerResult(byte[] body) {
        return (body[1] & 63) == TIMER && body[2] == 0;
    }

    static boolean lightStatus(byte[] body) {
        return (body[1] & 63) == 0x19;
    }

    static byte[] lightQuery(int tag) {
        return new byte[]{(byte) 0xd5, (byte) tag};
    }

    static byte[] lightWrite(byte[] action) {
        return prepend(new byte[]{(byte) 0xd6}, action);
    }

    static byte[] timerWrite(byte[] record) {
        return prepend(new byte[]{(byte) 0xcd, 1}, record);
    }

    static byte[] timerDelete(int slot) {
        return new byte[]{(byte) 0xcd, 5, (byte) slot};
    }

    private static byte[] prepend(byte[] prefix, byte[] value) {
        byte[] joined = Arrays.copyOf(prefix, prefix.length + value.length);
        System.arraycopy(value, 0, joined, prefix.length, value.length);
        return joined;
    }

    static int frameCount(byte[] command) {
        int length = command.length + 1;
        return length <= 13 ? 1 : (length + 2 + 10) / 11;
    }

    List<byte[]> frames(int sequence, int session, byte[] command) throws GeneralSecurityException {
        return frames(sequence, session, sequence, command);
    }

    List<byte[]> frames(int sequence, int session, int firstSequence, byte[] command) throws GeneralSecurityException {
        byte[] access = prepend(new byte[]{(byte) (session & 127)}, command);
        int count = frameCount(command);
        List<byte[]> frames = new ArrayList<>(count);
        if (count == 1) {
            frames.add(seal(sequence, false, Arrays.copyOf(access, 13)));
            return frames;
        }
        byte[] padded = Arrays.copyOf(access, count * 11);
        int check = crc(padded, padded.length - 2);
        padded[padded.length - 2] = (byte) (check >>> 8);
        padded[padded.length - 1] = (byte) check;
        for (int i = 0; i < count; i++) {
            byte[] segment = new byte[13];
            segment[0] = (byte) (((firstSequence & 31) << 2) | (i >>> 3));
            segment[1] = (byte) ((i << 5) | (count - 1));
            System.arraycopy(padded, i * 11, segment, 2, 11);
            frames.add(seal(sequence + i, true, segment));
        }
        return frames;
    }

    private byte[] seal(int sequence, boolean segmented, byte[] payload) throws GeneralSecurityException {
        int flags = (int) ((iv & 1) << 31) | (segmented ? 1 << 30 : 0) | (10 << 20) | sequence;
        byte[] header = new byte[]{(byte) (flags >>> 24), (byte) (flags >>> 16), (byte) (flags >>> 8),
                (byte) flags, (byte) (source >>> 8), (byte) source};
        byte[] data = new byte[DATA_BYTES];
        data[0] = (byte) (lamp >>> 8);
        data[1] = (byte) lamp;
        System.arraycopy(payload, 0, data, 2, payload.length);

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
        private final Predicate<byte[]> match;
        private final Segments[] groups = new Segments[32];

        Reply(int sequence, int slot) {
            this(sequence, timerReply(slot));
        }

        Reply(int sequence, Predicate<byte[]> match) {
            session = sequence & 127;
            this.match = match;
        }

        byte[] accept(byte[] frame) throws GeneralSecurityException {
            byte[] data = open(frame);
            if (data == null) return null;
            byte[] body = (data[1] == 0) ? Arrays.copyOfRange(data, 2, data.length) : reassemble(data);
            return body != null && body.length >= 4 && (body[0] & 255) == session && match.test(body)
                    ? body : null;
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

    static byte[] scalar(int tag, int value) {
        return new byte[]{(byte) tag, (byte) value};
    }

    static int brightness(int percent) {
        if (percent < 0 || percent > 100) throw new IllegalArgumentException("亮度须在 0–100% 之间");
        return (percent * 255 + 50) / 100;
    }

    static byte[] channels(int[] values) {
        return new byte[]{(byte) 0x83, (byte) 0xc0, (byte) values[0], (byte) values[1],
                (byte) values[2], (byte) values[3], 0, 0};
    }

    static boolean recordMatches(byte[] reply, byte[] record) {
        if (reply == null || reply[2] != STATUS || reply.length < 3 + record.length) return false;
        for (int i = 0; i < record.length; i++) if (reply[i + 3] != record[i]) return false;
        return zeroTail(reply, 3 + record.length);
    }

    static boolean sameSlot(byte[] first, byte[] next) {
        return first != null && next != null && first[2] == STATUS && next[2] == STATUS
                && Arrays.equals(Arrays.copyOfRange(first, 3, first.length), Arrays.copyOfRange(next, 3, next.length));
    }

    private static boolean zeroTail(byte[] data, int offset) {
        for (int i = offset; i < data.length; i++) if (data[i] != 0) return false;
        return true;
    }

    static final class Actions {
        Integer power;
        Integer master;
        int[] channels;
        Integer fade;
        boolean complete = true;

        static Actions parse(byte[] data, int offset) {
            Actions actions = new Actions();
            while (offset + 1 < data.length && data[offset] != 0) {
                int tag = data[offset] & 255;
                int value = data[offset + 1] & 255;
                if (tag == 0x83 && value == 0xc0 && actions.channels == null && offset + 8 <= data.length) {
                    if (data[offset + 6] != 0 || data[offset + 7] != 0) actions.complete = false;
                    actions.channels = new int[4];
                    for (int i = 0; i < 4; i++) actions.channels[i] = data[offset + i + 2] & 255;
                    offset += 8;
                    continue;
                }
                if (tag == 0x10 && value <= 1 && actions.power == null) actions.power = value;
                else if (tag == 0x11 && actions.master == null) actions.master = value;
                else if (tag == 0x41 && actions.fade == null) actions.fade = value;
                else break;
                offset += 2;
            }
            actions.complete &= zeroTail(data, offset);
            return actions;
        }

        boolean contains(byte[] expected) {
            switch (expected[0] & 255) {
                case 0x10: return power != null && power == (expected[1] & 255);
                case 0x11: return master != null && master == (expected[1] & 255);
                case 0x83: return channels != null && Arrays.equals(expected, channels(channels));
                default: return false;
            }
        }

        String description() {
            List<String> labels = new ArrayList<>();
            if (power != null) labels.add(power == 1 ? "开灯" : "关灯");
            if (master != null) labels.add("总亮度 " + percent(master) + "%");
            if (channels != null) {
                List<String> levels = new ArrayList<>();
                for (int i = 0; i < 4; i++) levels.add("通道 " + (i + 1) + " " + percent(channels[i]) + "%");
                labels.add(String.join("、", levels));
            }
            if (fade != null) labels.add(duration(fade));
            if (!complete) labels.add("有未识别动作");
            return labels.isEmpty() ? "无已识别动作" : String.join(" · ", labels);
        }

        byte[] encodeTimer() {
            int extras = (power == null ? 0 : 1) + (master == null ? 0 : 1) + (fade == null ? 0 : 1);
            if (channels != null && extras > 1) {
                throw new IllegalArgumentException("四通道最多与开关、总亮度、渐变中的一项同时保存");
            }
            if (channels == null && power == null && master == null) {
                throw new IllegalArgumentException("请选择开关、总亮度或四通道动作");
            }
            byte[] data = channels == null ? new byte[0] : channels(channels);
            if (power != null && power == 0 && fade != null && channels == null) {
                data = prepend(data, scalar(0x41, fade));
                if (master != null) data = prepend(data, scalar(0x11, master));
                return prepend(data, scalar(0x10, power));
            }
            if (power != null) data = prepend(data, scalar(0x10, power));
            if (master != null) data = prepend(data, scalar(0x11, master));
            if (fade != null) data = prepend(data, scalar(0x41, fade));
            return data;
        }
    }

    static final class Schedule {
        final int mask;
        final int hour;
        final int minute;
        final int second;
        final Actions actions;

        Schedule(int mask, int hour, int minute, int second, Actions actions) {
            if (mask < 0x81 || mask > 0xff || hour < 0 || hour > 23 || minute < 0 || minute > 59
                    || second < 0 || second > 59) throw new IllegalArgumentException("请核对时间与重复星期");
            this.mask = mask;
            this.hour = hour;
            this.minute = minute;
            this.second = second;
            this.actions = actions;
        }

        String time() {
            return second == 0 ? String.format(Locale.ROOT, "%02d:%02d", hour, minute)
                    : String.format(Locale.ROOT, "%02d:%02d:%02d", hour, minute, second);
        }

        byte[] record(int slot) {
            return prepend(new byte[]{(byte) slot, (byte) mask, (byte) hour, (byte) minute, (byte) second, 0x16},
                    actions.encodeTimer());
        }
    }

    static final class Entry {
        final int slot;
        final String time;
        final String days;
        final String action;
        final boolean warning;
        final byte[] reply;
        final Schedule schedule;

        Entry(int slot, String time, String days, String action, boolean warning, byte[] reply, Schedule schedule) {
            this.slot = slot;
            this.time = time;
            this.days = days;
            this.action = action;
            this.warning = warning;
            this.reply = reply;
            this.schedule = schedule;
        }

        static Entry unread(int slot, String reason) {
            return new Entry(slot, "未读到记录", "", reason, true, null, null);
        }

        static Entry parse(byte[] reply) {
            int slot = reply[3] & 255;
            if (reply.length < 9) return unread(slot, "回包数据不完整，可刷新重试");
            int mask = reply[4] & 255;
            int hour = reply[5] & 255;
            int minute = reply[6] & 255;
            int second = reply[7] & 255;
            if (mask < 0x81 || hour >= 24 || minute >= 60 || second >= 60) {
                return new Entry(slot, "未知时间", "", "灯具回报了暂不支持的定时格式", true, reply, null);
            }
            String repeat = weekdays(mask);
            Actions actions = Actions.parse(reply, 9);
            Schedule schedule = new Schedule(mask, hour, minute, second, actions);
            if ((reply[8] & 255) != 0x16) {
                return new Entry(slot, schedule.time(), repeat, "暂不支持的定时动作", true, reply, null);
            }
            boolean editable = actions.complete && (actions.power != null || actions.master != null || actions.channels != null)
                    && (actions.fade == null || actions.fade != 255);
            return new Entry(slot, schedule.time(), repeat, actions.description(), !editable, reply, editable ? schedule : null);
        }
    }

    static String weekdays(int mask) {
        List<String> days = new ArrayList<>();
        for (int i = 0; i < 7; i++) {
            if ((mask & (1 << i)) != 0) days.add("周" + "一二三四五六日".charAt(i));
        }
        return days.size() == 7 ? "每天" : days.isEmpty() ? "星期未指定" : String.join("、", days);
    }

    static int percent(int value) {
        return ((value & 255) * 100 + 127) / 255;
    }

    private static String duration(int value) {
        if (value == 255) return "渐变时长未指定";
        int ms = durationMs(value);
        if (ms >= 3600000 && ms % 3600000 == 0) return "渐变 " + ms / 3600000 + " 小时";
        if (ms >= 60000 && ms % 60000 == 0) return "渐变 " + ms / 60000 + " 分钟";
        return "渐变 " + fadeSeconds(value) + " 秒";
    }

    private static int durationMs(int value) {
        int[] base = {0, 7, 3, 4};
        int[] units = {100, 1000, 30000, 600000};
        return (base[value >>> 6] + (value & 63)) * units[value >>> 6];
    }

    static String fadeSeconds(int value) {
        return BigDecimal.valueOf(durationMs(value), 3).stripTrailingZeros().toPlainString();
    }

    static int fadeCode(String seconds) {
        if (seconds.matches("[0-9]{1,5}(\\.[0-9]{1,3})?")) {
            BigDecimal ms = new BigDecimal(seconds).movePointRight(3);
            for (int code = 0; code < 255; code++) {
                if (ms.compareTo(BigDecimal.valueOf(durationMs(code))) == 0) return code;
            }
        }
        throw new IllegalArgumentException("灯具无法表示该渐变时长，可尝试 0.1、10、30、90、300 或 1800 秒");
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
