package dev.betterkeloray.demo;

import com.google.zxing.BinaryBitmap;
import com.google.zxing.PlanarYUVLuminanceSource;
import com.google.zxing.common.HybridBinarizer;
import com.google.zxing.qrcode.QRCodeReader;
import java.awt.image.BufferedImage;
import java.io.File;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import javax.imageio.ImageIO;

final class PhonePlanTest {
    public static void main(String[] args) throws Exception {
        byte[] input = {2, 0x41, 9, 30, 0, 12, 30, 40, 80, 100, 0x43, 0x7f, 18, 5, 15, 9, 0, 0x57};
        List<PlanBatch.Row> plan = decode(input);
        check(plan.get(0).schedule.time().equals("09:30"), "time");
        check(TimerProtocol.weekdays(plan.get(0).schedule.mask).equals("周一、周日"), "weekday mask");
        check(plan.get(0).schedule.actions.description().contains("通道 4 100% · 渐变 10 秒"), "channels and fade");
        check(plan.get(1).schedule.time().equals("18:05:15"), "seconds");
        check(plan.get(1).schedule.actions.description().equals("关灯 · 渐变 30 秒"), "power and fade");
        invalid(Arrays.copyOf(input, input.length - 1));
        byte[] invalid = input.clone();
        invalid[6] = 101;
        invalid(invalid);
        invalid = input.clone();
        invalid[5] = 15;
        invalid(invalid);
        invalid(new byte[]{2, 1, 9, 0, 0, 1, 1, 3, 9, 0, 0, 2, 40});
        invalid(Arrays.copyOf(input, input.length + 1));
        testBatch(plan);
        for (String path : args) testImage(path);
        System.out.println("PASS: plan decoding, capacity, free-slot checks, readback and individual retries.");
    }

    private static void testBatch(List<PlanBatch.Row> plan) {
        SimulatedLamp lamp = new SimulatedLamp();
        lamp.records.put(0, new byte[]{0, 3, 0, 0});
        check(PlanBatch.allocate(plan, new PlanBatch.Bitmap(2, Collections.singletonList(0))) == 1,
                "only one free slot");
        check(plan.stream().allMatch(row -> row.slot < 0), "insufficient capacity assigns no partial batch");
        check(PlanBatch.allocate(plan, new PlanBatch.Bitmap(4, Collections.singletonList(0))) == 3,
                "available capacity");
        PlanBatch.Row first = plan.get(0);
        PlanBatch.Row second = plan.get(1);
        check(first.slot == 1 && second.slot == 2, "skips the occupied slot");

        lamp.records.put(2, new byte[]{0, 3, 0, 2});
        PlanBatch.send(lamp, plan, row -> {}, result -> check(result.contains("已变化"), "preflight conflict"));
        check(lamp.written.isEmpty(), "nothing written if the preview is stale");
        lamp.records.remove(2);

        lamp.dropRead = 1;
        PlanBatch.send(lamp, plan, row -> {}, result -> {});
        check(lamp.operations.equals(Arrays.asList("write 1", "read 1", "write 2", "read 2")),
                "reads back each slot before writing the next");
        check(first.status == PlanBatch.Status.FAILED && second.status == PlanBatch.Status.VERIFIED,
                "readback timeout fails one row and next row succeeds");
        PlanBatch.send(lamp, Collections.singletonList(first), row -> {}, result -> {});
        check(first.status == PlanBatch.Status.VERIFIED && lamp.written.equals(Arrays.asList(1, 2)),
                "retry finds identical record without a second write");

        List<PlanBatch.Row> another = Collections.singletonList(new PlanBatch.Row(first.schedule));
        PlanBatch.allocate(another, new PlanBatch.Bitmap(4, new ArrayList<>(lamp.records.keySet())));
        PlanBatch.Row row = another.get(0);
        lamp.failWrite = 3;
        PlanBatch.send(lamp, another, ignored -> {}, result -> {});
        check(row.status == PlanBatch.Status.FAILED, "explicit refusal surfaced");
        lamp.failWrite = -1;
        PlanBatch.send(lamp, another, ignored -> {}, result -> {});
        check(row.status == PlanBatch.Status.VERIFIED && lamp.written.equals(Arrays.asList(1, 2, 3, 3)),
                "retry writes only the failed row when its slot is still free");

        row.status = PlanBatch.Status.FAILED;
        lamp.records.put(3, new byte[]{0, 3, 0, 3});
        PlanBatch.send(lamp, another, ignored -> {}, result -> {});
        check(row.status == PlanBatch.Status.FAILED && lamp.written.size() == 4,
                "retry leaves different record in the same slot intact");

        lamp.records.clear();
        List<PlanBatch.Row> race = decode(new byte[]{1, 1, 8, 0, 0, 1, 1});
        PlanBatch.allocate(race, new PlanBatch.Bitmap(4, Collections.emptyList()));
        lamp.occupyOnBitmap = lamp.bitmaps + 2;
        PlanBatch.send(lamp, race, ignored -> {}, result -> {});
        check(race.get(0).status == PlanBatch.Status.FAILED && lamp.written.size() == 4,
                "per-row bitmap protects a slot after preflight");
    }

    private static void testImage(String path) throws Exception {
        BufferedImage image = ImageIO.read(new File(path));
        int width = image.getWidth();
        int height = image.getHeight();
        int[] pixels = image.getRGB(0, 0, width, height, null, 0, width);
        byte[] cameraFrame = new byte[width * height * 3 / 2];
        // Rotate the screenshot to match a portrait phone's landscape camera buffer.
        for (int y = 0; y < height; y++) {
            for (int x = 0; x < width; x++) cameraFrame[x * height + height - y - 1] = (byte) pixels[y * width + x];
        }
        PlanarYUVLuminanceSource luminance = new PlanarYUVLuminanceSource(cameraFrame, height, width, 0, 0,
                height, width, false);
        List<PlanBatch.Row> rows = PhonePlan.decode(new QRCodeReader().decode(
                new BinaryBitmap(new HybridBinarizer(luminance))).getText());
        String name = new File(path).getName();
        int expected = Integer.parseInt(name.substring(0, name.indexOf('-')));
        check(rows.size() == expected, "decoded browser QR contains all " + expected + " rows");
        System.out.println("PASS: web QR -> rotated camera buffer -> Android payload, " + rows.size() + " rows.");
    }

    private static List<PlanBatch.Row> decode(byte[] body) {
        return PhonePlan.decode("KLR1:" + Base64.getUrlEncoder().withoutPadding().encodeToString(body));
    }

    private static void invalid(byte[] body) {
        try {
            decode(body);
        } catch (IllegalArgumentException expected) {
            return;
        }
        throw new AssertionError("invalid plan accepted");
    }

    private static void check(boolean valid, String description) {
        if (!valid) throw new AssertionError(description);
    }

    private static final class SimulatedLamp implements PlanBatch.Link {
        final Map<Integer, byte[]> records = new LinkedHashMap<>();
        final List<Integer> written = new ArrayList<>();
        final List<String> operations = new ArrayList<>();
        int dropRead = -1;
        int failWrite = -1;
        int occupyOnBitmap = -1;
        int bitmaps;

        @Override
        public void bitmap(Consumer<PlanBatch.Bitmap> reply) {
            if (++bitmaps == occupyOnBitmap) records.put(0, new byte[]{0, 3, 0, 0});
            reply.accept(new PlanBatch.Bitmap(4, new ArrayList<>(records.keySet())));
        }

        @Override
        public void read(int slot, Consumer<byte[]> reply) {
            operations.add("read " + slot);
            boolean dropped = dropRead == slot;
            dropRead = -1;
            reply.accept(dropped ? null : records.get(slot));
        }

        @Override
        public void write(byte[] record, Consumer<byte[]> reply) {
            int slot = record[0] & 255;
            operations.add("write " + slot);
            written.add(slot);
            if (slot == failWrite) {
                reply.accept(new byte[]{0, 0, 0, 7});
                return;
            }
            byte[] message = new byte[record.length + 5];
            message[2] = 3;
            System.arraycopy(record, 0, message, 3, record.length);
            records.put(slot, message);
            reply.accept(null);
        }
    }
}
