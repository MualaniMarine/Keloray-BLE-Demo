package dev.betterkeloray.demo;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.function.Consumer;

final class PlanBatch {
    enum Status { PENDING, WRITING, VERIFIED, FAILED }

    static final class Row {
        final TimerProtocol.Schedule schedule;
        int slot = -1;
        boolean attempted;
        Status status = Status.PENDING;
        String detail = "";

        Row(TimerProtocol.Schedule schedule) {
            this.schedule = schedule;
        }
    }

    static final class Bitmap {
        final int capacity;
        final List<Integer> used;

        Bitmap(int capacity, List<Integer> used) {
            this.capacity = capacity;
            this.used = used;
        }

        boolean free(int slot) {
            return slot >= 0 && slot < capacity && !used.contains(slot);
        }
    }

    interface Link {
        void bitmap(Consumer<Bitmap> reply);
        void read(int slot, Consumer<byte[]> reply);
        void write(byte[] record, Consumer<byte[]> reply);
    }

    static int allocate(List<Row> rows, Bitmap bitmap) {
        Set<Integer> reserved = new HashSet<>(bitmap.used);
        List<Row> waiting = new ArrayList<>();
        for (Row row : rows) {
            if (row.attempted || row.status == Status.VERIFIED) {
                reserved.add(row.slot);
            } else {
                row.slot = -1;
                waiting.add(row);
            }
        }
        List<Integer> free = new ArrayList<>();
        for (int slot = 0; slot < bitmap.capacity; slot++) if (!reserved.contains(slot)) free.add(slot);
        if (free.size() >= waiting.size()) {
            for (int i = 0; i < waiting.size(); i++) waiting.get(i).slot = free.get(i);
        }
        return free.size();
    }

    static void send(Link link, List<Row> queue, Consumer<Row> changed, Consumer<String> finished) {
        if (queue.isEmpty()) {
            finished.accept("没有待下发的定时");
            return;
        }
        link.bitmap(bitmap -> {
            if (bitmap == null) {
                finished.accept("无法读取控制器槽位，未开始写入");
                return;
            }
            for (Row row : queue) {
                if (row.slot < 0 || row.slot >= bitmap.capacity || (!row.attempted && !bitmap.free(row.slot))) {
                    finished.accept("空槽分配已变化，请重新读取空槽，再确认下发");
                    return;
                }
            }
            next(link, queue, 0, changed, finished);
        });
    }

    private static void next(Link link, List<Row> queue, int index, Consumer<Row> changed, Consumer<String> finished) {
        if (index == queue.size()) {
            int passed = 0;
            for (Row row : queue) if (row.status == Status.VERIFIED) passed++;
            finished.accept("读回一致 " + passed + " 条 · 待重试 " + (queue.size() - passed) + " 条");
            return;
        }
        Row row = queue.get(index);
        row.status = Status.WRITING;
        row.detail = "核对槽位…";
        changed.accept(row);
        byte[] expected = row.schedule.record(row.slot);
        Consumer<String> complete = failure -> {
            row.status = failure == null ? Status.VERIFIED : Status.FAILED;
            row.detail = failure == null ? "已读回核对" : failure;
            changed.accept(row);
            next(link, queue, index + 1, changed, finished);
        };
        link.bitmap(bitmap -> {
            if (bitmap == null) {
                complete.accept("未读到槽位位图");
            } else if (bitmap.free(row.slot)) {
                write(link, row, expected, changed, complete);
            } else if (row.attempted && bitmap.used.contains(row.slot)) {
                link.read(row.slot, actual -> complete.accept(TimerProtocol.recordMatches(actual, expected)
                        ? null : "槽位已占用，读回内容未确认一致"));
            } else {
                complete.accept("预览中的空槽已变化，请重新读取空槽");
            }
        });
    }

    private static void write(Link link, Row row, byte[] expected, Consumer<Row> changed, Consumer<String> complete) {
        row.attempted = true;
        row.detail = "写入中…";
        changed.accept(row);
        link.write(expected, ack -> {
            if (ack != null && ack[3] != 0) {
                complete.accept(String.format(Locale.ROOT, "控制器拒绝写入（0x%02X）", ack[3] & 255));
                return;
            }
            row.detail = "独立读回核对中…";
            changed.accept(row);
            link.read(row.slot, actual -> complete.accept(TimerProtocol.recordMatches(actual, expected)
                    ? null : "未确认写入结果，可单独重试核对"));
        });
    }
}
