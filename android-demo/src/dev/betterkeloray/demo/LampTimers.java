package dev.betterkeloray.demo;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.function.BiConsumer;
import java.util.function.Consumer;

final class LampTimers implements PlanBatch.Link {
    private final LampSession session;
    private final Consumer<String> progress;

    LampTimers(LampSession session, Consumer<String> progress) {
        this.session = session;
        this.progress = progress;
    }

    void list(BiConsumer<Integer, List<TimerProtocol.Entry>> result) {
        progress.accept("正在读取定时位图…");
        bitmap((capacity, occupied) -> readNext(capacity, occupied, new ArrayList<>(), result));
    }

    private void readNext(int capacity, List<Integer> slots, List<TimerProtocol.Entry> entries,
                          BiConsumer<Integer, List<TimerProtocol.Entry>> result) {
        if (entries.size() == slots.size()) {
            result.accept(capacity, entries);
            return;
        }
        int slot = slots.get(entries.size());
        progress.accept("读取定时 " + (entries.size() + 1) + "/" + slots.size() + " · 槽位 " + slot);
        read(slot, reply -> {
            TimerProtocol.Entry entry = reply == null || reply[2] == 0 ? TimerProtocol.Entry.unread(slot, reason(reply))
                    : TimerProtocol.Entry.parse(reply);
            DemoLog.add("槽位 " + slot + " · " + entry.time + " " + entry.days + " · " + entry.action);
            entries.add(entry);
            readNext(capacity, slots, entries, result);
        });
    }

    void save(TimerProtocol.Schedule schedule, TimerProtocol.Entry original, Consumer<String> verified) {
        progress.accept("正在核对槽位是否可写…");
        bitmap((capacity, occupied) -> {
            if (original != null) {
                if (!occupied.contains(original.slot)) {
                    session.fail("原槽位已变为未占用，请刷新后再编辑");
                    return;
                }
                read(original.slot, current -> {
                    if (!TimerProtocol.sameSlot(original.reply, current)) {
                        session.fail("无法确认原定时仍在槽位 " + original.slot + "，请刷新后再编辑");
                        return;
                    }
                    write(schedule.record(original.slot), original, true, verified);
                });
                return;
            }
            for (int slot = 0; slot < capacity; slot++) {
                if (occupied.contains(slot)) continue;
                write(schedule.record(slot), null, true, verified);
                return;
            }
            session.fail("灯具的定时槽位已满");
        });
    }

    private void write(byte[] record, TimerProtocol.Entry original, boolean retry, Consumer<String> verified) {
        int slot = record[0] & 255;
        String label = "写入槽位 " + slot;
        progress.accept(label + "…");
        session.request(label, TimerProtocol.timerWrite(record), TimerProtocol::timerResult, 1, acknowledgement -> {
            if (acknowledgement != null && acknowledgement[3] != 0) {
                session.fail(label + "失败 · " + reason(acknowledgement));
                return;
            }
            progress.accept("正在独立读回槽位 " + slot + "…");
            read(slot, actual -> {
                if (TimerProtocol.recordMatches(actual, record)) {
                    verified.accept("槽位 " + slot + " 已保存，读回内容一致");
                    return;
                }
                if (acknowledgement == null && retry) {
                    bitmap((capacity, occupied) -> {
                        boolean unchanged = original == null ? slot < capacity && !occupied.contains(slot)
                                : occupied.contains(slot) && TimerProtocol.sameSlot(original.reply, actual);
                        if (unchanged) write(record, original, false, verified);
                        else session.fail("槽位 " + slot + " 写入结果未确认，请刷新核对");
                    });
                } else session.fail("槽位 " + slot + " 写入结果未确认，请刷新核对");
            });
        });
    }

    void delete(TimerProtocol.Entry original, Consumer<String> verified) {
        int slot = original.slot;
        read(slot, current -> {
            if (!TimerProtocol.sameSlot(original.reply, current)) {
                session.fail("无法确认原定时仍在槽位 " + slot + "，请刷新后再删除");
                return;
            }
            delete(slot, reply -> bitmap((capacity, occupied) -> {
                if (slot < capacity && !occupied.contains(slot)) verified.accept("槽位 " + slot + " 已删除，位图确认空闲");
                else session.fail("槽位 " + slot + " 未确认删除 · " + reason(reply));
            }));
        });
    }

    void clear(int first, int last, Consumer<String> verified) {
        progress.accept("正在读取准备清理的槽位…");
        bitmap((capacity, occupied) -> {
            int end = last < 0 ? capacity - 1 : last;
            if (first < 0 || first > end || end >= capacity) {
                session.fail("槽位范围超出灯具容量，可用范围 0–" + (capacity - 1));
                return;
            }
            List<Integer> targets = inRange(occupied, first, end);
            if (targets.isEmpty()) {
                verified.accept("位图确认所选范围已为空");
                return;
            }
            clearNext(targets, 0, () -> bitmap((after, remaining) -> {
                if (after != capacity) {
                    session.fail("清理后槽位容量发生变化，请刷新核对");
                    return;
                }
                List<Integer> stillOccupied = inRange(remaining, first, end);
                if (stillOccupied.isEmpty()) verified.accept("已清理 " + targets.size() + " 个定时，位图确认所选范围为空");
                else session.fail("清理未完成，仍占用的槽位 " + stillOccupied + "。请刷新核对");
            }));
        });
    }

    private void clearNext(List<Integer> targets, int index, Runnable verify) {
        if (index == targets.size()) {
            verify.run();
            return;
        }
        int slot = targets.get(index);
        progress.accept("删除定时 " + (index + 1) + "/" + targets.size() + " · 槽位 " + slot);
        delete(slot, reply -> {
            if (reply == null || reply[3] != 0) DemoLog.add("槽位 " + slot + " · " + reason(reply));
            clearNext(targets, index + 1, verify);
        });
    }

    private void delete(int slot, Consumer<byte[]> result) {
        session.request("删除槽位 " + slot, TimerProtocol.timerDelete(slot), TimerProtocol::timerResult, 1, result);
    }

    private void bitmap(BiConsumer<Integer, List<Integer>> result) {
        read(-1, reply -> {
            if (reply == null || reply[2] == 0) {
                session.fail("无法读取定时位图 · " + reason(reply));
                return;
            }
            List<Integer> occupied;
            try {
                occupied = TimerProtocol.slots(reply);
            } catch (IllegalArgumentException invalid) {
                session.fail(invalid.getMessage());
                return;
            }
            result.accept(reply[3] & 255, occupied);
        });
    }

    @Override
    public void bitmap(Consumer<PlanBatch.Bitmap> result) {
        read(-1, reply -> {
            PlanBatch.Bitmap bitmap = null;
            if (reply != null && reply[2] != 0) {
                try {
                    bitmap = new PlanBatch.Bitmap(reply[3] & 255, TimerProtocol.slots(reply));
                } catch (IllegalArgumentException invalid) {
                    DemoLog.add(invalid.getMessage());
                }
            }
            result.accept(bitmap);
        });
    }

    @Override
    public void write(byte[] record, Consumer<byte[]> result) {
        session.request("写入槽位 " + (record[0] & 255), TimerProtocol.timerWrite(record),
                TimerProtocol::timerResult, 1, result);
    }

    @Override
    public void read(int slot, Consumer<byte[]> result) {
        session.request(slot < 0 ? "读取定时位图" : "读取槽位 " + slot, TimerProtocol.timerQuery(slot),
                TimerProtocol.timerReply(slot), LampSession.READ_ATTEMPTS, result);
    }

    private static List<Integer> inRange(List<Integer> occupied, int first, int last) {
        List<Integer> slots = new ArrayList<>();
        for (int slot : occupied) if (slot >= first && slot <= last) slots.add(slot);
        return slots;
    }

    private static String reason(byte[] reply) {
        if (reply == null) return "灯具未回包";
        if (reply[3] == 0) return "灯具已应答，等待位图核对";
        return String.format(Locale.ROOT, "灯具回报错误码 0x%02X", reply[3] & 255);
    }
}
