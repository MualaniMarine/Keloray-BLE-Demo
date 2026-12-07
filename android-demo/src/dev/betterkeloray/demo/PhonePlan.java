package dev.betterkeloray.demo;

import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

final class PhonePlan {
    static final String PREFIX = "KLR1:";
    static final int MAX_ROWS = 40;

    private PhonePlan() {}

    static List<PlanBatch.Row> decode(String text) {
        if (text == null || !text.startsWith(PREFIX) || text.length() > 540) {
            throw new IllegalArgumentException("请扫描编排器生成的定时方案二维码");
        }
        ByteBuffer data;
        try {
            data = ByteBuffer.wrap(Base64.getUrlDecoder().decode(text.substring(PREFIX.length())));
        } catch (IllegalArgumentException invalid) {
            throw new IllegalArgumentException("定时方案编码不完整");
        }
        List<PlanBatch.Row> rows = new ArrayList<>();
        Map<Integer, Integer> used = new HashMap<>();
        try {
            int count = next(data);
            require(count > 0 && count <= MAX_ROWS, "方案需要包含 1–40 条定时");
            for (int i = 0; i < count; i++) {
                int weekdays = next(data);
                int hour = next(data);
                int minute = next(data);
                int second = next(data);
                int flags = next(data);
                require(weekdays > 0 && weekdays < 128 && hour < 24 && minute < 60 && second < 60,
                        "方案中有无效的时间或星期");
                require(flags > 0 && flags < 16, "方案中有未知的定时动作");
                int time = hour * 3600 + minute * 60 + second;
                int daysInUse = used.getOrDefault(time, 0);
                require((weekdays & daysInUse) == 0, "同一天同一时间有多条定时");
                used.put(time, weekdays | daysInUse);

                TimerProtocol.Actions action = new TimerProtocol.Actions();
                if ((flags & 1) != 0) {
                    action.power = next(data);
                    require(action.power <= 1, "方案中有无效的开关值");
                }
                if ((flags & 2) != 0) action.master = TimerProtocol.brightness(next(data));
                if ((flags & 4) != 0) {
                    action.channels = new int[4];
                    for (int channel = 0; channel < 4; channel++) {
                        action.channels[channel] = TimerProtocol.brightness(next(data));
                    }
                }
                if ((flags & 8) != 0) {
                    action.fade = next(data);
                    require(action.fade != 255, "方案中有未指定时长的渐变");
                }
                action.encodeTimer();
                rows.add(new PlanBatch.Row(new TimerProtocol.Schedule(0x80 | weekdays, hour, minute, second, action)));
            }
            require(!data.hasRemaining(), "二维码包含多余的定时数据");
            return rows;
        } catch (BufferUnderflowException truncated) {
            throw new IllegalArgumentException("定时方案数据被截断");
        }
    }

    private static int next(ByteBuffer data) {
        return data.get() & 255;
    }

    private static void require(boolean valid, String reason) {
        if (!valid) throw new IllegalArgumentException(reason);
    }
}
