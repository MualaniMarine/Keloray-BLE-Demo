package dev.betterkeloray.demo;

import android.os.Handler;
import android.os.Looper;
import android.text.TextUtils;
import java.text.SimpleDateFormat;
import java.util.ArrayDeque;
import java.util.Date;
import java.util.Locale;

final class DemoLog {
    interface Listener {
        void update(String text);
    }

    private static final int LIMIT = 150;
    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    private static final ArrayDeque<String> LINES = new ArrayDeque<>();
    private static final SimpleDateFormat CLOCK = new SimpleDateFormat("HH:mm:ss.SSS", Locale.ROOT);
    private static Listener listener;

    private DemoLog() {}

    static void add(String message) {
        String line = CLOCK.format(new Date()) + "  " + message;
        if (LINES.size() == LIMIT) LINES.removeFirst();
        LINES.addLast(line);
        if (listener != null) listener.update(TextUtils.join("\n", LINES));
    }

    static void post(String message) {
        MAIN.post(() -> add(message));
    }

    static void attach(Listener target) {
        listener = target;
        target.update(TextUtils.join("\n", LINES));
    }

    static void detach(Listener target) {
        if (listener == target) listener = null;
    }

    static void clear() {
        LINES.clear();
        if (listener != null) listener.update("");
    }
}
