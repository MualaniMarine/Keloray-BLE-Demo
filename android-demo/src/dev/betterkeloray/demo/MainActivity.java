package dev.betterkeloray.demo;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.graphics.Typeface;
import android.os.Bundle;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.util.List;

public final class MainActivity extends Activity {
    static final String[] PERMISSIONS = {
        Manifest.permission.BLUETOOTH_SCAN,
        Manifest.permission.BLUETOOTH_ADVERTISE,
        Manifest.permission.BLUETOOTH_CONNECT
    };

    private TextView status;
    private TextView timerStatus;
    private TextView logView;
    private ScrollView logScroll;
    private LinearLayout timerRows;
    private Button refresh;
    private Button grant;
    private BackupFiles backups;
    private boolean hasTimerResult;
    private final DemoLog.Listener logListener = this::showLog;
    private final SharedPreferences.OnSharedPreferenceChangeListener profileListener = (prefs, key) -> {
        if (LampProfile.PROFILE.equals(key)) {
            hasTimerResult = false;
            timerRows.removeAllViews();
            timerStatus.setText("");
            updateStatus();
        }
    };
    private final TimerReader.Listener timerListener = new TimerReader.Listener() {
        @Override
        public void progress(String message) {
            timerStatus.setText(message);
        }

        @Override
        public void result(int capacity, List<TimerProtocol.Entry> entries) {
            hasTimerResult = true;
            renderTimers(capacity, entries);
            refresh.setEnabled(true);
        }

        @Override
        public void failed(String message) {
            timerStatus.setText(message + (hasTimerResult ? "。下方保留上次查询结果" : ""));
            refresh.setEnabled(true);
        }
    };

    @Override
    public void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        backups = new BackupFiles(this);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        LinearLayout column = new LinearLayout(this);
        column.setOrientation(LinearLayout.VERTICAL);
        int padding = dp(20);
        column.setPadding(padding, padding, padding, padding);
        TextView title = new TextView(this);
        title.setText(getApplicationInfo().loadLabel(getPackageManager()));
        title.setTextSize(24);
        column.addView(title);
        status = new TextView(this);
        status.setTextSize(16);
        status.setPadding(0, dp(10), 0, dp(4));
        column.addView(status);
        grant = new Button(this);
        grant.setText("授权附近设备");
        grant.setOnClickListener(view -> requestPermissions(PERMISSIONS, 1));
        column.addView(grant, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        LinearLayout tabs = new LinearLayout(this);
        Button timersTab = new Button(this);
        timersTab.setText("定时列表");
        tabs.addView(timersTab, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        Button logsTab = new Button(this);
        logsTab.setText("实时日志");
        tabs.addView(logsTab, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        Button backupButton = new Button(this);
        backupButton.setText("灯具备份");
        backupButton.setOnClickListener(view -> backups.open());
        tabs.addView(backupButton, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        column.addView(tabs);

        LinearLayout timerPanel = new LinearLayout(this);
        timerPanel.setOrientation(LinearLayout.VERTICAL);
        refresh = new Button(this);
        refresh.setText("从灯具刷新");
        refresh.setOnClickListener(view -> refreshTimers());
        timerPanel.addView(refresh);
        timerStatus = new TextView(this);
        timerStatus.setTextSize(14);
        timerStatus.setPadding(0, dp(6), 0, dp(8));
        timerPanel.addView(timerStatus);
        ScrollView timerScroll = new ScrollView(this);
        timerRows = new LinearLayout(this);
        timerRows.setOrientation(LinearLayout.VERTICAL);
        timerScroll.addView(timerRows);
        timerPanel.addView(timerScroll, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));
        column.addView(timerPanel, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));

        LinearLayout logPanel = new LinearLayout(this);
        logPanel.setOrientation(LinearLayout.VERTICAL);
        Button clear = new Button(this);
        clear.setText("清空日志");
        clear.setOnClickListener(view -> DemoLog.clear());
        logPanel.addView(clear);
        logScroll = new ScrollView(this);
        logScroll.setFillViewport(true);
        logView = new TextView(this);
        logView.setTypeface(Typeface.MONOSPACE);
        logView.setTextSize(13);
        logView.setTextIsSelectable(true);
        logScroll.addView(logView);
        logPanel.addView(logScroll, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));
        column.addView(logPanel, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));
        logPanel.setVisibility(View.GONE);
        timersTab.setEnabled(false);
        timersTab.setOnClickListener(view -> {
            timerPanel.setVisibility(View.VISIBLE);
            logPanel.setVisibility(View.GONE);
            timersTab.setEnabled(false);
            logsTab.setEnabled(true);
        });
        logsTab.setOnClickListener(view -> {
            timerPanel.setVisibility(View.GONE);
            logPanel.setVisibility(View.VISIBLE);
            timersTab.setEnabled(true);
            logsTab.setEnabled(false);
            logScroll.post(() -> logScroll.fullScroll(View.FOCUS_DOWN));
        });
        setContentView(column);
    }

    @Override
    protected void onStart() {
        super.onStart();
        LampProfile.prefs(this).registerOnSharedPreferenceChangeListener(profileListener);
        DemoLog.attach(logListener);
    }

    @Override
    protected void onStop() {
        if (!refresh.isEnabled()) {
            TimerReader.cancel(timerListener);
            timerListener.failed("刷新已停止");
        }
        LampProfile.prefs(this).unregisterOnSharedPreferenceChangeListener(profileListener);
        DemoLog.detach(logListener);
        super.onStop();
    }

    private void showLog(String text) {
        logView.setText(text.isEmpty() ? "暂无蓝牙收发记录" : text);
        logScroll.post(() -> logScroll.smoothScrollTo(0, logView.getHeight()));
    }

    @Override
    protected void onResume() {
        super.onResume();
        updateStatus();
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        backups.onActivityResult(request, result, data);
    }

    @Override
    protected void onDestroy() {
        backups.clearPending();
        super.onDestroy();
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(requestCode, permissions, results);
        updateStatus();
    }

    private void updateStatus() {
        boolean allowed = permissionsGranted();
        grant.setVisibility(allowed ? View.GONE : View.VISIBLE);
        if (!allowed) status.setText("读取定时需要附近设备权限");
        else if (!LampProfile.configured(this)) status.setText("首次使用请导入已配对的灯具配置");
        else status.setText("");
        status.setVisibility(status.length() == 0 ? View.GONE : View.VISIBLE);
        if (!hasTimerResult && timerStatus.length() == 0) timerStatus.setText("点击刷新，从灯具读取现有定时");
    }

    private boolean permissionsGranted() {
        for (String permission : PERMISSIONS) {
            if (checkSelfPermission(permission) != PackageManager.PERMISSION_GRANTED) return false;
        }
        return true;
    }

    private void refreshTimers() {
        if (backups.busy()) return;
        updateStatus();
        if (!permissionsGranted()) {
            requestPermissions(PERMISSIONS, 1);
            return;
        }
        refresh.setEnabled(false);
        TimerReader.start(this, timerListener);
    }

    private void renderTimers(int capacity, List<TimerProtocol.Entry> entries) {
        timerRows.removeAllViews();
        int needingReview = 0;
        for (TimerProtocol.Entry entry : entries) {
            if (entry.warning) needingReview++;
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.VERTICAL);
            row.setPadding(0, dp(10), 0, dp(12));
            TextView heading = new TextView(this);
            heading.setText("槽位 " + entry.slot + "  ·  " + entry.time);
            heading.setTextSize(18);
            heading.setTypeface(null, Typeface.BOLD);
            row.addView(heading);
            if (!entry.days.isEmpty()) {
                TextView days = new TextView(this);
                days.setText(entry.days);
                days.setTextSize(14);
                row.addView(days);
            }
            TextView action = new TextView(this);
            action.setText(entry.action);
            action.setTextSize(15);
            row.addView(action);
            timerRows.addView(row);
            View divider = new View(this);
            divider.setBackgroundColor(0xffdedede);
            timerRows.addView(divider, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(1)));
        }
        String summary = entries.isEmpty() ? "灯具暂无定时" : "已占用 " + entries.size() + " / " + capacity + " 槽";
        if (needingReview != 0) summary += " · " + needingReview + " 条待核对";
        timerStatus.setText(summary);
    }

    private int dp(int amount) {
        return Math.round(amount * getResources().getDisplayMetrics().density);
    }
}
