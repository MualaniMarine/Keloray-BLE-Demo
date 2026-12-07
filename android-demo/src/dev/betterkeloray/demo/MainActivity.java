package dev.betterkeloray.demo;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.graphics.Typeface;
import android.os.Bundle;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.util.List;
import java.util.ArrayList;
import java.util.function.Consumer;

public final class MainActivity extends Activity {
    static final String[] PERMISSIONS = {
        Manifest.permission.BLUETOOTH_SCAN,
        Manifest.permission.BLUETOOTH_ADVERTISE,
        Manifest.permission.BLUETOOTH_CONNECT
    };

    private TextView status;
    private TextView timerStatus;
    private TextView lightStatus;
    private TextView actionStatus;
    private TextView logView;
    private ScrollView logScroll;
    private LinearLayout timerRows;
    private Button grant;
    private BackupFiles backups;
    private boolean hasTimerResult;
    private boolean working;
    private int timerCapacity;
    private String verifiedTimerChange;
    private final List<Button> commands = new ArrayList<>();
    private EditText master;
    private final EditText[] channels = new EditText[4];
    private TimerProtocol.Actions light = new TimerProtocol.Actions();
    private final DemoLog.Listener logListener = this::showLog;
    private final SharedPreferences.OnSharedPreferenceChangeListener profileListener = (prefs, key) -> {
        if (LampProfile.PROFILE.equals(key)) {
            hasTimerResult = false;
            timerCapacity = 0;
            timerRows.removeAllViews();
            timerStatus.setText("");
            actionStatus.setText("");
            light = new TimerProtocol.Actions();
            master.setText("");
            for (EditText channel : channels) channel.setText("");
            showLight();
            updateStatus();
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
        Button controlTab = button(tabs, "灯光", null);
        Button timersTab = button(tabs, "定时", null);
        Button logsTab = button(tabs, "日志", null);
        button(tabs, "备份", () -> {
            if (working) new AlertDialog.Builder(this).setMessage("请等待当前蓝牙操作完成")
                    .setPositiveButton("知道了", null).show();
            else backups.open();
        });
        column.addView(tabs);

        ScrollView controlPanel = new ScrollView(this);
        controlPanel.addView(buildControls());
        column.addView(controlPanel, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));

        LinearLayout timerPanel = column();
        LinearLayout timerButtons = new LinearLayout(this);
        command(timerButtons, "从灯具刷新", this::refreshTimers);
        command(timerButtons, "新增", () -> editTimer(null));
        command(timerButtons, "清空…", this::clearDialog);
        timerPanel.addView(timerButtons);
        command(timerPanel, "扫码下发", () -> {
            if (backups.busy()) {
                timerStatus.setText("正在处理灯具备份，请稍后重试");
                return;
            }
            startActivity(new Intent(this, PlanActivity.class));
        });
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
        View[] panels = {controlPanel, timerPanel, logPanel};
        Button[] sections = {controlTab, timersTab, logsTab};
        for (int i = 0; i < sections.length; i++) {
            int chosen = i;
            sections[i].setOnClickListener(view -> showPanel(panels, sections, chosen));
        }
        showPanel(panels, sections, 0);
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
        LampSession.cancel(this);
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
        if (!allowed) status.setText("蓝牙控制需要附近设备权限");
        else if (!LampProfile.configured(this)) status.setText("首次使用请在「备份」中恢复已入网灯具的 .klr 配置");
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

    private void start(TextView feedback, boolean timers, Consumer<LampSession> work) {
        if (working) return;
        if (backups.busy()) {
            feedback.setText("正在处理灯具备份，请稍后重试");
            return;
        }
        updateStatus();
        if (!permissionsGranted()) {
            requestPermissions(PERMISSIONS, 1);
            return;
        }
        if (timers) verifiedTimerChange = null;
        setWorking(true);
        LampSession.start(this, this, reason -> {
            String prefix = timers && verifiedTimerChange != null ? verifiedTimerChange + "\n" : "";
            feedback.setText(prefix + reason + (timers && hasTimerResult ? "。请刷新下方列表核对" : ""));
            setWorking(false);
        }, work);
    }

    private void refreshTimers() {
        start(timerStatus, true, session -> {
            LampTimers timers = new LampTimers(session, timerStatus::setText);
            refreshTimers(session, timers, null);
        });
    }

    private void refreshTimers(LampSession session, LampTimers timers, String verified) {
        timers.list((capacity, entries) -> {
            session.close();
            hasTimerResult = true;
            timerCapacity = capacity;
            renderTimers(capacity, entries);
            if (verified != null) timerStatus.setText(verified + "\n" + timerStatus.getText());
            setWorking(false);
        });
    }

    private void editTimer(TimerProtocol.Entry original) {
        new TimerEditor(this, original, schedule -> changeTimers((timers, done) -> timers.save(schedule, original, done)));
    }

    private void confirmDelete(TimerProtocol.Entry entry) {
        new AlertDialog.Builder(this).setTitle("删除槽位 " + entry.slot)
                .setMessage(entry.time + " · " + entry.days + "\n" + entry.action)
                .setNegativeButton("取消", null)
                .setPositiveButton("删除定时", (dialog, choice) ->
                        changeTimers((timers, done) -> timers.delete(entry, done))).show();
    }

    private void clearDialog() {
        new AlertDialog.Builder(this).setTitle("清空灯具定时")
                .setItems(new String[]{"全部槽位", "指定槽位范围"}, (dialog, choice) -> {
                    if (choice == 0) confirmClear(0, -1);
                    else rangeDialog();
                }).show();
    }

    private void rangeDialog() {
        LinearLayout fields = column();
        fields.setPadding(dp(24), 0, dp(24), dp(8));
        EditText first = TimerEditor.number(this, "起始槽位（含）");
        EditText last = TimerEditor.number(this, "结束槽位（含）");
        fields.addView(first);
        fields.addView(last);
        AlertDialog dialog = new AlertDialog.Builder(this).setTitle(timerCapacity > 0
                        ? "槽位范围 0–" + (timerCapacity - 1) : "输入槽位范围")
                .setView(fields).setNegativeButton("取消", null).setPositiveButton("继续", null).create();
        dialog.setOnShowListener(ignored -> dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(view -> {
            int from = slotNumber(first);
            int to = slotNumber(last);
            if (from < 0 || to < from || (timerCapacity > 0 && to >= timerCapacity)) {
                last.setError("请填写有效的起止槽位");
                return;
            }
            dialog.dismiss();
            confirmClear(from, to);
        }));
        dialog.show();
    }

    private static int slotNumber(EditText field) {
        String text = field.getText().toString().trim();
        return text.matches("[0-9]{1,3}") ? Integer.parseInt(text) : -1;
    }

    private void confirmClear(int first, int last) {
        String scope = last < 0 ? "灯具上的全部定时" : "槽位 " + first + "–" + last + " 内的全部定时";
        new AlertDialog.Builder(this).setTitle("确认清空定时").setMessage("将删除" + scope + "。")
                .setNegativeButton("取消", null)
                .setPositiveButton("确认清空", (dialog, choice) ->
                        changeTimers((timers, done) -> timers.clear(first, last, done))).show();
    }

    private interface TimerChange {
        void run(LampTimers timers, Consumer<String> verified);
    }

    private void changeTimers(TimerChange change) {
        start(timerStatus, true, session -> {
            LampTimers timers = new LampTimers(session, timerStatus::setText);
            change.run(timers, verified -> {
                verifiedTimerChange = verified;
                DemoLog.add(verified);
                refreshTimers(session, new LampTimers(session, message -> timerStatus.setText(verified + "\n" + message)), verified);
            });
        });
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
            if (entry.reply != null) {
                LinearLayout buttons = new LinearLayout(this);
                if (entry.schedule != null) button(buttons, "编辑", () -> editTimer(entry));
                button(buttons, "删除…", () -> confirmDelete(entry));
                row.addView(buttons);
            }
            timerRows.addView(row);
            View divider = new View(this);
            divider.setBackgroundColor(0xffdedede);
            timerRows.addView(divider, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(1)));
        }
        String summary = entries.isEmpty() ? "灯具暂无定时" : "已占用 " + entries.size() + " / " + capacity + " 槽";
        if (needingReview != 0) summary += " · " + needingReview + " 条待核对";
        timerStatus.setText(summary);
    }

    private LinearLayout buildControls() {
        LinearLayout panel = column();
        lightStatus = new TextView(this);
        lightStatus.setPadding(0, dp(12), 0, dp(8));
        lightStatus.setTextSize(16);
        panel.addView(lightStatus);
        actionStatus = new TextView(this);
        actionStatus.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        panel.addView(actionStatus);
        LinearLayout power = new LinearLayout(this);
        command(power, "读取状态", this::refreshLight);
        command(power, "开灯", () -> sendLight("开灯", TimerProtocol.scalar(0x10, 1)));
        command(power, "关灯", () -> sendLight("关灯", TimerProtocol.scalar(0x10, 0)));
        panel.addView(power);

        TextView masterTitle = new TextView(this);
        masterTitle.setText("总亮度");
        masterTitle.setPadding(0, dp(12), 0, 0);
        panel.addView(masterTitle);
        LinearLayout total = new LinearLayout(this);
        master = TimerEditor.number(this, "总亮度 (%)");
        total.addView(master, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        command(total, "应用总亮度", () -> {
            try {
                int value = TimerEditor.brightness(master, light.master);
                sendLight("设置总亮度 " + TimerProtocol.percent(value) + "%", TimerProtocol.scalar(0x11, value));
            } catch (IllegalArgumentException invalid) {
                master.setError(invalid.getMessage());
            }
        });
        panel.addView(total);

        TextView channelsTitle = new TextView(this);
        channelsTitle.setText("四通道亮度");
        channelsTitle.setPadding(0, dp(12), 0, 0);
        panel.addView(channelsTitle);
        for (int i = 0; i < channels.length; i++) {
            String name = "通道 " + (i + 1);
            channels[i] = TimerEditor.number(this, name + " (%)");
            panel.addView(TimerEditor.labeledNumber(this, name, channels[i]));
        }
        command(panel, "应用四通道", () -> {
            int[] levels = new int[4];
            for (int i = 0; i < channels.length; i++) {
                try {
                    levels[i] = TimerEditor.brightness(channels[i], light.channels == null ? null : light.channels[i]);
                } catch (IllegalArgumentException invalid) {
                    channels[i].setError(invalid.getMessage());
                    return;
                }
            }
            sendLight("设置四通道亮度", TimerProtocol.channels(levels));
        });
        showLight();
        return panel;
    }

    private void refreshLight() {
        actionStatus.setText("正在读取灯具状态…");
        start(actionStatus, false, session -> session.request("读取灯光状态", TimerProtocol.lightQuery(0),
                TimerProtocol::lightStatus, LampSession.READ_ATTEMPTS, reply -> {
                    if (reply == null) {
                        session.fail("灯具未回包，请靠近通电的灯具后重试");
                        return;
                    }
                    TimerProtocol.Actions snapshot = TimerProtocol.Actions.parse(reply, 2);
                    if (snapshot.power == null && snapshot.master == null && snapshot.channels == null) {
                        session.fail("回包没有可识别的灯光状态");
                        return;
                    }
                    light = new TimerProtocol.Actions();
                    master.setText("");
                    for (EditText channel : channels) channel.setText("");
                    applyLight(snapshot);
                    completeLight(session, "已读取灯具状态");
                }));
    }

    private void sendLight(String label, byte[] value) {
        actionStatus.setText(label + "…");
        start(actionStatus, false, session -> session.request(label, TimerProtocol.lightWrite(value),
                reply -> TimerProtocol.lightStatus(reply) && TimerProtocol.Actions.parse(reply, 2).contains(value),
                LampSession.READ_ATTEMPTS, reply -> {
                    if (reply != null) {
                        applyLight(TimerProtocol.Actions.parse(reply, 2));
                        completeLight(session, label + " · 灯具已回报");
                        return;
                    }
                    session.request("读回核对 · " + label, TimerProtocol.lightQuery(value[0] & 255),
                            TimerProtocol::lightStatus, LampSession.READ_ATTEMPTS, actual -> {
                                if (actual != null) {
                                    TimerProtocol.Actions state = TimerProtocol.Actions.parse(actual, 2);
                                    applyLight(state);
                                    if (state.contains(value)) {
                                        completeLight(session, label + " · 已读回核对");
                                        return;
                                    }
                                }
                                session.fail(label + "结果未确认，请读取状态核对");
                            });
                }));
    }

    private void applyLight(TimerProtocol.Actions snapshot) {
        if (snapshot.power != null) light.power = snapshot.power;
        if (snapshot.master != null) {
            light.master = snapshot.master;
            master.setText(Integer.toString(TimerProtocol.percent(light.master)));
        }
        if (snapshot.channels != null) {
            light.channels = snapshot.channels;
            for (int i = 0; i < channels.length; i++) {
                channels[i].setText(Integer.toString(TimerProtocol.percent(light.channels[i])));
            }
        }
        showLight();
    }

    private void showLight() {
        lightStatus.setText(light.power == null && light.master == null && light.channels == null
                ? "尚未读取灯具状态" : light.description());
    }

    private void completeLight(LampSession session, String message) {
        session.close();
        DemoLog.add(message + " · " + light.description());
        actionStatus.setText(message);
        setWorking(false);
    }

    private void setWorking(boolean busy) {
        working = busy;
        for (Button button : commands) button.setEnabled(!busy);
        setTimerRowsEnabled(!busy);
    }

    private void setTimerRowsEnabled(boolean enabled) {
        for (int i = 0; i < timerRows.getChildCount(); i++) {
            View row = timerRows.getChildAt(i);
            if (!(row instanceof LinearLayout)) continue;
            LinearLayout layout = (LinearLayout) row;
            View last = layout.getChildAt(layout.getChildCount() - 1);
            if (!(last instanceof LinearLayout)) continue;
            LinearLayout buttons = (LinearLayout) last;
            for (int j = 0; j < buttons.getChildCount(); j++) buttons.getChildAt(j).setEnabled(enabled);
        }
    }

    private void showPanel(View[] panels, Button[] tabs, int chosen) {
        for (int i = 0; i < panels.length; i++) {
            panels[i].setVisibility(i == chosen ? View.VISIBLE : View.GONE);
            tabs[i].setEnabled(i != chosen);
        }
        if (chosen == 2) logScroll.post(() -> logScroll.fullScroll(View.FOCUS_DOWN));
    }

    private LinearLayout column() {
        LinearLayout panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.VERTICAL);
        return panel;
    }

    private Button command(LinearLayout parent, String name, Runnable click) {
        Button button = button(parent, name, click);
        commands.add(button);
        return button;
    }

    private Button button(LinearLayout parent, String name, Runnable click) {
        Button button = new Button(this);
        button.setText(name);
        button.setMinWidth(0);
        button.setMinimumWidth(0);
        if (click != null) button.setOnClickListener(view -> click.run());
        if (parent.getOrientation() == LinearLayout.HORIZONTAL) {
            parent.addView(button, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        } else parent.addView(button);
        return button;
    }

    private int dp(int amount) {
        return Math.round(amount * getResources().getDisplayMetrics().density);
    }
}
