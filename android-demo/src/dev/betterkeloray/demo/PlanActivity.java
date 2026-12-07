package dev.betterkeloray.demo;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Bundle;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.function.Consumer;

public final class PlanActivity extends Activity {
    private static final int SCAN = 41;
    private static final int BLUETOOTH_PERMISSION = 42;

    private String payload;
    private String boundProfile;
    private List<PlanBatch.Row> rows = new ArrayList<>();
    private final List<TextView> rowStates = new ArrayList<>();
    private final List<Button> retryButtons = new ArrayList<>();
    private TextView target;
    private TextView feedback;
    private Button scan;
    private Button preview;
    private Button send;
    private LinearLayout list;
    private boolean busy;

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        LinearLayout panel = column();
        panel.setPadding(dp(16), dp(14), dp(16), dp(12));
        TextView heading = text("方案预览", 23);
        panel.addView(heading);
        target = text("", 15);
        panel.addView(target);
        feedback = text("", 15);
        feedback.setPadding(0, dp(8), 0, dp(8));
        feedback.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        panel.addView(feedback);
        LinearLayout actions = new LinearLayout(this);
        scan = button(actions, "重新扫码", this::rescan);
        preview = button(actions, "读取空槽", this::previewSlots);
        panel.addView(actions);
        ScrollView scroll = new ScrollView(this);
        list = column();
        scroll.addView(list);
        panel.addView(scroll, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));
        send = button(panel, "确认批量下发", this::confirmSend);
        setContentView(panel);
        if (saved != null) restore(saved);
        showTarget();
        renderRows();
        if (saved == null) openScanner();
    }

    @Override
    protected void onResume() {
        super.onResume();
        showTarget();
        if (boundProfile != null && !boundProfile.equals(profileId())) {
            feedback.setText("控制器配置已变更，请重新扫码");
            updateButtons();
        }
    }

    @Override
    protected void onDestroy() {
        LampSession.cancel(this);
        super.onDestroy();
    }

    @Override
    @SuppressWarnings("deprecation")
    public void onBackPressed() {
        if (busy) Toast.makeText(this, "等待本轮蓝牙操作完成", Toast.LENGTH_SHORT).show();
        else super.onBackPressed();
    }

    @Override
    protected void onSaveInstanceState(Bundle saved) {
        super.onSaveInstanceState(saved);
        saved.putString("payload", payload);
        saved.putString("profile", boundProfile);
        saved.putString("feedback", feedback.getText().toString());
        ArrayList<Bundle> progress = new ArrayList<>();
        for (PlanBatch.Row row : rows) {
            Bundle state = new Bundle();
            state.putInt("slot", row.slot);
            state.putString("status", row.status.name());
            state.putBoolean("attempted", row.attempted);
            state.putString("detail", row.detail);
            progress.add(state);
        }
        saved.putParcelableArrayList("progress", progress);
    }

    @SuppressWarnings("deprecation")
    private void restore(Bundle saved) {
        payload = saved.getString("payload");
        if (payload == null) return;
        rows = PhonePlan.decode(payload);
        boundProfile = saved.getString("profile");
        feedback.setText(saved.getString("feedback", ""));
        ArrayList<Bundle> progress = saved.getParcelableArrayList("progress");
        if (progress == null || progress.size() != rows.size()) return;
        for (int i = 0; i < rows.size(); i++) {
            Bundle state = progress.get(i);
            PlanBatch.Row row = rows.get(i);
            row.slot = state.getInt("slot", -1);
            row.attempted = state.getBoolean("attempted");
            row.status = PlanBatch.Status.valueOf(state.getString("status", "PENDING"));
            row.detail = state.getString("detail", "");
            if (row.status == PlanBatch.Status.WRITING) {
                row.status = PlanBatch.Status.FAILED;
                row.detail = "下发已中断，可单独核对";
                feedback.setText("上一次下发中断，请核对各条状态");
            }
        }
    }

    private void rescan() {
        if (rows.stream().anyMatch(row -> row.attempted)) {
            new AlertDialog.Builder(this).setTitle("导入新方案")
                    .setMessage("当前方案的下发结果将被替换。已写入控制器的定时会继续执行。")
                    .setNegativeButton("取消", null)
                    .setPositiveButton("扫码", (dialog, which) -> openScanner()).show();
        } else openScanner();
    }

    private void openScanner() {
        startActivityForResult(new Intent(this, PlanScannerActivity.class), SCAN);
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request != SCAN) return;
        if (result != RESULT_OK || data == null) {
            if (rows.isEmpty()) feedback.setText("请扫描网页编排器生成的方案二维码");
            return;
        }
        String imported = data.getStringExtra(PlanScannerActivity.PAYLOAD);
        try {
            List<PlanBatch.Row> decoded = PhonePlan.decode(imported);
            String currentProfile = profileId();
            if (!imported.equals(payload) || (boundProfile != null && !boundProfile.equals(currentProfile))) {
                rows = decoded;
                payload = imported;
                boundProfile = currentProfile;
            }
            renderRows();
            previewSlots();
        } catch (IllegalArgumentException invalid) {
            feedback.setText(invalid.getMessage());
        }
    }

    @Override
    public void onRequestPermissionsResult(int request, String[] permissions, int[] grants) {
        super.onRequestPermissionsResult(request, permissions, grants);
        if (request != BLUETOOTH_PERMISSION) return;
        if (hasBluetoothPermissions()) previewSlots();
        else feedback.setText("读取槽位需要附近设备权限");
    }

    private void previewSlots() {
        if (rows.isEmpty()) return;
        start("正在读取控制器空槽…", session -> {
            LampTimers timers = new LampTimers(session, feedback::setText);
            timers.bitmap(bitmap -> {
                if (bitmap == null) {
                    for (PlanBatch.Row row : rows) if (!row.attempted) row.slot = -1;
                    finishOperation(session, "未读到槽位位图，请靠近通电的控制器后重试");
                    return;
                }
                int free = PlanBatch.allocate(rows, bitmap);
                long waiting = rows.stream().filter(row -> !row.attempted).count();
                String status = "可分配空槽 " + free + " 个 · 待分配 " + waiting + " 条";
                if (free < waiting) status += "\n空槽不足，批量下发尚未开始";
                finishOperation(session, status);
            });
        });
    }

    private void confirmSend() {
        List<PlanBatch.Row> pending = new ArrayList<>();
        for (PlanBatch.Row row : rows) if (row.status == PlanBatch.Status.PENDING) pending.add(row);
        if (pending.isEmpty() || pending.stream().anyMatch(row -> row.slot < 0)) return;
        new AlertDialog.Builder(this).setTitle("确认下发 " + pending.size() + " 条定时")
                .setMessage(target.getText() + "\n将逐条写入预览中的空槽，并独立读取核对。")
                .setNegativeButton("取消", null)
                .setPositiveButton("开始下发", (dialog, which) -> transmit(pending)).show();
    }

    private void retry(PlanBatch.Row row) {
        if (row.status != PlanBatch.Status.FAILED || row.slot < 0) return;
        new AlertDialog.Builder(this).setTitle("重试槽位 " + row.slot)
                .setMessage(row.schedule.time() + " · " + row.schedule.actions.description())
                .setNegativeButton("取消", null)
                .setPositiveButton("核对或重试", (dialog, which) ->
                        transmit(java.util.Collections.singletonList(row))).show();
    }

    private void transmit(List<PlanBatch.Row> pending) {
        start("正在复核预览槽位…", session -> PlanBatch.send(new LampTimers(session, feedback::setText),
                pending, row -> {
                    feedback.setText("槽位 " + row.slot + " · " + row.detail);
                    updateButtons();
                }, result -> finishOperation(session, result)));
    }

    private void start(String message, Consumer<LampSession> operation) {
        if (busy) return;
        String currentProfile = profileId();
        if (currentProfile == null) {
            feedback.setText("请先回到「备份」恢复控制器配置");
            return;
        }
        if (boundProfile != null && !boundProfile.equals(currentProfile)) {
            feedback.setText("控制器配置已变更，请重新扫码");
            return;
        }
        if (!hasBluetoothPermissions()) {
            requestPermissions(MainActivity.PERMISSIONS, BLUETOOTH_PERMISSION);
            return;
        }
        boundProfile = currentProfile;
        showTarget();
        busy = true;
        feedback.setText(message);
        updateButtons();
        LampSession.start(this, this, reason -> {
            for (PlanBatch.Row row : rows) {
                if (row.status != PlanBatch.Status.WRITING) continue;
                row.status = PlanBatch.Status.FAILED;
                row.detail = row.attempted ? "下发中断，可单独核对" : "下发中断，可单独重试";
            }
            finishOperation(null, reason);
        }, operation);
    }

    private void finishOperation(LampSession session, String message) {
        if (session != null) session.close();
        busy = false;
        feedback.setText(message);
        updateButtons();
    }

    private boolean hasBluetoothPermissions() {
        for (String permission : MainActivity.PERMISSIONS) {
            if (checkSelfPermission(permission) != PackageManager.PERMISSION_GRANTED) return false;
        }
        return true;
    }

    private String profileId() {
        String configured = LampProfile.prefs(this).getString(LampProfile.PROFILE, null);
        if (configured == null) return null;
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return Base64.getEncoder().encodeToString(digest.digest(configured.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException unavailable) {
            throw new IllegalStateException(unavailable);
        }
    }

    private void showTarget() {
        try {
            LampProfile profile = LampProfile.load(this);
            target.setText(profile == null ? "控制器尚未配置" : "控制器 " + profile.address);
        } catch (Exception invalid) {
            target.setText("控制器配置无法读取");
        }
    }

    private void renderRows() {
        list.removeAllViews();
        rowStates.clear();
        retryButtons.clear();
        for (PlanBatch.Row row : rows) {
            LinearLayout card = column();
            card.setPadding(0, dp(10), 0, dp(10));
            card.addView(text(row.schedule.time() + "  ·  " + TimerProtocol.weekdays(row.schedule.mask), 19));
            card.addView(text(row.schedule.actions.description(), 15));
            TextView state = text("", 14);
            card.addView(state);
            rowStates.add(state);
            LinearLayout commands = new LinearLayout(this);
            retryButtons.add(button(commands, "单独重试", () -> retry(row)));
            card.addView(commands);
            list.addView(card);
            View divider = new View(this);
            divider.setBackgroundColor(0xffd9dfe4);
            list.addView(divider, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(1)));
        }
        updateButtons();
    }

    private void updateButtons() {
        scan.setEnabled(!busy);
        boolean matches = boundProfile == null || boundProfile.equals(profileId());
        preview.setEnabled(!busy && matches && !rows.isEmpty());
        int pending = 0;
        boolean ready = true;
        for (int i = 0; i < rows.size(); i++) {
            PlanBatch.Row row = rows.get(i);
            String slot = row.slot < 0 ? "槽位待分配" : "槽位 " + row.slot;
            String status = row.detail.isEmpty() ? "待下发" : row.detail;
            rowStates.get(i).setText(slot + "  ·  " + status);
            Button retry = retryButtons.get(i);
            retry.setVisibility(row.status == PlanBatch.Status.FAILED ? View.VISIBLE : View.GONE);
            retry.setEnabled(!busy && matches && row.slot >= 0);
            if (row.status == PlanBatch.Status.PENDING) {
                pending++;
                ready &= row.slot >= 0;
            }
        }
        send.setText(pending > 0 ? "确认批量下发（" + pending + " 条）" : "确认批量下发");
        send.setEnabled(!busy && matches && pending > 0 && ready);
    }

    private LinearLayout column() {
        LinearLayout view = new LinearLayout(this);
        view.setOrientation(LinearLayout.VERTICAL);
        return view;
    }

    private TextView text(String value, int sp) {
        TextView view = new TextView(this);
        view.setText(value);
        view.setTextSize(sp);
        return view;
    }

    private Button button(LinearLayout parent, String label, Runnable action) {
        Button view = new Button(this);
        view.setText(label);
        view.setOnClickListener(v -> action.run());
        if (parent.getOrientation() == LinearLayout.HORIZONTAL) {
            parent.addView(view, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        } else parent.addView(view, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT));
        return view;
    }

    private int dp(int pixels) {
        return Math.round(pixels * getResources().getDisplayMetrics().density);
    }
}
