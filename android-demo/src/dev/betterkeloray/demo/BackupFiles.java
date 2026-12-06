package dev.betterkeloray.demo;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ContentResolver;
import android.content.Intent;
import android.net.Uri;
import android.text.InputType;
import android.view.WindowManager;
import android.view.inputmethod.EditorInfo;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.Toast;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Arrays;
import java.util.Locale;
import java.util.function.Consumer;
import javax.crypto.AEADBadTagException;

final class BackupFiles {
    private static final int EXPORT = 20;
    private static final int RESTORE = 21;
    private static final DateTimeFormatter EXPORT_TIMESTAMP =
            DateTimeFormatter.ofPattern("uuuu-MM-dd_HH-mm-ss", Locale.ROOT);
    private final Activity activity;
    private char[] pendingPassword;
    private boolean working;

    BackupFiles(Activity activity) {
        this.activity = activity;
    }

    boolean busy() {
        return working;
    }

    void open() {
        if (working) return;
        new AlertDialog.Builder(activity).setTitle("灯具配置备份")
                .setItems(new String[]{"导出加密备份", "从加密备份恢复"}, (dialog, choice) -> {
                    if (choice == 0) promptExport();
                    else launchPicker(RESTORE);
                }).show();
    }

    private void promptExport() {
        if (!LampProfile.configured(activity)) {
            message("请先导入已入网灯具的配置");
            return;
        }
        askPassword(true, password -> {
            clearPending();
            pendingPassword = password;
            launchPicker(EXPORT);
        });
    }

    private void launchPicker(int action) {
        Intent picker = new Intent(action == EXPORT ? Intent.ACTION_CREATE_DOCUMENT : Intent.ACTION_OPEN_DOCUMENT)
                .addCategory(Intent.CATEGORY_OPENABLE).setType(action == EXPORT ? "application/octet-stream" : "*/*");
        if (action == EXPORT) {
            String timestamp = LocalDateTime.now().format(EXPORT_TIMESTAMP);
            picker.putExtra(Intent.EXTRA_TITLE, "Keloray-Light-" + timestamp + ".klr");
        }
        try {
            activity.startActivityForResult(picker, action);
        } catch (android.content.ActivityNotFoundException unavailable) {
            clearPending();
            message("手机没有可用的文件选择器");
        }
    }

    void onActivityResult(int request, int result, Intent data) {
        if (request != EXPORT && request != RESTORE) return;
        Uri uri = result == Activity.RESULT_OK && data != null ? data.getData() : null;
        if (request == EXPORT) {
            char[] password = pendingPassword;
            pendingPassword = null;
            if (uri != null && password != null) runFileAction(uri, password, true);
            else if (password != null) Arrays.fill(password, '\0');
            else if (uri != null) message("请重新发起导出并输入密码");
        } else if (uri != null) {
            askPassword(false, password -> runFileAction(uri, password, false));
        }
    }

    void clearPending() {
        if (pendingPassword != null) {
            Arrays.fill(pendingPassword, '\0');
            pendingPassword = null;
        }
    }

    private void askPassword(boolean export, Consumer<char[]> onAccepted) {
        LinearLayout box = new LinearLayout(activity);
        box.setOrientation(LinearLayout.VERTICAL);
        int padding = Math.round(24 * activity.getResources().getDisplayMetrics().density);
        box.setPadding(padding, 0, padding, 0);
        EditText password = passwordBox("备份密码");
        box.addView(password);
        EditText repeated = export ? passwordBox("再次输入密码") : null;
        if (repeated != null) box.addView(repeated);
        AlertDialog dialog = new AlertDialog.Builder(activity)
                .setTitle(export ? "设置备份密码" : "恢复灯具配置")
                .setMessage(export ? "至少 12 个字符。换手机恢复时需要这个密码。"
                        : "恢复会切换当前灯具配置。灯具需要保留原来的入网状态。")
                .setView(box).setNegativeButton("取消", null).setPositiveButton(export ? "继续" : "恢复", null)
                .create();
        dialog.setOnDismissListener(closed -> {
            password.getText().clear();
            if (repeated != null) repeated.getText().clear();
        });
        dialog.show();
        if (dialog.getWindow() != null) dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(button -> {
            if (password.length() < LampBackup.MIN_PASSWORD) {
                password.setError("备份密码至少 12 个字符");
                return;
            }
            if (repeated != null && !android.text.TextUtils.equals(password.getText(), repeated.getText())) {
                repeated.setError("两次输入的密码不同");
                return;
            }
            char[] secret = new char[password.length()];
            password.getText().getChars(0, secret.length, secret, 0);
            dialog.dismiss();
            onAccepted.accept(secret);
        });
    }

    private EditText passwordBox(String hint) {
        EditText field = new EditText(activity);
        field.setSingleLine(true);
        field.setHint(hint);
        field.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        field.setImeOptions(EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        field.setImportantForAutofill(android.view.View.IMPORTANT_FOR_AUTOFILL_NO);
        return field;
    }

    private void runFileAction(Uri uri, char[] password, boolean export) {
        if (working) {
            Arrays.fill(password, '\0');
            return;
        }
        working = true;
        new Thread(() -> {
            byte[] profile = null;
            String result;
            try {
                ContentResolver files = activity.getContentResolver();
                if (export) {
                    LampProfile configured = LampProfile.load(activity);
                    if (configured == null) throw new IllegalStateException();
                    profile = configured.backupBytes();
                    byte[] encrypted = LampBackup.encrypt(profile, password);
                    try (OutputStream out = files.openOutputStream(uri, "wt")) {
                        if (out == null) throw new IOException("Backup file unavailable");
                        out.write(encrypted);
                    }
                    result = "加密备份已保存";
                } else {
                    byte[] encrypted = new byte[LampBackup.SIZE];
                    try (InputStream stream = files.openInputStream(uri)) {
                        if (stream == null) throw new IOException("Backup file unavailable");
                        DataInputStream in = new DataInputStream(stream);
                        in.readFully(encrypted);
                        if (in.read() != -1) throw new IOException("Invalid backup size");
                    }
                    profile = LampBackup.decrypt(encrypted, password);
                    LampProfile.restore(activity, profile);
                    result = "灯具配置已恢复，可以刷新定时验证";
                }
            } catch (AEADBadTagException invalid) {
                result = "备份密码错误或文件已损坏";
            } catch (Exception error) {
                result = export ? "无法保存备份，请确认文件位置可写" : "无法恢复备份，请确认文件和灯具配置";
            } finally {
                Arrays.fill(password, '\0');
                if (profile != null) Arrays.fill(profile, (byte) 0);
            }
            String feedback = result;
            activity.runOnUiThread(() -> {
                working = false;
                message(feedback);
            });
        }, "keloray-backup-file").start();
    }

    private void message(String text) {
        if (!activity.isFinishing() && !activity.isDestroyed()) {
            new AlertDialog.Builder(activity).setMessage(text).setPositiveButton("确定", null).show();
        } else {
            Toast.makeText(activity.getApplicationContext(), text, Toast.LENGTH_SHORT).show();
        }
    }
}
