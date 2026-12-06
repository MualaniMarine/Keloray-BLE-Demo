package dev.betterkeloray.demo;

import android.app.AlertDialog;
import android.content.Context;
import android.text.InputFilter;
import android.text.InputType;
import android.view.View;
import android.widget.ArrayAdapter;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;
import java.time.LocalTime;
import java.time.format.DateTimeParseException;
import java.util.function.Consumer;

final class TimerEditor {
    private final Context context;
    private final LinearLayout form;
    private final EditText time;
    private final CheckBox[] days = new CheckBox[7];
    private final Spinner power;
    private final CheckBox masterSelected;
    private final CheckBox channelsSelected;
    private final CheckBox fadeSelected;
    private final EditText master;
    private final EditText[] channels = new EditText[4];
    private final EditText fade;
    private final TimerProtocol.Schedule original;

    TimerEditor(Context context, TimerProtocol.Entry entry, Consumer<TimerProtocol.Schedule> save) {
        this.context = context;
        original = entry == null ? null : entry.schedule;
        TimerProtocol.Actions actions = original == null ? new TimerProtocol.Actions() : original.actions;
        form = new LinearLayout(context);
        form.setOrientation(LinearLayout.VERTICAL);
        int padding = Math.round(24 * context.getResources().getDisplayMetrics().density);
        form.setPadding(padding, 0, padding, padding);
        label("触发时间（灯具本地时间）");
        time = field("触发时间 HH:mm[:ss]", InputType.TYPE_CLASS_DATETIME | InputType.TYPE_DATETIME_VARIATION_TIME, 8);
        time.setText(original == null ? "09:00" : original.time());
        label("每周重复");
        LinearLayout weekdays = new LinearLayout(context);
        form.addView(weekdays);
        int mask = original == null ? 0xff : original.mask;
        for (int i = 0; i < days.length; i++) {
            if (i == 4) {
                weekdays = new LinearLayout(context);
                form.addView(weekdays);
            }
            CheckBox day = new CheckBox(context);
            days[i] = day;
            day.setText("周" + "一二三四五六日".charAt(i));
            day.setChecked((mask & (1 << i)) != 0);
            weekdays.addView(day);
        }
        label("开关动作");
        power = new Spinner(context);
        ArrayAdapter<String> choices = new ArrayAdapter<>(context, android.R.layout.simple_spinner_item,
                new String[]{"保持当前开关", "开灯", "关灯"});
        choices.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        power.setAdapter(choices);
        power.setSelection(actions.power == null ? 0 : actions.power == 1 ? 1 : 2);
        form.addView(power);

        masterSelected = checkbox("设置总亮度", actions.master != null);
        master = field("总亮度 0–100%", InputType.TYPE_CLASS_NUMBER, 3);
        master.setText(Integer.toString(actions.master == null ? 100 : TimerProtocol.percent(actions.master)));
        link(masterSelected, master);

        channelsSelected = checkbox("设置四通道亮度", actions.channels != null);
        LinearLayout channelFields = new LinearLayout(context);
        channelFields.setOrientation(LinearLayout.VERTICAL);
        form.addView(channelFields);
        for (int i = 0; i < channels.length; i++) {
            String name = "通道 " + (i + 1);
            channels[i] = number(context, name + " (%)");
            channels[i].setText(Integer.toString(actions.channels == null ? 100 : TimerProtocol.percent(actions.channels[i])));
            channelFields.addView(labeledNumber(context, name, channels[i]));
        }
        link(channelsSelected, channelFields);

        fadeSelected = checkbox("设置渐变（秒）", actions.fade != null);
        fade = field("渐变秒数", InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_FLAG_DECIMAL, 9);
        fade.setText(actions.fade == null ? "30" : TimerProtocol.fadeSeconds(actions.fade));
        link(fadeSelected, fade);

        ScrollView scroll = new ScrollView(context);
        scroll.addView(form);
        AlertDialog dialog = new AlertDialog.Builder(context)
                .setTitle(entry == null ? "新增定时 · 自动选空槽" : "编辑定时 · 槽位 " + entry.slot)
                .setView(scroll).setNegativeButton("取消", null).setPositiveButton("保存到灯具", null).create();
        dialog.setOnShowListener(ignored -> dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(view -> {
            TimerProtocol.Schedule draft;
            try {
                draft = schedule();
                draft.record(0);
            } catch (IllegalArgumentException error) {
                new AlertDialog.Builder(context).setMessage(error.getMessage()).setPositiveButton("继续编辑", null).show();
                return;
            }
            dialog.dismiss();
            save.accept(draft);
        }));
        form.setFocusableInTouchMode(true);
        form.requestFocus();
        dialog.show();
    }

    private TimerProtocol.Schedule schedule() {
        String clock = time.getText().toString().trim();
        LocalTime when;
        try {
            if (!clock.matches("[0-9]{2}:[0-9]{2}(:[0-9]{2})?")) throw new IllegalArgumentException();
            when = LocalTime.parse(clock);
        } catch (DateTimeParseException | IllegalArgumentException error) {
            throw new IllegalArgumentException("请输入有效的时间，例如 09:30 或 09:30:15");
        }
        int mask = 0x80;
        for (int i = 0; i < days.length; i++) if (days[i].isChecked()) mask |= 1 << i;
        if (mask == 0x80) throw new IllegalArgumentException("至少选择一天");

        TimerProtocol.Actions before = original == null ? new TimerProtocol.Actions() : original.actions;
        TimerProtocol.Actions actions = new TimerProtocol.Actions();
        int choice = power.getSelectedItemPosition();
        if (choice > 0) actions.power = choice == 1 ? 1 : 0;
        if (masterSelected.isChecked()) actions.master = brightness(master, before.master);
        if (channelsSelected.isChecked()) {
            actions.channels = new int[4];
            for (int i = 0; i < channels.length; i++) {
                actions.channels[i] = brightness(channels[i], before.channels == null ? null : before.channels[i]);
            }
        }
        if (fadeSelected.isChecked()) {
            String value = fade.getText().toString().trim();
            actions.fade = before.fade != null && value.equals(TimerProtocol.fadeSeconds(before.fade))
                    ? before.fade : TimerProtocol.fadeCode(value);
        }
        return new TimerProtocol.Schedule(mask, when.getHour(), when.getMinute(), when.getSecond(), actions);
    }

    static EditText number(Context context, String hint) {
        EditText input = new EditText(context);
        input.setSingleLine();
        input.setHint(hint);
        input.setContentDescription(hint);
        input.setInputType(InputType.TYPE_CLASS_NUMBER);
        input.setFilters(new InputFilter[]{new InputFilter.LengthFilter(3)});
        return input;
    }

    static LinearLayout labeledNumber(Context context, String name, EditText input) {
        LinearLayout row = new LinearLayout(context);
        TextView label = new TextView(context);
        label.setText(name);
        input.setId(View.generateViewId());
        label.setLabelFor(input.getId());
        row.addView(label);
        row.addView(input, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1));
        return row;
    }

    static int brightness(EditText field, Integer original) {
        String value = field.getText().toString().trim();
        if (!value.matches("[0-9]{1,3}")) throw new IllegalArgumentException("请输入 0–100% 的亮度");
        int percent = Integer.parseInt(value);
        if (original != null && TimerProtocol.percent(original) == percent) return original;
        return TimerProtocol.brightness(percent);
    }

    private EditText field(String title, int type, int length) {
        EditText input = new EditText(context);
        input.setSingleLine();
        input.setInputType(type);
        input.setHint(title);
        input.setContentDescription(title);
        input.setFilters(new InputFilter[]{new InputFilter.LengthFilter(length)});
        form.addView(input);
        return input;
    }

    private void label(String value) {
        TextView text = new TextView(context);
        text.setText(value);
        form.addView(text);
    }

    private CheckBox checkbox(String title, boolean checked) {
        CheckBox box = new CheckBox(context);
        box.setText(title);
        box.setChecked(checked);
        form.addView(box);
        return box;
    }

    private static void link(CheckBox box, View section) {
        section.setVisibility(box.isChecked() ? View.VISIBLE : View.GONE);
        box.setOnCheckedChangeListener((button, enabled) -> section.setVisibility(enabled ? View.VISIBLE : View.GONE));
    }
}
