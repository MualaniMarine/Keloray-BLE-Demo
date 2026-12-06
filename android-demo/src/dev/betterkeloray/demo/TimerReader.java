package dev.betterkeloray.demo;

import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothManager;
import android.bluetooth.le.AdvertiseCallback;
import android.bluetooth.le.AdvertiseSettings;
import android.bluetooth.le.BluetoothLeAdvertiser;
import android.bluetooth.le.BluetoothLeScanner;
import android.bluetooth.le.ScanCallback;
import android.bluetooth.le.ScanResult;
import android.content.Context;
import android.os.Handler;
import android.os.Looper;
import android.util.SparseArray;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

final class TimerReader {
    interface Listener {
        void progress(String message);
        void result(int capacity, List<TimerProtocol.Entry> entries);
        void failed(String message);
    }

    private static final int MAX_ATTEMPTS = 3;
    private static final int WAIT_MS = 2400;
    private static TimerReader active;

    private final Handler handler = new Handler(Looper.getMainLooper());
    private final LampProfile profile;
    private final TimerProtocol protocol;
    private final Listener listener;
    private final BluetoothLeScanner scanner;
    private final BluetoothLeAdvertiser advertiser;
    private final List<TimerProtocol.Entry> entries = new ArrayList<>();
    private final Runnable expiry = () -> missed("灯具未回包");
    private List<Integer> slots;
    private int capacity;
    private int slot = -1;
    private int attempts;
    private boolean ended;
    private TimerProtocol.Reply reply;
    private AdvertiseCallback advertisement;

    private final ScanCallback incoming = new ScanCallback() {
        @Override
        public void onScanResult(int callbackType, ScanResult result) {
            if (ended || reply == null || result.getScanRecord() == null
                    || !profile.address.equalsIgnoreCase(result.getDevice().getAddress())) return;
            SparseArray<byte[]> values = result.getScanRecord().getManufacturerSpecificData();
            if (values == null) return;
            for (int i = 0; i < values.size(); i++) {
                byte[] frame = BleRadio.frameAt(values, i);
                if (frame == null) continue;
                try {
                    byte[] body = reply.accept(frame);
                    if (body != null) {
                        received(body);
                        return;
                    }
                } catch (GeneralSecurityException error) {
                    fail("无法认证灯具回包，请检查灯具配置");
                    return;
                }
            }
        }

        @Override
        public void onScanFailed(int code) {
            fail(code == SCAN_FAILED_SCANNING_TOO_FREQUENTLY
                    ? "蓝牙扫描过于频繁，稍等几秒后再刷新" : "蓝牙扫描失败（" + code + "），请刷新重试");
        }
    };

    private TimerReader(LampProfile profile, Listener listener, BluetoothLeScanner scanner,
                        BluetoothLeAdvertiser advertiser) throws GeneralSecurityException {
        this.profile = profile;
        this.listener = listener;
        this.scanner = scanner;
        this.advertiser = advertiser;
        protocol = new TimerProtocol(profile.network, profile.iv, profile.source, profile.lamp,
                profile.privacy, profile.transport);
    }

    static boolean busy() {
        return active != null;
    }

    static void start(Context context, Listener listener) {
        if (busy() || UsbReceiver.busy()) {
            listener.failed("蓝牙正在处理另一条指令，请稍后刷新");
            return;
        }
        LampProfile profile;
        try {
            profile = LampProfile.load(context);
        } catch (Exception invalid) {
            listener.failed("无法读取灯具配置，请重新导入");
            return;
        }
        if (profile == null) {
            listener.failed("请先导入已配对的灯具配置");
            return;
        }
        try {
            BluetoothManager manager = context.getSystemService(BluetoothManager.class);
            BluetoothAdapter adapter = manager == null ? null : manager.getAdapter();
            if (adapter == null || !adapter.isEnabled()) {
                listener.failed("请打开手机蓝牙后刷新");
                return;
            }
            BluetoothLeScanner scanner = adapter.getBluetoothLeScanner();
            BluetoothLeAdvertiser advertiser = adapter.getBluetoothLeAdvertiser();
            if (scanner == null || advertiser == null) {
                listener.failed("手机当前无法扫描或发送蓝牙广播");
                return;
            }
            active = new TimerReader(profile, listener, scanner, advertiser);
            active.startScan();
        } catch (GeneralSecurityException | RuntimeException error) {
            if (active != null) active.fail("无法启动蓝牙扫描，请检查权限并重试");
            else listener.failed("无法启动蓝牙，请检查权限并重试");
        }
    }

    static void cancel(Listener listener) {
        if (active != null && active.listener == listener) active.close();
    }

    private void startScan() {
        listener.progress("正在读取灯具定时位图…");
        DemoLog.add("手机发起定时刷新，开始扫描目标灯");
        scanner.startScan(BleRadio.filters(profile.address, false), BleRadio.scanSettings(), incoming);
        handler.postDelayed(this::send, 250);
    }

    private void send() {
        String target = slot < 0 ? "定时位图" : "槽位 " + slot;
        DemoLog.add("读取" + target + " · 第 " + ++attempts + "/" + MAX_ATTEMPTS + " 次尝试");
        try {
            int sequence = profile.nextSequence();
            byte[] frame = protocol.query(sequence, slot);
            reply = protocol.new Reply(sequence, slot);
            advertisement = new AdvertiseCallback() {
                @Override
                public void onStartFailure(int code) {
                    if (advertisement == this) missed("蓝牙发送失败（" + code + "）");
                }
            };
            advertiser.startAdvertising(BleRadio.advertiseSettings(), BleRadio.advert(frame), advertisement);
            handler.postDelayed(expiry, WAIT_MS);
        } catch (IllegalStateException error) {
            fail("无法保存请求序号，请重新导入配对配置");
        } catch (GeneralSecurityException | RuntimeException error) {
            fail("无法发送蓝牙广播，请检查蓝牙和权限");
        }
    }

    private void received(byte[] body) {
        finishAttempt();
        if (body[2] == 0) {
            String reason = body[3] == 0 ? "灯具已应答，但没有返回定时数据"
                    : String.format(Locale.ROOT, "灯具回报错误码 0x%02X", body[3] & 255);
            if (slot < 0) fail(reason);
            else next(TimerProtocol.Entry.unread(slot, reason));
            return;
        }
        if (slot < 0) {
            try {
                slots = TimerProtocol.slots(body);
                capacity = body[3] & 255;
            } catch (IllegalArgumentException invalid) {
                fail(invalid.getMessage());
                return;
            }
            DemoLog.add("已认证定时位图 · 共 " + capacity + " 槽，已占用 " + slots.size() + " 槽");
            next(null);
        } else {
            TimerProtocol.Entry entry = TimerProtocol.Entry.parse(body);
            DemoLog.add("已认证槽位 " + slot + " · " + entry.time + " " + entry.days + " · " + entry.action);
            next(entry);
        }
    }

    private void missed(String reason) {
        if (ended || reply == null) return;
        finishAttempt();
        if (attempts < MAX_ATTEMPTS) {
            DemoLog.add(reason + "，将自动重试");
            handler.postDelayed(this::send, 350L * attempts);
        } else if (slot < 0) {
            fail("未能读取定时位图。请靠近通电的灯具后重试");
        } else {
            next(TimerProtocol.Entry.unread(slot, reason + "，可刷新重试"));
        }
    }

    private void next(TimerProtocol.Entry entry) {
        if (entry != null) entries.add(entry);
        if (entries.size() == slots.size()) {
            close();
            listener.result(capacity, entries);
            return;
        }
        slot = slots.get(entries.size());
        attempts = 0;
        listener.progress("读取定时 " + (entries.size() + 1) + "/" + slots.size() + " · 槽位 " + slot);
        handler.postDelayed(this::send, 200);
    }

    private void fail(String reason) {
        if (ended) return;
        close();
        DemoLog.add("定时刷新失败 · " + reason);
        listener.failed(reason);
    }

    private void finishAttempt() {
        reply = null;
        handler.removeCallbacks(expiry);
        if (advertisement == null) return;
        AdvertiseCallback started = advertisement;
        advertisement = null;
        try {
            advertiser.stopAdvertising(started);
        } catch (RuntimeException ignored) {
            // Android may have already stopped it after a Bluetooth state change.
        }
    }

    private void close() {
        ended = true;
        handler.removeCallbacksAndMessages(null);
        finishAttempt();
        try {
            scanner.stopScan(incoming);
        } catch (RuntimeException ignored) {
            // Android may have already stopped it after a Bluetooth state change.
        } finally {
            active = null;
        }
    }
}
