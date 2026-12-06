package dev.betterkeloray.demo;

import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothManager;
import android.bluetooth.le.AdvertiseCallback;
import android.bluetooth.le.AdvertiseSettings;
import android.bluetooth.le.BluetoothLeAdvertiser;
import android.bluetooth.le.BluetoothLeScanner;
import android.bluetooth.le.ScanCallback;
import android.bluetooth.le.ScanResult;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Handler;
import android.os.Looper;
import android.util.Base64;
import android.util.Log;
import android.util.SparseArray;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Locale;

public final class UsbReceiver extends BroadcastReceiver {
    private static final String ACTION = "dev.betterkeloray.demo.RUN";
    private static final String STREAM = "dev.betterkeloray.demo.STREAM";
    private static final String NOTE = "dev.betterkeloray.demo.NOTE";
    private static final String TAG = "BetterKelorayBle";
    private static Session active;

    static boolean busy() {
        return active != null;
    }

    static void emit(String token, String message) {
        Log.i(TAG, token + " " + message);
        String prefix = "[" + token.substring(0, 4) + "] ";
        if (message.equals("READY")) DemoLog.post(prefix + "开始扫描");
        else if (message.startsWith("TX ")) DemoLog.post(prefix + "已启动广播 " + message.substring(3));
        else if (message.startsWith("ERROR ")) DemoLog.post(prefix + "手机蓝牙错误：" + message.substring(6));
    }

    @Override
    public void onReceive(Context context, Intent intent) {
        if (NOTE.equals(intent.getAction())) {
            showHostNote(intent);
            return;
        }
        if ("dev.betterkeloray.demo.PROFILE".equals(intent.getAction())) {
            provision(context, intent);
            return;
        }
        boolean streaming = STREAM.equals(intent.getAction());
        if (!streaming && !ACTION.equals(intent.getAction())) return;
        String token = intent.getStringExtra("token");
        if (token == null || !token.matches("[0-9a-f]{16}")) return;
        String mode = intent.getStringExtra("mode");
        if (streaming && !"open".equals(mode)) {
            streamCommand(intent, token, mode);
            return;
        }
        String address = intent.getStringExtra("mac");
        if (address == null || !BluetoothAdapter.checkBluetoothAddress(address)) {
            emit(token, "ERROR invalid_destination");
            return;
        }
        if (busy() || LampSession.busy()) {
            emit(token, "ERROR radio_busy");
            return;
        }
        for (String permission : MainActivity.PERMISSIONS) {
            if (context.checkSelfPermission(permission) != PackageManager.PERMISSION_GRANTED) {
                emit(token, "ERROR bluetooth_permission_missing");
                return;
            }
        }
        BluetoothManager manager = context.getSystemService(BluetoothManager.class);
        BluetoothAdapter adapter = manager == null ? null : manager.getAdapter();
        if (adapter == null || !adapter.isEnabled()) {
            emit(token, "ERROR bluetooth_unavailable");
            return;
        }
        String wire = intent.getStringExtra("wire");
        String[] frames = wire == null || wire.isEmpty() ? new String[0] : wire.split(",", -1);
        if (!validFrames(frames)) {
            emit(token, "ERROR invalid_frames");
            return;
        }
        int listenMs = intent.getIntExtra("listen_ms", 3500);
        if (listenMs < 500 || listenMs > 7000) {
            emit(token, "ERROR invalid_listen_window");
            return;
        }
        BluetoothLeScanner scanner = adapter.getBluetoothLeScanner();
        BluetoothLeAdvertiser advertiser = adapter.getBluetoothLeAdvertiser();
        if (scanner == null || ((streaming || frames.length != 0) && advertiser == null)) {
            emit(token, "ERROR ble_scan_or_advertising_unavailable");
            return;
        }
        boolean wideScan = intent.getBooleanExtra("wide_scan", false);
        active = new Session(streaming ? null : goAsync(), token, address, frames, listenMs, wideScan, scanner, advertiser);
        if (streaming) setResultData("keloray_stream_batch");
        active.start();
    }

    private static boolean validFrames(String[] frames) {
        return frames.length <= 4 && Arrays.stream(frames).allMatch(frame -> frame.matches("[0-9a-f]{52}"));
    }

    private static void streamCommand(Intent intent, String token, String mode) {
        Session session = active;
        if (session == null || !session.streaming || !session.token.equals(token)) {
            emit(token, "ERROR stream_not_open");
            return;
        }
        String detail = noteDetail(intent);
        if (!detail.isEmpty()) for (String line : detail.split("\n")) DemoLog.post(line);
        if ("stop".equals(mode)) {
            session.end("DONE " + session.sent);
            return;
        }
        int request = intent.getIntExtra("request", -1);
        String wire = intent.getStringExtra("wire");
        String[] frames = wire == null ? new String[0] : wire.split(",", -1);
        if (!"send".equals(mode) || request < 0 || frames.length == 0 || !validFrames(frames)) {
            emit(token, "ERROR invalid_stream_command");
            return;
        }
        session.sendStream(frames, request);
    }

    private void provision(Context context, Intent intent) {
        try {
            String mode = intent.getStringExtra("mode");
            if ("key".equals(mode)) {
                setResultData(LampProfile.publicKey());
            } else if ("install".equals(mode) && !LampSession.busy()) {
                LampProfile.install(context, intent.getStringExtra("profile"));
                setResultData("installed");
                DemoLog.post("灯具配置已导入，可以直接刷新定时");
            } else {
                setResultData("unavailable");
            }
        } catch (Exception error) {
            Log.w(TAG, "Lamp profile setup failed", error);
            setResultData("profile_error");
        }
    }

    private static void showHostNote(Intent intent) {
        String stage = intent.getStringExtra("stage");
        if (stage == null) return;
        int attempt = intent.getIntExtra("attempt", 0);
        int limit = intent.getIntExtra("limit", 0);
        String detail = noteDetail(intent);
        String suffix = detail.isEmpty() ? "" : " · " + detail;
        switch (stage) {
            case "START": DemoLog.post("第 " + attempt + "/" + limit + " 次尝试 · "
                    + (detail.isEmpty() ? "电脑发起请求" : detail)); break;
            case "RETRY": DemoLog.post("等待后自动重试" + suffix); break;
            case "AUTH_OK": DemoLog.post("已认证灯具回包" + suffix); break;
            case "HCI_OK": DemoLog.post("已从 HCI 日志认证灯具回包" + suffix); break;
            case "TIMEOUT": DemoLog.post("未收到可确认的灯具回包" + suffix); break;
            case "VERIFY": DemoLog.post("回包未确认" + suffix); break;
            case "VERIFIED": if (!detail.isEmpty()) DemoLog.post(detail); break;
            case "OBSERVED": if (!detail.isEmpty()) DemoLog.post("监听到已认证广播" + suffix); break;
            default: break;
        }
    }

    private static String noteDetail(Intent intent) {
        String encoded = intent.getStringExtra("detail");
        if (encoded == null || encoded.length() > 2048) return "";
        try {
            return new String(Base64.decode(encoded, Base64.URL_SAFE | Base64.NO_WRAP), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException invalid) {
            return "";
        }
    }

    private static final class Session {
        private final Handler handler = new Handler(Looper.getMainLooper());
        private final PendingResult pending;
        private final boolean streaming;
        private final String token;
        private final String address;
        private final String[] frames;
        private final int listenMs;
        private final boolean wideScan;
        private final BluetoothLeScanner scanner;
        private final BluetoothLeAdvertiser advertiser;
        private AdvertiseCallback advertisement;
        private int sent;
        private int scanReports;
        private int targetReports;
        private boolean finished;
        private final Runnable streamIdle = () -> end("ERROR radio_timeout");
        private final Object streamTransmit = new Object();
        private final ScanCallback incoming = new ScanCallback() {
            @Override
            public void onScanResult(int callbackType, ScanResult result) {
                if (finished) return;
                scanReports++;
                if (!address.equalsIgnoreCase(result.getDevice().getAddress()) || result.getScanRecord() == null) return;
                SparseArray<byte[]> values = result.getScanRecord().getManufacturerSpecificData();
                if (values == null) return;
                for (int index = 0; index < values.size(); index++) {
                    byte[] wire = BleRadio.frameAt(values, index);
                    if (wire == null) continue;
                    if (++targetReports == 1) DemoLog.post("收到目标灯的广播候选，等待电脑认证");
                    StringBuilder text = new StringBuilder();
                    for (byte value : wire) text.append(String.format(Locale.ROOT, "%02x", value & 255));
                    emit(token, "RX " + result.getRssi() + " " + text);
                }
            }

            @Override
            public void onScanFailed(int errorCode) {
                end("ERROR scan_" + errorCode);
            }
        };

        Session(PendingResult pending, String token, String address, String[] frames, int listenMs, boolean wideScan,
                BluetoothLeScanner scanner, BluetoothLeAdvertiser advertiser) {
            this.pending = pending;
            this.streaming = pending == null;
            this.token = token;
            this.address = address;
            this.frames = frames;
            this.listenMs = listenMs;
            this.wideScan = wideScan;
            this.scanner = scanner;
            this.advertiser = advertiser;
        }

        void start() {
            try {
                scanner.startScan(BleRadio.filters(address, wideScan), BleRadio.scanSettings(), incoming);
                if (streaming) {
                    handler.postDelayed(() -> emit(token, "READY"), 120);
                    handler.postDelayed(streamIdle, 20000);
                    return;
                }
                emit(token, "READY");
                handler.postDelayed(() -> end("ERROR radio_timeout"), 9000);
                handler.postDelayed(this::sendNext, 120);
            } catch (RuntimeException failure) {
                end("ERROR scan_start_" + failure.getClass().getSimpleName());
            }
        }

        void sendStream(String[] packets, int request) {
            handler.removeCallbacks(streamIdle);
            handler.postDelayed(streamIdle, 20000);
            handler.removeCallbacksAndMessages(streamTransmit);
            boolean wasBroadcasting = advertisement != null;
            stopAdvertisement();
            if (wasBroadcasting) handler.postDelayed(() -> broadcastStream(packets, request, 0), streamTransmit, 60);
            else broadcastStream(packets, request, 0);
        }

        private void broadcastStream(String[] packets, int request, int index) {
            if (finished) return;
            advertisement = new AdvertiseCallback() {
                @Override
                public void onStartSuccess(AdvertiseSettings settings) {
                    if (finished || advertisement != this) return;
                    sent++;
                    emit(token, "TX " + request);
                    handler.postDelayed(() -> {
                        if (finished || advertisement != this) return;
                        stopAdvertisement();
                        if (index + 1 < packets.length) {
                            handler.postDelayed(() -> broadcastStream(packets, request, index + 1), streamTransmit, 60);
                        }
                    }, streamTransmit, BleRadio.AIRTIME_MS);
                }

                @Override
                public void onStartFailure(int errorCode) {
                    if (finished || advertisement != this) return;
                    emit(token, "TX_ERROR " + request + " advertise_" + errorCode);
                }
            };
            try {
                startAdvertisement(packets[index]);
            } catch (RuntimeException failure) {
                emit(token, "TX_ERROR " + request + " advertise_start_" + failure.getClass().getSimpleName());
            }
        }

        private void startAdvertisement(String frame) {
            byte[] data = new byte[26];
            for (int i = 0; i < data.length; i++) {
                data[i] = (byte) Integer.parseInt(frame.substring(2 * i, 2 * i + 2), 16);
            }
            advertiser.startAdvertising(BleRadio.advertiseSettings(), BleRadio.advert(data), advertisement);
        }

        void sendNext() {
            if (finished) return;
            if (sent == frames.length) {
                handler.postDelayed(() -> end("DONE " + sent), listenMs);
                return;
            }
            advertisement = new AdvertiseCallback() {
                @Override
                public void onStartSuccess(AdvertiseSettings settings) {
                    if (finished) return;
                    emit(token, "TX " + (++sent));
                    handler.postDelayed(() -> {
                        stopAdvertisement();
                        handler.postDelayed(Session.this::sendNext, 60);
                    }, BleRadio.AIRTIME_MS);
                }

                @Override
                public void onStartFailure(int errorCode) {
                    end("ERROR advertise_" + errorCode);
                }
            };
            try {
                startAdvertisement(frames[sent]);
            } catch (RuntimeException failure) {
                end("ERROR advertise_start_" + failure.getClass().getSimpleName());
            }
        }

        private void stopAdvertisement() {
            if (advertisement == null) return;
            AdvertiseCallback current = advertisement;
            advertisement = null;
            try {
                advertiser.stopAdvertising(current);
            } catch (RuntimeException failure) {
                Log.w(TAG, "Stopping advertising failed", failure);
            }
        }

        void end(String result) {
            if (finished) return;
            finished = true;
            handler.removeCallbacksAndMessages(null);
            stopAdvertisement();
            try {
                scanner.stopScan(incoming);
            } catch (RuntimeException failure) {
                Log.w(TAG, "Stopping scan failed", failure);
            } finally {
                active = null;
                emit(token, "SCAN " + scanReports);
                DemoLog.post("扫描结束：" + scanReports + " 条回调，目标广播候选 " + targetReports + " 条");
                emit(token, result);
                if (pending != null) pending.finish();
            }
        }
    }
}
