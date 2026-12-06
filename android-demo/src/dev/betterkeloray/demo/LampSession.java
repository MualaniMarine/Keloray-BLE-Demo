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
import java.util.List;
import java.util.function.Consumer;
import java.util.function.Predicate;

final class LampSession {
    static final int READ_ATTEMPTS = 3;
    private static LampSession active;

    private final Handler handler = new Handler(Looper.getMainLooper());
    private final LampProfile profile;
    private final TimerProtocol protocol;
    private final Object owner;
    private final Consumer<String> failure;
    private final BluetoothLeScanner scanner;
    private final BluetoothLeAdvertiser advertiser;
    private Request current;
    private int targetReports;
    private boolean ended;

    private final ScanCallback incoming = new ScanCallback() {
        @Override
        public void onScanResult(int callbackType, ScanResult result) {
            if (ended || !profile.address.equalsIgnoreCase(result.getDevice().getAddress())) return;
            targetReports++;
            if (current == null || current.reply == null || result.getScanRecord() == null) return;
            SparseArray<byte[]> values = result.getScanRecord().getManufacturerSpecificData();
            if (values == null) return;
            for (int i = 0; i < values.size(); i++) {
                byte[] frame = BleRadio.frameAt(values, i);
                if (frame == null) continue;
                try {
                    byte[] body = current.reply.accept(frame);
                    if (body != null) {
                        DemoLog.add("已认证回包 · " + current.label);
                        current.finish(body);
                        return;
                    }
                } catch (GeneralSecurityException | RuntimeException error) {
                    fail("处理灯具回包失败，请刷新核对状态");
                    return;
                }
            }
        }

        @Override
        public void onScanFailed(int code) {
            fail(code == SCAN_FAILED_SCANNING_TOO_FREQUENTLY
                    ? "蓝牙扫描过于频繁，请稍等几秒后重试" : "蓝牙扫描失败（" + code + "）");
        }
    };

    private LampSession(LampProfile profile, Object owner, Consumer<String> failure,
                        BluetoothLeScanner scanner, BluetoothLeAdvertiser advertiser) throws GeneralSecurityException {
        this.profile = profile;
        this.owner = owner;
        this.failure = failure;
        this.scanner = scanner;
        this.advertiser = advertiser;
        protocol = new TimerProtocol(profile.network, profile.iv, profile.source, profile.lamp,
                profile.privacy, profile.transport);
    }

    static boolean busy() {
        return active != null;
    }

    static void start(Context context, Object owner, Consumer<String> failure, Consumer<LampSession> work) {
        if (busy() || UsbReceiver.busy()) {
            failure.accept("蓝牙正在处理另一条指令，请稍后重试");
            return;
        }
        try {
            LampProfile profile = LampProfile.load(context);
            if (profile == null) {
                failure.accept("请先恢复已入网灯具的加密配置");
                return;
            }
            BluetoothManager manager = context.getSystemService(BluetoothManager.class);
            BluetoothAdapter adapter = manager == null ? null : manager.getAdapter();
            if (adapter == null || !adapter.isEnabled()) {
                failure.accept("请打开手机蓝牙");
                return;
            }
            BluetoothLeScanner scanner = adapter.getBluetoothLeScanner();
            BluetoothLeAdvertiser advertiser = adapter.getBluetoothLeAdvertiser();
            if (scanner == null || advertiser == null) {
                failure.accept("手机当前无法扫描或发送蓝牙广播");
                return;
            }
            LampSession session = new LampSession(profile, owner, failure, scanner, advertiser);
            active = session;
            scanner.startScan(BleRadio.filters(profile.address, false), BleRadio.scanSettings(), session.incoming);
            session.handler.postDelayed(() -> work.accept(session), 250);
        } catch (Exception error) {
            if (active != null) active.fail("无法启动蓝牙，请检查权限和灯具配置");
            else failure.accept("无法启动蓝牙，请检查权限和灯具配置");
        }
    }

    static void cancel(Object owner) {
        if (active != null && active.owner == owner) active.close();
    }

    void request(String label, byte[] command, Predicate<byte[]> match, int attempts, Consumer<byte[]> result) {
        if (ended) return;
        current = new Request(label, command, match, attempts, result);
        current.send();
    }

    void fail(String reason) {
        if (ended) return;
        close();
        DemoLog.add(reason);
        failure.accept(reason);
    }

    void close() {
        if (ended) return;
        ended = true;
        handler.removeCallbacksAndMessages(null);
        if (current != null) current.stopAdvertisement();
        try {
            scanner.stopScan(incoming);
        } catch (RuntimeException ignored) {
            // Android may already have stopped scanning after a radio state change.
        } finally {
            active = null;
            DemoLog.add("本轮扫描收到目标灯具广播 " + targetReports + " 条");
        }
    }

    private final class Request {
        final String label;
        final byte[] command;
        final Predicate<byte[]> match;
        final int limit;
        final Consumer<byte[]> result;
        final Runnable timeout = () -> missed("灯具未回包");
        int attempt;
        List<byte[]> frames;
        TimerProtocol.Reply reply;
        AdvertiseCallback advertisement;
        Runnable segmentDelivery;

        Request(String label, byte[] command, Predicate<byte[]> match, int limit, Consumer<byte[]> result) {
            this.label = label;
            this.command = command;
            this.match = match;
            this.limit = limit;
            this.result = result;
        }

        void send() {
            if (ended || current != this) return;
            DemoLog.add(label + " · 第 " + ++attempt + "/" + limit + " 次尝试");
            try {
                int count = TimerProtocol.frameCount(command);
                int sequence = profile.reserveSequences(count == 1 ? 1 : count * 2);
                byte[] prepared = command;
                if (attempt > 1 && (command[0] & 255) == 0xd6) {
                    prepared = command.clone();
                    prepared[0] = (byte) 0x96;
                }
                frames = protocol.frames(sequence, sequence, prepared);
                if (count > 1) frames.addAll(protocol.frames(sequence + count, sequence, sequence, prepared));
                reply = protocol.new Reply(sequence, match);
                transmit(0);
                handler.postDelayed(timeout, count > 1 ? 5800 : 2400);
            } catch (IllegalStateException error) {
                fail("无法保存请求序号，请检查灯具配置");
            } catch (GeneralSecurityException | RuntimeException error) {
                fail("无法发送蓝牙广播，请检查蓝牙和权限");
            }
        }

        void transmit(int index) {
            if (ended || current != this || reply == null) return;
            advertisement = new AdvertiseCallback() {
                @Override
                public void onStartSuccess(AdvertiseSettings settings) {
                    if (advertisement != this) return;
                    DemoLog.add(label + (frames.size() == 1 ? " · 广播已启动"
                            : " · 已启动第 " + (index + 1) + "/" + frames.size() + " 帧广播"));
                    if (index + 1 == frames.size()) return;
                    segmentDelivery = () -> {
                        stopAdvertisement();
                        segmentDelivery = () -> transmit(index + 1);
                        handler.postDelayed(segmentDelivery, 60);
                    };
                    handler.postDelayed(segmentDelivery, BleRadio.AIRTIME_MS);
                }

                @Override
                public void onStartFailure(int code) {
                    if (advertisement == this) missed("蓝牙发送失败（" + code + "）");
                }
            };
            try {
                advertiser.startAdvertising(BleRadio.advertiseSettings(), BleRadio.advert(frames.get(index)),
                        advertisement);
            } catch (RuntimeException error) {
                fail("无法发送蓝牙广播，请检查蓝牙和权限");
            }
        }

        void missed(String reason) {
            if (ended || current != this) return;
            resetAttempt();
            DemoLog.add(label + " · " + reason + (attempt < limit ? "，自动重试" : ""));
            if (attempt < limit) handler.postDelayed(this::send, 350L * attempt);
            else finish(null);
        }

        void finish(byte[] body) {
            resetAttempt();
            current = null;
            handler.postDelayed(() -> {
                if (!ended) result.accept(body);
            }, 140);
        }

        void resetAttempt() {
            reply = null;
            handler.removeCallbacks(timeout);
            if (segmentDelivery != null) handler.removeCallbacks(segmentDelivery);
            stopAdvertisement();
        }

        void stopAdvertisement() {
            if (advertisement == null) return;
            AdvertiseCallback started = advertisement;
            advertisement = null;
            try {
                advertiser.stopAdvertising(started);
            } catch (RuntimeException ignored) {
                // Android may already have stopped advertising after a radio state change.
            }
        }
    }
}
