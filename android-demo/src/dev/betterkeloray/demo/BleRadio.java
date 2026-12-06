package dev.betterkeloray.demo;

import android.bluetooth.le.AdvertiseData;
import android.bluetooth.le.AdvertiseSettings;
import android.bluetooth.le.ScanFilter;
import android.bluetooth.le.ScanSettings;
import android.util.SparseArray;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

final class BleRadio {
    static final int AIRTIME_MS = 550;

    private BleRadio() {}

    static List<ScanFilter> filters(String address, boolean wide) {
        ScanFilter.Builder filter = new ScanFilter.Builder();
        if (!wide) filter.setDeviceAddress(address);
        return Collections.singletonList(filter.build());
    }

    static ScanSettings scanSettings() {
        return new ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).setLegacy(true).build();
    }

    static AdvertiseSettings advertiseSettings() {
        return new AdvertiseSettings.Builder().setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_LATENCY)
                .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_HIGH)
                .setTimeout(AIRTIME_MS + 100).setConnectable(true).build();
    }

    static AdvertiseData advert(byte[] frame) {
        int company = (frame[0] & 255) | ((frame[1] & 255) << 8);
        return new AdvertiseData.Builder().addManufacturerData(company, Arrays.copyOfRange(frame, 2, frame.length)).build();
    }

    static byte[] frameAt(SparseArray<byte[]> values, int index) {
        byte[] data = values.valueAt(index);
        if (data == null || data.length != 24) return null;
        int company = values.keyAt(index);
        byte[] wire = new byte[26];
        wire[0] = (byte) company;
        wire[1] = (byte) (company >> 8);
        System.arraycopy(data, 0, wire, 2, data.length);
        return wire;
    }
}
