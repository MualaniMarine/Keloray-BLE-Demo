package dev.betterkeloray.demo;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.ImageFormat;
import android.hardware.Camera;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.SurfaceHolder;
import android.view.SurfaceView;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;
import com.google.zxing.BinaryBitmap;
import com.google.zxing.PlanarYUVLuminanceSource;
import com.google.zxing.ReaderException;
import com.google.zxing.common.HybridBinarizer;
import com.google.zxing.qrcode.QRCodeReader;
import java.io.IOException;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

@SuppressWarnings("deprecation")
public final class PlanScannerActivity extends Activity implements SurfaceHolder.Callback {
    static final String PAYLOAD = "phone_plan";
    private static final int CAMERA_PERMISSION = 1;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private final ExecutorService decoder = Executors.newSingleThreadExecutor();
    private SurfaceView preview;
    private TextView hint;
    private Camera camera;
    private boolean resumed;
    private boolean surfaceReady;
    private int generation;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.VERTICAL);
        hint = new TextView(this);
        hint.setText("对准网页上的定时方案二维码");
        hint.setTextSize(18);
        int padding = Math.round(16 * getResources().getDisplayMetrics().density);
        hint.setPadding(padding, padding, padding, padding);
        panel.addView(hint);
        preview = new SurfaceView(this);
        preview.getHolder().addCallback(this);
        panel.addView(preview, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));
        Button cancel = new Button(this);
        cancel.setText("取消扫码");
        cancel.setOnClickListener(view -> finish());
        panel.addView(cancel);
        setContentView(panel);
        if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.CAMERA}, CAMERA_PERMISSION);
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        resumed = true;
        openCamera();
    }

    @Override
    protected void onPause() {
        resumed = false;
        releaseCamera();
        super.onPause();
    }

    @Override
    protected void onDestroy() {
        decoder.shutdownNow();
        super.onDestroy();
    }

    @Override
    public void onRequestPermissionsResult(int request, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(request, permissions, results);
        if (request != CAMERA_PERMISSION) return;
        if (results.length != 0 && results[0] == PackageManager.PERMISSION_GRANTED) openCamera();
        else stopWithMessage("扫码需要相机权限");
    }

    @Override
    public void surfaceCreated(SurfaceHolder holder) {
        surfaceReady = true;
        openCamera();
    }

    @Override
    public void surfaceChanged(SurfaceHolder holder, int format, int width, int height) {}

    @Override
    public void surfaceDestroyed(SurfaceHolder holder) {
        surfaceReady = false;
        releaseCamera();
    }

    private void openCamera() {
        if (!resumed || !surfaceReady || camera != null || isFinishing()
                || checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) return;
        try {
            int index = backCamera();
            if (index < 0) {
                stopWithMessage("这台手机没有可用于扫码的后置相机");
                return;
            }
            camera = Camera.open(index);
            Camera.CameraInfo info = new Camera.CameraInfo();
            Camera.getCameraInfo(index, info);
            int degrees = getWindowManager().getDefaultDisplay().getRotation() * 90;
            camera.setDisplayOrientation((info.orientation - degrees + 360) % 360);
            Camera.Parameters parameters = camera.getParameters();
            parameters.setPreviewFormat(ImageFormat.NV21);
            List<String> focusModes = parameters.getSupportedFocusModes();
            if (focusModes != null && focusModes.contains(Camera.Parameters.FOCUS_MODE_CONTINUOUS_PICTURE)) {
                parameters.setFocusMode(Camera.Parameters.FOCUS_MODE_CONTINUOUS_PICTURE);
            }
            camera.setParameters(parameters);
            Camera.Size size = camera.getParameters().getPreviewSize();
            camera.setPreviewDisplay(preview.getHolder());
            camera.startPreview();
            if (Camera.Parameters.FOCUS_MODE_AUTO.equals(parameters.getFocusMode())) {
                preview.setOnClickListener(view -> focus());
                focus();
            }
            nextFrame(++generation, size);
        } catch (IOException | RuntimeException failure) {
            releaseCamera();
            stopWithMessage("无法启动扫码，请检查相机权限或关闭其他相机应用");
        }
    }

    private void focus() {
        try {
            if (camera != null) camera.autoFocus(null);
        } catch (RuntimeException ignored) {
            // The preview is still available for manual positioning.
        }
    }

    private static int backCamera() {
        Camera.CameraInfo info = new Camera.CameraInfo();
        for (int i = 0; i < Camera.getNumberOfCameras(); i++) {
            Camera.getCameraInfo(i, info);
            if (info.facing == Camera.CameraInfo.CAMERA_FACING_BACK) return i;
        }
        return -1;
    }

    private void nextFrame(int token, Camera.Size size) {
        if (camera == null || token != generation || isFinishing()) return;
        try {
            camera.setOneShotPreviewCallback((frame, owner) -> {
                if (owner == camera && token == generation) {
                    decoder.execute(() -> decode(frame, size.width, size.height, token, size));
                }
            });
        } catch (RuntimeException failure) {
            releaseCamera();
            stopWithMessage("相机预览已中断，请重新扫码");
        }
    }

    private void decode(byte[] frame, int width, int height, int token, Camera.Size size) {
        String text = null;
        String problem = null;
        if (frame != null && frame.length >= width * height) {
            try {
                PlanarYUVLuminanceSource source = new PlanarYUVLuminanceSource(frame, width, height, 0, 0, width, height, false);
                text = new QRCodeReader().decode(new BinaryBitmap(new HybridBinarizer(source))).getText();
                PhonePlan.decode(text);
            } catch (ReaderException ignored) {
                // No QR code could be decoded from this preview frame.
            } catch (IllegalArgumentException invalid) {
                problem = invalid.getMessage();
                text = null;
            }
        }
        String payload = text;
        String error = problem;
        ui.post(() -> {
            if (token != generation || isFinishing()) return;
            if (payload != null) {
                setResult(RESULT_OK, new Intent().putExtra(PAYLOAD, payload));
                finish();
            } else {
                if (error != null) hint.setText(error);
                ui.postDelayed(() -> nextFrame(token, size), 130);
            }
        });
    }

    private void releaseCamera() {
        generation++;
        ui.removeCallbacksAndMessages(null);
        Camera opened = camera;
        camera = null;
        if (opened != null) opened.release();
    }

    private void stopWithMessage(String message) {
        Toast.makeText(this, message, Toast.LENGTH_LONG).show();
        finish();
    }
}
