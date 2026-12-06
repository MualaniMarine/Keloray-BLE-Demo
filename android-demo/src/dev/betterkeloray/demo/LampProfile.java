package dev.betterkeloray.demo;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Locale;
import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

final class LampProfile {
    private static final String STORE = "AndroidKeyStore";
    private static final String ALIAS = "keloray.timer.provisioning";
    static final String PROFILE = "profile";
    private static final int BASE64 = Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING;
    static final int SIZE = 48;
    private static final OAEPParameterSpec OAEP = new OAEPParameterSpec(
            "SHA-256", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT);

    final String address;
    final int source;
    final int lamp;
    final long iv;
    final int network;
    final byte[] privacy = new byte[16];
    final byte[] transport = new byte[16];
    private final byte[] mac = new byte[6];
    private final SharedPreferences prefs;
    private final String sequenceKey;

    private LampProfile(SharedPreferences prefs, byte[] raw) throws GeneralSecurityException {
        if (raw.length != SIZE) throw new GeneralSecurityException("Invalid profile size");
        this.prefs = prefs;
        ByteBuffer fields = ByteBuffer.wrap(raw);
        StringBuilder mac = new StringBuilder();
        fields.get(this.mac);
        for (int i = 0; i < 6; i++) {
            if (i > 0) mac.append(':');
            mac.append(String.format(Locale.ROOT, "%02X", this.mac[i] & 255));
        }
        address = mac.toString();
        source = fields.getShort() & 65535;
        lamp = fields.getShort() & 65535;
        iv = ((fields.get() & 255L) << 32) | (fields.getInt() & 0xffffffffL);
        network = fields.get() & 255;
        fields.get(privacy);
        fields.get(transport);
        if (source < 0x6800 || source >= 0x7000 || source == lamp || lamp == 0 || network > 127) {
            throw new GeneralSecurityException("Invalid lamp addresses or network");
        }
        MessageDigest identity = MessageDigest.getInstance("SHA-256");
        identity.update(privacy);
        identity.update(transport);
        identity.update(raw, 6, 2);
        sequenceKey = "sender_" + Base64.encodeToString(identity.digest(), BASE64);
        if (iv < prefs.getLong(sequenceKey + "_iv", -1)) {
            throw new GeneralSecurityException("Lamp network index is older than the last refresh");
        }
    }

    static boolean configured(Context context) {
        return prefs(context).contains(PROFILE);
    }

    static LampProfile load(Context context) throws Exception {
        SharedPreferences prefs = prefs(context);
        String encrypted = prefs.getString(PROFILE, null);
        return encrypted == null ? null : decode(prefs, encrypted);
    }

    static synchronized String publicKey() throws Exception {
        KeyStore keys = keyStore();
        if (!keys.containsAlias(ALIAS)) {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA", STORE);
            generator.initialize(new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_DECRYPT)
                    .setKeySize(2048)
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
                    .build());
            generator.generateKeyPair();
        }
        return Base64.encodeToString(keys.getCertificate(ALIAS).getPublicKey().getEncoded(), BASE64);
    }

    static void install(Context context, String encrypted) throws Exception {
        SharedPreferences prefs = prefs(context);
        decode(prefs, encrypted);
        if (!prefs.edit().putString(PROFILE, encrypted).commit()) {
            throw new GeneralSecurityException("Could not save the lamp profile");
        }
    }

    byte[] backupBytes() {
        return ByteBuffer.allocate(SIZE).put(mac).putShort((short) source).putShort((short) lamp)
                .put((byte) (iv >>> 32)).putInt((int) iv).put((byte) network).put(privacy).put(transport).array();
    }

    static void restore(Context context, byte[] bytes) throws Exception {
        SharedPreferences prefs = prefs(context);
        LampProfile backup = new LampProfile(prefs, bytes);
        LampProfile current = load(context);
        int sender;
        String installationKey = publicKey();
        if (current != null && current.sameNetwork(backup)) {
            if (backup.iv < current.iv) throw new GeneralSecurityException("Older network configuration");
            sender = current.source;
        } else {
            // A separate installation must not send from the original phone's address and sequence.
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(Base64.decode(installationKey, BASE64));
            digest.update(backup.privacy);
            int candidate = 0x6800 | (ByteBuffer.wrap(digest.digest()).getInt() & 0x7ff);
            while (candidate == backup.source || candidate == backup.lamp) {
                candidate = 0x6800 | ((candidate + 1) & 0x7ff);
            }
            sender = candidate;
        }
        if (sender == backup.lamp) throw new GeneralSecurityException("Conflicting lamp address");
        ByteBuffer.wrap(bytes).putShort(6, (short) sender);
        Cipher rsa = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        rsa.init(Cipher.ENCRYPT_MODE, KeyFactory.getInstance("RSA").generatePublic(
                new X509EncodedKeySpec(Base64.decode(installationKey, BASE64))), OAEP);
        install(context, Base64.encodeToString(rsa.doFinal(bytes), BASE64));
    }

    private boolean sameNetwork(LampProfile other) {
        return network == other.network && Arrays.equals(privacy, other.privacy)
                && Arrays.equals(transport, other.transport);
    }

    int reserveSequences(int count) {
        long lastIv = prefs.getLong(sequenceKey + "_iv", -1);
        int next = lastIv == iv ? prefs.getInt(sequenceKey, 1) : 1;
        if (iv < lastIv || next < 1 || count < 1 || next > 0x100000 - count) {
            throw new IllegalStateException("灯具配置需要更新");
        }
        if (!prefs.edit().putLong(sequenceKey + "_iv", iv).putInt(sequenceKey, next + count).commit()) {
            throw new IllegalStateException("无法保存蓝牙请求序号");
        }
        return next;
    }

    private static LampProfile decode(SharedPreferences prefs, String encrypted) throws Exception {
        if (encrypted == null || encrypted.length() > 512) throw new GeneralSecurityException("Invalid profile");
        Cipher rsa = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        rsa.init(Cipher.DECRYPT_MODE, keyStore().getKey(ALIAS, null), OAEP);
        return new LampProfile(prefs, rsa.doFinal(Base64.decode(encrypted, BASE64)));
    }

    private static KeyStore keyStore() throws Exception {
        KeyStore store = KeyStore.getInstance(STORE);
        store.load(null);
        return store;
    }

    static SharedPreferences prefs(Context context) {
        return context.getSharedPreferences("standalone_lamp", Context.MODE_PRIVATE);
    }
}
