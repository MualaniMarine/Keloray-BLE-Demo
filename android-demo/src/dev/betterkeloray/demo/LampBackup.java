package dev.betterkeloray.demo;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

final class LampBackup {
    private static final byte[] MAGIC = "KELORAY1".getBytes(StandardCharsets.US_ASCII);
    private static final int SALT_SIZE = 16;
    private static final int NONCE_SIZE = 12;
    private static final int TAG_SIZE = 16;
    private static final int ITERATIONS = 600_000;
    static final int MIN_PASSWORD = 12;
    static final int SIZE = MAGIC.length + SALT_SIZE + NONCE_SIZE + LampProfile.SIZE + TAG_SIZE;

    private LampBackup() {}

    static byte[] encrypt(byte[] profile, char[] password) throws GeneralSecurityException {
        if (profile.length != LampProfile.SIZE || password.length < MIN_PASSWORD) {
            throw new GeneralSecurityException("Invalid backup input");
        }
        SecureRandom random = new SecureRandom();
        byte[] salt = new byte[SALT_SIZE];
        byte[] nonce = new byte[NONCE_SIZE];
        random.nextBytes(salt);
        random.nextBytes(nonce);
        Cipher cipher = cipher(Cipher.ENCRYPT_MODE, password, salt, nonce);
        return ByteBuffer.allocate(SIZE).put(MAGIC).put(salt).put(nonce).put(cipher.doFinal(profile)).array();
    }

    static byte[] decrypt(byte[] file, char[] password) throws GeneralSecurityException {
        if (file.length != SIZE || !Arrays.equals(MAGIC, Arrays.copyOf(file, MAGIC.length))) {
            throw new GeneralSecurityException("Invalid backup format");
        }
        ByteBuffer fields = ByteBuffer.wrap(file);
        fields.position(MAGIC.length);
        byte[] salt = new byte[SALT_SIZE];
        byte[] nonce = new byte[NONCE_SIZE];
        fields.get(salt).get(nonce);
        Cipher cipher = cipher(Cipher.DECRYPT_MODE, password, salt, nonce);
        return cipher.doFinal(file, fields.position(), fields.remaining());
    }

    private static Cipher cipher(int mode, char[] password, byte[] salt, byte[] nonce)
            throws GeneralSecurityException {
        PBEKeySpec spec = new PBEKeySpec(password, salt, ITERATIONS, 256);
        byte[] key = null;
        try {
            key = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG_SIZE * 8, nonce));
            cipher.updateAAD(MAGIC);
            return cipher;
        } finally {
            spec.clearPassword();
            if (key != null) Arrays.fill(key, (byte) 0);
        }
    }
}
