package app.plaude.core;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Fernet, RSA, raw ChaCha20, the PLAUD.AI file format and the Ogg integrity check. */
public final class Crypto {
    private Crypto() {}

    public static final class CryptoException extends Exception {
        public CryptoException(String message) { super(message); }
    }

    // ---- base64url ----

    public static byte[] base64UrlDecode(String s) {
        String t = s.trim().replace('-', '+').replace('_', '/');
        while (t.length() % 4 != 0) t += "=";
        try { return Base64.getDecoder().decode(t); } catch (IllegalArgumentException e) { return null; }
    }

    // ---- Fernet (replies sent with x-encrypt-response: 1) ----
    // Key built into the Plaud app (class wng). 32 bytes: HMAC key [0:16], AES key [16:32].

    public static final byte[] FERNET_KEY = base64UrlDecode("8rRmMCskL3NaUiGr-UsmEEeI8NKH-ZfeGbpRGqSLpuI=");

    public static byte[] fernetDecrypt(String token) throws CryptoException {
        byte[] raw = base64UrlDecode(token);
        if (raw == null) throw new CryptoException("Fernet: bad base64");
        if (raw.length < 73 || raw[0] != (byte) 0x80) throw new CryptoException("Fernet: bad version/length");
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(Arrays.copyOfRange(FERNET_KEY, 0, 16), "HmacSHA256"));
            mac.update(raw, 0, raw.length - 32);
            byte[] expect = mac.doFinal();
            if (!MessageDigest.isEqual(expect, Arrays.copyOfRange(raw, raw.length - 32, raw.length)))
                throw new CryptoException("Fernet: HMAC check failed");
            Cipher aes = Cipher.getInstance("AES/CBC/PKCS5Padding");
            aes.init(Cipher.DECRYPT_MODE, new SecretKeySpec(Arrays.copyOfRange(FERNET_KEY, 16, 32), "AES"),
                     new IvParameterSpec(Arrays.copyOfRange(raw, 9, 25)));
            return aes.doFinal(raw, 25, raw.length - 32 - 25);
        } catch (CryptoException e) {
            throw e;
        } catch (Exception e) {
            throw new CryptoException("Fernet: " + e.getMessage());
        }
    }

    // ---- RSA ----

    /** Imports a PKCS#8 ("PRIVATE KEY") or PKCS#1 ("RSA PRIVATE KEY") PEM. gen_key returns PKCS#8. */
    public static PrivateKey importRsaPrivateKey(String pem) throws CryptoException {
        boolean pkcs1 = pem.contains("BEGIN RSA PRIVATE KEY");
        String b64 = pem.replaceAll("-----[A-Z ]+-----", "").replaceAll("\\s", "");
        byte[] der;
        try { der = Base64.getDecoder().decode(b64); } catch (IllegalArgumentException e) { throw new CryptoException("RSA import failed: bad base64"); }
        if (pkcs1) der = wrapPkcs1InPkcs8(der);
        try {
            return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(der));
        } catch (Exception e) {
            throw new CryptoException("RSA import failed: " + e.getMessage());
        }
    }

    // PKCS#8 = SEQUENCE { INTEGER 0, SEQUENCE { rsaEncryption OID, NULL }, OCTET STRING { pkcs1 } }
    private static byte[] wrapPkcs1InPkcs8(byte[] pkcs1) {
        byte[] version = {0x02, 0x01, 0x00};
        byte[] algorithm = {0x30, 0x0D, 0x06, 0x09, 0x2A, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00};
        byte[] octet = Wire.concat(new byte[] {0x04}, derLength(pkcs1.length), pkcs1);
        byte[] body = Wire.concat(version, algorithm, octet);
        return Wire.concat(new byte[] {0x30}, derLength(body.length), body);
    }

    private static byte[] derLength(int n) {
        if (n < 0x80) return new byte[] {(byte) n};
        if (n < 0x100) return new byte[] {(byte) 0x81, (byte) n};
        if (n < 0x10000) return new byte[] {(byte) 0x82, (byte) (n >> 8), (byte) n};
        return new byte[] {(byte) 0x83, (byte) (n >> 16), (byte) (n >> 8), (byte) n};
    }

    public static byte[] rsaDecryptPkcs1(byte[] cipher, PrivateKey key) throws CryptoException {
        try {
            Cipher c = Cipher.getInstance("RSA/ECB/PKCS1Padding");
            c.init(Cipher.DECRYPT_MODE, key);
            return c.doFinal(cipher);
        } catch (Exception e) {
            throw new CryptoException("RSA decrypt failed: " + e.getMessage());
        }
    }

    // ---- ChaCha20-Poly1305 (session packets) ----
    // A fresh Cipher per call: some providers refuse to reuse a key and nonce on one instance,
    // and the protocol uses a fixed nonce by design.

    public static byte[] aeadSeal(byte[] key, byte[] nonce, byte[] aad, byte[] plain) throws CryptoException {
        return aead(Cipher.ENCRYPT_MODE, key, nonce, aad, plain);
    }

    /** Plaintext, or null if it does not authenticate. */
    public static byte[] aeadOpen(byte[] key, byte[] nonce, byte[] aad, byte[] sealed) {
        try { return aead(Cipher.DECRYPT_MODE, key, nonce, aad, sealed); } catch (CryptoException e) { return null; }
    }

    private static byte[] aead(int mode, byte[] key, byte[] nonce, byte[] aad, byte[] data) throws CryptoException {
        try {
            Cipher c;
            // Desktop Java names it "ChaCha20-Poly1305"; Android (Conscrypt, API 28+) "ChaCha20/Poly1305/NoPadding".
            try { c = Cipher.getInstance("ChaCha20-Poly1305"); }
            catch (java.security.NoSuchAlgorithmException e) { c = Cipher.getInstance("ChaCha20/Poly1305/NoPadding"); }
            c.init(mode, new SecretKeySpec(key, "ChaCha20"), new IvParameterSpec(nonce));
            c.updateAAD(aad);
            return c.doFinal(data);
        } catch (Exception e) {
            throw new CryptoException("ChaCha20-Poly1305: " + e.getMessage());
        }
    }

    // ---- plain ChaCha20 (RFC 8439, no Poly1305) for recording content ----

    private static int rotl(int x, int n) { return (x << n) | (x >>> (32 - n)); }

    private static void quarter(int[] s, int a, int b, int c, int d) {
        s[a] += s[b]; s[d] = rotl(s[d] ^ s[a], 16);
        s[c] += s[d]; s[b] = rotl(s[b] ^ s[c], 12);
        s[a] += s[b]; s[d] = rotl(s[d] ^ s[a], 8);
        s[c] += s[d]; s[b] = rotl(s[b] ^ s[c], 7);
    }

    public static byte[] chacha20(byte[] data, int dataOff, int dataLen, byte[] key, byte[] nonce, long counter) throws CryptoException {
        if (key.length != 32) throw new CryptoException("ChaCha20: key must be 32 bytes");
        if (nonce.length != 12) throw new CryptoException("ChaCha20: nonce must be 12 bytes");
        int[] state = new int[16];
        state[0] = 0x61707865; state[1] = 0x3320646e; state[2] = 0x79622d32; state[3] = 0x6b206574;
        for (int i = 0; i < 8; i++) state[4 + i] = (int) Wire.le32(key, i * 4);
        for (int i = 0; i < 3; i++) state[13 + i] = (int) Wire.le32(nonce, i * 4);
        int block = (int) counter;
        int[] w = new int[16];
        byte[] ks = new byte[64];
        byte[] out = new byte[dataLen];
        for (int off = 0; off < dataLen; off += 64) {
            state[12] = block;
            System.arraycopy(state, 0, w, 0, 16);
            for (int i = 0; i < 10; i++) {
                quarter(w, 0, 4, 8, 12); quarter(w, 1, 5, 9, 13); quarter(w, 2, 6, 10, 14); quarter(w, 3, 7, 11, 15);
                quarter(w, 0, 5, 10, 15); quarter(w, 1, 6, 11, 12); quarter(w, 2, 7, 8, 13); quarter(w, 3, 4, 9, 14);
            }
            for (int i = 0; i < 16; i++) {
                int v = w[i] + state[i];
                ks[i * 4] = (byte) v; ks[i * 4 + 1] = (byte) (v >>> 8); ks[i * 4 + 2] = (byte) (v >>> 16); ks[i * 4 + 3] = (byte) (v >>> 24);
            }
            int end = Math.min(64, dataLen - off);
            for (int i = 0; i < end; i++) out[off + i] = (byte) (data[dataOff + off + i] ^ ks[i]);
            block++;
        }
        return out;
    }

    // ---- a whole recording file ("PLAUD.AI", version 1) -> Ogg Opus ----

    public static final byte[] PLAUD_MAGIC = "PLAUD.AI".getBytes(StandardCharsets.US_ASCII);

    public static boolean hasPlaudMagic(byte[] d) {
        if (d.length < 8) return false;
        for (int i = 0; i < 8; i++) if (d[i] != PLAUD_MAGIC[i]) return false;
        return true;
    }

    public static byte[] decryptRecordingFile(byte[] data, PrivateKey key) throws CryptoException {
        if (data.length < 512 || !hasPlaudMagic(data)) throw new CryptoException("not a PLAUD.AI file");
        int version = Wire.le16(data, 8);
        if (version != 1) throw new CryptoException("header version " + version + " not supported (version 2 = ECDH, protocol 30)");
        int headerSize = Wire.le16(data, 10);
        if (headerSize < 512 || headerSize > data.length) throw new CryptoException("bad header size " + headerSize);
        long counter = Wire.le32(data, 128);
        byte[] nonce = Wire.slice(data, 132, 144);
        byte[] contentKey = rsaDecryptPkcs1(Wire.slice(data, 256, 512), key);
        if (contentKey.length > 32) contentKey = Wire.slice(contentKey, contentKey.length - 32, contentKey.length);
        if (contentKey.length != 32) throw new CryptoException("content key wrong length");
        return chacha20(data, headerSize, data.length - headerSize, contentKey, nonce, counter);
    }

    // ---- Ogg integrity ----

    private static final int[] OGG_CRC = new int[256];
    static {
        for (int n = 0; n < 256; n++) {
            int c = n << 24;
            for (int k = 0; k < 8; k++) c = (c & 0x80000000) != 0 ? (c << 1) ^ 0x04C11DB7 : c << 1;
            OGG_CRC[n] = c;
        }
    }

    /**
     * True when {@code d[0..len)} is a whole Ogg stream: pages back to back to the last byte, every
     * page's CRC-32 correct, and the last page marked end-of-stream. The recording cipher has no
     * tag, so a damaged download still "decrypts"; this is what proves a local copy whole.
     */
    public static boolean isCompleteOgg(byte[] d, int len) {
        int i = 0;
        int lastHeaderType = 0;
        while (i < len) {
            if (i + 27 > len || d[i] != 'O' || d[i + 1] != 'g' || d[i + 2] != 'g' || d[i + 3] != 'S') return false;
            int segments = d[i + 26] & 0xFF;
            if (i + 27 + segments > len) return false;
            int body = 0;
            for (int s = 0; s < segments; s++) body += d[i + 27 + s] & 0xFF;
            int size = 27 + segments + body;
            if (i + size > len) return false;
            int stored = (int) Wire.le32(d, i + 22);
            int crc = 0;
            for (int k = i; k < i + size; k++) {
                int b = (k >= i + 22 && k < i + 26) ? 0 : d[k] & 0xFF;   // the CRC field counts as zero
                crc = (crc << 8) ^ OGG_CRC[((crc >>> 24) ^ b) & 0xFF];
            }
            if (crc != stored) return false;
            lastHeaderType = d[i + 5] & 0xFF;
            i += size;
        }
        return len > 0 && (lastHeaderType & 0x04) != 0;
    }

    public static boolean isCompleteOgg(byte[] d) { return isCompleteOgg(d, d.length); }
}
