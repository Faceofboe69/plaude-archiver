package app.plaude.core;

import java.util.Arrays;

/** Protocol-20 encrypted session: ChaCha20-Poly1305 over (seq u32 || packet), fixed nonce + AAD. */
public final class ProtoSession {
    private final byte[] key, nonce, aad;
    private long txSeq = 1;    // the first packet sent uses 2 (pre-increment, as the app does)
    private long rxSeq = -1;

    public ProtoSession(byte[] key, byte[] nonce, byte[] aad) {
        this.key = key.clone(); this.nonce = nonce.clone(); this.aad = aad.clone();
    }

    public synchronized byte[] seal(byte[] plain) throws Crypto.CryptoException {
        txSeq = (txSeq + 1) & 0xFFFFFFFFL;
        return Crypto.aeadSeal(key, nonce, aad, Wire.concat(Wire.u32(txSeq), plain));
    }

    /** The inner packet, or null if it is a replay or cannot be authenticated. */
    public synchronized byte[] open(byte[] data) {
        if (data.length < 16) return null;
        byte[] plain = Crypto.aeadOpen(key, nonce, aad, data);
        if (plain == null || plain.length < 4) return null;
        long seq = Wire.le32(plain, 0);
        if (seq <= rxSeq) return null;
        rxSeq = seq;
        return Arrays.copyOfRange(plain, 4, plain.length);
    }

    /** The tail of the unwrapped session secret must decrypt to "PLAUD.AI". */
    public static boolean verifyTail(byte[] key, byte[] nonce, byte[] aad, byte[] tail) {
        if (tail.length < 16) return true;   // nothing to check (as the macOS app)
        byte[] plain = Crypto.aeadOpen(key, nonce, aad, tail);
        return plain != null && Arrays.equals(plain, Crypto.PLAUD_MAGIC);
    }
}
