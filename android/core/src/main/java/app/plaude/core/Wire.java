package app.plaude.core;

/** Little-endian readers and writers, and hex. Port of Wire in the Windows core. */
public final class Wire {
    private Wire() {}

    public static int le16(byte[] d, int o) { return (d[o] & 0xFF) | (d[o + 1] & 0xFF) << 8; }

    public static long le32(byte[] d, int o) {
        return ((long) (d[o] & 0xFF)) | ((long) (d[o + 1] & 0xFF)) << 8
             | ((long) (d[o + 2] & 0xFF)) << 16 | ((long) (d[o + 3] & 0xFF)) << 24;
    }

    /** Unsigned 64-bit read; values above Long.MAX_VALUE wrap, which device sizes never reach. */
    public static long le64(byte[] d, int o) {
        long v = 0;
        for (int k = 0; k < 8; k++) v |= ((long) (d[o + k] & 0xFF)) << (8 * k);
        return v;
    }

    public static byte[] u16(int v) { return new byte[] {(byte) v, (byte) (v >> 8)}; }

    public static byte[] u32(long v) { return new byte[] {(byte) v, (byte) (v >> 8), (byte) (v >> 16), (byte) (v >> 24)}; }

    private static final char[] HEX = "0123456789abcdef".toCharArray();

    public static String hex(byte[] d) { return hex(d, 0, d.length); }

    public static String hex(byte[] d, int off, int len) {
        char[] out = new char[len * 2];
        for (int i = 0; i < len; i++) {
            int b = d[off + i] & 0xFF;
            out[i * 2] = HEX[b >>> 4];
            out[i * 2 + 1] = HEX[b & 0x0F];
        }
        return new String(out);
    }

    public static byte[] unhex(String s) {
        int n = s.length() / 2;
        byte[] out = new byte[n];
        for (int i = 0; i < n; i++) out[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
        return out;
    }

    public static byte[] concat(byte[]... parts) {
        int n = 0;
        for (byte[] p : parts) n += p.length;
        byte[] out = new byte[n];
        int o = 0;
        for (byte[] p : parts) { System.arraycopy(p, 0, out, o, p.length); o += p.length; }
        return out;
    }

    public static byte[] slice(byte[] d, int from, int to) {
        byte[] out = new byte[to - from];
        System.arraycopy(d, from, out, 0, out.length);
        return out;
    }
}
