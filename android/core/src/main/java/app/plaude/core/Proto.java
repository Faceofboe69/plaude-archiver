package app.plaude.core;

import java.nio.charset.StandardCharsets;

/** Tinnotech BLE SDK wire protocol (com.tinnotech.penblesdk). Little-endian throughout. */
public final class Proto {
    private Proto() {}

    // GATT UUIDs (16-bit forms) for the Plaud service.
    public static final int SERVICE = 0x1910;
    public static final int NOTIFY_CHAR = 0x2BB0;   // device -> app
    public static final int WRITE_CHAR = 0x2BB1;    // app -> device
    public static final int ADVERT_SERVICE = 0x504C;

    public static final int CMD_HANDSHAKE = 1;
    public static final int CMD_GET_SSN = 2;
    public static final int CMD_GET_STATE = 3;
    public static final int CMD_TIME_SYNC = 4;
    public static final int CMD_GET_STORAGE = 6;
    public static final int CMD_SETTING = 8;
    public static final int CMD_GET_BATTERY = 9;
    public static final int CMD_EVENT = 19;
    public static final int CMD_GET_REC_SESSIONS = 26;
    public static final int CMD_SYNC_FILE_START = 28;
    public static final int CMD_SYNC_FILE_TAIL = 29;
    public static final int CMD_SYNC_FILE_STOP = 29;
    public static final int CMD_SYNC_FILE_STOP_RSP = 30;
    public static final int CMD_DELETE_FILE = 30;
    public static final int CMD_DELETE_FILE_RSP = 31;
    public static final int CMD_GET_NAME = 108;
    public static final int FE10 = 0xFE10;   // app -> device: SN signature
    public static final int FE11 = 0xFE11;   // device -> app: send your public key
    public static final int FE12 = 0xFE12;   // session secret / public-key carrier
    public static final int FE30 = 0xFE30;   // ECC start (protocol 30): unsupported here

    /** The 128-bit form of a 16-bit Bluetooth UUID, lowercase. */
    public static String uuid16(int id) { return String.format("0000%04x-0000-1000-8000-00805f9b34fb", id); }

    /** [0x01][cmd u16][params] */
    public static byte[] command(int cmd, byte[]... parts) {
        return Wire.concat(new byte[] {1}, Wire.u16(cmd), Wire.concat(parts));
    }

    /** [01][01 00][02 00][P if pv>=3][token padded to 16 or 32 ASCII chars] */
    public static byte[] handshake(String token, int portVersion, boolean second) {
        int n = portVersion >= 9 ? 32 : 16;
        byte[] t = new byte[n];
        java.util.Arrays.fill(t, (byte) '0');
        byte[] tok = token.getBytes(StandardCharsets.UTF_8);
        System.arraycopy(tok, 0, t, 0, Math.min(n, tok.length));
        byte[] p = portVersion >= 3 ? new byte[] {(byte) (second ? 1 : 0)} : new byte[0];
        return command(CMD_HANDSHAKE, new byte[] {2, 0}, p, t);
    }

    /** [now u32][start session u32][flag u8] */
    public static byte[] sessionList(long nowSeconds) {
        return command(CMD_GET_REC_SESSIONS, Wire.u32(nowSeconds), Wire.u32(0), new byte[] {0});
    }

    /** [session u32][start offset u32][end offset u32] */
    public static byte[] syncStart(long session, long start, long end) {
        return command(CMD_SYNC_FILE_START, Wire.u32(session), Wire.u32(start), Wire.u32(end));
    }

    /** [cmd u16][total u8][index u8][<=100 bytes], for FE10/FE12 chunks. */
    public static byte[] feChunk(int cmd, int total, int index, byte[] src, int off, int len) {
        byte[] b = new byte[4 + len];
        b[0] = (byte) cmd; b[1] = (byte) (cmd >> 8); b[2] = (byte) total; b[3] = (byte) index;
        System.arraycopy(src, off, b, 4, len);
        return b;
    }

    public static int cmdOf(byte[] pkt) { return (pkt[1] & 0xFF) | (pkt[2] & 0xFF) << 8; }

    public static boolean isCommand(byte[] pkt, int cmd) { return pkt.length >= 3 && pkt[0] == 1 && cmdOf(pkt) == cmd; }

    /**
     * The serial is 8 bytes inside the manufacturer data; its uppercase hex is the serial string and
     * starts with the 3-digit model code (881 = Note Pro, 888 Note, 880/882 Pin, 860 One).
     * {@code data} includes the 2-byte company id first, as the macOS app saw it.
     */
    public static String serialFromManufacturerData(byte[] data) {
        String hex = Wire.hex(data).toUpperCase(java.util.Locale.ROOT);
        String[] models = {"881", "888", "880", "882", "860"};
        for (int i = 0; i + 16 <= hex.length(); i += 2) {   // stay byte-aligned
            String window = hex.substring(i, i + 16);
            for (String m : models) if (window.startsWith(m)) return window;
        }
        return null;
    }
}
