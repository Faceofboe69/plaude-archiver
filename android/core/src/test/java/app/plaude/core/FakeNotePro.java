package app.plaude.core;

import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.atomic.AtomicInteger;
import javax.crypto.Cipher;

/**
 * A simulated Plaud Note Pro on protocol 20, built from PLAUD_NOTE_PRO_PROTOCOL.md and the observed
 * packets in it. It sits behind BleLink exactly where the Android GATT link sits. Java port of the
 * Windows tests' FakeNotePro.
 */
final class FakeNotePro implements DeviceClient.BleLink {
    // Options.
    boolean firstBind;          // answer 0xFE11 and wait for the public key
    boolean sendEcc;            // answer the signature with 0xFE30
    int gapOnFirstSync = -1;    // drop this data packet index once
    int dropLinkAfterPackets = -1;
    int stallAfterPackets = -1;
    int corruptByteAt = -1;
    int packetDelayMs;
    int listSizeDelta;          // added to every size reported after the first download
    int handshakeStatus;

    // Observations.
    final List<Integer> syncStarts = new ArrayList<>();
    final List<int[]> eventAcks = new ArrayList<>();
    volatile int stopRequests;
    volatile int rejected;
    volatile String receivedPublicKey;
    volatile int connects = 1;

    final DeviceClient client;
    final TreeMap<Long, byte[]> files = new TreeMap<>();
    private final PublicKey userPublicKey;
    private final byte[] expectedSignature;
    private final String expectedToken;
    private final Map<Integer, Long> settings = new HashMap<>();
    private volatile boolean connected = true;
    private final LinkedBlockingQueue<byte[]> outbox = new LinkedBlockingQueue<>();
    private final AtomicInteger queued = new AtomicInteger();
    private final Object sealLock = new Object();
    private ProtoSession session;
    private final java.io.ByteArrayOutputStream sigChunks = new java.io.ByteArrayOutputStream();
    private final java.io.ByteArrayOutputStream pubChunks = new java.io.ByteArrayOutputStream();
    private volatile boolean stopStreaming;
    private boolean firstSyncDone;
    private int downloadsCompleted;
    private final SecureRandom rnd = new SecureRandom();

    FakeNotePro(PublicKey userPublicKey, byte[] signature, String userId) {
        this.userPublicKey = userPublicKey;
        this.expectedSignature = signature;
        String t = userId;
        while (t.length() < 32) t += "0";
        this.expectedToken = t.substring(0, 32);
        this.client = new DeviceClient(this);
        Thread pump = new Thread(this::pump, "fake-pump");
        pump.setDaemon(true);
        pump.start();
    }

    private void pump() {
        try {
            while (true) {
                byte[] pkt = outbox.take();
                if (connected) client.onNotification(pkt);
                queued.decrementAndGet();
            }
        } catch (InterruptedException ignored) { }
    }

    private void notifyApp(byte[] inner) {
        synchronized (sealLock) {
            byte[] wire;
            try { wire = session != null ? session.seal(inner) : inner; }
            catch (Crypto.CryptoException e) { throw new RuntimeException(e); }
            queued.incrementAndGet();
            outbox.add(wire);
        }
    }

    private static byte[] rsp(int cmd, byte[]... parts) { return Proto.command(cmd, parts); }

    @Override public boolean isConnected() { return connected; }

    void dropLink() {
        connected = false;
        stopStreaming = true;
        client.reset();
    }

    void reconnect() {
        client.reset();
        synchronized (sealLock) { session = null; }
        sigChunks.reset(); pubChunks.reset();
        connected = true;
        connects++;
    }

    @Override public void write(byte[] payload) throws BleException {
        if (!connected) throw new BleException("not connected");
        ProtoSession s;
        synchronized (sealLock) { s = session; }
        if (s == null) prehandshake(payload);
        else {
            byte[] inner = s.open(payload);
            if (inner == null) { rejected++; return; }
            command(inner);
        }
    }

    private void prehandshake(byte[] p) {
        if (p.length < 4) return;
        int cmd = Wire.le16(p, 0), total = p[2] & 0xFF, index = p[3] & 0xFF;
        if (cmd == Proto.FE10) {
            if (index == 0) sigChunks.reset();
            sigChunks.write(p, 4, p.length - 4);
            if (index != total - 1) return;   // a Note Pro only answers the last chunk
            if (sendEcc) { notifyApp(new byte[] {0x30, (byte) 0xFE, 2}); return; }
            if (!Arrays.equals(sigChunks.toByteArray(), expectedSignature)) return;   // goes quiet
            if (firstBind && receivedPublicKey == null) { notifyApp(new byte[] {0x11, (byte) 0xFE}); return; }
            sendSecret();
        } else if (cmd == Proto.FE12) {
            if (index == 0) pubChunks.reset();
            pubChunks.write(p, 4, p.length - 4);
            if (index != total - 1) return;
            receivedPublicKey = new String(pubChunks.toByteArray(), StandardCharsets.UTF_8);
            sendSecret();
        }
    }

    private void sendSecret() {
        byte[] key = new byte[32], nonce = new byte[12], aad = new byte[12];
        rnd.nextBytes(key); rnd.nextBytes(nonce); rnd.nextBytes(aad);
        try {
            byte[] check = Crypto.aeadSeal(key, nonce, aad, Crypto.PLAUD_MAGIC);
            byte[] secret = Wire.concat(key, nonce, aad, check);
            Cipher rsa = Cipher.getInstance("RSA/ECB/PKCS1Padding");
            rsa.init(Cipher.ENCRYPT_MODE, userPublicKey);
            byte[] blob = rsa.doFinal(secret);
            int n = (blob.length + 99) / 100;
            for (int i = 0; i < n; i++) notifyApp(Proto.feChunk(Proto.FE12, n, i, blob, i * 100, Math.min(100, blob.length - i * 100)));
        } catch (Exception e) { throw new RuntimeException(e); }
        synchronized (sealLock) { session = new ProtoSession(key, nonce, aad); }
    }

    void pushEvent(int type, int seq, long sid, long value, boolean needAck) {
        notifyApp(rsp(Proto.CMD_EVENT, Wire.u16(type), Wire.u16(seq), new byte[] {(byte) (needAck ? 1 : 0), 0, 0, 0}, Wire.u32(sid), Wire.u32(value)));
    }

    void pushUnsolicited() { notifyApp(rsp(141, new byte[] {0, 0, 0, 0})); }

    private long reportedSize(long sid) { return files.get(sid).length + (downloadsCompleted > 0 ? listSizeDelta : 0); }

    private void command(byte[] p) {
        if (p.length < 3 || p[0] != 1) return;
        int cmd = Proto.cmdOf(p);
        byte[] a = Arrays.copyOfRange(p, 3, p.length);
        switch (cmd) {
            case Proto.CMD_HANDSHAKE: {
                String token = new String(p, 6, p.length - 6, StandardCharsets.US_ASCII);
                int status = handshakeStatus != 0 ? handshakeStatus : (token.equals(expectedToken) ? 0 : 1);
                notifyApp(rsp(cmd, new byte[] {(byte) status}, Wire.u16(20), new byte[] {5, 0x1e, 1, 1, 0, 1, 0x56, 0, 7, 1}));
                break;
            }
            case Proto.CMD_TIME_SYNC: notifyApp(rsp(cmd, new byte[] {0})); break;
            case Proto.CMD_GET_STORAGE: {
                byte[] free = new byte[8], total = new byte[8], dur = new byte[8];
                java.nio.ByteBuffer.wrap(free).order(java.nio.ByteOrder.LITTLE_ENDIAN).putLong(30_000_000_000L);
                java.nio.ByteBuffer.wrap(total).order(java.nio.ByteOrder.LITTLE_ENDIAN).putLong(32_000_000_000L);
                java.nio.ByteBuffer.wrap(dur).order(java.nio.ByteOrder.LITTLE_ENDIAN).putLong(3600);
                notifyApp(rsp(cmd, free, total, dur));
                break;
            }
            case Proto.CMD_GET_BATTERY: notifyApp(rsp(cmd, new byte[] {0, 87})); break;
            case Proto.CMD_GET_STATE: notifyApp(rsp(cmd, Wire.u32(0), new byte[] {0, 0, 0, 0}, Wire.u32(0))); break;
            case Proto.CMD_GET_REC_SESSIONS: {
                byte[] echo = Arrays.copyOfRange(a, 0, 4);
                List<Long> ids = new ArrayList<>(files.keySet());
                if (ids.isEmpty()) { notifyApp(rsp(cmd, echo, Wire.u16(0), Wire.u16(0))); break; }
                for (int i = 0; i < ids.size(); i += 3) {   // three entries per packet
                    java.io.ByteArrayOutputStream entries = new java.io.ByteArrayOutputStream();
                    for (int j = i; j < Math.min(i + 3, ids.size()); j++) {
                        byte[] e = Wire.concat(Wire.u32(ids.get(j)), Wire.u32(reportedSize(ids.get(j))), new byte[] {0, 0});
                        entries.write(e, 0, e.length);
                    }
                    notifyApp(rsp(cmd, echo, Wire.u16(ids.size()), Wire.u16(i), entries.toByteArray()));
                }
                break;
            }
            case Proto.CMD_SYNC_FILE_START: {
                long sid = Wire.le32(a, 0), start = Wire.le32(a, 4);
                synchronized (syncStarts) { syncStarts.add((int) start); }
                byte[] file = files.get(sid);
                if (file == null) { notifyApp(rsp(cmd, Wire.u32(sid), new byte[] {1})); break; }
                notifyApp(rsp(cmd, Wire.u32(sid), new byte[] {0}));
                stopStreaming = false;
                boolean first = !firstSyncDone;
                firstSyncDone = true;
                Thread t = new Thread(() -> stream(sid, file, (int) start, first), "fake-stream");
                t.setDaemon(true);
                t.start();
                break;
            }
            case Proto.CMD_SYNC_FILE_STOP:
                stopRequests++;
                stopStreaming = true;
                notifyApp(rsp(Proto.CMD_SYNC_FILE_STOP_RSP));
                break;
            case Proto.CMD_DELETE_FILE: {
                long sid = Wire.le32(a, 0);
                boolean removed = files.remove(sid) != null;
                notifyApp(rsp(Proto.CMD_DELETE_FILE_RSP, Wire.u32(sid), new byte[] {(byte) (removed ? 0 : 1)}));
                break;
            }
            case Proto.CMD_GET_NAME: {
                byte[] name = new byte[32];
                byte[] n = "PLAUD NOTE".getBytes(StandardCharsets.UTF_8);
                System.arraycopy(n, 0, name, 0, n.length);
                notifyApp(rsp(cmd, name));
                break;
            }
            case Proto.CMD_EVENT:
                synchronized (eventAcks) { eventAcks.add(new int[] {Wire.le16(a, 0), Wire.le16(a, 2)}); }
                break;
            default:
                break;
        }
    }

    private void stream(long sid, byte[] file, int start, boolean first) {
        final int chunk = 200;
        int sent = 0;
        try {
            for (int off = start, idx = 0; off < file.length; off += chunk, idx++) {
                if (stopStreaming || !connected) return;
                if (first && idx == gapOnFirstSync) continue;
                if (first && sent == stallAfterPackets) return;
                if (first && dropLinkAfterPackets >= 0 && sent == dropLinkAfterPackets) {
                    // Let the app take what was already on the air, then the link goes.
                    while (queued.get() > 0) Thread.sleep(1);
                    Thread.sleep(30);
                    dropLink();
                    return;
                }
                byte[] data = Arrays.copyOfRange(file, off, Math.min(file.length, off + chunk));
                if (corruptByteAt >= off && corruptByteAt < off + data.length) data[corruptByteAt - off] ^= (byte) 0xFF;
                notifyApp(Wire.concat(new byte[] {2}, Wire.u32(sid), Wire.u32(off), new byte[] {(byte) data.length}, data));
                sent++;
                if (packetDelayMs > 0) Thread.sleep(packetDelayMs);
            }
            if (stopStreaming || !connected) return;
            notifyApp(rsp(Proto.CMD_SYNC_FILE_TAIL, Wire.u32(sid), new byte[] {(byte) 0xFF, (byte) 0xFF}));
            downloadsCompleted++;
        } catch (InterruptedException ignored) { }
    }
}
