package app.plaude.core;

import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TimeZone;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.io.ByteArrayOutputStream;

/**
 * The Plaud protocol over a {@link BleLink}: the protocol-20 unlock, the encrypted session, the
 * handshake and the commands the app uses. Port of the tested Windows core (itself a port of
 * BLE.swift). Requests are BLOCKING: call them from one worker thread, never the main thread.
 * Notifications may arrive on any thread.
 */
public final class DeviceClient {

    /** The radio side: whatever moves bytes to and from the two characteristics. */
    public interface BleLink {
        boolean isConnected();
        /** One raw write to the write characteristic (already encrypted when a session is up). Blocks until sent. */
        void write(byte[] payload) throws BleException;
    }

    public interface Listener {
        default void onLog(String s) {}     // status line for the UI
        default void onTrace(String s) {}   // log file only
        default void onEvent(Models.DeviceEvent e) {}
    }

    public interface ChunkSink { void accept(byte[] chunk); }
    public interface Progress { void update(long got, long total); }

    private final BleLink link;
    private volatile Listener listener = new Listener() {};
    private final Object lock = new Object();
    private final Object sendLock = new Object();
    private final ArrayDeque<byte[]> buffer = new ArrayDeque<>();
    private int waiting;                 // threads inside nextPacket
    private BleException failure;        // delivered to the current waiter (disconnect, cancel)
    private ProtoSession session;
    private volatile boolean handshakeDone;
    private volatile int portVersion = 20;
    private volatile boolean transferCancelled;
    // Acks to device events go out on their own thread: the notification thread must never block on a write.
    private final ExecutorService ackSender = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "plaud-ack");
        t.setDaemon(true);
        return t;
    });

    // Unlock state.
    private final Map<Integer, byte[]> secretParts = new TreeMap<>();
    private Integer secretTotal;
    private boolean sawFE11;

    public DeviceClient(BleLink link) { this.link = link; }

    public void setListener(Listener l) { listener = l != null ? l : new Listener() {}; }

    public int portVersion() { return portVersion; }

    /** Connected, unlocked and handshaken: ready for commands. */
    public boolean isReady() {
        synchronized (lock) { return link.isConnected() && session != null && handshakeDone; }
    }

    /** Drop every piece of per-connection state. The transport calls this on teardown. */
    public void reset() {
        synchronized (lock) {
            session = null; handshakeDone = false; portVersion = 20;
            buffer.clear(); secretParts.clear(); secretTotal = null; sawFE11 = false;
            if (waiting > 0) failure = new BleException("disconnected");
            lock.notifyAll();
        }
    }

    // ---- packet plumbing ----

    /** Every notification from the device, in arrival order. */
    public void onNotification(byte[] raw) {
        byte[] pkt;
        boolean isEvent;
        synchronized (lock) {
            if (session != null) {
                pkt = session.open(raw);
                if (pkt == null) return;   // replay or undecryptable: drop
            } else pkt = raw;
            // The device pushes events (cmd 19) by itself. Keep them out of the reply stream.
            isEvent = Proto.isCommand(pkt, Proto.CMD_EVENT);
            if (!isEvent) { buffer.addLast(pkt); lock.notifyAll(); }
        }
        if (isEvent) handleEvent(pkt);
    }

    // [01][13 00][type u16 @3][seq u16 @5][needAck u8 @7][.. @8-10][session u32 @11][value u32 @15]
    private void handleEvent(byte[] pkt) {
        if (pkt.length < 11) { listener.onTrace("short event packet " + pkt.length + " bytes"); return; }
        final int type = Wire.le16(pkt, 3);
        final int seq = Wire.le16(pkt, 5);
        if (pkt[7] == 1) {
            ackSender.execute(() -> {
                try { send(Proto.command(Proto.CMD_EVENT, Wire.u16(type), Wire.u16(seq))); }
                catch (BleException e) { listener.onTrace("event ack failed: " + e.getMessage()); }
            });
        }
        long sid = pkt.length >= 15 ? Wire.le32(pkt, 11) : 0;
        long value = pkt.length >= 19 ? Wire.le32(pkt, 15) : 0;
        Models.DeviceEvent ev = new Models.DeviceEvent(type, sid, value);
        listener.onTrace(ev.toString());
        listener.onEvent(ev);
    }

    private void clearBuffer() { synchronized (lock) { buffer.clear(); } }

    private byte[] nextPacket(long timeoutMs) throws BleException {
        long deadline = System.currentTimeMillis() + Math.max(0, timeoutMs);
        synchronized (lock) {
            waiting++;
            try {
                while (true) {
                    if (failure != null) { BleException f = failure; failure = null; throw f; }
                    if (!buffer.isEmpty()) return buffer.pollFirst();
                    if (!link.isConnected()) throw new BleException("not connected");
                    long left = deadline - System.currentTimeMillis();
                    if (left <= 0) throw new BleException.Timeout("timed out waiting for the device");
                    try { lock.wait(left); }
                    catch (InterruptedException e) { Thread.currentThread().interrupt(); throw new BleException.Cancelled(); }
                }
            } finally {
                waiting--;
                if (waiting == 0) failure = null;   // nobody left to receive it
            }
        }
    }

    /**
     * Sends run one at a time. Each encrypted packet carries the next sequence number and the
     * device drops a lower one, so the seal and the write happen together under one lock.
     */
    public void send(byte[] data) throws BleException {
        synchronized (sendLock) {
            if (!link.isConnected()) throw new BleException("not connected");
            byte[] payload;
            ProtoSession s;
            synchronized (lock) { s = session; }
            try { payload = s != null ? s.seal(data) : data; }
            catch (Crypto.CryptoException e) { throw new BleException(e.getMessage()); }
            link.write(payload);
        }
    }

    private byte[] waitCommand(int[] cmds, long timeoutMs) throws BleException {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (true) {
            long left = deadline - System.currentTimeMillis();
            if (left <= 0) throw new BleException.Timeout("timed out waiting for the device");
            byte[] pkt = nextPacket(left);
            if (pkt.length >= 3 && pkt[0] == 1) {
                int c = Proto.cmdOf(pkt);
                for (int want : cmds) if (c == want) return pkt;
            }
        }
    }

    private byte[] waitCommand(int cmd, long timeoutMs) throws BleException { return waitCommand(new int[] {cmd}, timeoutMs); }

    // ---- protocol-20 unlock ----

    public void unlockProtocol20(String signatureBase64, PrivateKey privateKey, String publicKeyPem) throws BleException {
        byte[] sig;
        try { sig = Base64.getDecoder().decode(signatureBase64.trim()); }
        catch (IllegalArgumentException e) { throw new BleException.Fatal("bad signature base64"); }
        synchronized (lock) {
            secretParts.clear(); secretTotal = null; sawFE11 = false;
            session = null; handshakeDone = false;
        }
        listener.onLog("Sending the device signature (" + sig.length + " bytes)…");
        sendChunks(Proto.FE10, sig);
        if (sawFE11) {
            listener.onLog("First bind: sending your public key…");
            synchronized (lock) { secretParts.clear(); }
            sendChunks(Proto.FE12, publicKeyPem.getBytes(StandardCharsets.UTF_8));
        }
        listener.onLog("Waiting for the session key…");
        try {
            while (secretTotal == null || secretParts.size() < secretTotal) collectSecret(10_000);
        } catch (BleException.Timeout e) {
            // A device that refuses the signature has no "rejected" reply: it just goes quiet.
            throw new BleException.Timeout("The device did not send the session key (got " + secretParts.size()
                    + " of " + (secretTotal == null ? "?" : secretTotal) + " parts).");
        }
        listener.onTrace("session secret: " + secretParts.size() + " parts");
        ByteArrayOutputStream blob = new ByteArrayOutputStream();
        synchronized (lock) { for (byte[] p : secretParts.values()) blob.write(p, 4, p.length - 4); }
        byte[] plain;
        try { plain = Crypto.rsaDecryptPkcs1(blob.toByteArray(), privateKey); }
        catch (Crypto.CryptoException e) {
            throw new BleException.Fatal("Could not decrypt the session key: the device may hold a different account's key. (" + e.getMessage() + ")");
        }
        if (plain.length < 56) throw new BleException("session secret too short (" + plain.length + ")");
        byte[] key = Wire.slice(plain, 0, 32), nonce = Wire.slice(plain, 32, 44), aad = Wire.slice(plain, 44, 56);
        if (!ProtoSession.verifyTail(key, nonce, aad, Wire.slice(plain, 56, plain.length))) throw new BleException("session check failed");
        synchronized (lock) { session = new ProtoSession(key, nonce, aad); }
        listener.onLog("Encrypted session established.");
    }

    // After each chunk, wait for a reply. A Note Pro only answers the last chunk, so the wait after
    // the others is short. Only a timeout is expected here; a disconnect or an unsupported-protocol
    // packet must stop the unlock.
    private void sendChunks(int cmd, byte[] blob) throws BleException {
        int n = (blob.length + 99) / 100;
        for (int i = 0; i < n; i++) {
            send(Proto.feChunk(cmd, n, i, blob, i * 100, Math.min(100, blob.length - i * 100)));
            try { collectSecret(i < n - 1 ? 300 : 10_000); }
            catch (BleException.Timeout e) { listener.onTrace("no reply to chunk " + (i + 1) + "/" + n + " of 0x" + Integer.toHexString(cmd)); }
        }
    }

    private void collectSecret(long timeoutMs) throws BleException {
        byte[] pkt = nextPacket(timeoutMs);
        if (pkt.length < 2) return;
        int cmd = Wire.le16(pkt, 0);
        if (cmd == Proto.FE30) throw new BleException.Fatal("device started an ECC session (0xFE30); this build only supports protocol 20");
        if (cmd == Proto.FE11) sawFE11 = true;
        if (cmd == Proto.FE12 && pkt.length >= 4) {
            sawFE11 = false;
            synchronized (lock) {
                secretTotal = pkt[2] & 0xFF;
                secretParts.put(pkt[3] & 0xFF, pkt);
            }
        }
    }

    // ---- handshake / list / pull ----

    public void handshake(String token) throws BleException {
        send(Proto.handshake(token, portVersion, false));
        byte[] rsp = waitCommand(new int[] {Proto.CMD_HANDSHAKE, Proto.CMD_GET_SSN}, 10_000);
        if (Proto.cmdOf(rsp) == Proto.CMD_GET_SSN) {
            listener.onLog("Second handshake…");
            send(Proto.handshake(token, portVersion, true));
            rsp = waitCommand(Proto.CMD_HANDSHAKE, 10_000);
        }
        int status = rsp.length > 3 ? rsp[3] & 0xFF : -1;
        if (status != 0) throw new BleException.Fatal("The device refused the handshake (status " + status + "). It may be bound to another account.");
        if (rsp.length >= 6) portVersion = Wire.le16(rsp, 4);
        handshakeDone = true;
        listener.onLog("Handshake OK (protocol " + portVersion + ").");
    }

    public List<Models.RecordingInfo> listSessions() throws BleException {
        send(Proto.sessionList(System.currentTimeMillis() / 1000));
        List<Models.RecordingInfo> files = new ArrayList<>();
        Set<Long> seen = new HashSet<>();
        Integer total = null;
        while (total == null || files.size() < total) {
            byte[] b = waitCommand(Proto.CMD_GET_REC_SESSIONS, 15_000);
            listener.onTrace("session list packet (" + b.length + " bytes): " + Wire.hex(b));
            if (total == null && b.length >= 9) total = Wire.le16(b, 7);
            if (b.length < 11) continue;
            int idx = Wire.le16(b, 9);
            if (idx != files.size()) continue;
            int entry = portVersion == 1 ? 8 : (portVersion <= 6 ? 9 : 10);
            for (int off = 11; off + entry <= b.length; off += entry) {
                long sid = Wire.le32(b, off), size = Wire.le32(b, off + 4);
                if (seen.add(sid)) files.add(new Models.RecordingInfo(sid, size));
            }
        }
        listener.onTrace("session list: " + files.size() + " recording(s), protocol " + portVersion);
        return files;
    }

    private static final class RangeResult {
        final boolean finished; final Integer crc;
        RangeResult(boolean finished, Integer crc) { this.finished = finished; this.crc = crc; }
    }

    /**
     * Download one recording. {@code existing} holds bytes saved by an earlier, broken download; the
     * transfer starts after them. Inside one connection, a gap or a stall restarts the transfer from
     * the last good byte. {@code onChunk} gets each new chunk, so the caller can save progress.
     */
    public Models.PulledFile pullFile(Models.RecordingInfo rec, byte[] existing, ChunkSink onChunk, Progress onProgress) throws BleException {
        final ByteArrayOutputStream data = new ByteArrayOutputStream();
        if (existing != null) data.write(existing, 0, existing.length);
        final long total = rec.size;
        int restarts = 0;
        long progressAtRestart = data.size();
        transferCancelled = false;
        while (true) {
            RangeResult outcome = new RangeResult(false, null);
            try {
                outcome = pullRange(rec, data.size(), chunk -> {
                    data.write(chunk, 0, chunk.length);
                    if (onChunk != null) onChunk.accept(chunk);
                    if (onProgress != null) onProgress.update(data.size(), total);
                });
            } catch (BleException.Timeout e) {
                listener.onTrace("transfer of " + rec.sessionId + " stalled at " + data.size() + " of " + total);
            } catch (BleException.Cancelled e) {
                try { stopTransfer(); } catch (BleException ignored) { }   // the device would keep streaming
                throw e;
            }
            if (transferCancelled) {
                try { stopTransfer(); } catch (BleException ignored) { }
                throw new BleException.Cancelled();
            }
            if (outcome.finished && (total == 0 || data.size() == total)) return new Models.PulledFile(data.toByteArray(), outcome.crc);
            if (total > 0 && data.size() > total) throw new BleException("download overran: got " + data.size() + " of " + total + " bytes");
            if (outcome.finished) listener.onTrace("transfer of " + rec.sessionId + " ended early at " + data.size() + " of " + total);
            // The budget is for restarts that make no progress.
            if (data.size() > progressAtRestart) { restarts = 0; progressAtRestart = data.size(); }
            restarts++;
            if (restarts > 3 || !link.isConnected())
                throw new BleException("incomplete download: got " + data.size() + " of " + total + " bytes");
            listener.onLog("Resuming the download at " + (data.size() * 100 / Math.max(total, 1)) + "%…");
            try { stopTransfer(); } catch (BleException ignored) { }
        }
    }

    // One sync request from `from` to the end. Returns at the tail packet, or at the first gap.
    private RangeResult pullRange(Models.RecordingInfo rec, int from, ChunkSink append) throws BleException {
        clearBuffer();   // drop stray packets from an earlier, interrupted transfer
        send(Proto.syncStart(rec.sessionId, from, rec.size));
        byte[] head = waitCommand(Proto.CMD_SYNC_FILE_START, 15_000);
        if (head.length > 7 && head[7] != 0) throw new BleException("device refused sync, status=" + (head[7] & 0xFF));
        long pos = from;
        while (true) {
            if (transferCancelled) throw new BleException.Cancelled();
            byte[] pkt = nextPacket(20_000);
            // Tail: [01][1d 00][session u32][crc u16].
            if (Proto.isCommand(pkt, Proto.CMD_SYNC_FILE_TAIL)) return new RangeResult(true, pkt.length >= 9 ? Wire.le16(pkt, 7) : null);
            if (pkt.length < 1 || pkt[0] != 2) continue;
            int i = 1;
            if (portVersion >= 7) {
                if (pkt.length < 5 || Wire.le32(pkt, 1) != rec.sessionId) continue;
                i = 5;
            }
            if (pkt.length < i + 5) continue;
            long offset = Wire.le32(pkt, i);
            if (offset == 0xFFFFFFFFL) return new RangeResult(true, null);
            int n = pkt[i + 4] & 0xFF;
            int start = i + 5;
            byte[] chunk = Wire.slice(pkt, start, start + Math.min(n, pkt.length - start));
            if (offset < pos) continue;                       // a repeat of data we already have
            if (offset > pos) return new RangeResult(false, null);   // a packet went missing
            append.accept(chunk);
            pos += chunk.length;
        }
    }

    /** Stop the running download at the user's request. Safe from any thread. */
    public void cancelTransfer() {
        transferCancelled = true;
        synchronized (lock) {
            if (waiting > 0) failure = new BleException.Cancelled();
            lock.notifyAll();
        }
    }

    /** syncFileStop: cmd 29, no payload; the device answers with cmd 30. */
    public void stopTransfer() throws BleException {
        send(Proto.command(Proto.CMD_SYNC_FILE_STOP));
        waitCommand(Proto.CMD_SYNC_FILE_STOP_RSP, 5_000);
        clearBuffer();
    }

    // ---- status and management ----

    public Models.StorageInfo getStorage() throws BleException {
        send(Proto.command(Proto.CMD_GET_STORAGE));
        byte[] b = waitCommand(Proto.CMD_GET_STORAGE, 10_000);
        if (b.length < 19) throw new BleException("short storage reply");
        return new Models.StorageInfo(Wire.le64(b, 3), Wire.le64(b, 11), b.length >= 27 ? Wire.le64(b, 19) : 0);
    }

    public Models.Battery getBattery() throws BleException {
        send(Proto.command(Proto.CMD_GET_BATTERY));
        byte[] b = waitCommand(Proto.CMD_GET_BATTERY, 10_000);
        return new Models.Battery(b.length > 3 && b[3] == 1, b.length > 4 ? b[4] & 0xFF : 0);
    }

    public Models.RecordingState getRecordingState() throws BleException {
        send(Proto.command(Proto.CMD_GET_STATE));
        byte[] b = waitCommand(Proto.CMD_GET_STATE, 10_000);
        long code = b.length >= 7 ? Wire.le32(b, 3) : 0;
        int key = b.length >= 9 ? b[8] & 0xFF : 0;
        long sid = b.length >= 15 ? Wire.le32(b, 11) : 0;
        return new Models.RecordingState(code == 4099 || key == 1, sid);
    }

    /** Delete one recording: cmd 30 with the session id; cmd 31 + status (0 = deleted). */
    public void deleteRecording(long sessionId) throws BleException {
        send(Proto.command(Proto.CMD_DELETE_FILE, Wire.u32(sessionId)));
        byte[] b = waitCommand(Proto.CMD_DELETE_FILE_RSP, 15_000);
        int status = portVersion >= 7 ? (b.length > 7 ? b[7] & 0xFF : -1) : (b.length > 3 ? b[3] & 0xFF : -1);
        if (status != 0) throw new BleException("device refused delete, status=" + status);
    }

    /** syncTime (cmd 4): [unix seconds u32][timezone hours i8][timezone minutes i8]. */
    public void syncClock() throws BleException {
        long now = System.currentTimeMillis();
        int offsetMin = TimeZone.getDefault().getOffset(now) / 60_000;
        send(Proto.command(Proto.CMD_TIME_SYNC, Wire.u32(now / 1000), new byte[] {(byte) (offsetMin / 60), (byte) (offsetMin % 60)}));
        waitCommand(Proto.CMD_TIME_SYNC, 5_000);
    }

    /** getBleDeviceName (cmd 108): zero-padded UTF-8 after the 3-byte header. */
    public String getDeviceName() throws BleException {
        send(Proto.command(Proto.CMD_GET_NAME));
        byte[] b = waitCommand(Proto.CMD_GET_NAME, 5_000);
        int end = 3;
        while (end < b.length && b[end] != 0) end++;
        return new String(b, 3, end - 3, StandardCharsets.UTF_8);
    }
}
