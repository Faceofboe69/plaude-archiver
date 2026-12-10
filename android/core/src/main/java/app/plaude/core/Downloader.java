package app.plaude.core;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.file.Files;
import java.security.PrivateKey;
import java.util.List;

/**
 * One recording from the device to verified bytes: resumable pull with a part file, decrypt, and the
 * Ogg check. Saving is the app's job (Android saves through MediaStore). Then {@link #deleteIfSafe}
 * removes the device copy only under the same rules as the macOS and Windows apps.
 */
public final class Downloader {
    private Downloader() {}

    public interface Reconnect { void run() throws Exception; }
    public interface Say { void say(String s); }

    public static final class Verified {
        public final byte[] raw;   // the PLAUD.AI file as the device sent it
        public final byte[] ogg;   // decrypted, and a whole Ogg stream
        Verified(byte[] raw, byte[] ogg) { this.raw = raw; this.ogg = ogg; }
    }

    /** The decrypted bytes failed the Ogg check: the copy is damaged. Nothing may be deleted. */
    public static final class IntegrityException extends Exception {
        public IntegrityException(String m) { super(m); }
    }

    /** The device sent something other than a PLAUD.AI file. Keep the raw copy; delete nothing. */
    public static final class UnexpectedFormatException extends Exception {
        public final byte[] raw;
        public UnexpectedFormatException(byte[] raw) { super("the device sent a file in an unexpected format"); this.raw = raw; }
    }

    public static Verified fetchVerified(DeviceClient client, Models.RecordingInfo info, PrivateKey key, File partFile,
                                         Reconnect reconnect, DeviceClient.Progress progress, Say status, Say log) throws Exception {
        byte[] raw = pullWithResume(client, info, partFile, reconnect, progress, status, log);
        //noinspection ResultOfMethodCallIgnored
        partFile.delete();
        if (!Crypto.hasPlaudMagic(raw)) throw new UnexpectedFormatException(raw);
        byte[] clear = Crypto.decryptRecordingFile(raw, key);
        // The cipher has no tag, so damaged bytes still "decrypt". The audio's own page checksums
        // are what proves the copy whole.
        if (!Crypto.isCompleteOgg(clear)) {
            log.say("download " + info.sessionId + ": " + raw.length + " bytes failed the Ogg check");
            throw new IntegrityException("the download failed its integrity check; it stays on the device. Please download it again.");
        }
        return new Verified(raw, clear);
    }

    public enum DeleteOutcome { DELETED, KEPT_SIZE_MISMATCH }

    /**
     * Delete only what was copied whole: the device must still list this recording with a size, and
     * that size must be exactly what arrived. Call only after the verified copy is saved.
     */
    public static DeleteOutcome deleteIfSafe(DeviceClient client, Models.RecordingInfo info, int rawLength, Say log) throws BleException {
        List<Models.RecordingInfo> now = client.listSessions();
        Models.RecordingInfo match = null;
        for (Models.RecordingInfo r : now) if (r.sessionId == info.sessionId) match = r;
        if (match == null || match.size == 0 || match.size != rawLength) {
            log.say("download " + info.sessionId + ": kept on device (device size " + (match == null ? "unknown" : match.size) + ", copy " + rawLength + ")");
            return DeleteOutcome.KEPT_SIZE_MISMATCH;
        }
        client.deleteRecording(info.sessionId);
        return DeleteOutcome.DELETED;
    }

    /**
     * Download with progress kept on disk in {@code partFile}. A broken transfer leaves the part
     * file, and the next attempt (now, after a reconnect, or after an app restart) starts after it.
     */
    public static byte[] pullWithResume(DeviceClient client, Models.RecordingInfo info, File partFile, Reconnect reconnect,
                                        DeviceClient.Progress progress, Say status, Say log) throws Exception {
        long total = info.size;
        int reconnects = 0;
        while (true) {
            byte[] saved = partFile.exists() ? Files.readAllBytes(partFile.toPath()) : new byte[0];
            if (total > 0 && saved.length > total) saved = new byte[0];        // not this recording's data
            if (total > 0 && saved.length == total) return saved;             // an earlier attempt got it all
            if (saved.length > 0) log.say("resuming " + info.sessionId + " at " + saved.length + " of " + total + " bytes");
            PartWriter writer = new PartWriter(partFile, saved.length, log);
            try {
                Models.PulledFile pulled = client.pullFile(info, saved, writer::append, progress);
                if (pulled.tailCrc != null) log.say("download " + info.sessionId + ": " + pulled.data.length + " bytes, tail crc " + pulled.tailCrc);
                return pulled.data;
            } catch (BleException e) {
                if (!e.isRetryable() || reconnects >= 2) throw e;
                // The link dropped or stalled for good. Reconnect and carry on from the part file.
                reconnects++;
                log.say("download " + info.sessionId + " interrupted (" + e.getMessage() + "); reconnecting");
                status.say("Connection lost during the download. Reconnecting…");
            } finally {
                writer.close();
            }
            reconnect.run();
        }
    }

    /**
     * Appends a download's bytes to its part file in 64 KB batches. The file must stay a clean
     * prefix of the recording, or a later resume would splice a hole into it: after any failed
     * write this stops writing and cuts the file back to the last good byte (or removes it).
     */
    public static final class PartWriter {
        private final File file;
        private final Say log;
        private RandomAccessFile out;
        private long good;
        private final ByteArrayOutputStream pending = new ByteArrayOutputStream();
        private boolean broken;

        public PartWriter(File file, int keep, Say log) throws IOException {
            this.file = file;
            this.log = log;
            File dir = file.getParentFile();
            if (dir != null) //noinspection ResultOfMethodCallIgnored
                dir.mkdirs();
            out = new RandomAccessFile(file, "rw");
            good = keep;
            out.setLength(good);
            out.seek(good);
        }

        public void append(byte[] chunk) {
            if (broken) return;
            pending.write(chunk, 0, chunk.length);
            if (pending.size() >= 65_536) flush();
        }

        public void flush() {
            if (broken || pending.size() == 0 || out == null) return;
            try {
                out.write(pending.toByteArray());
                good += pending.size();
                pending.reset();
            } catch (IOException e) {
                broken = true;
                pending.reset();
                log.say("part file " + file.getName() + ": write failed (" + e.getMessage() + "); keeping " + good + " bytes");
                try { out.setLength(good); }
                catch (IOException e2) {
                    try { out.close(); } catch (IOException ignored) { }
                    out = null;
                    //noinspection ResultOfMethodCallIgnored
                    file.delete();
                }
            }
        }

        /** Safe to call more than once. */
        public void close() {
            flush();
            if (out != null) { try { out.close(); } catch (IOException ignored) { } out = null; }
        }
    }
}
