package app.plaude.core;

import java.io.File;
import java.io.FileInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Properties;

/**
 * The core's tests, as a plain program so they run with nothing but a JDK:
 *   java app.plaude.core.CoreTests <vectors folder from tests/vectors/make_vectors.py>
 * CoreTestsJUnit runs the same thing under Gradle.
 */
public final class CoreTests {
    interface Body { void run() throws Exception; }

    private int pass, fail;
    private final List<String> failures = new ArrayList<>();

    void test(String name, Body body) {
        final Throwable[] err = {null};
        Thread t = new Thread(() -> { try { body.run(); } catch (Throwable e) { err[0] = e; } }, "test");
        t.setDaemon(true);
        t.start();
        try { t.join(60_000); } catch (InterruptedException ignored) { }
        if (t.isAlive()) err[0] = new AssertionError("test hung");
        if (err[0] == null) { pass++; System.out.println("  ok    " + name); }
        else { fail++; failures.add(name); System.out.println("  FAIL  " + name + "\n        " + err[0].getClass().getSimpleName() + ": " + err[0].getMessage()); }
    }

    static void eq(Object got, Object want, String what) {
        boolean same = got == null ? want == null : got.equals(want);
        if (!same) throw new AssertionError((what == null ? "value" : what) + ": got " + got + ", want " + want);
    }

    static void eq(Object got, Object want) { eq(got, want, null); }

    @SuppressWarnings("unchecked")
    static <E extends Throwable> E expect(Class<E> type, Body body) throws Exception {
        try { body.run(); }
        catch (Throwable e) {
            if (type.isInstance(e)) return (E) e;
            throw new AssertionError("expected " + type.getSimpleName() + ", got " + e.getClass().getSimpleName() + ": " + e.getMessage());
        }
        throw new AssertionError("expected " + type.getSimpleName());
    }

    public static void main(String[] args) throws Exception {
        int failed = run(new File(args.length > 0 ? args[0] : "tests/vectors/out"));
        System.exit(failed == 0 ? 0 : 1);
    }

    /** Runs everything; returns the number of failures. */
    public static int run(File dir) throws Exception {
        CoreTests t = new CoreTests();
        t.all(dir);
        System.out.println("\n" + t.pass + " passed, " + t.fail + " failed");
        return t.fail;
    }

    private void all(File dir) throws Exception {
        Properties v = new Properties();
        try (FileInputStream in = new FileInputStream(new File(dir, "vectors.properties"))) { v.load(in); }
        String privPem = read(new File(dir, "test_private.pem"));
        String privPkcs1 = read(new File(dir, "test_private_pkcs1.pem"));
        String pubPem = read(new File(dir, "test_public.pem"));
        byte[] refOgg = Files.readAllBytes(new File(dir, "reference.ogg").toPath());
        byte[] refPlaud = Files.readAllBytes(new File(dir, "reference.plaud").toPath());

        // ---------- crypto against Python `cryptography` ----------

        test("Fernet reply decrypts with the app key", () ->
            eq(Wire.hex(Crypto.fernetDecrypt(v.getProperty("fernet.token"))), v.getProperty("fernet.plain")));

        test("Fernet rejects a tampered token", () -> {
            byte[] tok = Crypto.base64UrlDecode(v.getProperty("fernet.token"));
            tok[40] ^= 1;
            String bad = Base64.getEncoder().encodeToString(tok).replace('+', '-').replace('/', '_');
            expect(Crypto.CryptoException.class, () -> Crypto.fernetDecrypt(bad));
        });

        test("ChaCha20 matches Python (counter 7, 1000 bytes)", () -> {
            byte[] pt = Wire.unhex(v.getProperty("chacha20.plain"));
            byte[] got = Crypto.chacha20(pt, 0, pt.length, Wire.unhex(v.getProperty("chacha20.key")),
                    Wire.unhex(v.getProperty("chacha20.nonce")), Long.parseLong(v.getProperty("chacha20.counter")));
            eq(Wire.hex(got), v.getProperty("chacha20.cipher"));
        });

        test("ChaCha20 matches the RFC 8439 2.4.2 test vector", () -> {
            byte[] key = new byte[32];
            for (int i = 0; i < 32; i++) key[i] = (byte) i;
            byte[] pt = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
                    .getBytes(StandardCharsets.US_ASCII);
            byte[] ct = Crypto.chacha20(pt, 0, pt.length, key, Wire.unhex("000000000000004a00000000"), 1);
            eq(Wire.hex(ct, 0, 16), "6e2e359a2568f98041ba0728dd0d6981");
            eq(Wire.hex(ct, ct.length - 2, 2), "874d");
        });

        test("Session opens a Python-sealed packet and seals identically", () -> {
            byte[] key = Wire.unhex(v.getProperty("session.key")), nonce = Wire.unhex(v.getProperty("session.nonce")),
                   aad = Wire.unhex(v.getProperty("session.aad")), sealed = Wire.unhex(v.getProperty("session.sealed_seq2"));
            ProtoSession dev = new ProtoSession(key, nonce, aad);
            eq(Wire.hex(dev.open(sealed)), v.getProperty("session.inner"));
            eq(dev.open(sealed), null, "replay is dropped");
            ProtoSession app = new ProtoSession(key, nonce, aad);
            eq(Wire.hex(app.seal(Wire.unhex(v.getProperty("session.inner")))), v.getProperty("session.sealed_seq2"), "first send uses seq 2");
            // The fixed nonce is reused on purpose; the provider must allow it across calls.
            app.seal(new byte[] {1, 2, 3});
        });

        test("PLAUD.AI file decrypts to the reference Ogg", () ->
            eq(Arrays.equals(Crypto.decryptRecordingFile(refPlaud, Crypto.importRsaPrivateKey(privPem)), refOgg), true));

        test("PKCS#1 PEM imports too", () ->
            eq(Arrays.equals(Crypto.decryptRecordingFile(refPlaud, Crypto.importRsaPrivateKey(privPkcs1)), refOgg), true));

        test("Version-2 (ECDH) files are refused with a clear message", () -> {
            byte[] f = refPlaud.clone();
            f[8] = 2;
            PrivateKey k = Crypto.importRsaPrivateKey(privPem);
            Crypto.CryptoException e = expect(Crypto.CryptoException.class, () -> Crypto.decryptRecordingFile(f, k));
            eq(e.getMessage().contains("version 2"), true);
        });

        test("Ogg check: whole stream passes, damage fails", () -> {
            eq(Crypto.isCompleteOgg(refOgg), true, "whole");
            byte[] bad = refOgg.clone();
            bad[bad.length / 2] ^= (byte) 0xFF;
            eq(Crypto.isCompleteOgg(bad), false, "one byte flipped");
            eq(Crypto.isCompleteOgg(refOgg, refOgg.length - 1), false, "cut short");
            eq(Crypto.isCompleteOgg(new byte[0]), false, "empty");
        });

        // ---------- protocol framing ----------

        test("Second handshake bytes match the doc (01 01 00 02 00 01 + token)", () -> {
            byte[] b = Proto.handshake("abc", 20, true);
            eq(Wire.hex(b, 0, 6), "010100020001");
            eq(new String(b, 6, b.length - 6, StandardCharsets.US_ASCII), "abc00000000000000000000000000000");
            eq(Proto.handshake("abc", 8, false).length, 6 + 16, "16-char token below protocol 9");
            eq(Proto.handshake("abc", 2, false).length, 5 + 16, "no P byte below protocol 3");
        });

        test("Serial is found in manufacturer data, byte-aligned", () -> {
            eq(Proto.serialFromManufacturerData(Wire.unhex("0881abcdef01234560")), null, "not on a byte boundary");
            eq(Proto.serialFromManufacturerData(Wire.unhex("5d000371" + "0000000000000000" + "881abcdef0123456" + "1400")), "881ABCDEF0123456");
        });

        // ---------- scanning ----------

        Map<Integer, byte[]> plaudMfr = Collections.singletonMap(ScanTracker.PLAUD_COMPANY_ID,
                Wire.unhex("00" + "7103" + "000000000000" + "881abcdef0123456" + "00" + "1400"));

        test("Scan: serial and name from different packets are merged per device", () -> {
            ScanTracker s = new ScanTracker();
            s.add("AA:BB", null, null, plaudMfr, -60);
            ScanTracker.Device d = s.add("AA:BB", "PLAUD_NOTE", null, null, -61);
            eq(s.isPlaud(d), true);
            eq(d.serial, "881ABCDEF0123456");
            eq(s.best().address, "AA:BB");
        });

        test("Scan: a random beacon with 881... is not a Plaud", () -> {
            ScanTracker s = new ScanTracker();
            ScanTracker.Device d = s.add("X1", null, null, Collections.singletonMap(0x004C, Wire.unhex("0215881abcdef01234560000")), -40);
            eq(s.isPlaud(d), false, "other company id");
            ScanTracker.Device d2 = s.add("X2", null, null, Collections.singletonMap(ScanTracker.PLAUD_COMPANY_ID, Wire.unhex("00ffff881abcdef0123456")), -40);
            eq(s.isPlaud(d2), false, "company 0x005D without the model code");
            eq(s.best(), null);
        });

        test("Scan: service UUID 0x504C marks a Plaud; a known serial is a sure match", () -> {
            ScanTracker s = new ScanTracker();
            s.knownSerials = new HashSet<>(Collections.singletonList("881ABCDEF0123456"));
            ScanTracker.Device d = s.add("Y", null, Collections.singletonList(Proto.uuid16(0x504C).toUpperCase()), null, -50);
            eq(s.isPlaud(d), true);
            eq(s.isSureMatch(d), false, "no serial yet");
            s.add("Y", null, null, plaudMfr, -50);
            eq(s.isSureMatch(d), true);
        });

        test("Scan: the miss message says what was heard", () -> {
            eq(new ScanTracker().describeMiss(20).contains("no Bluetooth devices"), true);
            ScanTracker s = new ScanTracker();
            for (int i = 0; i < 6; i++) s.add("S" + i, "Speaker", null, null, -50);
            eq(s.describeMiss(20).contains("among 6 Bluetooth devices"), true);
            s.add("P", "PLAUD NOTE", null, null, -50);
            eq(s.describeMiss(20).contains("never showed its serial"), true);
        });

        // ---------- against the simulated device ----------

        PrivateKey userKey = Crypto.importRsaPrivateKey(privPem);
        String pubB64 = pubPem.replaceAll("-----[A-Z ]+-----", "").replaceAll("\\s", "");
        PublicKey devicePub = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(pubB64)));
        byte[] signature = new byte[256];
        new SecureRandom().nextBytes(signature);
        String sigB64 = Base64.getEncoder().encodeToString(signature);
        String userId = "a1b2c3d4e5f6";
        File work = Files.createTempDirectory("plaude-tests").toFile();

        class Env {
            FakeNotePro device(java.util.function.Consumer<FakeNotePro> configure) {
                FakeNotePro d = new FakeNotePro(devicePub, signature, userId);
                if (configure != null) configure.accept(d);
                // Seven recordings, each a real PLAUD.AI file, so the list spans three packets.
                for (long i = 0; i < 7; i++) d.files.put(1_766_000_000L + i * 600, refPlaud);
                return d;
            }
            void connect(FakeNotePro d) throws BleException {
                d.client.unlockProtocol20(sigB64, userKey, pubPem);
                d.client.handshake(userId);
            }
            Models.RecordingInfo rec(FakeNotePro d, long sid) throws BleException {
                for (Models.RecordingInfo r : d.client.listSessions()) if (r.sessionId == sid) return r;
                throw new AssertionError("not listed: " + sid);
            }
            /** Pull + verify + save locally (the app saves through MediaStore instead). */
            Downloader.Verified download(FakeNotePro d, long sid, File dir) throws Exception {
                return Downloader.fetchVerified(d.client, rec(d, sid), userKey, new File(dir, "plaud_" + sid + ".plaud.part"),
                        () -> { d.reconnect(); connect(d); }, null, s -> { }, s -> { });
            }
        }
        Env env = new Env();

        test("Unlock, handshake and list seven recordings over pages", () -> {
            FakeNotePro d = env.device(null);
            env.connect(d);
            eq(d.client.isReady(), true);
            eq(d.client.portVersion(), 20);
            List<Models.RecordingInfo> list = d.client.listSessions();
            eq(list.size(), 7);
            for (Models.RecordingInfo r : list) eq(r.size, (long) refPlaud.length);
            eq(d.rejected, 0, "device authenticated every packet");
        });

        test("First bind: the public key is sent after 0xFE11", () -> {
            FakeNotePro d = env.device(x -> x.firstBind = true);
            env.connect(d);
            eq(d.receivedPublicKey, pubPem);
        });

        test("Wrong account key fails at once as fatal", () -> {
            FakeNotePro d = env.device(null);
            java.security.KeyPairGenerator g = java.security.KeyPairGenerator.getInstance("RSA");
            g.initialize(2048);
            PrivateKey other = g.generateKeyPair().getPrivate();
            BleException e = expect(BleException.Fatal.class, () -> d.client.unlockProtocol20(sigB64, other, pubPem));
            eq(e.getMessage().contains("different account"), true);
        });

        test("ECC firmware (0xFE30) is refused as fatal", () -> {
            FakeNotePro d = env.device(x -> x.sendEcc = true);
            expect(BleException.Fatal.class, () -> d.client.unlockProtocol20(sigB64, userKey, pubPem));
        });

        test("Handshake refused (bound elsewhere) is fatal", () -> {
            FakeNotePro d = env.device(x -> x.handshakeStatus = 1);
            d.client.unlockProtocol20(sigB64, userKey, pubPem);
            BleException e = expect(BleException.Fatal.class, () -> d.client.handshake(userId));
            eq(e.getMessage().contains("status 1"), true);
        });

        test("Status, clock, name and acknowledged events", () -> {
            FakeNotePro d = env.device(null);
            List<Models.DeviceEvent> events = Collections.synchronizedList(new ArrayList<>());
            d.client.setListener(new DeviceClient.Listener() {
                @Override public void onEvent(Models.DeviceEvent e) { events.add(e); }
            });
            env.connect(d);
            d.pushUnsolicited();                     // an unrequested reply must not confuse others
            d.pushEvent(1, 7, 42, 1500, true);
            d.client.syncClock();
            eq(d.client.getStorage().total, 32_000_000_000L);
            eq(d.client.getBattery().level, 87);
            eq(d.client.getRecordingState().recording, false);
            eq(d.client.getDeviceName(), "PLAUD NOTE");
            Thread.sleep(200);
            eq(events.size(), 1);
            eq(events.get(0).value, 1500L);
            synchronized (d.eventAcks) { eq(d.eventAcks.size(), 1); eq(d.eventAcks.get(0)[0], 1); eq(d.eventAcks.get(0)[1], 7); }
            eq(d.rejected, 0, "ack and commands kept sequence order");
        });

        test("Download: a dropped packet restarts from the last good byte", () -> {
            FakeNotePro d = env.device(x -> x.gapOnFirstSync = 10);
            env.connect(d);
            long sid = d.files.firstKey();
            Downloader.Verified got = env.download(d, sid, new File(work, "gap"));
            eq(Arrays.equals(got.ogg, refOgg), true, "ogg equals reference");
            eq(d.syncStarts.toString(), "[0, 2000]");
            eq(new File(work, "gap/plaud_" + sid + ".plaud.part").exists(), false, "part file removed");
        });

        test("Download: a dropped link reconnects and resumes from the part file", () -> {
            FakeNotePro d = env.device(x -> x.dropLinkAfterPackets = 25);
            env.connect(d);
            long sid = d.files.firstKey();
            Downloader.Verified got = env.download(d, sid, new File(work, "drop"));
            eq(Arrays.equals(got.ogg, refOgg), true);
            eq(d.connects, 2, "reconnected once");
            eq(d.syncStarts.toString(), "[0, 5000]");
        });

        test("Download: a stalled transfer (20 s silence) restarts on the same link", () -> {
            FakeNotePro d = env.device(x -> x.stallAfterPackets = 30);
            env.connect(d);
            long sid = d.files.firstKey();
            Downloader.Verified got = env.download(d, sid, new File(work, "stall"));
            eq(Arrays.equals(got.ogg, refOgg), true);
            eq(d.connects, 1, "no reconnect needed");
            eq(d.syncStarts.toString(), "[0, 6000]");
        });

        test("Download: resumes a part file left by an earlier run", () -> {
            FakeNotePro d = env.device(null);
            env.connect(d);
            long sid = d.files.firstKey();
            File restartDir = new File(work, "restart");
            restartDir.mkdirs();
            Files.write(new File(restartDir, "plaud_" + sid + ".plaud.part").toPath(), Arrays.copyOf(refPlaud, 6000));
            Downloader.Verified got = env.download(d, sid, restartDir);
            eq(Arrays.equals(got.ogg, refOgg), true);
            eq(d.syncStarts.toString(), "[6000]");
        });

        test("Delete after download removes only a size-matched copy", () -> {
            FakeNotePro d = env.device(null);
            env.connect(d);
            long sid = d.files.firstKey();
            Downloader.Verified got = env.download(d, sid, new File(work, "del"));
            eq(Downloader.deleteIfSafe(d.client, env.rec(d, sid), got.raw.length, s -> { }), Downloader.DeleteOutcome.DELETED);
            eq(d.files.containsKey(sid), false);
        });

        test("Delete after download keeps the device copy on a size mismatch", () -> {
            FakeNotePro d = env.device(x -> x.listSizeDelta = 200);
            env.connect(d);
            long sid = d.files.firstKey();
            Models.RecordingInfo before = env.rec(d, sid);
            Downloader.Verified got = Downloader.fetchVerified(d.client, before, userKey, new File(work, "keep/p.part"),
                    () -> { }, null, s -> { }, s -> { });
            eq(Downloader.deleteIfSafe(d.client, before, got.raw.length, s -> { }), Downloader.DeleteOutcome.KEPT_SIZE_MISMATCH);
            eq(d.files.containsKey(sid), true);
        });

        test("Corrupted transfer fails the Ogg check", () -> {
            FakeNotePro d = env.device(x -> x.corruptByteAt = 3000);
            env.connect(d);
            long sid = d.files.firstKey();
            expect(Downloader.IntegrityException.class, () -> env.download(d, sid, new File(work, "bad")));
            eq(d.files.containsKey(sid), true, "device copy kept");
        });

        test("Cancel stops the transfer and the link still answers", () -> {
            FakeNotePro d = env.device(x -> x.packetDelayMs = 5);
            env.connect(d);
            Models.RecordingInfo r = d.client.listSessions().get(0);
            Thread canceller = new Thread(() -> {
                try { Thread.sleep(60); } catch (InterruptedException ignored) { }
                d.client.cancelTransfer();
            });
            canceller.start();
            expect(BleException.Cancelled.class, () -> d.client.pullFile(r, null, null, null));
            eq(d.stopRequests >= 1, true, "stop sent");
            eq(d.client.getBattery().level, 87, "link answers afterwards");
        });

        test("A device that rejects the signature times out (no hang)", () -> {
            FakeNotePro d = env.device(null);
            byte[] wrong = new byte[256];
            new SecureRandom().nextBytes(wrong);
            BleException e = expect(BleException.Timeout.class,
                    () -> d.client.unlockProtocol20(Base64.getEncoder().encodeToString(wrong), userKey, pubPem));
            eq(e.getMessage().contains("session key"), true);
        });
    }

    private static String read(File f) throws Exception { return new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8); }

}
