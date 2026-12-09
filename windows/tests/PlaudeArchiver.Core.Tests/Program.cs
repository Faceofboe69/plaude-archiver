using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using PlaudeArchiver.Core;
using PlaudeArchiver.Tests;

// Usage: PlaudeArchiver.Core.Tests <vectors folder from tests/vectors/make_vectors.py>
var dir = args.Length > 0 ? args[0] : Path.Combine(AppContext.BaseDirectory, "vectors");
var t = new Runner();

var v = JsonNode.Parse(File.ReadAllText(Path.Combine(dir, "vectors.json")))!;
var privPem = File.ReadAllText(Path.Combine(dir, "test_private.pem"));
var pubPem = File.ReadAllText(Path.Combine(dir, "test_public.pem"));
var refOgg = File.ReadAllBytes(Path.Combine(dir, "reference.ogg"));
var refPlaud = File.ReadAllBytes(Path.Combine(dir, "reference.plaud"));
byte[] H(string s) => Convert.FromHexString(s);

// ---------- crypto against Python `cryptography` ----------

t.Test("Fernet reply decrypts with the app key", () =>
{
    var plain = Encoding.UTF8.GetString(Crypto.FernetDecrypt((string)v["fernet"]!["token"]!));
    t.Eq(plain, (string)v["fernet"]!["plain"]!);
});

t.Test("Fernet rejects a tampered token", () =>
{
    var tok = Crypto.Base64UrlDecode((string)v["fernet"]!["token"]!)!;
    tok[40] ^= 1;
    t.Throws<CryptoException>(() => Crypto.FernetDecrypt(Convert.ToBase64String(tok).Replace('+', '-').Replace('/', '_')));
});

t.Test("ChaCha20 matches Python (counter 7, 1000 bytes)", () =>
{
    var c = v["chacha20"]!;
    var got = Crypto.ChaCha20(H((string)c["plain"]!), H((string)c["key"]!), H((string)c["nonce"]!), (uint)c["counter"]!);
    t.Eq(Convert.ToHexString(got), ((string)c["cipher"]!).ToUpperInvariant());
});

t.Test("ChaCha20 matches the RFC 8439 2.4.2 test vector", () =>
{
    var key = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
    var nonce = H("000000000000004a00000000");
    var pt = Encoding.ASCII.GetBytes("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.");
    var ct = Crypto.ChaCha20(pt, key, nonce, 1);
    t.Eq(Convert.ToHexString(ct[..16]), "6E2E359A2568F98041BA0728DD0D6981");
    t.Eq(Convert.ToHexString(ct[^2..]), "874D");
});

t.Test("Session opens a Python-sealed packet and seals identically", () =>
{
    var s = v["session"]!;
    using var dev = new ProtoSession(H((string)s["key"]!), H((string)s["nonce"]!), H((string)s["aad"]!));
    t.Eq(Convert.ToHexString(dev.Open(H((string)s["sealed_seq2"]!))!), ((string)s["inner"]!).ToUpperInvariant());
    t.Eq(dev.Open(H((string)s["sealed_seq2"]!)) == null, true, "replay is dropped");
    using var app = new ProtoSession(H((string)s["key"]!), H((string)s["nonce"]!), H((string)s["aad"]!));
    t.Eq(Convert.ToHexString(app.Seal(H((string)s["inner"]!))), ((string)s["sealed_seq2"]!).ToUpperInvariant(), "first send uses seq 2");
});

t.Test("PLAUD.AI file decrypts to the reference Ogg", () =>
{
    using var rsa = Crypto.ImportRsaPrivateKey(privPem);
    t.Eq(Crypto.DecryptRecordingFile(refPlaud, rsa).SequenceEqual(refOgg), true);
});

t.Test("PKCS#1 PEM imports too", () =>
{
    using var rsa = Crypto.ImportRsaPrivateKey(privPem);
    var pkcs1 = rsa.ExportRSAPrivateKeyPem();
    using var again = Crypto.ImportRsaPrivateKey(pkcs1);
    t.Eq(Crypto.DecryptRecordingFile(refPlaud, again).SequenceEqual(refOgg), true);
});

t.Test("Version-2 (ECDH) files are refused with a clear message", () =>
{
    var f = (byte[])refPlaud.Clone(); f[8] = 2;
    using var rsa = Crypto.ImportRsaPrivateKey(privPem);
    var e = t.Throws<CryptoException>(() => Crypto.DecryptRecordingFile(f, rsa));
    t.Eq(e.Message.Contains("version 2"), true);
});

t.Test("Ogg check: whole stream passes, damage fails", () =>
{
    t.Eq(Crypto.IsCompleteOgg(refOgg), true, "whole");
    var bad = (byte[])refOgg.Clone(); bad[bad.Length / 2] ^= 0xFF;
    t.Eq(Crypto.IsCompleteOgg(bad), false, "one byte flipped");
    t.Eq(Crypto.IsCompleteOgg(refOgg.AsSpan(0, refOgg.Length - 1)), false, "cut short");
    t.Eq(Crypto.IsCompleteOgg(ReadOnlySpan<byte>.Empty), false, "empty");
    var noEos = (byte[])refOgg.Clone();
    // Find the last page and clear its end-of-stream flag (its CRC then fails too: still false).
    t.Eq(Crypto.IsCompleteOgg(noEos.AsSpan(0, LastPageStart(noEos))), false, "missing last page");
});

static int LastPageStart(byte[] d)
{
    int last = 0;
    for (int i = 0; i + 4 <= d.Length; i++) if (d[i] == 'O' && d[i + 1] == 'g' && d[i + 2] == 'g' && d[i + 3] == 'S') last = i;
    return last;
}

// ---------- protocol framing ----------

t.Test("Second handshake bytes match the doc (01 01 00 02 00 01 + token)", () =>
{
    var b = Proto.Handshake("abc", 20, second: true);
    t.Eq(Convert.ToHexString(b[..6]), "010100020001");
    t.Eq(Encoding.ASCII.GetString(b[6..]), "abc".PadRight(32, '0'));
    t.Eq(Proto.Handshake("abc", 8, false).Length, 6 + 16, "16-char token below protocol 9");
    t.Eq(Proto.Handshake("abc", 2, false).Length, 5 + 16, "no P byte below protocol 3");
});

t.Test("Serial is found in manufacturer data, byte-aligned", () =>
{
    var md = H("5D00" + "0371" + "0000000000000000" + "881ABCDEF0123456" + "1400");
    t.Eq(Proto.SerialFromManufacturerData(md), "881ABCDEF0123456");
    t.Eq(Proto.SerialFromManufacturerData(H("0881ABCDEF01234560")), null, "not on a byte boundary");
});

t.Test("JWT claims give the region host and the user id", () =>
{
    string B64(string s) => Convert.ToBase64String(Encoding.UTF8.GetBytes(s)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    var tok = "x." + B64("{\"sub\":\"u123\",\"region\":\"aws:ap-southeast-1\"}") + ".y";
    t.Eq(PlaudApi.HostFromToken(tok), "https://api-apse1.plaud.ai");
    t.Eq(PlaudApi.Subject(tok), "u123");
    t.Eq(PlaudApi.HostFromToken("garbage"), "https://api.plaud.ai");
});

// ---------- scanning (Windows delivers advert and scan response separately) ----------

// Manufacturer data as Windows reports it (no company id): model 0x0371 = 881 at bytes 1-2,
// serial at bytes 9-16, protocol 20 at bytes 18-19, per the protocol notes.
static byte[] PlaudMfr(string serial) =>
    Convert.FromHexString("00" + "7103" + "0000000000000000"[..12] + serial + "00" + "1400");
var noUuids = Array.Empty<Guid>();
var noMfr = Array.Empty<(ushort, byte[])>();

t.Test("Scan: serial in the advert, name in the scan response, merged per device", () =>
{
    var s = new ScanTracker();
    var adv = s.Add(0xAABB, null, noUuids, [(ScanTracker.PlaudCompanyId, PlaudMfr("881ABCDEF0123456"))], -60)!;
    var rsp = s.Add(0xAABB, "PLAUD_NOTE", noUuids, noMfr, -61)!;
    t.Eq(ReferenceEquals(adv, rsp), true, "one record per address");
    t.Eq(s.IsPlaud(rsp), true);
    t.Eq(rsp.Serial, "881ABCDEF0123456");
    t.Eq(s.Best()?.Address, 0xAABBUL);
});

t.Test("Scan: scan response first, serial later, still merged", () =>
{
    var s = new ScanTracker();
    s.Add(0x1, "PLAUD NOTE", noUuids, noMfr, -55);
    var d = s.Add(0x1, null, noUuids, [(ScanTracker.PlaudCompanyId, PlaudMfr("881ABCDEF0123456"))], -55)!;
    t.Eq(d.Serial, "881ABCDEF0123456");
    t.Eq(s.Best()?.Address, 0x1UL);
});

t.Test("Scan: Plaud manufacturer data alone is a strong enough signal", () =>
{
    var s = new ScanTracker();
    var d = s.Add(0x2, null, noUuids, [(ScanTracker.PlaudCompanyId, PlaudMfr("881ABCDEF0123456"))], -70)!;
    t.Eq(s.IsPlaud(d), true);
});

t.Test("Scan: a random beacon that happens to contain 881... is not a Plaud", () =>
{
    var s = new ScanTracker();
    var d = s.Add(0x3, null, noUuids, [((ushort)0x004C, Convert.FromHexString("0215881ABCDEF01234560000"))], -40)!;
    t.Eq(s.IsPlaud(d), false, "other company id");
    var d2 = s.Add(0x4, null, noUuids, [(ScanTracker.PlaudCompanyId, Convert.FromHexString("00FFFF881ABCDEF0123456"))], -40)!;
    t.Eq(s.IsPlaud(d2), false, "company 0x005D but no matching model code");
    t.Eq(s.Best(), null);
});

t.Test("Scan: service UUID 0x504C marks a Plaud; known serial is a sure match", () =>
{
    var s = new ScanTracker { KnownSerials = new HashSet<string> { "881ABCDEF0123456" } };
    var d = s.Add(0x5, null, [ScanTracker.ShortUuid(0x504C)], noMfr, -50)!;
    t.Eq(s.IsPlaud(d), true);
    t.Eq(s.IsSureMatch(d), false, "no serial yet");
    s.Add(0x5, null, noUuids, [(ScanTracker.PlaudCompanyId, PlaudMfr("881ABCDEF0123456"))], -50);
    t.Eq(s.IsSureMatch(d), true);
});

t.Test("Scan: the miss message says what was heard", () =>
{
    t.Eq(new ScanTracker().DescribeMiss().Contains("no Bluetooth LE devices"), true);
    var weak = new ScanTracker();
    for (int i = 0; i < 4; i++) weak.Add(0x10303BB35D1C, null, noUuids, noMfr, -94);
    t.Eq(weak.DescribeMiss().Contains("heard almost nothing: 4 packets from 1"), true, "the log from a real PC");
    var s = new ScanTracker();
    for (ulong a = 0x60; a < 0x66; a++) s.Add(a, "Speaker", noUuids, noMfr, -50);
    t.Eq(s.DescribeMiss().Contains("among 6 Bluetooth devices"), true);
    s.Add(0x7, "PLAUD NOTE", noUuids, noMfr, -50);
    t.Eq(s.DescribeMiss().Contains("never showed its serial"), true);
    t.Eq(s.Summary().First().Contains("7 devices"), true);
});

// ---------- against the simulated device ----------

using var userKey = Crypto.ImportRsaPrivateKey(privPem);
using var devicePub = RSA.Create(); devicePub.ImportFromPem(pubPem);
var signature = RandomNumberGenerator.GetBytes(256);
var sigB64 = Convert.ToBase64String(signature);
const string UserId = "a1b2c3d4e5f6";

FakeNotePro NewDevice(Action<FakeNotePro>? configure = null)
{
    var d = new FakeNotePro(devicePub, signature, UserId);
    configure?.Invoke(d);
    // Seven recordings, each a real PLAUD.AI file, so the list spans three packets.
    for (uint i = 0; i < 7; i++) d.Files[1_766_000_000 + i * 600] = refPlaud;
    return d;
}

async Task Connect(FakeNotePro d)
{
    await d.Client.UnlockProtocol20Async(sigB64, userKey, pubPem);
    await d.Client.HandshakeAsync(UserId);
}

await t.TestAsync("Unlock, handshake and list seven recordings over pages", async () =>
{
    var d = NewDevice();
    await Connect(d);
    t.Eq(d.Client.IsReady, true);
    t.Eq(d.Client.PortVersion, 20);
    var list = await d.Client.ListSessionsAsync();
    t.Eq(list.Count, 7);
    t.Eq(list.All(r => r.Size == refPlaud.Length), true);
    t.Eq(d.Rejected, 0, "device authenticated every packet");
});

await t.TestAsync("First bind: the public key is sent after 0xFE11", async () =>
{
    var d = NewDevice(x => x.FirstBind = true);
    await Connect(d);
    t.Eq(d.ReceivedPublicKey, pubPem);
});

await t.TestAsync("Wrong account key fails at once as fatal", async () =>
{
    var d = NewDevice();
    using var other = RSA.Create(2048);
    var e = await t.ThrowsAsync<BleFatalException>(() => d.Client.UnlockProtocol20Async(sigB64, other, pubPem));
    t.Eq(e.Message.Contains("different account"), true);
});

await t.TestAsync("ECC firmware (0xFE30) is refused as fatal", async () =>
{
    var d = NewDevice(x => x.SendEcc = true);
    await t.ThrowsAsync<BleFatalException>(() => d.Client.UnlockProtocol20Async(sigB64, userKey, pubPem));
});

await t.TestAsync("Handshake refused (bound elsewhere) is fatal", async () =>
{
    var d = NewDevice(x => x.HandshakeStatus = 1);
    await d.Client.UnlockProtocol20Async(sigB64, userKey, pubPem);
    var e = await t.ThrowsAsync<BleFatalException>(() => d.Client.HandshakeAsync(UserId));
    t.Eq(e.Message.Contains("status 1"), true);
});

await t.TestAsync("Status, settings, name, clock and events", async () =>
{
    var d = NewDevice();
    var events = new List<DeviceEvent>();
    d.Client.OnEvent = e => { lock (events) events.Add(e); };
    await Connect(d);
    d.PushUnsolicited();                       // an unrequested cmd 141 must not confuse replies
    d.PushEvent(1, 7, 42, 1500, needAck: true);
    await d.Client.SyncClockAsync();
    var st = await d.Client.GetStorageAsync();
    t.Eq(st.Total, 32_000_000_000UL);
    var b = await d.Client.GetBatteryAsync();
    t.Eq(b.Level, 87);
    t.Eq((await d.Client.GetRecordingStateAsync()).State, RecordingKind.Idle);
    t.Eq(await d.Client.ReadSettingAsync(23), 5u);
    t.Eq(await d.Client.WriteSettingAsync(23, 4), 4u);
    t.Eq(await d.Client.ReadSettingAsync(99), null, "setting the device does not have");
    t.Eq(await d.Client.SetDeviceNameAsync("Desk recorder"), "Desk recorder");
    t.Eq(await d.Client.GetDeviceNameAsync(), "Desk recorder");
    t.Eq((await d.Client.GetDeviceStatusAsync()).Length, 4);
    await Task.Delay(100);
    lock (events) t.Eq(events.OfType<DeviceEvent.RecordingDuration>().Single().Milliseconds, 1500u);
    t.Eq(d.EventAcks.Single(), (1, 7), "event acknowledged with type and seq");
    t.Eq(d.Rejected, 0, "ack and commands kept sequence order");
});

await t.TestAsync("Recording control: start, pause, resume, stop adds a file", async () =>
{
    var d = NewDevice();
    await Connect(d);
    var sid = await d.Client.StartRecordingAsync();
    t.Eq((await d.Client.GetRecordingStateAsync()).Recording, true);
    await d.Client.PauseRecordingAsync(sid);
    await d.Client.ResumeRecordingAsync(sid);
    await d.Client.StopRecordingAsync();
    t.Eq((await d.Client.ListSessionsAsync()).Any(r => r.SessionId == sid), true);
});

var work = Path.Combine(Path.GetTempPath(), "plaude-tests-" + Guid.NewGuid().ToString("N")[..8]);
Directory.CreateDirectory(work);

async Task<(DownloadOutcome, string)> Download(FakeNotePro d, uint sid, bool deleteAfter, string? sub = null)
{
    var outDir = Path.Combine(work, sub ?? Guid.NewGuid().ToString("N")[..6]);
    var rec = (await d.Client.ListSessionsAsync()).First(r => r.SessionId == sid);
    var outcome = await RecordingDownloader.DownloadAsync(d.Client, rec, outDir, userKey, deleteAfter,
        reconnect: async () => { d.Reconnect(); await Connect(d); },
        progress: (_, _) => { }, status: _ => { }, log: _ => { });
    return (outcome, outDir);
}

await t.TestAsync("Download: a dropped packet restarts from the last good byte", async () =>
{
    var d = NewDevice(x => x.GapOnFirstSync = 10);
    await Connect(d);
    var sid = d.Files.Keys.First();
    var (outcome, outDir) = await Download(d, sid, deleteAfter: false);
    t.Eq(outcome, DownloadOutcome.Downloaded);
    t.Eq(d.SyncStarts.SequenceEqual([0, 2000]), true, $"sync starts {string.Join(",", d.SyncStarts)}");
    t.Eq(File.ReadAllBytes(RecordingFiles.OggPath(outDir, sid)).SequenceEqual(refOgg), true, "ogg equals reference");
    t.Eq(File.Exists(RecordingFiles.PartPath(outDir, sid)), false, "part file removed");
    t.Eq(d.Files.ContainsKey(sid), true, "device copy kept");
});

await t.TestAsync("Download: a dropped link reconnects and resumes from the part file", async () =>
{
    var d = NewDevice(x => x.DropLinkAfterPackets = 25);
    await Connect(d);
    var sid = d.Files.Keys.First();
    var (outcome, outDir) = await Download(d, sid, deleteAfter: false);
    t.Eq(outcome, DownloadOutcome.Downloaded);
    t.Eq(d.Connects, 2, "reconnected once");
    t.Eq(d.SyncStarts.SequenceEqual([0, 5000]), true, $"sync starts {string.Join(",", d.SyncStarts)}");
    t.Eq(File.ReadAllBytes(RecordingFiles.OggPath(outDir, sid)).SequenceEqual(refOgg), true);
});

await t.TestAsync("Download: a stalled transfer (20 s silence) restarts on the same link", async () =>
{
    var d = NewDevice(x => x.StallAfterPackets = 30);
    await Connect(d);
    var sid = d.Files.Keys.First();
    var (outcome, outDir) = await Download(d, sid, deleteAfter: false);
    t.Eq(outcome, DownloadOutcome.Downloaded);
    t.Eq(d.Connects, 1, "no reconnect needed");
    t.Eq(d.SyncStarts.SequenceEqual([0, 6000]), true, $"sync starts {string.Join(",", d.SyncStarts)}");
    t.Eq(File.ReadAllBytes(RecordingFiles.OggPath(outDir, sid)).SequenceEqual(refOgg), true);
});

await t.TestAsync("Download: resumes a part file left by an earlier run", async () =>
{
    var d = NewDevice();
    await Connect(d);
    var sid = d.Files.Keys.First();
    var outDir = Path.Combine(work, "restart");
    Directory.CreateDirectory(outDir);
    File.WriteAllBytes(RecordingFiles.PartPath(outDir, sid), refPlaud[..6000]);
    var (outcome, _) = await Download(d, sid, deleteAfter: false, sub: "restart");
    t.Eq(outcome, DownloadOutcome.Downloaded);
    t.Eq(d.SyncStarts.SequenceEqual([6000]), true, $"sync starts {string.Join(",", d.SyncStarts)}");
    t.Eq(File.ReadAllBytes(RecordingFiles.OggPath(outDir, sid)).SequenceEqual(refOgg), true);
});

await t.TestAsync("Delete after download removes only a verified, size-matched copy", async () =>
{
    var d = NewDevice();
    await Connect(d);
    var sid = d.Files.Keys.First();
    var (outcome, _) = await Download(d, sid, deleteAfter: true);
    t.Eq(outcome, DownloadOutcome.DownloadedAndDeleted);
    t.Eq(d.Files.ContainsKey(sid), false);
});

await t.TestAsync("Delete after download keeps the device copy on a size mismatch", async () =>
{
    var d = NewDevice(x => x.ListSizeDelta = 200);
    await Connect(d);
    var sid = d.Files.Keys.First();
    var (outcome, _) = await Download(d, sid, deleteAfter: true);
    t.Eq(outcome, DownloadOutcome.KeptOnDevice);
    t.Eq(d.Files.ContainsKey(sid), true);
});

await t.TestAsync("Corrupted transfer fails the Ogg check and deletes nothing", async () =>
{
    var d = NewDevice(x => x.CorruptByteAt = 3000);
    await Connect(d);
    var sid = d.Files.Keys.First();
    await t.ThrowsAsync<IntegrityException>(() => Download(d, sid, deleteAfter: true));
    t.Eq(d.Files.ContainsKey(sid), true, "device copy kept");
});

await t.TestAsync("Cancel stops the transfer and the link still answers", async () =>
{
    var d = NewDevice(x => x.PacketDelayMs = 5);
    await Connect(d);
    var rec = (await d.Client.ListSessionsAsync()).First();
    var pull = d.Client.PullFileAsync(rec);
    await Task.Delay(60);
    d.Client.CancelTransfer();
    await t.ThrowsAsync<BleCancelledException>(() => pull);
    t.Eq(d.StopRequests >= 1, true, "stop sent");
    t.Eq((await d.Client.GetBatteryAsync()).Level, 87, "link answers afterwards");
});

await t.TestAsync("Delete all", async () =>
{
    var d = NewDevice();
    await Connect(d);
    await d.Client.DeleteAllRecordingsAsync();
    t.Eq((await d.Client.ListSessionsAsync()).Count, 0);
});

await t.TestAsync("A device that rejects the signature times out (no hang)", async () =>
{
    var d = NewDevice();
    var wrong = Convert.ToBase64String(RandomNumberGenerator.GetBytes(256));
    var e = await t.ThrowsAsync<BleTimeoutException>(() => d.Client.UnlockProtocol20Async(wrong, userKey, pubPem));
    t.Eq(e.Message.Contains("session key"), true);
});

try { Directory.Delete(work, true); } catch (IOException) { }
return t.Summary();

sealed class Runner
{
    int pass, fail;
    public void Test(string name, Action body)
    {
        try { body(); pass++; Console.WriteLine($"  ok    {name}"); }
        catch (Exception e) { fail++; Console.WriteLine($"  FAIL  {name}\n        {e.GetType().Name}: {e.Message}"); }
    }
    public async Task TestAsync(string name, Func<Task> body)
    {
        try
        {
            var run = body();
            if (await Task.WhenAny(run, Task.Delay(60_000)) != run) throw new TimeoutException("test hung");
            await run;
            pass++; Console.WriteLine($"  ok    {name}");
        }
        catch (Exception e) { fail++; Console.WriteLine($"  FAIL  {name}\n        {e.GetType().Name}: {e.Message}"); }
    }
    public void Eq<T>(T got, T want, string? what = null)
    {
        if (!EqualityComparer<T>.Default.Equals(got, want))
            throw new Exception($"{what ?? "value"}: got {got}, want {want}");
    }
    public E Throws<E>(Action a) where E : Exception
    {
        try { a(); } catch (E e) { return e; }
        throw new Exception($"expected {typeof(E).Name}");
    }
    public async Task<E> ThrowsAsync<E>(Func<Task> a) where E : Exception
    {
        try { await a(); } catch (E e) { return e; }
        throw new Exception($"expected {typeof(E).Name}");
    }
    public int Summary()
    {
        Console.WriteLine($"\n{pass} passed, {fail} failed");
        return fail == 0 ? 0 : 1;
    }
}
