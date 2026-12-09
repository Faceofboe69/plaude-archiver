using System.Security.Cryptography;
using System.Text;
using System.Threading.Channels;
using PlaudeArchiver.Core;

namespace PlaudeArchiver.Tests;

// A simulated Plaud Note Pro on protocol 20, built from PLAUD_NOTE_PRO_PROTOCOL.md and the
// observed packets in it. It sits behind IBleLink exactly where the WinRT transport sits.
sealed class FakeNotePro : IBleLink
{
    public bool IsConnected { get; private set; } = true;
    public DeviceClient Client { get; }

    // Options.
    public bool FirstBind;                 // answer 0xFE11 and wait for the public key
    public bool SendEcc;                   // answer the signature with 0xFE30
    public int GapOnFirstSync = -1;        // drop this data packet index once
    public int DropLinkAfterPackets = -1;  // on the first sync, drop the link after this many data packets
    public int CorruptByteAt = -1;         // flip one byte of every transfer at this file offset
    public int StallAfterPackets = -1;     // on the first sync, go silent (link stays up) after this many packets
    public int PacketDelayMs;              // per data packet, to give cancel something to stop
    public int ListSizeDelta;              // added to every size reported after the first download
    public int HandshakeStatus;            // 0 = ok

    // Observations.
    public readonly List<int> SyncStarts = [];
    public readonly List<(int Type, int Seq)> EventAcks = [];
    public int StopRequests;
    public int Rejected;                   // packets the device could not authenticate
    public string? ReceivedPublicKey;
    public int Connects = 1;

    readonly RSA userPublicKey;
    readonly byte[] expectedSignature;
    readonly string expectedToken;
    public readonly SortedDictionary<uint, byte[]> Files = [];
    readonly Dictionary<ushort, uint> settings = new() { [49] = 0, [23] = 5, [32] = 0, [20] = 12, [24] = 0, [15] = 0 };
    string name = "PLAUD NOTE";
    bool recording;
    uint recordingSession;
    int downloadsCompleted;

    readonly Channel<byte[]> outbox = Channel.CreateUnbounded<byte[]>(new UnboundedChannelOptions { SingleReader = true });
    readonly object sealLock = new();
    ProtoSession? session;
    readonly List<byte> sigChunks = [];
    readonly List<byte> pubChunks = [];
    volatile bool stopStreaming;
    int queued;   // packets written to the outbox and not yet delivered
    bool firstSyncDone;

    public FakeNotePro(RSA userPublicKey, byte[] signature, string userId)
    {
        this.userPublicKey = userPublicKey;
        expectedSignature = signature;
        expectedToken = userId.PadRight(32, '0')[..32];
        Client = new DeviceClient(this);
        _ = Task.Run(PumpAsync);
    }

    async Task PumpAsync()
    {
        await foreach (var pkt in outbox.Reader.ReadAllAsync())
        {
            if (IsConnected) Client.OnNotification(pkt);
            Interlocked.Decrement(ref queued);
        }
    }

    // Device -> app. Encrypted once the session is up; sealing and queueing stay in order.
    void Notify(byte[] inner)
    {
        lock (sealLock)
        {
            var wire = session?.Seal(inner) ?? inner;
            Interlocked.Increment(ref queued);
            outbox.Writer.TryWrite(wire);
        }
    }

    static byte[] Rsp(ushort cmd, params byte[][] parts) => Proto.Command(cmd, parts);

    // The link drops (out of range): the transport would tear down and reset the client.
    public void DropLink()
    {
        IsConnected = false;
        stopStreaming = true;
        Client.Reset();
    }

    // A fresh connection: the device forgets the session and waits for the signature again.
    public void Reconnect()
    {
        Client.Reset();
        lock (sealLock) { session?.Dispose(); session = null; }
        sigChunks.Clear(); pubChunks.Clear();
        IsConnected = true;
        Connects++;
    }

    public Task WriteAsync(byte[] payload)
    {
        if (!IsConnected) throw new BleException("not connected");
        if (session == null) Prehandshake(payload);
        else
        {
            var inner = session.Open(payload);
            if (inner == null) { Rejected++; return Task.CompletedTask; }
            Command(inner);
        }
        return Task.CompletedTask;
    }

    void Prehandshake(byte[] p)
    {
        if (p.Length < 4) return;
        ushort cmd = Wire.Le16(p, 0);
        int total = p[2], index = p[3];
        if (cmd == Proto.FE10)
        {
            if (index == 0) sigChunks.Clear();
            sigChunks.AddRange(p.Skip(4));
            if (index != total - 1) return;   // a Note Pro only answers the last chunk
            if (SendEcc) { Notify([0x30, 0xFE, 2]); return; }
            if (!sigChunks.SequenceEqual(expectedSignature)) return;   // goes quiet
            if (FirstBind && ReceivedPublicKey == null) { Notify([0x11, 0xFE]); return; }
            SendSecret();
        }
        else if (cmd == Proto.FE12)
        {
            if (index == 0) pubChunks.Clear();
            pubChunks.AddRange(p.Skip(4));
            if (index != total - 1) return;
            ReceivedPublicKey = Encoding.UTF8.GetString(pubChunks.ToArray());
            SendSecret();
        }
    }

    void SendSecret()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var aad = RandomNumberGenerator.GetBytes(12);
        var check = new byte[8 + 16];
        using (var a = new ChaCha20Poly1305(key))
            a.Encrypt(nonce, Crypto.PlaudMagic, check.AsSpan(0, 8), check.AsSpan(8), aad);
        var secret = key.Concat(nonce).Concat(aad).Concat(check).ToArray();
        var blob = userPublicKey.Encrypt(secret, RSAEncryptionPadding.Pkcs1);
        int n = (blob.Length + 99) / 100;
        for (int i = 0; i < n; i++)
            Notify(Proto.FeChunk(Proto.FE12, n, i, blob.AsSpan(i * 100, Math.Min(100, blob.Length - i * 100))));
        lock (sealLock) session = new ProtoSession(key, nonce, aad);
    }

    // Push an event the way the firmware does: [01][13 00][type][seq][needAck][3 bytes][sid][value].
    public void PushEvent(int type, ushort seq, uint sid, uint value, bool needAck) =>
        Notify(Rsp(Proto.CMD_EVENT, Wire.U16((ushort)type), Wire.U16(seq), [(byte)(needAck ? 1 : 0), 0, 0, 0],
                   Wire.U32(sid), Wire.U32(value)));

    public void PushUnsolicited() => Notify(Rsp(Proto.CMD_DEVICE_STATUS, [0, 0, 0, 0]));

    uint ReportedSize(uint sid) => (uint)(Files[sid].Length + (downloadsCompleted > 0 ? ListSizeDelta : 0));

    void Command(byte[] p)
    {
        if (p.Length < 3 || p[0] != 1) return;
        ushort cmd = Proto.CmdOf(p);
        var a = p.AsSpan(3);
        switch (cmd)
        {
            case Proto.CMD_HANDSHAKE:
            {
                var token = Encoding.ASCII.GetString(p, 6, p.Length - 6);
                int status = HandshakeStatus != 0 ? HandshakeStatus : (token == expectedToken ? 0 : 1);
                Notify(Rsp(cmd, [(byte)status], Wire.U16(20), [5, 0x1e, 1, 1, 0, 1, 0x56, 0, 7, 1]));
                break;
            }
            case Proto.CMD_TIME_SYNC: Notify(Rsp(cmd, [0])); break;
            case Proto.CMD_GET_STORAGE:
                Notify(Rsp(cmd, BitConverter.GetBytes(30_000_000_000UL), BitConverter.GetBytes(32_000_000_000UL), BitConverter.GetBytes(3600UL)));
                break;
            case Proto.CMD_GET_BATTERY: Notify(Rsp(cmd, [0, 87])); break;
            case Proto.CMD_GET_STATE:
                Notify(Rsp(cmd, Wire.U32(recording ? 4099u : 0u), [0, (byte)(recording ? 1 : 0), 0, 0], Wire.U32(recordingSession)));
                break;
            case Proto.CMD_GET_REC_SESSIONS:
            {
                var echo = a[..4].ToArray();
                var ids = Files.Keys.ToList();
                if (ids.Count == 0) { Notify(Rsp(cmd, echo, Wire.U16(0), Wire.U16(0))); break; }
                for (int i = 0; i < ids.Count; i += 3)   // three entries per packet
                {
                    var entries = ids.Skip(i).Take(3).SelectMany(s => Wire.U32(s).Concat(Wire.U32(ReportedSize(s))).Concat(new byte[] { 0, 0 })).ToArray();
                    Notify(Rsp(cmd, echo, Wire.U16((ushort)ids.Count), Wire.U16((ushort)i), entries));
                }
                break;
            }
            case Proto.CMD_SYNC_FILE_START:
            {
                uint sid = Wire.Le32(a, 0), start = Wire.Le32(a, 4);
                SyncStarts.Add((int)start);
                if (!Files.TryGetValue(sid, out var file) || recording) { Notify(Rsp(cmd, Wire.U32(sid), [1])); break; }
                Notify(Rsp(cmd, Wire.U32(sid), [0]));
                stopStreaming = false;
                bool first = !firstSyncDone;
                firstSyncDone = true;
                _ = Task.Run(() => StreamAsync(sid, file, (int)start, first));
                break;
            }
            case Proto.CMD_SYNC_FILE_STOP:
                StopRequests++;
                stopStreaming = true;
                Notify(Rsp(Proto.CMD_SYNC_FILE_STOP_RSP));
                break;
            case Proto.CMD_DELETE_FILE:
            {
                uint sid = Wire.Le32(a, 0);
                Notify(Rsp(Proto.CMD_DELETE_FILE_RSP, Wire.U32(sid), [(byte)(Files.Remove(sid) ? 0 : 1)]));
                break;
            }
            case Proto.CMD_CLEAR_ALL_FILES: Files.Clear(); Notify(Rsp(cmd, [0])); break;
            case Proto.CMD_SETTING:
            {
                ushort id = Wire.Le16(a, 1);
                if (a[0] == 2 && settings.ContainsKey(id)) settings[id] = Wire.Le32(a, 3);
                Notify(Rsp(cmd, Wire.U16(id), Wire.U32(settings.TryGetValue(id, out var v) ? v : 0xFFFF_FFFF)));
                break;
            }
            case Proto.CMD_SET_NAME:
                name = Encoding.UTF8.GetString(a.ToArray().TakeWhile(b => b != 0).ToArray());
                goto case Proto.CMD_GET_NAME;
            case Proto.CMD_GET_NAME:
            {
                var bytes = new byte[32];
                Encoding.UTF8.GetBytes(name).CopyTo(bytes, 0);
                Notify(Rsp(Proto.CMD_GET_NAME, bytes));
                break;
            }
            case Proto.CMD_DEVICE_STATUS: Notify(Rsp(cmd, [1, 2, 3, 4])); break;
            case Proto.CMD_OTA_INFO: Notify(Rsp(cmd, Wire.U32(0), Wire.U32(0), Wire.U32(0), Wire.U32(0))); break;
            case Proto.CMD_RECORD_START:
                recording = true; recordingSession = (uint)DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                Notify(Rsp(cmd, Wire.U32(recordingSession), Wire.U32(recordingSession), [0]));
                break;
            case Proto.CMD_RECORD_PAUSE:
            case Proto.CMD_RECORD_RESUME:
                Notify(Rsp(cmd, Wire.U32(recordingSession), [0]));
                break;
            case Proto.CMD_RECORD_STOP:
                recording = false;
                Files[recordingSession] = RandomNumberGenerator.GetBytes(4000);
                Notify(Rsp(cmd, Wire.U32(recordingSession), [0, 1], Wire.U32(4000)));
                break;
            case Proto.CMD_EVENT:
                EventAcks.Add((Wire.Le16(a, 0), Wire.Le16(a, 2)));
                break;
        }
    }

    async Task StreamAsync(uint sid, byte[] file, int start, bool first)
    {
        const int Chunk = 200;
        int sent = 0;
        try
        {
        for (int off = start, idx = 0; off < file.Length; off += Chunk, idx++)
        {
            if (stopStreaming || !IsConnected) return;
            if (first && idx == GapOnFirstSync) continue;
            if (first && DropLinkAfterPackets >= 0 && sent == DropLinkAfterPackets)
            {
                // Let the app take what was already on the air, then the link goes.
                while (Volatile.Read(ref queued) > 0) await Task.Delay(1);
                await Task.Delay(30);
                DropLink();
                return;
            }
            if (first && sent == StallAfterPackets) return;
            var data = file.AsSpan(off, Math.Min(Chunk, file.Length - off)).ToArray();
            if (CorruptByteAt >= off && CorruptByteAt < off + data.Length) data[CorruptByteAt - off] ^= 0xFF;
            // Data packet: [02][session u32][offset u32][len u8][bytes].
            Notify([2, .. Wire.U32(sid), .. Wire.U32((uint)off), (byte)data.Length, .. data]);
            sent++;
            if (PacketDelayMs > 0) await Task.Delay(PacketDelayMs);
        }
        if (stopStreaming || !IsConnected) return;
        Notify(Rsp(Proto.CMD_SYNC_FILE_TAIL, Wire.U32(sid), [0xFF, 0xFF]));
        downloadsCompleted++;
        }
        catch (Exception e) { Console.WriteLine("    FAKE DEVICE STREAM CRASHED: " + e); throw; }
    }
}
