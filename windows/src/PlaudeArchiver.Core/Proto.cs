using System.Security.Cryptography;
using System.Text;

namespace PlaudeArchiver.Core;

// Little-endian readers and writers.
public static class Wire
{
    public static ushort Le16(ReadOnlySpan<byte> d, int o) => (ushort)(d[o] | d[o + 1] << 8);
    public static uint Le32(ReadOnlySpan<byte> d, int o) => (uint)(d[o] | d[o + 1] << 8 | d[o + 2] << 16 | d[o + 3] << 24);
    public static ulong Le64(ReadOnlySpan<byte> d, int o)
    {
        ulong v = 0;
        for (int k = 0; k < 8; k++) v |= (ulong)d[o + k] << (8 * k);
        return v;
    }
    public static byte[] U16(ushort v) => [(byte)v, (byte)(v >> 8)];
    public static byte[] U32(uint v) => [(byte)v, (byte)(v >> 8), (byte)(v >> 16), (byte)(v >> 24)];
    public static string Hex(ReadOnlySpan<byte> d) => Convert.ToHexString(d).ToLowerInvariant();
}

// Tinnotech BLE SDK wire protocol (com.tinnotech.penblesdk). Little-endian throughout.
public static class Proto
{
    // GATT UUIDs (16-bit forms) for the Plaud service.
    public const ushort Service = 0x1910;
    public const ushort NotifyChar = 0x2BB0;   // device -> app
    public const ushort WriteChar = 0x2BB1;    // app -> device
    public const ushort AdvertService = 0x504C;

    public const ushort CMD_HANDSHAKE = 1;
    public const ushort CMD_GET_SSN = 2;
    public const ushort CMD_GET_STATE = 3;        // GetStateRsp: state code, key state, session id
    public const ushort CMD_TIME_SYNC = 4;        // [unix u32][tz hours i8][tz minutes i8]
    public const ushort CMD_GET_STORAGE = 6;      // StorageRsp: free / total / duration
    public const ushort CMD_SETTING = 8;          // common settings: [action u8][setting u16][value u32]
    public const ushort CMD_GET_BATTERY = 9;      // BattStatusRsp: charging + level
    public const ushort CMD_EVENT = 19;           // device -> app event push; app -> device ack
    public const ushort CMD_RECORD_START = 20;
    public const ushort CMD_RECORD_PAUSE = 21;
    public const ushort CMD_RECORD_RESUME = 22;
    public const ushort CMD_RECORD_STOP = 23;
    public const ushort CMD_GET_REC_SESSIONS = 26;
    public const ushort CMD_SYNC_FILE_START = 28;
    public const ushort CMD_SYNC_FILE_TAIL = 29;  // reply; as a request, 29 stops the transfer
    public const ushort CMD_SYNC_FILE_STOP = 29;
    public const ushort CMD_SYNC_FILE_STOP_RSP = 30;
    public const ushort CMD_DELETE_FILE = 30;     // send with session id; reply is CMD_DELETE_FILE_RSP
    public const ushort CMD_DELETE_FILE_RSP = 31; // SyncRecFileDelRsp: status (0 = deleted)
    public const ushort CMD_CLEAR_ALL_FILES = 104;
    public const ushort CMD_SET_NAME = 107;       // reply is CMD_GET_NAME
    public const ushort CMD_GET_NAME = 108;
    public const ushort CMD_DEVICE_STATUS = 141;
    public const ushort CMD_OTA_INFO = 151;
    public const ushort FE10 = 0xFE10;   // app -> device: SN signature
    public const ushort FE11 = 0xFE11;   // device -> app: send your public key
    public const ushort FE12 = 0xFE12;   // session secret / public-key carrier
    public const ushort FE30 = 0xFE30;   // ECC start (protocol 30) -> unsupported here

    // [0x01][cmd u16][params]
    public static byte[] Command(ushort cmd, params byte[][] parts)
    {
        var list = new List<byte>(3 + parts.Sum(p => p.Length)) { 0x01 };
        list.AddRange(Wire.U16(cmd));
        foreach (var p in parts) list.AddRange(p);
        return list.ToArray();
    }

    // bxa.y(): [01][01 00][02 00][P if pv>=3][token padded to 16 or 32 ASCII chars]
    public static byte[] Handshake(string token, int portVersion, bool second)
    {
        int n = portVersion >= 9 ? 32 : 16;
        var t = Encoding.UTF8.GetBytes(token).ToList();
        while (t.Count < n) t.Add(0x30);   // '0' padding
        var body = new List<byte> { 0x02, 0x00 };
        if (portVersion >= 3) body.Add(second ? (byte)1 : (byte)0);
        body.AddRange(t.Take(n));
        return Command(CMD_HANDSHAKE, body.ToArray());
    }

    // eda: [now u32][start session u32][flag u8]
    public static byte[] SessionList(uint start = 0, byte flag = 0, DateTimeOffset? now = null)
    {
        uint t = (uint)(now ?? DateTimeOffset.UtcNow).ToUnixTimeSeconds();
        return Command(CMD_GET_REC_SESSIONS, Wire.U32(t), Wire.U32(start), [flag]);
    }

    // ybm: [session u32][start offset u32][end offset u32]
    public static byte[] SyncStart(uint session, uint start, uint end) =>
        Command(CMD_SYNC_FILE_START, Wire.U32(session), Wire.U32(start), Wire.U32(end));

    // [cmd u16][total u8][index u8][<=100 bytes] used for FE10/FE12 chunks.
    public static byte[] FeChunk(ushort cmd, int total, int index, ReadOnlySpan<byte> slice)
    {
        var b = new byte[4 + slice.Length];
        b[0] = (byte)cmd; b[1] = (byte)(cmd >> 8); b[2] = (byte)total; b[3] = (byte)index;
        slice.CopyTo(b.AsSpan(4));
        return b;
    }

    public static ushort CmdOf(ReadOnlySpan<byte> pkt) => (ushort)(pkt[1] | pkt[2] << 8);
    public static bool IsCommand(ReadOnlySpan<byte> pkt, ushort cmd) => pkt.Length >= 3 && pkt[0] == 1 && CmdOf(pkt) == cmd;

    // The serial is 8 bytes inside the manufacturer data; its uppercase hex is the serial string
    // and starts with the 3-digit model code (881 = Note Pro, 888 Note, 880/882 Pin, 860 One).
    public static string? SerialFromManufacturerData(ReadOnlySpan<byte> data)
    {
        var hex = Convert.ToHexString(data);
        string[] models = ["881", "888", "880", "882", "860"];
        for (int i = 0; i + 16 <= hex.Length; i += 2)   // stay byte-aligned
        {
            var window = hex.Substring(i, 16);
            if (models.Any(window.StartsWith)) return window;
        }
        return null;
    }
}

// Protocol-20 encrypted session: ChaCha20-Poly1305 over (seq u32 || packet), fixed nonce + AAD.
public sealed class ProtoSession : IDisposable
{
    readonly ChaCha20Poly1305 aead;
    readonly byte[] nonce;
    readonly byte[] aad;
    uint txSeq = 1;    // the first packet sent uses 2 (g03.M pre-increment)
    long rxSeq = -1;

    public ProtoSession(byte[] key, byte[] nonce, byte[] aad)
    {
        aead = new ChaCha20Poly1305(key);
        this.nonce = nonce;
        this.aad = aad;
    }

    public byte[] Seal(ReadOnlySpan<byte> plaintext)
    {
        txSeq = unchecked(txSeq + 1);
        var framed = new byte[4 + plaintext.Length];
        Wire.U32(txSeq).CopyTo(framed, 0);
        plaintext.CopyTo(framed.AsSpan(4));
        var outp = new byte[framed.Length + 16];   // the device expects ct || tag with the fixed nonce
        aead.Encrypt(nonce, framed, outp.AsSpan(0, framed.Length), outp.AsSpan(framed.Length), aad);
        return outp;
    }

    // The inner packet, or null if it is a replay or cannot be authenticated.
    public byte[]? Open(ReadOnlySpan<byte> data)
    {
        if (data.Length < 16) return null;
        var plain = new byte[data.Length - 16];
        try { aead.Decrypt(nonce, data[..^16], data[^16..], plain, aad); }
        catch (CryptographicException) { return null; }
        if (plain.Length < 4) return null;
        long seq = Wire.Le32(plain, 0);
        if (seq <= rxSeq) return null;
        rxSeq = seq;
        return plain[4..];
    }

    // Checks the tail of the unwrapped session secret: it must decrypt to "PLAUD.AI".
    public static bool VerifyTail(byte[] key, byte[] nonce, byte[] aad, ReadOnlySpan<byte> tail)
    {
        if (tail.Length < 16) return true;   // nothing to check (matches the Swift app)
        using var a = new ChaCha20Poly1305(key);
        var plain = new byte[tail.Length - 16];
        try { a.Decrypt(nonce, tail[..^16], tail[^16..], plain, aad); }
        catch (CryptographicException) { return false; }
        return plain.AsSpan().SequenceEqual(Crypto.PlaudMagic);
    }

    public void Dispose() => aead.Dispose();
}
