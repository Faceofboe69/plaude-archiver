using System.Security.Cryptography;
using System.Text;

namespace PlaudeArchiver.Core;

public sealed class CryptoException(string message) : Exception(message);

public static class Crypto
{
    // ---- base64url ----

    public static byte[]? Base64UrlDecode(string s)
    {
        var t = s.Trim().Replace('-', '+').Replace('_', '/');
        while (t.Length % 4 != 0) t += "=";
        try { return Convert.FromBase64String(t); } catch (FormatException) { return null; }
    }

    // ---- Fernet (replies sent with x-encrypt-response: 1) ----
    // Key built into the Plaud app (class wng). 32 bytes: HMAC key [0:16], AES key [16:32].

    public static readonly byte[] FernetKey = Base64UrlDecode("8rRmMCskL3NaUiGr-UsmEEeI8NKH-ZfeGbpRGqSLpuI=")!;

    public static byte[] FernetDecrypt(string token)
    {
        var raw = Base64UrlDecode(token) ?? throw new CryptoException("Fernet: bad base64");
        if (raw.Length < 73 || raw[0] != 0x80) throw new CryptoException("Fernet: bad version/length");
        var body = raw.AsSpan(0, raw.Length - 32);
        var mac = raw.AsSpan(raw.Length - 32);
        var expect = HMACSHA256.HashData(FernetKey.AsSpan(0, 16), body);
        if (!CryptographicOperations.FixedTimeEquals(expect, mac)) throw new CryptoException("Fernet: HMAC check failed");
        var iv = raw.AsSpan(9, 16).ToArray();
        var ct = raw.AsSpan(25, raw.Length - 32 - 25).ToArray();
        using var aes = Aes.Create();
        aes.Key = FernetKey.AsSpan(16, 16).ToArray();
        try { return aes.DecryptCbc(ct, iv, PaddingMode.PKCS7); }
        catch (CryptographicException e) { throw new CryptoException("AES-CBC failed: " + e.Message); }
    }

    // ---- RSA (gen_key returns a PKCS#8 PEM; PKCS#1 PEM is accepted too) ----

    public static RSA ImportRsaPrivateKey(string pem)
    {
        var rsa = RSA.Create();
        try { rsa.ImportFromPem(pem); }
        catch (Exception e) when (e is ArgumentException or CryptographicException)
        {
            rsa.Dispose();
            throw new CryptoException("RSA import failed: " + e.Message);
        }
        return rsa;
    }

    public static byte[] RsaDecryptPkcs1(byte[] cipher, RSA key)
    {
        try { return key.Decrypt(cipher, RSAEncryptionPadding.Pkcs1); }
        catch (CryptographicException e) { throw new CryptoException("RSA decrypt failed: " + e.Message); }
    }

    // ---- plain ChaCha20 (RFC 8439, no Poly1305) for recording content (fem.a.a) ----
    // 32-byte key, 12-byte nonce, 32-bit block counter. .NET has no raw ChaCha20, so it is here.

    static uint Rotl(uint x, int n) => (x << n) | (x >> (32 - n));

    static void QuarterRound(Span<uint> s, int a, int b, int c, int d)
    {
        s[a] += s[b]; s[d] = Rotl(s[d] ^ s[a], 16);
        s[c] += s[d]; s[b] = Rotl(s[b] ^ s[c], 12);
        s[a] += s[b]; s[d] = Rotl(s[d] ^ s[a], 8);
        s[c] += s[d]; s[b] = Rotl(s[b] ^ s[c], 7);
    }

    static void ChaChaBlock(ReadOnlySpan<uint> key, uint counter, ReadOnlySpan<uint> nonce, Span<byte> output)
    {
        Span<uint> state = stackalloc uint[16];
        state[0] = 0x61707865; state[1] = 0x3320646e; state[2] = 0x79622d32; state[3] = 0x6b206574;
        for (int i = 0; i < 8; i++) state[4 + i] = key[i];
        state[12] = counter;
        for (int i = 0; i < 3; i++) state[13 + i] = nonce[i];
        Span<uint> w = stackalloc uint[16];
        state.CopyTo(w);
        for (int i = 0; i < 10; i++)
        {
            QuarterRound(w, 0, 4, 8, 12); QuarterRound(w, 1, 5, 9, 13);
            QuarterRound(w, 2, 6, 10, 14); QuarterRound(w, 3, 7, 11, 15);
            QuarterRound(w, 0, 5, 10, 15); QuarterRound(w, 1, 6, 11, 12);
            QuarterRound(w, 2, 7, 8, 13); QuarterRound(w, 3, 4, 9, 14);
        }
        for (int i = 0; i < 16; i++)
        {
            uint v = w[i] + state[i];
            output[i * 4] = (byte)v; output[i * 4 + 1] = (byte)(v >> 8);
            output[i * 4 + 2] = (byte)(v >> 16); output[i * 4 + 3] = (byte)(v >> 24);
        }
    }

    public static byte[] ChaCha20(ReadOnlySpan<byte> data, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, uint counter)
    {
        if (key.Length != 32) throw new CryptoException("ChaCha20: key must be 32 bytes");
        if (nonce.Length != 12) throw new CryptoException("ChaCha20: nonce must be 12 bytes");
        Span<uint> k = stackalloc uint[8];
        Span<uint> n = stackalloc uint[3];
        for (int i = 0; i < 8; i++) k[i] = BitConverter.ToUInt32(key.Slice(i * 4, 4));
        for (int i = 0; i < 3; i++) n[i] = BitConverter.ToUInt32(nonce.Slice(i * 4, 4));
        if (!BitConverter.IsLittleEndian) throw new PlatformNotSupportedException("big-endian host");
        var output = new byte[data.Length];
        Span<byte> ks = stackalloc byte[64];
        uint block = counter;
        for (int off = 0; off < data.Length; off += 64)
        {
            ChaChaBlock(k, block, n, ks);
            int end = Math.Min(64, data.Length - off);
            for (int i = 0; i < end; i++) output[off + i] = (byte)(data[off + i] ^ ks[i]);
            block = unchecked(block + 1);
        }
        return output;
    }

    // ---- a whole recording file ("PLAUD.AI", version 1) -> Ogg Opus ----

    public static readonly byte[] PlaudMagic = Encoding.ASCII.GetBytes("PLAUD.AI");

    public static bool HasPlaudMagic(ReadOnlySpan<byte> data) =>
        data.Length >= 8 && data[..8].SequenceEqual(PlaudMagic);

    public static byte[] DecryptRecordingFile(byte[] data, RSA privateKey)
    {
        if (data.Length < 512 || !HasPlaudMagic(data)) throw new CryptoException("not a PLAUD.AI file");
        int version = Wire.Le16(data, 8);
        if (version != 1)
            throw new CryptoException($"header version {version} not supported (version 2 = ECDH, protocol 30)");
        int headerSize = Wire.Le16(data, 10);
        if (headerSize < 512 || headerSize > data.Length) throw new CryptoException($"bad header size {headerSize}");
        uint counter = Wire.Le32(data, 128);
        var nonce = data.AsSpan(132, 12);
        var keyCipher = data.AsSpan(256, 256).ToArray();
        var contentKey = RsaDecryptPkcs1(keyCipher, privateKey);
        if (contentKey.Length > 32) contentKey = contentKey[^32..];   // firmware anomaly fallback
        if (contentKey.Length != 32) throw new CryptoException("content key wrong length");
        return ChaCha20(data.AsSpan(headerSize), contentKey, nonce, counter);
    }

    // ---- Ogg integrity ----
    // True when `data` is a whole Ogg stream: pages back to back to the last byte, every page's
    // CRC-32 correct, and the last page marked end-of-stream. The recording cipher (ChaCha20) has
    // no authentication tag, so a damaged download still "decrypts"; this is the check that a
    // local copy is safe before the device's copy is deleted.
    public static bool IsCompleteOgg(ReadOnlySpan<byte> d)
    {
        int i = 0;
        byte lastHeaderType = 0;
        while (i < d.Length)
        {
            if (i + 27 > d.Length || d[i] != 0x4F || d[i + 1] != 0x67 || d[i + 2] != 0x67 || d[i + 3] != 0x53) return false;
            int segments = d[i + 26];
            if (i + 27 + segments > d.Length) return false;
            int body = 0;
            for (int s = 0; s < segments; s++) body += d[i + 27 + s];
            int size = 27 + segments + body;
            if (i + size > d.Length) return false;
            uint stored = (uint)(d[i + 22] | d[i + 23] << 8 | d[i + 24] << 16 | d[i + 25] << 24);
            uint crc = 0;
            for (int k = i; k < i + size; k++)
            {
                byte b = (k >= i + 22 && k < i + 26) ? (byte)0 : d[k];   // the CRC field counts as zero
                crc = (crc << 8) ^ OggCrcTable[(int)((crc >> 24) ^ b)];
            }
            if (crc != stored) return false;
            lastHeaderType = d[i + 5];
            i += size;
        }
        return d.Length > 0 && (lastHeaderType & 0x04) != 0;
    }

    // CRC-32 with polynomial 0x04C11DB7, not reflected, initial value 0 (the Ogg spec).
    static readonly uint[] OggCrcTable = Enumerable.Range(0, 256).Select(n =>
    {
        uint c = (uint)n << 24;
        for (int k = 0; k < 8; k++) c = (c & 0x8000_0000) != 0 ? (c << 1) ^ 0x04C1_1DB7 : c << 1;
        return c;
    }).ToArray();
}
