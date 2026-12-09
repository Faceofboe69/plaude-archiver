using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace PlaudeArchiver;

// Persisted state in %APPDATA%\PlaudeArchiver\state.dat, encrypted with DPAPI for the current
// Windows user. The RSA private key is the one secret worth protecting; nothing is stored in the clear.
sealed class Store
{
    public string? UserToken { get; set; }          // UT token (pld_ut cookie), used for sn-sign / gen_key
    public string ApiHost { get; set; } = "https://api.plaud.ai";
    public string? DevicePrivatePem { get; set; }   // RSA private key from gen_key (PKCS#8 PEM)
    public string? DevicePublicPem { get; set; }
    public Dictionary<string, string> SnSignatures { get; set; } = [];   // serial -> base64 signature
    public string? DownloadDir { get; set; }        // where recordings are saved
    public bool DeleteAfterSync { get; set; }       // delete each recording from the device after a verified download
    public string? LastSerial { get; set; }         // last serial seen, so a reconnect works even if the advert omits it
    public ulong? KnownAddress { get; set; }        // Bluetooth address of the last device that completed a handshake

    public static string Dir => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "PlaudeArchiver");
    public static string WebViewDir => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "PlaudeArchiver", "WebView2");
    public static string LogPath => Path.Combine(Dir, "log.txt");
    static string FilePath => Path.Combine(Dir, "state.dat");

    public static Store Load()
    {
        try
        {
            if (!File.Exists(FilePath)) return new Store();
            var plain = Dpapi.Unprotect(File.ReadAllBytes(FilePath));
            return JsonSerializer.Deserialize<Store>(plain) ?? new Store();
        }
        catch (Exception e)
        {
            Log($"state could not be read ({e.Message}); starting fresh");
            return new Store();
        }
    }

    public void Save()
    {
        try
        {
            Directory.CreateDirectory(Dir);
            var sealedBytes = Dpapi.Protect(JsonSerializer.SerializeToUtf8Bytes(this));
            var tmp = FilePath + ".tmp";
            File.WriteAllBytes(tmp, sealedBytes);
            File.Move(tmp, FilePath, overwrite: true);
        }
        catch (Exception e) { Log($"state could not be saved: {e.Message}"); }
    }

    static readonly object LogLock = new();

    // Append a timestamped line to log.txt for diagnosis. Never log tokens or keys.
    public static void Log(string s)
    {
        try
        {
            lock (LogLock)
            {
                Directory.CreateDirectory(Dir);
                var info = new FileInfo(LogPath);
                if (info.Exists && info.Length > 2_000_000) File.Move(LogPath, Path.Combine(Dir, "log.old.txt"), overwrite: true);
                File.AppendAllText(LogPath, DateTime.Now.ToString("yyyy-MM-dd'T'HH:mm:ss.fffzzz") + "  " + s + Environment.NewLine);
            }
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    [JsonIgnore]
    public string DefaultDownloadDir => DownloadDir ?? Path.Combine(KnownFolders.Downloads, "Plaude Recordings");

    [JsonIgnore]
    public bool HaveKeys => DevicePrivatePem != null && SnSignatures.Count > 0;
}

// Windows Data Protection API, current-user scope. P/Invoke keeps the app free of extra packages.
static class Dpapi
{
    [StructLayout(LayoutKind.Sequential)]
    struct DataBlob { public int cbData; public IntPtr pbData; }

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool CryptProtectData(ref DataBlob dataIn, string? description, ref DataBlob entropy,
                                        IntPtr reserved, IntPtr prompt, int flags, out DataBlob dataOut);

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool CryptUnprotectData(ref DataBlob dataIn, IntPtr description, ref DataBlob entropy,
                                          IntPtr reserved, IntPtr prompt, int flags, out DataBlob dataOut);

    [DllImport("kernel32.dll")]
    static extern IntPtr LocalFree(IntPtr mem);

    const int CRYPTPROTECT_UI_FORBIDDEN = 0x1;
    static readonly byte[] Entropy = "PlaudeArchiver.state.v1"u8.ToArray();

    public static byte[] Protect(byte[] data) => Run(data, protect: true);
    public static byte[] Unprotect(byte[] data) => Run(data, protect: false);

    static byte[] Run(byte[] data, bool protect)
    {
        var hIn = GCHandle.Alloc(data, GCHandleType.Pinned);
        var hEnt = GCHandle.Alloc(Entropy, GCHandleType.Pinned);
        try
        {
            var inBlob = new DataBlob { cbData = data.Length, pbData = hIn.AddrOfPinnedObject() };
            var ent = new DataBlob { cbData = Entropy.Length, pbData = hEnt.AddrOfPinnedObject() };
            DataBlob outBlob;
            bool ok = protect
                ? CryptProtectData(ref inBlob, "Plaude Archiver state", ref ent, IntPtr.Zero, IntPtr.Zero, CRYPTPROTECT_UI_FORBIDDEN, out outBlob)
                : CryptUnprotectData(ref inBlob, IntPtr.Zero, ref ent, IntPtr.Zero, IntPtr.Zero, CRYPTPROTECT_UI_FORBIDDEN, out outBlob);
            if (!ok) throw new Win32Exception(Marshal.GetLastWin32Error());
            try
            {
                var result = new byte[outBlob.cbData];
                Marshal.Copy(outBlob.pbData, result, 0, outBlob.cbData);
                return result;
            }
            finally { LocalFree(outBlob.pbData); }
        }
        finally { hIn.Free(); hEnt.Free(); }
    }
}

static class KnownFolders
{
    static readonly Guid DownloadsId = new("374DE290-123F-4565-9164-39C4925E467B");

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    static extern int SHGetKnownFolderPath([MarshalAs(UnmanagedType.LPStruct)] Guid id, uint flags, IntPtr token, out IntPtr path);

    // The user's Downloads folder, wherever they moved it.
    public static string Downloads
    {
        get
        {
            if (SHGetKnownFolderPath(DownloadsId, 0, IntPtr.Zero, out var p) == 0)
            {
                try { return Marshal.PtrToStringUni(p) ?? Fallback; }
                finally { Marshal.FreeCoTaskMem(p); }
            }
            return Fallback;
        }
    }

    static string Fallback => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
}
