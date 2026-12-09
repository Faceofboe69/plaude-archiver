using System.Security.Cryptography;

namespace PlaudeArchiver.Core;

public static class RecordingFiles
{
    public static string PartPath(string dir, uint sid) => Path.Combine(dir, $"plaud_{sid}.plaud.part");
    public static string RawPath(string dir, uint sid) => Path.Combine(dir, $"plaud_{sid}.plaud");
    public static string OggPath(string dir, uint sid) => Path.Combine(dir, $"plaud_{sid}.ogg");
}

public enum DownloadOutcome
{
    Downloaded,           // saved and verified; the device copy is untouched
    DownloadedAndDeleted, // saved, verified, then removed from the device
    KeptOnDevice,         // saved and verified, but the device's size did not match, so not deleted
    UnexpectedFormat,     // the device sent something that is not a PLAUD.AI file; raw copy kept
}

// One recording, from the device to a verified .ogg on disk. Port of downloadOne /
// pullWithResume / PartWriter from DeviceModel.swift, kept here so it can be tested.
public static class RecordingDownloader
{
    public static async Task<DownloadOutcome> DownloadAsync(
        DeviceClient client, RecordingInfo info, string dir, RSA key, bool deleteAfter,
        Func<Task> reconnect, Action<int, int> progress, Action<string> status, Action<string> log)
    {
        Directory.CreateDirectory(dir);
        var part = RecordingFiles.PartPath(dir, info.SessionId);
        var raw = await PullWithResumeAsync(client, info, part, reconnect, progress, status, log);
        await File.WriteAllBytesAsync(RecordingFiles.RawPath(dir, info.SessionId), raw);
        TryDelete(part);
        // Only a verified decrypt counts as a safe local copy. If the device ever returns an
        // unexpected format, keep the raw .plaud and NEVER delete the device's copy.
        if (!Crypto.HasPlaudMagic(raw)) return DownloadOutcome.UnexpectedFormat;
        var clear = Crypto.DecryptRecordingFile(raw, key);
        // The cipher has no tag, so damaged bytes still "decrypt". The audio's own page checksums
        // are what proves the copy whole.
        if (!Crypto.IsCompleteOgg(clear))
        {
            log($"download {info.SessionId}: {raw.Length} bytes failed the Ogg check");
            throw new IntegrityException(info.SessionId);
        }
        await File.WriteAllBytesAsync(RecordingFiles.OggPath(dir, info.SessionId), clear);
        if (!deleteAfter) return DownloadOutcome.Downloaded;
        // Delete only what was copied whole: the device must still list this recording with a
        // size, and that size must be exactly what arrived.
        var now = (await client.ListSessionsAsync()).Cast<RecordingInfo?>().FirstOrDefault(r => r!.Value.SessionId == info.SessionId);
        if (now is not { } n || n.Size == 0 || n.Size != raw.Length)
        {
            log($"download {info.SessionId}: kept on device (device size {now?.Size.ToString() ?? "unknown"}, copy {raw.Length})");
            return DownloadOutcome.KeptOnDevice;
        }
        await client.DeleteRecordingAsync(info.SessionId);
        return DownloadOutcome.DownloadedAndDeleted;
    }

    // Download with progress kept on disk in `partPath`. A broken transfer leaves the part file,
    // and the next attempt (now, after a reconnect, or after an app restart) starts after it.
    public static async Task<byte[]> PullWithResumeAsync(
        DeviceClient client, RecordingInfo info, string partPath,
        Func<Task> reconnect, Action<int, int> progress, Action<string> status, Action<string> log)
    {
        int total = (int)info.Size;
        int reconnects = 0;
        while (true)
        {
            var saved = File.Exists(partPath) ? await File.ReadAllBytesAsync(partPath) : [];
            if (total > 0 && saved.Length > total) saved = [];        // not this recording's data
            if (total > 0 && saved.Length == total) return saved;     // an earlier attempt got it all
            if (saved.Length > 0) log($"resuming {info.SessionId} at {saved.Length} of {total} bytes");
            using (var writer = new PartWriter(partPath, saved.Length, log))
            {
                try
                {
                    var pulled = await client.PullFileAsync(info, saved, writer.Append, progress);
                    if (pulled.TailCrc is { } crc) log($"download {info.SessionId}: {pulled.Data.Length} bytes, tail crc {crc}");
                    return pulled.Data;
                }
                catch (BleException e) when (e.IsRetryable && reconnects < 2)
                {
                    // The link dropped or stalled for good. Reconnect and carry on from the part file.
                    reconnects++;
                    writer.Close();
                    log($"download {info.SessionId} interrupted ({e.Message}); reconnecting");
                    status("Connection lost during the download. Reconnecting…");
                }
            }
            await reconnect();
        }
    }

    static void TryDelete(string path) { try { File.Delete(path); } catch (IOException) { } catch (UnauthorizedAccessException) { } }
}

public sealed class IntegrityException(uint sessionId)
    : Exception("the download failed its integrity check; it stays on the device. Please download it again.")
{
    public uint SessionId { get; } = sessionId;
}

// Appends a download's bytes to its part file in 64 KB batches. The file must stay a clean prefix
// of the recording, or a later resume would splice a hole into it: after any failed write this
// stops writing and cuts the file back to the last good byte (or removes it).
public sealed class PartWriter : IDisposable
{
    readonly string path;
    readonly Action<string> log;
    FileStream? stream;
    long good;
    readonly MemoryStream pending = new();
    bool broken;

    public PartWriter(string path, int keep, Action<string> log)
    {
        this.path = path;
        this.log = log;
        stream = new FileStream(path, FileMode.OpenOrCreate, FileAccess.Write, FileShare.Read);
        good = keep;
        stream.SetLength(good);
        stream.Seek(0, SeekOrigin.End);
    }

    public void Append(byte[] chunk)
    {
        if (broken) return;
        pending.Write(chunk);
        if (pending.Length >= 65_536) Flush();
    }

    public void Flush()
    {
        if (broken || pending.Length == 0 || stream == null) return;
        try
        {
            stream.Write(pending.GetBuffer(), 0, (int)pending.Length);
            stream.Flush();
            good += pending.Length;
            pending.SetLength(0);
        }
        catch (IOException e)
        {
            broken = true;
            pending.SetLength(0);
            log($"part file {Path.GetFileName(path)}: write failed ({e.Message}); keeping {good} bytes");
            try { stream.SetLength(good); }
            catch (IOException) { stream.Dispose(); stream = null; try { File.Delete(path); } catch (IOException) { } }
        }
    }

    // Safe to call more than once.
    public void Close()
    {
        Flush();
        stream?.Dispose();
        stream = null;
    }

    public void Dispose() => Close();
}
