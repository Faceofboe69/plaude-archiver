using System.Diagnostics;
using PlaudeArchiver.Core;

namespace PlaudeArchiver;

// The headless device checks from Entry.swift / DeviceModel.swift, for testing against a real
// device. Run them with the dashboard closed (Quit from the tray), or the two will fight over the link.
sealed partial class DeviceModel
{
    string Connected_() => $"connected: {Ble.DiscoveredName ?? "?"}  serial={Serial ?? "?"}";

    static string Hex(byte[] d) => Wire.Hex(d);

    // --probe-device: read status and list recordings. Changes nothing.
    public async Task<string> ProbeAsync()
    {
        await EnsureReadyAsync();
        var c = Ble.Client;
        var o = new List<string> { Connected_() };
        o.Add(await TryValue(c.GetStorageAsync) is { } s
            ? $"storage: free={s.Free} total={s.Total} duration={s.DurationSeconds}" : "storage: (no reply)");
        o.Add(await TryValue(c.GetBatteryAsync) is { } b ? $"battery: {b.Level}% charging={b.Charging}" : "battery: (no reply)");
        o.Add(await TryValue(c.GetRecordingStateAsync) is { } r ? $"recording: {r.Recording} sessionId={r.SessionId}" : "recording: (no reply)");
        var files = await c.ListSessionsAsync();
        o.Add($"recordings: {files.Count}");
        foreach (var f in files.Take(10)) o.Add($"  session {f.SessionId} ({DateText(f.SessionId)})  {f.Size} bytes");
        Ble.Disconnect();
        return string.Join(Environment.NewLine, o);
    }

    // --probe-settings: which read commands and settings does this device answer?
    // Sends only "get" commands and common-settings READ (action 1).
    public async Task<string> ProbeSettingsAsync()
    {
        await EnsureReadyAsync();
        var c = Ble.Client;
        var o = new List<string> { Connected_() };
        (string, ushort)[] settings =
        [
            ("BACK_LIGHT_TIME", 1), ("BACK_LIGHT_BRIGHTNESS", 2), ("LANGUAGE", 3), ("AUTO_DELETE_RECORD_FILE", 4),
            ("ENABLE_VAD", 15), ("REC_SCENE", 16), ("REC_MODE", 17), ("VAD_SENSITIVITY", 18), ("VPU_GAIN", 19),
            ("MIC_GAIN", 20), ("WIFI_CHANNEL", 21), ("SWITCH_HANDLER_ID", 22), ("AUTO_POWER_OFF", 23),
            ("SAVE_RAW_FILE", 24), ("AUTO_RECORD", 25), ("AUTO_SYNC", 26), ("FIND_MY", 27), ("VPU_CLK", 30),
            ("AUTO_STOP_RECORD", 31), ("BATTERY_MODE", 32), ("ANC", 36), ("AUTO_CALL_RECORD", 37),
            ("PRE_RECORD", 38), ("SOUND_EFFECT", 39), ("AUTO_EAR_DETECTION", 40), ("NIGHT_AUTO_UPGRADE", 41),
            ("FIND_DEVICE", 42), ("LDAC", 43), ("BATTERY_MODE_EXT", 44), ("SECURITY_CHECK", 45),
            ("DUAL_CONNECTION", 46), ("IBEACON_WAKEUP", 49), ("AIRPLANE_MODE", 50), ("LTE_UPLOAD", 51),
        ];
        foreach (var (name, id) in settings)
        {
            List<byte[]> pkts;
            try { pkts = await c.RawExchangeAsync(Proto.CMD_SETTING, [1, .. Wire.U16(id)], 1.2); } catch (Exception) { pkts = []; }
            o.Add($"setting {id} {name}: " + (pkts.Count == 0 ? "(no reply)" : string.Join(" | ", pkts.Select(Hex))));
        }
        (string, ushort)[] reads =
        [
            ("getSsn", 2), ("getState", 3), ("getStorage", 6), ("getBattStatus", 9), ("getMotorCmdList", 19),
            ("getLedStatus", 24), ("appGetThirdVersion", 54), ("getAlarmRec", 106), ("getBleDeviceName", 108),
            ("getSDFlashCID", 131), ("getDeviceStatus", 141), ("getEarphoneState", 147), ("getAllKeyFunc", 149),
            ("getPairedList", 150), ("getSyncOtaFileInfo", 151), ("getSigmaLteStatus", 152), ("getWifiList", 122),
            ("getRouterSsid", 15),
        ];
        foreach (var (name, id) in reads)
        {
            List<byte[]> pkts;
            try { pkts = await c.RawExchangeAsync(id, [], 1.5); } catch (Exception) { pkts = []; }
            o.Add($"cmd {id} {name}: " + (pkts.Count == 0 ? "(no reply)" : string.Join(" | ", pkts.Select(Hex))));
        }
        Ble.Disconnect();
        return string.Join(Environment.NewLine, o);
    }

    // --probe-features: its writes leave the device as it was: clock sync, the name written back
    // unchanged, and each editable setting changed and restored. `resumeFrom` is an earlier copy of
    // the smallest recording: the download starts at half of it, so the resume path runs.
    public async Task<string> ProbeFeaturesAsync(string? resumeFrom)
    {
        await EnsureReadyAsync();
        var c = Ble.Client;
        var o = new List<string> { Connected_() };
        try { await c.SyncClockAsync(); o.Add("clock sync: ok"); } catch (Exception) { o.Add("clock sync: failed"); }
        var st = await TryValue(c.GetRecordingStateAsync);
        o.Add("state: " + (st is { } s ? $"{s.State} code={s.RawCode} key={s.RawKey} session={s.SessionId}" : "(no reply)"));
        var name = await TryRef(c.GetDeviceNameAsync);
        o.Add($"name: {name ?? "(no reply)"}");
        if (!string.IsNullOrEmpty(name))
            o.Add("rename to the same name: " + (await TryRef(() => c.SetDeviceNameAsync(name)) ?? "(no reply)"));
        o.Add("status bytes: " + (await TryRef(c.GetDeviceStatusAsync) is { } sb ? string.Join(",", sb) : "(no reply)"));
        if (await TryValue(c.GetFirmwareUpdateInfoAsync) is { } fw)
            o.Add($"firmware update: to {fw.ToVersionType}{fw.ToVersion} range {fw.Start}-{fw.End}");

        // Keep "no reply" and "not on this device" apart.
        static async Task<string> Text(Func<Task<uint?>> op)
        {
            try { return (await op())?.ToString() ?? "not on this device"; } catch (Exception) { return "no reply"; }
        }
        foreach (var def in DeviceSetting.All)
            o.Add($"setting {def.Id} {def.Label}: {await Text(() => c.ReadSettingAsync(def.Id))}");

        // Change each editable setting, read it back, then restore it. Not written: auto sync (26)
        // would let the device upload to Plaud's cloud, auto record (25) does something unknown,
        // and "Shut down" for auto power off could switch the device off.
        (ushort Id, string Label, Func<uint, uint> Other)[] flips =
        [
            (49, "iBeacon wake-up", v => 1 - Math.Min(v, 1)),
            (23, "auto power off", v => v == 5 ? 4u : 5u),
            (32, "battery mode", v => v == 2 ? 0u : 2u),
        ];
        foreach (var (id, label, other) in flips)
        {
            uint? before;
            try { before = await c.ReadSettingAsync(id); } catch (Exception) { before = null; }
            if (before is not { } b) { o.Add($"flip {label}: not readable"); continue; }
            uint target = other(b);
            var echoed = await Text(() => c.WriteSettingAsync(id, target));
            var readBack = await Text(() => c.ReadSettingAsync(id));
            var restoredEcho = await Text(() => c.WriteSettingAsync(id, b));
            var final = await Text(() => c.ReadSettingAsync(id));
            bool ok = readBack == target.ToString() && final == b.ToString();
            o.Add($"flip {label}: {b} -> wrote {target}, reply {echoed}, read {readBack}; restore reply {restoredEcho}, read {final} {(ok ? "OK" : "MISMATCH")}");
        }
        o.Add("state after the flips: " + ((await TryValue(c.GetRecordingStateAsync))?.State.ToString() ?? "?"));
        var files = await c.ListSessionsAsync();
        o.Add("recordings: " + string.Join(", ", files.Select(f => $"{f.SessionId} ({f.Size} B)")));

        // The resume reference is plaud_<session>.plaud; resume that recording, not another one.
        uint? refId = null;
        if (resumeFrom != null && uint.TryParse(Path.GetFileNameWithoutExtension(resumeFrom).Replace("plaud_", ""), out var rid)) refId = rid;
        var target2 = files.FirstOrDefault(f => f.SessionId == refId);
        if (target2.Size == 0 && files.Count > 0) target2 = files.MinBy(f => f.Size);
        if (files.Count > 0)
        {
            byte[]? full = target2.SessionId == refId && resumeFrom != null && File.Exists(resumeFrom) ? File.ReadAllBytes(resumeFrom) : null;
            var head = full != null ? full[..(full.Length / 2)] : [];
            var sw = Stopwatch.StartNew();
            var pulled = await c.PullFileAsync(target2, head);
            o.Add($"download {target2.SessionId}: started at {head.Length}, got {pulled.Data.Length} of {target2.Size} in {sw.Elapsed.TotalSeconds:0.0} s, tail crc {pulled.TailCrc?.ToString() ?? "none"}");
            if (full != null) o.Add($"matches the earlier copy: {pulled.Data.AsSpan().SequenceEqual(full)}");
            if (privKey != null)
            {
                try
                {
                    var clear = Crypto.DecryptRecordingFile(pulled.Data, privKey);
                    var bad = (byte[])clear.Clone(); bad[bad.Length / 2] ^= 0xFF;
                    o.Add($"ogg check: whole {Crypto.IsCompleteOgg(clear)}, one byte flipped {Crypto.IsCompleteOgg(bad)}, cut short {Crypto.IsCompleteOgg(clear.AsSpan(0, clear.Length - 1))}");
                }
                catch (Exception e) { o.Add($"ogg check: decrypt failed ({e.Message})"); }
            }
            // Cancel a download a moment after it starts; the link must still answer afterwards.
            var cancelTarget = files.MaxBy(f => f.Size);
            _ = Task.Delay(150).ContinueWith(_ => Ble.Client.CancelTransfer(), TaskScheduler.FromCurrentSynchronizationContext());
            try
            {
                var got = await c.PullFileAsync(cancelTarget);
                o.Add($"cancel: the download finished first ({got.Data.Length} bytes)");
            }
            catch (BleCancelledException)
            {
                o.Add("cancel: cancelled; link afterwards: " + (await TryValue(c.GetBatteryAsync) is { } bat ? $"battery {bat.Level}%" : "no reply"));
            }
            catch (Exception e) { o.Add($"cancel: failed with {e.Message}"); }
            // The app's own download path: a half part file, resume, Ogg check, save. It writes the
            // same files a Download click would. Skipped when delete-after-download is on.
            if (full != null && !DeleteAfterDownload)
            {
                Directory.CreateDirectory(DownloadDir);
                File.WriteAllBytes(RecordingFiles.PartPath(DownloadDir, target2.SessionId), full[..(full.Length / 2)]);
                Recordings = files.Select(f => new Recording(f.SessionId, (int)f.Size)).ToList();
                try
                {
                    await DownloadOneAsync(target2.SessionId);
                    var oggPath = RecordingFiles.OggPath(DownloadDir, target2.SessionId);
                    var ogg = File.Exists(oggPath) ? File.ReadAllBytes(oggPath) : [];
                    o.Add($"app download: {Status} part file left: {File.Exists(RecordingFiles.PartPath(DownloadDir, target2.SessionId))}; saved ogg {ogg.Length} B, whole {Crypto.IsCompleteOgg(ogg)}");
                }
                catch (Exception e) { o.Add($"app download: failed with {e.Message}"); }
            }
            else o.Add($"app download: skipped ({(full == null ? "no matching reference file" : "delete after download is on")})");
        }
        Ble.Disconnect();
        return string.Join(Environment.NewLine, o);
    }

    // --test-recording: makes a short recording on the device (start, pause, resume, stop) and
    // prints the device events it saw. Leaves the recording on the device.
    public async Task<string> TestRecordingAsync()
    {
        await EnsureReadyAsync();
        var c = Ble.Client;
        var o = new List<string> { $"connected: {Ble.DiscoveredName ?? "?"}" };
        var events = new List<string>();
        c.OnEvent = e => events.Add(e.ToString());
        async Task<string> State() =>
            await TryValue(c.GetRecordingStateAsync) is { } s ? $"{s.State} code={s.RawCode} key={s.RawKey} session={s.SessionId}" : "?";
        o.Add($"before: {await State()}");
        var sid = await c.StartRecordingAsync();
        o.Add($"started, session {sid}; state: {await State()}");
        await Task.Delay(4000);
        var live = await c.GetRecordingStateAsync();
        await c.PauseRecordingAsync(live.SessionId);
        o.Add($"paused; state: {await State()}");
        await Task.Delay(2000);
        await c.ResumeRecordingAsync(live.SessionId);
        o.Add($"resumed; state: {await State()}");
        await Task.Delay(3000);
        await c.StopRecordingAsync();
        await Task.Delay(2000);
        o.Add($"stopped; state: {await State()}");
        var files = await c.ListSessionsAsync();
        o.Add("recordings now: " + string.Join(", ", files.Select(f => $"{f.SessionId} ({f.Size} B)")));
        o.Add("events: " + (events.Count == 0 ? "none" : string.Join("; ", events)));
        c.OnEvent = OnDeviceEvent;
        Ble.Disconnect();
        return string.Join(Environment.NewLine, o);
    }

    // --selftest: connect, read status, list, then download and verify ONE recording (the
    // smallest) and DELETE it from the device. The delete only runs after a decrypted, complete
    // .ogg is on disk.
    public async Task<string> SelfTestAsync()
    {
        await EnsureReadyAsync();
        var c = Ble.Client;
        var key = privKey ?? throw new BleException("no key");
        var o = new List<string> { Connected_() };
        var before = await TryValue(c.GetStorageAsync);
        if (before is { } sb) o.Add($"storage before: free={sb.Free} total={sb.Total}");
        var files = await c.ListSessionsAsync();
        o.Add($"recordings before: {files.Count} -> {string.Join(",", files.Select(f => f.SessionId))}");
        if (files.Count == 0) { o.Add("no recordings to test with"); return string.Join(Environment.NewLine, o); }
        var target = files.MinBy(f => f.Size);
        o.Add($"target: session {target.SessionId} ({target.Size} bytes)");

        var raw = (await c.PullFileAsync(target)).Data;
        if (!Crypto.HasPlaudMagic(raw)) throw new BleException("unexpected file format; aborting before delete");
        var dir = DownloadDir;
        Directory.CreateDirectory(dir);
        File.WriteAllBytes(RecordingFiles.RawPath(dir, target.SessionId), raw);
        var clear = Crypto.DecryptRecordingFile(raw, key);
        if (!Crypto.IsCompleteOgg(clear)) throw new BleException("decrypted file failed the Ogg check; aborting before delete");
        var ogg = RecordingFiles.OggPath(dir, target.SessionId);
        File.WriteAllBytes(ogg, clear);
        o.Add($"downloaded + decrypted: {clear.Length} bytes -> {Path.GetFileName(ogg)} (verified copy on disk)");

        o.Add($"deleting session {target.SessionId} from device…");
        await c.DeleteRecordingAsync(target.SessionId);
        files = await c.ListSessionsAsync();
        bool gone = files.All(f => f.SessionId != target.SessionId);
        o.Add($"recordings after: {files.Count} -> {string.Join(",", files.Select(f => f.SessionId))}");
        o.Add(gone ? "DELETE CONFIRMED: session no longer on device" : "DELETE FAILED: session still listed");
        if (await TryValue(c.GetStorageAsync) is { } after && before is { } b0)
            o.Add($"storage after: free={after.Free} (reclaimed {(long)after.Free - (long)b0.Free} bytes)");
        Ble.Disconnect();
        return string.Join(Environment.NewLine, o);
    }
}
