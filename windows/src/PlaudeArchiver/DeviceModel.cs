using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using PlaudeArchiver.Core;

namespace PlaudeArchiver;

enum RecState { OnDevice, Downloaded, Deleted }

// One recording as the UI sees it.
sealed class Recording(uint sessionId, int sizeBytes)
{
    public uint SessionId { get; } = sessionId;
    public int SizeBytes { get; } = sizeBytes;
    public RecState State { get; set; } = RecState.OnDevice;
    public string? LocalPath { get; set; }
}

// Drives the dashboard: owns the Bluetooth link, the API and persisted state, keeps a live
// connection, and raises Changed for the UI. Everything here runs on the UI thread.
// Port of DeviceModel.swift.
sealed partial class DeviceModel
{
    public event Action? Changed;
    void Notify() => Changed?.Invoke();

    public List<Recording> Recordings { get; private set; } = [];
    public int RecordingsVersion { get; private set; }   // bumped whenever the list or a row changes
    public StorageInfo? Storage { get; private set; }
    public Battery? Battery { get; private set; }
    public bool Connected { get; private set; }
    public bool Busy { get; private set; }
    public string Status { get; private set; } = "Not connected";
    public string? DeviceName { get; private set; }
    public string? Serial { get; private set; }
    public bool SignedIn { get; private set; }
    // Live recording state from the device (cmd 3), and its running time from device events.
    public RecordingState? RecordingState { get; private set; }
    public uint? RecordingMillis { get; private set; }
    public bool RecordingPaused { get; private set; }
    // Elapsed time for a recording started from this app. The device's own duration events
    // (RecordingMillis) win when it sends them; the Note Pro does not.
    public RecordingClock? RecordingClock { get; private set; }
    public bool Downloading { get; private set; }   // a download is running; the UI offers Cancel
    // The Device tab: info and settings read from the device when the tab opens.
    public byte[]? DeviceStatusBytes { get; private set; }
    public FirmwareUpdateInfo? FirmwareUpdate { get; private set; }
    public Dictionary<ushort, uint> SettingValues { get; private set; } = [];   // missing key = not read, or not on this device
    public bool SettingsLoaded { get; private set; }
    // Off for the headless test modes: a background poll would compete for the link.
    public bool PollingEnabled { get; set; } = true;

    bool refreshQueued;       // an event asked for a refresh while busy
    bool cancelRequested;     // stops "Download all" between files, too
    int keptOnDevice;         // delete-after-download skipped: the sizes did not match

    Store store = Store.Load();
    BleManager? bleField;
    // Created on first use, on the UI thread, so its callbacks come back to this thread.
    BleManager Ble => bleField ??= CreateBle();
    LoginForm? login;
    RSA? privKey;

    public DeviceModel()
    {
        SignedIn = store.UserToken != null;
    }

    BleManager CreateBle()
    {
        var b = new BleManager { KnownAddress = store.KnownAddress };
        b.OnLog = SetStatus;
        b.OnLinkLost = LinkLost;
        b.Client.OnEvent = OnDeviceEvent;
        return b;
    }

    void SetStatus(string s) { Status = s; Notify(); }
    void Bump() { RecordingsVersion++; }

    public bool DeleteAfterDownload
    {
        get => store.DeleteAfterSync;
        set { store.DeleteAfterSync = value; store.Save(); Notify(); }
    }

    public string DownloadDir => store.DefaultDownloadDir;

    public void SetDownloadDir(string path)
    {
        store.DownloadDir = path;
        store.Save();
        // Files on disk are looked up again for the new folder.
        foreach (var r in Recordings.Where(r => r.State != RecState.Deleted))
        {
            var ogg = RecordingFiles.OggPath(path, r.SessionId);
            bool onDisk = File.Exists(ogg);
            r.State = onDisk ? RecState.Downloaded : RecState.OnDevice;
            r.LocalPath = onDisk ? ogg : null;
        }
        Bump();
        Notify();
    }

    public void OpenDownloadFolder()
    {
        var dir = store.DefaultDownloadDir;
        try
        {
            Directory.CreateDirectory(dir);
            Process.Start(new ProcessStartInfo("explorer.exe") { ArgumentList = { dir }, UseShellExecute = false });
        }
        catch (Exception e) { SetStatus("Could not open the folder: " + e.Message); }
    }

    // Select the file in Explorer rather than open it: the user picks the player.
    public static void RevealInExplorer(string path)
    {
        try { Process.Start(new ProcessStartInfo("explorer.exe") { Arguments = $"/select,\"{path}\"", UseShellExecute = false }); }
        catch (Exception e) { Store.Log($"reveal failed: {e.Message}"); }
    }

    public static void OpenWithDefaultApp(string path)
    {
        try { Process.Start(new ProcessStartInfo(path) { UseShellExecute = true }); }
        catch (Exception e) { Store.Log($"open failed: {e.Message}"); }
    }

    // ---- sign in ----

    public void SignIn(IWin32Window? owner)
    {
        if (login != null) { login.Activate(); return; }   // a sign-in window is already open
        var win = new LoginForm();
        win.TokenReceived += token =>
        {
            store.UserToken = token;
            store.ApiHost = PlaudApi.HostFromToken(token);
            store.Save();
            SignedIn = true;
            SetStatus("Signed in.");
            Refresh();   // fetch the keys and connect straight away
        };
        win.FormClosed += (_, _) => { login = null; Notify(); };
        login = win;
        if (owner != null) win.Show(owner); else win.Show();
    }

    public void SignOut()
    {
        bleField?.Disconnect();
        StopPolling();
        store = new Store();
        store.Save();
        privKey?.Dispose(); privKey = null;
        if (bleField != null) bleField.KnownAddress = null;
        LoginForm.ForgetWebSession();
        SignedIn = false; Connected = false;
        Recordings = []; Bump();
        Storage = null; Battery = null; Serial = null; DeviceName = null;
        ClearDeviceState();
        SetStatus("Signed out.");
    }

    // ---- connection ----

    async Task EnsureReadyAsync()
    {
        var token = store.UserToken ?? throw new ApiException("not signed in");
        var api = new PlaudApi(token, store.ApiHost);
        if (store.DevicePrivatePem == null)
        {
            SetStatus("Fetching your encryption key…");
            var k = await api.GenKeyAsync();
            store.DevicePrivatePem = k.Priv; store.DevicePublicPem = k.Pub;
            store.ApiHost = api.Host; store.Save();
        }
        if (privKey == null && store.DevicePrivatePem is { } pem) privKey = Crypto.ImportRsaPrivateKey(pem);
        if (Ble.Client.IsReady) return;
        Connected = false; Notify();

        // Bluetooth links fail for passing reasons (a missed advert, a busy radio, a device that
        // was still dropping the last link). Each attempt starts from a clean link.
        const int attempts = 3;
        for (int attempt = 1; ; attempt++)
        {
            try
            {
                await ConnectAndUnlockAsync(api, token);
                return;
            }
            catch (Exception e)
            {
                Ble.Disconnect();   // never leave a half-open link: the next scan would not see the device
                Store.Log($"connect attempt {attempt} failed: {e.Message}");
                bool retryable = e is BleException b && b.IsRetryable;
                if (!retryable || attempt >= attempts) throw;
                SetStatus($"Connection failed ({e.Message}). Retrying {attempt + 1} of {attempts}…");
                await Task.Delay(attempt * 1500);
            }
        }
    }

    async Task ConnectAndUnlockAsync(PlaudApi api, string token)
    {
        SetStatus("Connecting to the device…");
        Ble.KnownAddress = store.KnownAddress;
        await Ble.ConnectAsync(store.SnSignatures.Keys);
        DeviceName = Ble.DiscoveredName;
        // The serial may be missing from the advert that matched (or there was no advert: Windows
        // already held the link). The saved serial is only right for the device it was saved with.
        var saved = Ble.IsKnownDevice ? store.LastSerial : null;
        var serial = Ble.DiscoveredSerial ?? saved ?? throw new BleException("could not read the device serial");
        if (serial != Serial) ClearDeviceState();   // another device: its settings are not these
        Serial = serial;
        if (!store.SnSignatures.ContainsKey(serial))
        {
            SetStatus("Authorising the device…");
            string sig;
            try { sig = await api.SnSignAsync(serial); }
            catch (Exception e) { throw new BleFatalException($"Could not get the device signature from Plaud: {e.Message}"); }
            store.SnSignatures[serial] = sig; store.ApiHost = api.Host; store.Save();
        }
        if (store.DevicePublicPem is not { } pub || privKey is not { } key || !store.SnSignatures.TryGetValue(serial, out var signature))
            throw new BleException("missing keys");
        await Ble.Client.UnlockProtocol20Async(signature, key, pub);
        var userId = PlaudApi.Subject(token) ?? serial;
        await Ble.Client.HandshakeAsync(userId);
        // Saved only now: a serial or address saved before a failed unlock would later be paired
        // with another device.
        store.LastSerial = serial;
        store.KnownAddress = Ble.CurrentAddress;
        Ble.KnownAddress = Ble.CurrentAddress;
        store.Save();
        Connected = true;
        Notify();
        // The official app sets the device clock on every connect. Recording ids are start times
        // from that clock, so a drifting clock gives wrong dates. Not fatal: the link still works.
        try { await Ble.Client.SyncClockAsync(); } catch (Exception e) { Store.Log($"clock sync failed: {e.Message}"); }
        StartPolling();
    }

    // The Device tab's values describe one device; drop them when that device goes away.
    void ClearDeviceState()
    {
        SettingValues = []; SettingsLoaded = false;
        FirmwareUpdate = null; DeviceStatusBytes = null;
        RecordingState = null; RecordingPaused = false; RecordingClock = null; RecordingMillis = null;
    }

    public void Disconnect()
    {
        // A running download would otherwise reconnect on its own to resume. Its part file stays.
        CancelDownload();
        StopPolling();
        bleField?.Disconnect();
        Connected = false;
        SetStatus("Disconnected.");
    }

    // The link dropped by itself (out of range, device off, Bluetooth off). The next action
    // reconnects, so only reset the UI state here.
    void LinkLost()
    {
        StopPolling();
        Connected = false;
        RecordingMillis = null;
        Notify();
    }

    // Events the device pushes while connected.
    void OnDeviceEvent(DeviceEvent e)
    {
        switch (e)
        {
            case DeviceEvent.RecordingDuration d:
                RecordingMillis = d.Milliseconds;
                Notify();
                break;
            case DeviceEvent.Bookmark:
                if (!Busy) SetStatus("Bookmark added.");
                break;
            case DeviceEvent.NewFile f:
                // A recording just finished. List it now, or once the current action is done.
                RecordingMillis = null; RecordingPaused = false; RecordingClock = null;
                if (Busy) refreshQueued = true;
                else { SetStatus($"New recording: {DateText(f.SessionId)}."); Refresh(); }
                break;
        }
    }

    // ---- actions ----

    // `bleBusy` serializes every BLE operation (so the background poll can't collide with a
    // user action); `Busy` is only the UI flag for user-initiated work.
    bool bleBusy;
    System.Windows.Forms.Timer? pollTimer;
    Task? pollTask;

    async void Run(string label, Func<Task> op)
    {
        if (Busy) return;
        Busy = true;
        Notify();
        if (pollTask is { } p) { try { await p; } catch (Exception) { } }   // let a status poll finish; don't drop the click
        bleBusy = true;
        try { await op(); }
        catch (BleCancelledException)
        {
            SetStatus("Download cancelled. The next download resumes where it stopped.");
        }
        catch (Exception e)
        {
            Store.Log($"{label} failed: {e}");
            SetStatus("Error: " + e.Message);
            // A device that stopped answering mid-command leaves the link in an unknown state.
            // Drop it, so the next action starts with a fresh connection.
            if (e is BleTimeoutException) bleField?.Disconnect();
            Connected = bleField?.Client.IsReady ?? false;
            if (!Connected) StopPolling();
        }
        finally
        {
            Busy = false; bleBusy = false;
            Notify();
        }
        if (refreshQueued) { refreshQueued = false; Refresh(); }
    }

    // Quietly refresh live status (battery, storage) while connected. No UI busy flag, no status
    // text, and skipped whenever a real operation holds the BLE link.
    void StartPolling()
    {
        if (!PollingEnabled) return;
        StopPolling();
        pollTimer = new System.Windows.Forms.Timer { Interval = 12_000 };
        pollTimer.Tick += (_, _) => PollStatus();
        pollTimer.Start();
    }

    void StopPolling()
    {
        pollTimer?.Stop();
        pollTimer?.Dispose();
        pollTimer = null;
    }

    void PollStatus()
    {
        if (!Connected || bleBusy || Busy || bleField?.Client.IsReady != true) return;
        bleBusy = true;
        pollTask = PollAsync();
    }

    async Task PollAsync()
    {
        try
        {
            Battery = await Ble.Client.GetBatteryAsync();
            Storage = await Ble.Client.GetStorageAsync();
            Notify();
        }
        catch (BleTimeoutException)
        {
            // The device stopped answering. Drop the link; the next action reconnects.
            Store.Log("status poll timed out; dropping the link");
            Ble.Disconnect();
            LinkLost();
            SetStatus("Lost contact with the device. Refresh to reconnect.");
        }
        catch (Exception) { }
        finally { bleBusy = false; pollTask = null; }
    }

    public void Refresh() => Run("refresh", async () =>
    {
        await EnsureReadyAsync();
        SetStatus("Reading device…");
        await ReloadListAsync();
        SetStatus($"{Recordings.Count} recording(s) on the device.");
    });

    static async Task<T?> TryValue<T>(Func<Task<T>> f) where T : struct
    {
        try { return await f(); } catch (Exception) { return null; }
    }

    static async Task<T?> TryRef<T>(Func<Task<T>> f) where T : class
    {
        try { return await f(); } catch (Exception) { return null; }
    }

    // Read status and the recording list from a connected device.
    async Task ReloadListAsync()
    {
        var c = Ble.Client;
        Storage = await TryValue(c.GetStorageAsync);
        Battery = await TryValue(c.GetBatteryAsync);
        RecordingState = await TryValue(c.GetRecordingStateAsync);
        // The device's state does not say "paused", so the local flag is only kept while it records.
        if (RecordingState?.Recording != true) { RecordingPaused = false; RecordingClock = null; }
        var files = await c.ListSessionsAsync();
        var existing = Recordings.ToDictionary(r => r.SessionId);
        var dir = store.DefaultDownloadDir;
        Recordings = files.Select(f =>
        {
            var r = new Recording(f.SessionId, (int)f.Size);
            if (existing.TryGetValue(f.SessionId, out var old)) { r.State = old.State; r.LocalPath = old.LocalPath; }
            else
            {
                var ogg = RecordingFiles.OggPath(dir, f.SessionId);
                if (File.Exists(ogg)) { r.State = RecState.Downloaded; r.LocalPath = ogg; }
            }
            return r;
        }).OrderByDescending(r => r.SessionId).ToList();
        Bump();
        Notify();
    }

    public void DownloadAll() => Run("downloadAll", async () =>
    {
        await EnsureReadyAsync();
        var todo = Recordings.Where(r => r.State == RecState.OnDevice).Select(r => r.SessionId).ToList();
        cancelRequested = false;
        keptOnDevice = 0;
        foreach (var sid in todo)
        {
            if (cancelRequested) throw new BleCancelledException();
            await DownloadOneAsync(sid);
        }
        SetStatus(keptOnDevice == 0 ? "Done."
            : $"Done. {keptOnDevice} recording(s) stayed on the device: their size on the device did not match the copy.");
    });

    public void Download(uint sessionId) => Run("download", async () =>
    {
        await EnsureReadyAsync();
        cancelRequested = false;
        await DownloadOneAsync(sessionId);   // sets its own final status
    });

    // Delete every recording on the device (cmd 104). `confirmed` is the list the user saw when
    // they confirmed. The device may hold more by now (a recording made with its button never
    // shows up by itself), so list again and delete nothing if it has anything the user has not seen.
    public void DeleteAll(HashSet<uint> confirmed) => Run("deleteAll", async () =>
    {
        await EnsureReadyAsync();
        await ReloadListAsync();
        if (RecordingState?.Recording == true) throw new BleException("the device is recording. Nothing was deleted.");
        var unseen = Recordings.Where(r => !confirmed.Contains(r.SessionId)).ToList();
        if (unseen.Count > 0)
            throw new BleException($"the device has {unseen.Count} recording(s) that were not in the list you confirmed. Nothing was deleted; check the list and try again.");
        var ids = Recordings.Select(r => r.SessionId).ToList();
        await Ble.Client.DeleteAllRecordingsAsync();
        foreach (var id in ids) TryDelete(RecordingFiles.PartPath(store.DefaultDownloadDir, id));
        await ReloadListAsync();   // show what the device holds now
        SetStatus(Recordings.Count == 0 ? "Deleted every recording from the device."
            : $"The device still lists {Recordings.Count} recording(s).");
    });

    // ---- recording control ----

    public void StartRecording() => Run("startRecording", async () =>
    {
        await EnsureReadyAsync();
        await Ble.Client.StartRecordingAsync();
        RecordingPaused = false;
        RecordingClock = new RecordingClock(DateTime.UtcNow);
        RecordingState = await TryValue(Ble.Client.GetRecordingStateAsync);
        SetStatus("Recording.");
    });

    public void StopRecording() => Run("stopRecording", async () =>
    {
        await EnsureReadyAsync();
        await Ble.Client.StopRecordingAsync();
        RecordingPaused = false; RecordingMillis = null; RecordingClock = null;
        // The Note Pro sends no "new file" event, and it needs a moment to close the file.
        // List again until the new recording shows up, for up to about 6 seconds.
        var before = Recordings.Select(r => r.SessionId).ToHashSet();
        SetStatus("Recording stopped. Saving it on the device…");
        for (int i = 0; i < 6; i++)
        {
            await Task.Delay(1000);
            await ReloadListAsync();
            if (Recordings.FirstOrDefault(r => !before.Contains(r.SessionId)) is { } added)
            {
                SetStatus($"New recording: {DateText(added.SessionId)}.");
                return;
            }
        }
        SetStatus("Recording stopped. It is not in the device's list yet; refresh in a moment.");
    });

    public void TogglePause() => Run("togglePause", async () =>
    {
        await EnsureReadyAsync();
        var state = await Ble.Client.GetRecordingStateAsync();
        if (RecordingPaused) await Ble.Client.ResumeRecordingAsync(state.SessionId);
        else await Ble.Client.PauseRecordingAsync(state.SessionId);
        RecordingPaused = !RecordingPaused;
        if (RecordingPaused) RecordingClock?.Pause(); else RecordingClock?.Resume();
        RecordingState = await TryValue(Ble.Client.GetRecordingStateAsync);
        SetStatus(RecordingPaused ? "Recording paused." : "Recording resumed.");
    });

    // ---- device info and settings ----

    // Read everything the Device tab shows. Settings the device does not have stay absent.
    public void LoadDeviceInfo() => Run("loadDeviceInfo", async () =>
    {
        await EnsureReadyAsync();
        SetStatus("Reading device settings…");
        if (await TryRef(Ble.Client.GetDeviceNameAsync) is { Length: > 0 } name) DeviceName = name;
        DeviceStatusBytes = await TryRef(Ble.Client.GetDeviceStatusAsync);
        FirmwareUpdate = await TryValue(Ble.Client.GetFirmwareUpdateInfoAsync);
        RecordingState = await TryValue(Ble.Client.GetRecordingStateAsync);
        var values = new Dictionary<ushort, uint>();
        foreach (var def in DeviceSetting.All)
        {
            try { if (await Ble.Client.ReadSettingAsync(def.Id) is { } v) values[def.Id] = v; }
            catch (Exception) { }
        }
        SettingValues = values;
        SettingsLoaded = true;
        SetStatus("Device settings read.");
    });

    public void SetSetting(DeviceSetting def, uint value) => Run("setSetting", async () =>
    {
        await EnsureReadyAsync();
        var confirmed = await Ble.Client.WriteSettingAsync(def.Id, value)
            ?? throw new BleException($"the device does not have the setting {def.Label}");
        SettingValues[def.Id] = confirmed;
        SetStatus(confirmed == value ? $"{def.Label} saved." : $"The device kept {def.Label} at {confirmed}.");
    });

    public void Rename(string name) => Run("rename", async () =>
    {
        await EnsureReadyAsync();
        DeviceName = await Ble.Client.SetDeviceNameAsync(name);
        SetStatus($"Renamed to {DeviceName ?? name}.");
    });

    public void Delete(uint sessionId) => Run("delete", async () =>
    {
        await EnsureReadyAsync();
        await Ble.Client.DeleteRecordingAsync(sessionId);
        Mark(sessionId, RecState.Deleted);
        TryDelete(RecordingFiles.PartPath(store.DefaultDownloadDir, sessionId));
        Storage = await TryValue(Ble.Client.GetStorageAsync);
        SetStatus("Deleted from device.");
    });

    // ---- helpers ----

    async Task DownloadOneAsync(uint sessionId)
    {
        var rec = Recordings.FirstOrDefault(r => r.SessionId == sessionId);
        if (rec == null || privKey == null) return;
        Downloading = true;
        Notify();
        try
        {
            var dir = store.DefaultDownloadDir;
            int lastPct = -1;
            DownloadOutcome outcome;
            try
            {
                outcome = await RecordingDownloader.DownloadAsync(
                    Ble.Client, new RecordingInfo(sessionId, (uint)rec.SizeBytes), dir, privKey, DeleteAfterDownload,
                    reconnect: async () => { Ble.Disconnect(); await EnsureReadyAsync(); },
                    progress: (got, total) =>
                    {
                        if (total <= 0) return;
                        int pct = (int)(got * 100L / total);
                        if (pct != lastPct) { lastPct = pct; SetStatus($"Downloading {DateText(sessionId)}: {pct}%"); }
                    },
                    status: SetStatus, log: Store.Log);
            }
            catch (IntegrityException)
            {
                throw new BleException($"the download of {DateText(sessionId)} failed its integrity check; it stays on the device. Please download it again.");
            }
            switch (outcome)
            {
                case DownloadOutcome.UnexpectedFormat:
                    SetStatus("Saved an encrypted copy in an unexpected format. Keeping it on the device.");
                    break;
                case DownloadOutcome.Downloaded:
                    UpdateLocal(sessionId, RecordingFiles.OggPath(dir, sessionId));
                    SetStatus($"Downloaded {DateText(sessionId)}.");
                    break;
                case DownloadOutcome.KeptOnDevice:
                    UpdateLocal(sessionId, RecordingFiles.OggPath(dir, sessionId));
                    keptOnDevice++;
                    SetStatus($"Downloaded {DateText(sessionId)}, but kept it on the device: its size on the device did not match the copy.");
                    break;
                case DownloadOutcome.DownloadedAndDeleted:
                    UpdateLocal(sessionId, RecordingFiles.OggPath(dir, sessionId));
                    Mark(sessionId, RecState.Deleted);
                    Storage = await TryValue(Ble.Client.GetStorageAsync);
                    SetStatus($"Downloaded and removed {DateText(sessionId)} from the device.");
                    break;
            }
        }
        finally
        {
            Downloading = false;
            Notify();
        }
    }

    // Stop the running download. Its part file stays, so the next download resumes from there.
    public void CancelDownload()
    {
        if (!Downloading) return;
        cancelRequested = true;
        bleField?.Client.CancelTransfer();
    }

    public static string DateText(uint sessionId) =>
        DateTimeOffset.FromUnixTimeSeconds(sessionId).ToLocalTime().ToString("MMM d, HH:mm", CultureInfo.CurrentCulture);

    void Mark(uint sessionId, RecState state)
    {
        if (Recordings.FirstOrDefault(r => r.SessionId == sessionId) is { } r) { r.State = state; Bump(); }
    }

    void UpdateLocal(uint sessionId, string path)
    {
        if (Recordings.FirstOrDefault(r => r.SessionId == sessionId) is { } r)
        {
            r.State = RecState.Downloaded; r.LocalPath = path; Bump();
        }
    }

    static void TryDelete(string path)
    {
        try { File.Delete(path); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }
}
