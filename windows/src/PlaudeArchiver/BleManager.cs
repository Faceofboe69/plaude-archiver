using PlaudeArchiver.Core;
using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.Advertisement;
using Windows.Devices.Bluetooth.GenericAttributeProfile;
using Windows.Devices.Enumeration;
using Windows.Devices.Radios;
using Windows.Security.Cryptography;

namespace PlaudeArchiver;

// The radio side: scanning, device choice, connect, GATT setup, writes and link-loss detection,
// with the Windows Bluetooth LE (WinRT) APIs. The protocol itself lives in DeviceClient.
// Every WinRT callback is posted to the UI thread, so all state here is touched from one thread.
sealed class BleManager : IBleLink
{
    static readonly Guid ServiceUuid = BluetoothUuidHelper.FromShortId(Proto.Service);
    static readonly Guid NotifyUuid = BluetoothUuidHelper.FromShortId(Proto.NotifyChar);
    static readonly Guid WriteUuid = BluetoothUuidHelper.FromShortId(Proto.WriteChar);

    readonly SynchronizationContext ui;
    public DeviceClient Client { get; }

    public Action<string> OnLog { get; set; } = _ => { };
    // Called when an established link drops without us asking (out of range, device off, Bluetooth off).
    public Action OnLinkLost { get; set; } = () => { };

    public string? DiscoveredName { get; private set; }
    public string? DiscoveredSerial { get; private set; }
    public ulong? CurrentAddress { get; private set; }
    // The last device that completed a handshake (the model persists it).
    public ulong? KnownAddress { get; set; }
    // The connected device is the one that last completed a handshake, so its saved serial applies.
    public bool IsKnownDevice => CurrentAddress != null && CurrentAddress == KnownAddress;

    BluetoothLEDevice? device;
    GattSession? gatt;
    GattDeviceService? service;
    GattCharacteristic? notifyChar;
    GattCharacteristic? writeChar;
    Radio? radio;
    int generation;   // bumped on every teardown; callbacks from an older link are ignored
    bool linkUp;

    // Scan state.
    BluetoothLEAdvertisementWatcher? watcher;
    TaskCompletionSource<Candidate>? scanTcs;
    ScanTracker? tracker;
    readonly Dictionary<ulong, BluetoothAddressType> addressTypes = [];
    readonly HashSet<ulong> announced = [];
    CancellationTokenSource? pickTimer;
    HashSet<string> knownSerials = [];

    sealed class Candidate
    {
        public ulong Address;
        public BluetoothAddressType? AddressType;   // public or random, from the advert
        public string? Name;
        public string? Serial;
        public int Rssi;
    }

    public BleManager()
    {
        ui = SynchronizationContext.Current ?? new SynchronizationContext();
        Client = new DeviceClient(this) { OnLog = Log, OnTrace = Trace };
    }

    // Status line for the UI, also written to the log file.
    void Log(string s) { OnLog(s); Store.Log(s); }
    // Detail for the log file only.
    static void Trace(string s) => Store.Log("ble: " + s);
    void Post(Action a) => ui.Post(_ => a(), null);

    public bool IsConnected
    {
        get
        {
            try { return writeChar != null && device?.ConnectionStatus == BluetoothConnectionStatus.Connected; }
            catch (ObjectDisposedException) { return false; }
        }
    }

    int MaxWrite
    {
        get
        {
            try { return Math.Max(20, (gatt?.MaxPduSize ?? 23) - 3); }
            catch (ObjectDisposedException) { return 20; }
        }
    }

    // ---- connection ----

    // Find, connect and prepare the GATT link. Always starts from a clean state, so it is safe
    // to call again after any failure. `serials`: serials this account has a signature for.
    // A device that advertises one of them is preferred over any other Plaud-looking advertiser.
    public async Task ConnectAsync(IEnumerable<string> serials)
    {
        TearDown();
        knownSerials = new HashSet<string>(serials);
        int gen = generation;
        try
        {
            await EnsureRadioAsync();
            var c = await FindDeviceAsync();
            Check(gen);
            DiscoveredName = c.Name;
            DiscoveredSerial = c.Serial;

            Log($"Connecting to {c.Name ?? "the device"}…");
            var open = c.AddressType is { } type
                ? BluetoothLEDevice.FromBluetoothAddressAsync(c.Address, type)
                : BluetoothLEDevice.FromBluetoothAddressAsync(c.Address);
            var dev = await Timed(open.AsTask(), 15, "The device did not accept the connection.");
            Check(gen);
            device = dev ?? throw new BleException("The device did not accept the connection.");
            CurrentAddress = c.Address;
            if (string.IsNullOrEmpty(DiscoveredName) && !string.IsNullOrEmpty(dev.Name)) DiscoveredName = dev.Name;

            // A GATT session lets us keep the link up and read the negotiated MTU.
            try
            {
                gatt = await GattSession.FromDeviceIdAsync(dev.BluetoothDeviceId);
                gatt.MaintainConnection = true;
            }
            catch (Exception e) { Trace($"no GATT session ({e.Message}); writes limited to 20 bytes"); }
            Check(gen);

            Trace("connecting; discovering services");
            var sres = await Timed(dev.GetGattServicesForUuidAsync(ServiceUuid, BluetoothCacheMode.Uncached).AsTask(), 15,
                                   "The device did not list its services.");
            Check(gen);
            ThrowIfBad(sres.Status, "service discovery");
            service = sres.Services.FirstOrDefault() ?? throw new BleException("Plaud service not found on the device.");
            foreach (var extra in sres.Services.Skip(1)) extra.Dispose();

            var n = await GetCharacteristicAsync(NotifyUuid, gen);
            var w = await GetCharacteristicAsync(WriteUuid, gen);
            notifyChar = n;
            // The device answers the very first packet we send. Listen before notifications are on,
            // or that answer is lost and the unlock waits until it times out.
            n.ValueChanged += OnValueChanged;
            var cccd = await Timed(n.WriteClientCharacteristicConfigurationDescriptorWithResultAsync(
                                       GattClientCharacteristicConfigurationDescriptorValue.Notify).AsTask(), 10,
                                   "The device did not turn on notifications.");
            Check(gen);
            ThrowIfBad(cccd.Status, "enabling notifications");
            writeChar = w;
            dev.ConnectionStatusChanged += OnConnectionStatusChanged;
            linkUp = true;
            Trace($"notify on; max write without response = {MaxWrite}");
            Log(DiscoveredName is { Length: > 0 } nm ? $"Connected to {nm}." : "Connected.");
        }
        catch (BleException) { TearDown(); throw; }
        catch (Exception e)
        {
            TearDown();
            Trace($"connect failed: {e}");
            throw new BleException($"Bluetooth error: {e.Message}");
        }
    }

    void Check(int gen)
    {
        if (gen != generation) throw new BleException("disconnected");
    }

    static void ThrowIfBad(GattCommunicationStatus status, string what)
    {
        switch (status)
        {
            case GattCommunicationStatus.Success: return;
            case GattCommunicationStatus.AccessDenied:
                throw new BleFatalException($"Windows denied access to the device ({what}).");
            case GattCommunicationStatus.Unreachable:
                throw new BleException($"The device could not be reached ({what}).");
            default:
                throw new BleException($"{what} failed: {status}");
        }
    }

    async Task<GattCharacteristic> GetCharacteristicAsync(Guid uuid, int gen)
    {
        var r = await Timed(service!.GetCharacteristicsForUuidAsync(uuid, BluetoothCacheMode.Uncached).AsTask(), 10,
                            "The device did not list its characteristics.");
        Check(gen);
        ThrowIfBad(r.Status, "characteristic discovery");
        return r.Characteristics.FirstOrDefault() ?? throw new BleException("The device is missing the Plaud characteristics.");
    }

    static async Task<T> Timed<T>(Task<T> task, double seconds, string message)
    {
        try { return await task.WaitAsync(TimeSpan.FromSeconds(seconds)); }
        catch (TimeoutException)
        {
            Trace($"timed out after {seconds:0}s: {message}");
            throw new BleTimeoutException(message);
        }
    }

    async Task EnsureRadioAsync()
    {
        BluetoothAdapter? adapter;
        try { adapter = await BluetoothAdapter.GetDefaultAsync(); }
        catch (Exception e) { throw new BleFatalException("Bluetooth is not available: " + e.Message); }
        if (adapter == null) throw new BleFatalException("No Bluetooth adapter found. This PC needs Bluetooth 4.0 (LE) or later.");
        if (!adapter.IsLowEnergySupported || !adapter.IsCentralRoleSupported)
            throw new BleFatalException("This PC's Bluetooth adapter does not support Bluetooth LE central mode.");
        // Which adapter Windows is using: a weak or wrong adapter is a common reason for a scan
        // that hears almost nothing.
        try
        {
            var info = await DeviceInformation.CreateFromIdAsync(adapter.DeviceId);
            Store.Log($"adapter: {info?.Name ?? "?"} ({adapter.DeviceId})");
        }
        catch (Exception e) { Store.Log($"adapter: {adapter.DeviceId} (name unavailable: {e.Message})"); }
        var r = await adapter.GetRadioAsync();
        if (r == null) throw new BleFatalException("Windows did not report a Bluetooth radio.");
        if (radio == null)
        {
            radio = r;   // keep the reference, or the event subscription goes away with it
            radio.StateChanged += OnRadioStateChanged;
        }
        Store.Log($"radio state = {r.State}");
        if (r.State != RadioState.On)
            throw new BleFatalException("Bluetooth is turned off. Turn it on in Settings › Bluetooth & devices, then refresh.");
    }

    // A device that Windows already holds a link to may not advertise, so a scan would never see
    // it. Check the last known device for that first, then scan.
    async Task<Candidate> FindDeviceAsync()
    {
        // Name and serial describe the device found in this scan only; never reuse the last one's.
        DiscoveredName = null; DiscoveredSerial = null;
        if (KnownAddress is { } known)
        {
            try
            {
                using var held = await BluetoothLEDevice.FromBluetoothAddressAsync(known).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
                if (held?.ConnectionStatus == BluetoothConnectionStatus.Connected)
                {
                    Trace($"using a link the system already holds: {known:X12}");
                    return new Candidate { Address = known, Name = string.IsNullOrEmpty(held.Name) ? null : held.Name };
                }
            }
            catch (Exception e) { Trace($"known device check: {e.Message}"); }
        }

        Log("Looking for a Plaud device…");
        var t = new ScanTracker { KnownAddress = KnownAddress, KnownSerials = knownSerials };
        tracker = t;
        addressTypes.Clear();
        announced.Clear();
        var tcs = new TaskCompletionSource<Candidate>(TaskCreationOptions.RunContinuationsAsynchronously);
        scanTcs = tcs;
        try
        {
            // Two 10-second halves: first with Bluetooth 5 extended advertisements allowed, then a
            // plain scan. Some adapter drivers report little or nothing in extended mode.
            foreach (bool extended in new[] { true, false })
            {
                int before = t.TotalPackets;
                StartWatcher(extended);
                try { return await tcs.Task.WaitAsync(TimeSpan.FromSeconds(10)); }
                catch (TimeoutException)
                {
                    Trace($"{(extended ? "extended" : "plain")} scan: {t.TotalPackets - before} packets in 10 s");
                    StopScan();
                }
            }
            throw new TimeoutException();
        }
        catch (TimeoutException)
        {
            // 20 s of scanning already covers many adverts; another round would only add a wait.
            // Log what the scan did hear, so a miss can be told apart: no adverts at all, a Plaud
            // without its serial, or no Plaud among the neighbours.
            foreach (var line in t.Summary()) Trace(line);
            throw new BleFatalException(t.DescribeMiss());
        }
        finally
        {
            StopScan();
            if (scanTcs == tcs) scanTcs = null;
        }
    }

    void StartWatcher(bool extended)
    {
        // Active scanning also gets the scan responses, which carry the name.
        var w = new BluetoothLEAdvertisementWatcher { ScanningMode = BluetoothLEScanningMode.Active };
        if (extended)
        {
            try { w.AllowExtendedAdvertisements = true; }
            catch (Exception e) { Trace($"extended advertisements not available: {e.Message}"); }
        }
        w.Received += OnAdvert;
        w.Stopped += OnWatcherStopped;
        watcher = w;
        w.Start();
    }

    void OnAdvert(BluetoothLEAdvertisementWatcher sender, BluetoothLEAdvertisementReceivedEventArgs e)
    {
        ulong addr = e.BluetoothAddress;
        var addrType = e.BluetoothAddressType;
        int rssi = e.RawSignalStrengthInDBm;
        string? name = string.IsNullOrEmpty(e.Advertisement.LocalName) ? null : e.Advertisement.LocalName;
        var uuids = e.Advertisement.ServiceUuids.ToList();
        // Windows reports manufacturer data without its 2-byte company id; ScanTracker puts it back.
        var mfr = new List<(ushort, byte[])>();
        foreach (var m in e.Advertisement.ManufacturerData)
        {
            CryptographicBuffer.CopyToByteArray(m.Data, out byte[]? d);
            mfr.Add((m.CompanyId, d ?? []));
        }
        Post(() => { if (sender == watcher) OnPacket(addr, addrType, name, uuids, mfr, rssi); });
    }

    // Every packet goes into the tracker first, Plaud or not. Windows delivers a device's
    // advertisement and scan response separately, and the serial can be in one while the name or
    // service UUID is in the other; only the merged record shows both.
    void OnPacket(ulong addr, BluetoothAddressType addrType, string? name, List<Guid> uuids,
                  List<(ushort, byte[])> mfr, int rssi)
    {
        if (scanTcs == null || scanTcs.Task.IsCompleted || tracker == null) return;
        var d = tracker.Add(addr, name, uuids, mfr, rssi);
        if (d == null) return;
        addressTypes[addr] = addrType;
        if (!tracker.IsPlaud(d)) return;
        if (announced.Add(addr)) Trace($"candidate {addr:X12} {d.Name ?? "?"} serial {d.Serial ?? "-"} rssi {rssi}");
        Consider(d);
    }

    // A sure match (the last device that completed a handshake, or a serial we hold a signature
    // for) is taken at once. A device with another serial may be a new one to authorise: wait
    // 1.5 s for a better match, then take the strongest. A device that shows no serial is never
    // taken: without its serial there is no signature to send, and the unlock would only hang.
    void Consider(ScanTracker.Device d)
    {
        if (tracker == null) return;
        if (tracker.IsSureMatch(d)) { Choose(d); return; }
        if (d.Serial == null || pickTimer != null) return;
        var cts = new CancellationTokenSource();
        pickTimer = cts;
        _ = Task.Delay(1500, cts.Token).ContinueWith(t =>
        {
            if (t.IsCanceled) return;
            Post(() =>
            {
                if (pickTimer != cts || scanTcs == null || tracker == null) return;
                if (tracker.Best() is { } best) Choose(best);
            });
        }, TaskScheduler.Default);
    }

    void Choose(ScanTracker.Device d)
    {
        pickTimer?.Cancel(); pickTimer = null;
        Log($"Found {d.Name ?? "device"}{(d.Serial != null ? $" (serial {d.Serial})" : "")}.");
        if (tracker != null)
        {
            Trace($"chose {d.Address:X12} rssi {d.Rssi} from {tracker.PlaudDevices.Count()} Plaud candidate(s)");
            foreach (var line in tracker.Summary(5)) Trace(line);
        }
        scanTcs?.TrySetResult(new Candidate
        {
            Address = d.Address,
            AddressType = addressTypes.TryGetValue(d.Address, out var type) ? type : null,
            Name = d.Name,
            Serial = d.Serial,
            Rssi = d.Rssi,
        });
    }

    void OnWatcherStopped(BluetoothLEAdvertisementWatcher sender, BluetoothLEAdvertisementWatcherStoppedEventArgs e)
    {
        var error = e.Error;
        Post(() =>
        {
            if (sender != watcher || scanTcs == null || scanTcs.Task.IsCompleted) return;
            Trace($"scan stopped: {error}");
            Exception ex = error switch
            {
                BluetoothError.Success => new BleException("the scan stopped"),
                BluetoothError.RadioNotAvailable => new BleFatalException("Bluetooth is turned off."),
                BluetoothError.DisabledByPolicy or BluetoothError.DisabledByUser or BluetoothError.ConsentRequired =>
                    new BleFatalException($"Windows blocked Bluetooth scanning ({error}). Check Settings › Privacy & security."),
                _ => new BleException($"the Bluetooth scan stopped ({error})"),
            };
            scanTcs.TrySetException(ex);
        });
    }

    void StopScan()
    {
        pickTimer?.Cancel(); pickTimer = null;
        if (watcher == null) return;
        var w = watcher;
        watcher = null;
        w.Received -= OnAdvert;
        w.Stopped -= OnWatcherStopped;
        try { w.Stop(); } catch (Exception e) { Trace($"stop scan: {e.Message}"); }
    }

    // Drop the link and every piece of per-connection state. Safe to call at any time.
    public void Disconnect() => TearDown();

    void TearDown()
    {
        generation++;
        linkUp = false;
        StopScan();
        scanTcs?.TrySetException(new BleException("disconnected"));
        scanTcs = null;
        if (notifyChar != null) notifyChar.ValueChanged -= OnValueChanged;
        if (device != null) device.ConnectionStatusChanged -= OnConnectionStatusChanged;
        // Windows keeps the link while any of these objects is alive.
        try { service?.Dispose(); } catch (Exception) { }
        try { if (gatt != null) { gatt.MaintainConnection = false; gatt.Dispose(); } } catch (Exception) { }
        try { device?.Dispose(); } catch (Exception) { }
        service = null; gatt = null; device = null; notifyChar = null; writeChar = null;
        CurrentAddress = null;
        Client.Reset();
    }

    // An established link went away without us asking.
    void LinkLost(string reason)
    {
        bool wasReady = Client.IsReady;
        Log(reason);
        TearDown();
        if (wasReady) OnLinkLost();
    }

    void OnValueChanged(GattCharacteristic sender, GattValueChangedEventArgs args)
    {
        CryptographicBuffer.CopyToByteArray(args.CharacteristicValue, out byte[]? raw);
        if (raw == null || raw.Length == 0) return;
        int gen = Volatile.Read(ref generation);
        Post(() => { if (gen == generation) Client.OnNotification(raw); });
    }

    void OnConnectionStatusChanged(BluetoothLEDevice sender, object args)
    {
        BluetoothConnectionStatus status;
        try { status = sender.ConnectionStatus; } catch (ObjectDisposedException) { return; }
        int gen = Volatile.Read(ref generation);
        Post(() =>
        {
            if (gen != generation || sender != device || !linkUp) return;
            if (status == BluetoothConnectionStatus.Disconnected)
            {
                Trace("disconnected");
                LinkLost("The device disconnected.");
            }
        });
    }

    void OnRadioStateChanged(Radio sender, object args)
    {
        RadioState state;
        try { state = sender.State; } catch (Exception) { return; }
        Post(() =>
        {
            Store.Log($"radio state = {state}");
            if (state != RadioState.On && device != null) LinkLost("Bluetooth was turned off.");
        });
    }

    // ---- writes ----

    public async Task WriteAsync(byte[] payload)
    {
        int gen = generation;
        var w = writeChar;
        if (w == null || !IsConnected) throw new BleException("not connected");
        // Right after connecting, the MTU exchange may still be running and the write limit is
        // 20 bytes. A longer write without response would be refused.
        for (int waited = 0; payload.Length > MaxWrite && waited < 40; waited++) await Task.Delay(50);
        if (gen != generation || !IsConnected) throw new BleException("not connected");

        var buf = CryptographicBuffer.CreateFromByteArray(payload);
        var props = w.CharacteristicProperties;
        GattWriteResult r;
        try
        {
            if (payload.Length <= MaxWrite && props.HasFlag(GattCharacteristicProperties.WriteWithoutResponse))
            {
                r = await Timed(w.WriteValueWithResultAsync(buf, GattWriteOption.WriteWithoutResponse).AsTask(), 5,
                                "The device did not take a write.");
            }
            else if (props.HasFlag(GattCharacteristicProperties.Write))
            {
                // Windows splits a long write with response for us.
                if (payload.Length > MaxWrite)
                    Trace($"write of {payload.Length} bytes over the {MaxWrite}-byte limit; using write with response");
                r = await Timed(w.WriteValueWithResultAsync(buf, GattWriteOption.WriteWithResponse).AsTask(), 10,
                                "The device did not confirm a write.");
            }
            else
            {
                throw new BleException($"packet of {payload.Length} bytes is over the {MaxWrite}-byte link limit");
            }
        }
        catch (BleException) { throw; }
        catch (Exception e) { throw new BleException($"write failed: {e.Message}"); }
        if (r.Status != GattCommunicationStatus.Success) throw new BleException($"write failed: {r.Status}");
    }
}
