namespace PlaudeArchiver.Core;

// Collects what a Bluetooth scan hears, per device address, across packets.
// Windows delivers a device's advertisement and its scan response as separate events, and the
// Plaud's serial (manufacturer data) and its name or service UUID can sit in different ones.
// Judging each packet alone would drop the serial; macOS merges them, so the original app did not
// need this. All the rules for "is this a Plaud, and which one" live here so they can be tested.
public sealed class ScanTracker
{
    public const ushort PlaudCompanyId = 0x005D;
    const int MaxDevices = 2000;   // a busy place can have many advertisers; keep memory bounded

    public sealed class Device
    {
        public ulong Address { get; init; }
        public string? Name { get; set; }
        public HashSet<Guid> Uuids { get; } = [];
        public HashSet<ushort> CompanyIds { get; } = [];
        public string? Serial { get; set; }
        public bool PlaudManufacturerData { get; set; }   // company 0x005D with a serial and its model code
        public int Rssi { get; set; }
        public int Packets { get; set; }
        public Dictionary<ushort, string> LastData { get; } = [];   // company id -> last data (hex), for the log
    }

    readonly Dictionary<ulong, Device> devices = [];

    public ulong? KnownAddress { get; set; }
    public ISet<string> KnownSerials { get; set; } = new HashSet<string>();
    public int TotalPackets { get; private set; }
    public IReadOnlyCollection<Device> Devices => devices.Values;

    public static Guid ShortUuid(ushort id) => new($"0000{id:x4}-0000-1000-8000-00805f9b34fb");
    static readonly Guid AdvertUuid = ShortUuid(Proto.AdvertService);
    static readonly Guid ServiceUuid = ShortUuid(Proto.Service);

    // One received packet. `manufacturer` entries are (company id, data without the company id),
    // as Windows reports them. Returns the merged record for that address, or null if it is ignored.
    public Device? Add(ulong address, string? name, IEnumerable<Guid> uuids,
                       IEnumerable<(ushort CompanyId, byte[] Data)> manufacturer, int rssi)
    {
        TotalPackets++;
        if (!devices.TryGetValue(address, out var d))
        {
            if (devices.Count >= MaxDevices) return null;
            d = new Device { Address = address };
            devices[address] = d;
        }
        d.Packets++;
        d.Rssi = rssi;
        if (!string.IsNullOrWhiteSpace(name)) d.Name = name;
        foreach (var u in uuids) d.Uuids.Add(u);
        foreach (var (company, data) in manufacturer)
        {
            d.CompanyIds.Add(company);
            d.LastData[company] = Wire.Hex(data.AsSpan(0, Math.Min(data.Length, 64)));
            // The macOS app searched company id + data; keep the same bytes so the serial lines up.
            var full = new byte[2 + data.Length];
            full[0] = (byte)company; full[1] = (byte)(company >> 8);
            data.CopyTo(full, 2);
            var serial = Proto.SerialFromManufacturerData(full);
            if (serial == null) continue;
            d.Serial ??= serial;
            if (company == PlaudCompanyId && HasModelCode(data, serial)) d.PlaudManufacturerData = true;
        }
        return d;
    }

    // The protocol notes: in company 0x005D's data, bytes 1-2 are the model (0x0371 = 881) and the
    // serial starts with the same 3-digit model. Both together are a strong signature; the serial
    // pattern alone is not (it turns up in unrelated beacons by chance).
    static bool HasModelCode(byte[] data, string serial)
    {
        if (!int.TryParse(serial.AsSpan(0, 3), out int model)) return false;
        byte lo = (byte)model, hi = (byte)(model >> 8);
        for (int i = 0; i + 1 < data.Length; i++)
            if ((data[i] == lo && data[i + 1] == hi) || (data[i] == hi && data[i + 1] == lo)) return true;
        return false;
    }

    // A strong Plaud signal on the merged record: the last device that completed a handshake, the
    // Plaud service UUID, a Plaud name, or Plaud manufacturer data with a matching model code.
    public bool IsPlaud(Device d) =>
        d.Address == KnownAddress
        || d.Uuids.Contains(AdvertUuid) || d.Uuids.Contains(ServiceUuid)
        || (d.Name?.Contains("plaud", StringComparison.OrdinalIgnoreCase) ?? false)
        || d.PlaudManufacturerData;

    // A device to take at once: the last one that completed a handshake, or one whose serial we
    // already hold a signature for.
    public bool IsSureMatch(Device d) =>
        d.Address == KnownAddress || (d.Serial != null && KnownSerials.Contains(d.Serial));

    public IEnumerable<Device> PlaudDevices => devices.Values.Where(IsPlaud);

    // The best Plaud to connect to: one with a serial (no serial means no signature to send), strongest first.
    public Device? Best() => PlaudDevices.Where(d => d.Serial != null).MaxBy(d => d.Rssi);

    // Why nothing was chosen, in words for the person.
    public string DescribeMiss()
    {
        var plaud = PlaudDevices.ToList();
        if (devices.Count == 0)
            return "Windows heard no Bluetooth LE devices at all during the scan. Check that Bluetooth is on and working, then try again.";
        if (plaud.Count == 0 && devices.Count <= 3 && TotalPackets < 40)
            return $"Windows heard almost nothing: {TotalPackets} packets from {devices.Count} Bluetooth device(s) in 20 seconds, " +
                   "where a working radio usually hears dozens of devices. This PC's Bluetooth reception looks very weak or blocked. " +
                   "On a desktop, check that the antennas are attached to the Wi-Fi/Bluetooth card on the back of the PC. " +
                   "With a USB Bluetooth adapter, move it to a front port or a short USB extension cable.";
        if (plaud.Count > 0)
        {
            var d = plaud.MaxBy(x => x.Rssi)!;
            return $"Found {d.Name ?? "a Plaud device"}, but it never showed its serial number, which the unlock needs. " +
                   "Press the device's button to wake it and try again.";
        }
        return $"Could not find the device among {devices.Count} Bluetooth devices nearby. " +
               "Make sure it is on and awake (press its button), and that the Plaud phone app is not connected to it: " +
               "turn off Bluetooth on your phone for a moment if needed.";
    }

    // A compact list for the log: Plaud-looking devices first, then the strongest others.
    public IEnumerable<string> Summary(int max = 15)
    {
        yield return $"scan heard {TotalPackets} packets from {devices.Count} devices";
        foreach (var d in devices.Values.OrderByDescending(IsPlaud).ThenByDescending(x => x.Rssi).Take(max))
        {
            var companies = d.CompanyIds.Count == 0 ? "-" : string.Join("/", d.CompanyIds.Select(c => $"0x{c:X4}"));
            var shortUuids = d.Uuids.Select(u => u.ToString()).Where(s => s.StartsWith("0000") && s.EndsWith("-0000-1000-8000-00805f9b34fb"))
                                    .Select(s => "0x" + s.Substring(4, 4)).ToList();
            yield return $"  {(IsPlaud(d) ? "PLAUD " : "      ")}{d.Address:X12} rssi {d.Rssi} name {d.Name ?? "-"} " +
                         $"company {companies} uuids {(shortUuids.Count == 0 ? $"{d.Uuids.Count} long" : string.Join(",", shortUuids))} " +
                         $"serial {d.Serial ?? "-"} packets {d.Packets}" +
                         (IsPlaud(d) || d.CompanyIds.Contains(PlaudCompanyId)
                             ? " data " + string.Join(" ", d.LastData.Select(kv => $"0x{kv.Key:X4}:{kv.Value}")) : "");
        }
    }
}
