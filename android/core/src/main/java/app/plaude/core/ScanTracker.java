package app.plaude.core;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Collects what a Bluetooth scan hears, per device address, across packets, and holds the rules for
 * "is this a Plaud, and which one". Android already merges an advertisement with its scan response,
 * but adverts still vary, so the record is merged over the whole scan. Port of the Windows ScanTracker.
 */
public final class ScanTracker {
    public static final int PLAUD_COMPANY_ID = 0x005D;
    private static final int MAX_DEVICES = 2000;
    private static final String ADVERT_UUID = Proto.uuid16(Proto.ADVERT_SERVICE);
    private static final String SERVICE_UUID = Proto.uuid16(Proto.SERVICE);

    public static final class Device {
        public final String address;
        public String name;
        public final Set<String> uuids = new HashSet<>();        // lowercase 128-bit strings
        public final Set<Integer> companyIds = new HashSet<>();
        public String serial;
        public boolean plaudManufacturerData;
        public int rssi;
        public int packets;
        public final Map<Integer, String> lastData = new LinkedHashMap<>();
        Device(String address) { this.address = address; }
    }

    private final Map<String, Device> devices = new HashMap<>();
    public String knownAddress;
    public Set<String> knownSerials = new HashSet<>();
    public int totalPackets;

    public Collection<Device> devices() { return devices.values(); }

    /**
     * One received packet. {@code manufacturer} maps company id to data without the company id (as
     * Android's ScanRecord gives it). Returns the merged record, or null if it is ignored.
     */
    public synchronized Device add(String address, String name, Collection<String> uuids, Map<Integer, byte[]> manufacturer, int rssi) {
        totalPackets++;
        Device d = devices.get(address);
        if (d == null) {
            if (devices.size() >= MAX_DEVICES) return null;
            d = new Device(address);
            devices.put(address, d);
        }
        d.packets++;
        d.rssi = rssi;
        if (name != null && !name.trim().isEmpty()) d.name = name;
        if (uuids != null) for (String u : uuids) d.uuids.add(u.toLowerCase(Locale.ROOT));
        if (manufacturer != null) {
            for (Map.Entry<Integer, byte[]> e : manufacturer.entrySet()) {
                int company = e.getKey();
                byte[] data = e.getValue() != null ? e.getValue() : new byte[0];
                d.companyIds.add(company);
                d.lastData.put(company, Wire.hex(data, 0, Math.min(data.length, 64)));
                // The macOS app searched company id + data; keep the same bytes so the serial lines up.
                String serial = Proto.serialFromManufacturerData(Wire.concat(Wire.u16(company), data));
                if (serial == null) continue;
                if (d.serial == null) d.serial = serial;
                if (company == PLAUD_COMPANY_ID && hasModelCode(data, serial)) d.plaudManufacturerData = true;
            }
        }
        return d;
    }

    // In company 0x005D's data, bytes 1-2 are the model (0x0371 = 881), and the serial starts with
    // the same 3-digit model. Both together are a strong signature; the serial pattern alone is not.
    private static boolean hasModelCode(byte[] data, String serial) {
        int model;
        try { model = Integer.parseInt(serial.substring(0, 3)); } catch (NumberFormatException e) { return false; }
        byte lo = (byte) model, hi = (byte) (model >> 8);
        for (int i = 0; i + 1 < data.length; i++)
            if ((data[i] == lo && data[i + 1] == hi) || (data[i] == hi && data[i + 1] == lo)) return true;
        return false;
    }

    public synchronized boolean isPlaud(Device d) {
        return d.address.equalsIgnoreCase(knownAddress == null ? "" : knownAddress)
            || d.uuids.contains(ADVERT_UUID) || d.uuids.contains(SERVICE_UUID)
            || (d.name != null && d.name.toLowerCase(Locale.ROOT).contains("plaud"))
            || d.plaudManufacturerData;
    }

    /** The last device that completed a handshake, or one whose serial we hold a signature for. */
    public synchronized boolean isSureMatch(Device d) {
        return (knownAddress != null && d.address.equalsIgnoreCase(knownAddress))
            || (d.serial != null && knownSerials.contains(d.serial));
    }

    public synchronized List<Device> plaudDevices() {
        List<Device> out = new ArrayList<>();
        for (Device d : devices.values()) if (isPlaud(d)) out.add(d);
        return out;
    }

    /** The best Plaud to connect to: one with a serial, strongest signal first. */
    public synchronized Device best() {
        Device best = null;
        for (Device d : plaudDevices()) if (d.serial != null && (best == null || d.rssi > best.rssi)) best = d;
        return best;
    }

    /** Why nothing was chosen, in words for the person. */
    public synchronized String describeMiss(int seconds) {
        List<Device> plaud = plaudDevices();
        if (devices.isEmpty())
            return "The phone heard no Bluetooth devices at all during the scan. Check that Bluetooth is on, then try again.";
        if (plaud.isEmpty() && devices.size() <= 3 && totalPackets < 40)
            return "The phone heard almost nothing: " + totalPackets + " packets from " + devices.size() + " Bluetooth device(s) in "
                 + seconds + " seconds. Check that Bluetooth is on and that the app may use nearby devices.";
        if (!plaud.isEmpty()) {
            Device d = plaud.get(0);
            for (Device x : plaud) if (x.rssi > d.rssi) d = x;
            return "Found " + (d.name != null ? d.name : "a Plaud device") + ", but it never showed its serial number, which the unlock needs. "
                 + "Press the device's button to wake it and try again.";
        }
        return "Could not find the recorder among " + devices.size() + " Bluetooth devices nearby. Make sure it is on and awake "
             + "(press its button), and that the Plaud app is not connected to it: close the Plaud app first.";
    }

    /** A compact list for the log: Plaud-looking devices first, then the strongest others. */
    public synchronized List<String> summary(int max) {
        List<String> lines = new ArrayList<>();
        lines.add("scan heard " + totalPackets + " packets from " + devices.size() + " devices");
        List<Device> all = new ArrayList<>(devices.values());
        all.sort((a, b) -> {
            int p = Boolean.compare(isPlaud(b), isPlaud(a));
            return p != 0 ? p : Integer.compare(b.rssi, a.rssi);
        });
        for (int i = 0; i < Math.min(max, all.size()); i++) {
            Device d = all.get(i);
            StringBuilder companies = new StringBuilder();
            for (int c : d.companyIds) companies.append(companies.length() == 0 ? "" : "/").append(String.format("0x%04X", c));
            StringBuilder line = new StringBuilder();
            line.append(isPlaud(d) ? "  PLAUD " : "        ").append(d.address).append(" rssi ").append(d.rssi)
                .append(" name ").append(d.name != null ? d.name : "-")
                .append(" company ").append(companies.length() == 0 ? "-" : companies)
                .append(" uuids ").append(d.uuids.size())
                .append(" serial ").append(d.serial != null ? d.serial : "-")
                .append(" packets ").append(d.packets);
            if (isPlaud(d) || d.companyIds.contains(PLAUD_COMPANY_ID)) line.append(" data ").append(d.lastData);
            lines.add(line.toString());
        }
        return lines;
    }
}
