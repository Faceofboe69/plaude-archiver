namespace PlaudeArchiver.Core;

// Link or protocol trouble; a fresh connection may fix it.
public class BleException(string message) : Exception(message)
{
    public virtual bool IsRetryable => true;
}

// The device or the radio did not answer in time.
public sealed class BleTimeoutException(string message) : BleException(message);

// A retry now will not help (permission, Bluetooth off, not found, refused).
public sealed class BleFatalException(string message) : BleException(message)
{
    public override bool IsRetryable => false;
}

// The user stopped it.
public sealed class BleCancelledException() : BleException("cancelled")
{
    public override bool IsRetryable => false;
}

public readonly record struct RecordingInfo(uint SessionId, uint Size);
public readonly record struct StorageInfo(ulong Free, ulong Total, ulong DurationSeconds);
public readonly record struct Battery(bool Charging, int Level);
public sealed record PulledFile(byte[] Data, ushort? TailCrc);
public readonly record struct FirmwareUpdateInfo(uint Start, uint End, uint ToVersion, string ToVersionType);

public enum RecordingKind { Idle, Recording, Transfer, SwitchingOn, SwitchingOff }

public readonly record struct RecordingState(RecordingKind State, uint SessionId, uint RawCode, int RawKey)
{
    public bool Recording => State == RecordingKind.Recording;
}

public abstract record DeviceEvent
{
    public sealed record RecordingDuration(uint SessionId, uint Milliseconds) : DeviceEvent
    { public override string ToString() => $"recording {SessionId} at {Milliseconds} ms"; }
    public sealed record Bookmark(uint SessionId) : DeviceEvent
    { public override string ToString() => $"bookmark in {SessionId}"; }
    public sealed record NewFile(uint SessionId, uint Size) : DeviceEvent
    { public override string ToString() => $"new file {SessionId} ({Size} bytes)"; }
    public sealed record Other(int Type) : DeviceEvent
    { public override string ToString() => $"event type {Type}"; }
}

// The device settings this app shows: the ones a Note Pro answers (a read-only probe on
// 2026-10-24), with values from the official app's enums. The app's source shows no range for
// gain, sensitivity, Find My or auto-delete, so those are shown but not written. A write test on
// the same day: the Note Pro accepts the editable ones, and keeps "save raw audio" and
// "voice detection" at 0 whatever is written. Auto sync (26) is left out on purpose: it is the
// Plaud app's "Sync in idle", where the device uploads recordings to Plaud's cloud over Wi-Fi.
// Auto record (25) is left out too: the Plaud app gives no description of it for any device.
public enum SettingKind { Toggle, Choice, ReadOnly }

public sealed record DeviceSetting(ushort Id, string Label, SettingKind Kind,
                                   IReadOnlyList<(uint Value, string Text)>? Options = null, string? Help = null)
{
    const string Refused = "The Note Pro does not accept changes to this setting over Bluetooth.";

    public static readonly IReadOnlyList<DeviceSetting> All =
    [
        new(24, "Save raw audio", SettingKind.ReadOnly, Help: Refused),
        new(15, "Voice detection", SettingKind.ReadOnly, Help: Refused),
        new(49, "iBeacon wake-up", SettingKind.Toggle),
        // 1 is "SHUT_DOWN" in the app's enum; untested, and it may switch the device off.
        new(23, "Auto power off", SettingKind.Choice,
            [(0, "Off"), (2, "15 minutes"), (3, "30 minutes"), (4, "1 hour"), (5, "5 hours")]),
        new(32, "Battery mode", SettingKind.Choice, [(0, "Normal"), (1, "Balanced"), (2, "Power")]),
        new(20, "Microphone gain", SettingKind.ReadOnly),
        new(19, "VPU gain", SettingKind.ReadOnly),
        new(18, "Voice detection sensitivity", SettingKind.ReadOnly),
        new(27, "Find My", SettingKind.ReadOnly),
        new(4, "Device auto-delete", SettingKind.ReadOnly,
            Help: "The device's own clean-up of old recordings. Change it in the Plaud app."),
    ];
}

// Local timer for a recording started here: wall time minus paused time.
public sealed class RecordingClock(DateTime start)
{
    public DateTime Start { get; } = start;
    DateTime? pausedAt;
    TimeSpan pausedFor = TimeSpan.Zero;

    public void Pause() { pausedAt ??= DateTime.UtcNow; }
    public void Resume()
    {
        if (pausedAt is { } p) { pausedFor += DateTime.UtcNow - p; pausedAt = null; }
    }
    public TimeSpan Elapsed(DateTime? nowUtc = null) => ((pausedAt ?? nowUtc ?? DateTime.UtcNow) - Start) - pausedFor;
}
