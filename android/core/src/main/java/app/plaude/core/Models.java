package app.plaude.core;

/** Small value types shared by the core and the app. */
public final class Models {
    private Models() {}

    public static final class RecordingInfo {
        public final long sessionId;   // unix seconds of the recording's start, u32
        public final long size;        // bytes, u32
        public RecordingInfo(long sessionId, long size) { this.sessionId = sessionId; this.size = size; }
        @Override public String toString() { return sessionId + " (" + size + " B)"; }
    }

    public static final class StorageInfo {
        public final long free, total, durationSeconds;
        public StorageInfo(long free, long total, long durationSeconds) { this.free = free; this.total = total; this.durationSeconds = durationSeconds; }
    }

    public static final class Battery {
        public final boolean charging;
        public final int level;
        public Battery(boolean charging, int level) { this.charging = charging; this.level = level; }
    }

    public static final class PulledFile {
        public final byte[] data;
        public final Integer tailCrc;
        public PulledFile(byte[] data, Integer tailCrc) { this.data = data; this.tailCrc = tailCrc; }
    }

    /** cmd 3: code 4099 = recording, else the key state (0 idle, 1 recording, 2 transfer, 3/4 switching). */
    public static final class RecordingState {
        public final boolean recording;
        public final long sessionId;
        public RecordingState(boolean recording, long sessionId) { this.recording = recording; this.sessionId = sessionId; }
    }

    /** A device push (cmd 19). type 1 = recording duration, 2 = bookmark, 3 = new file. */
    public static final class DeviceEvent {
        public final int type;
        public final long sessionId, value;
        public DeviceEvent(int type, long sessionId, long value) { this.type = type; this.sessionId = sessionId; this.value = value; }
        @Override public String toString() { return "event type " + type + " session " + sessionId + " value " + value; }
    }
}
