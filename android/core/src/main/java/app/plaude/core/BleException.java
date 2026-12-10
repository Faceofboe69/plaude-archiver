package app.plaude.core;

/** Link or protocol trouble. A fresh connection may fix it unless {@link #isRetryable()} says no. */
public class BleException extends Exception {
    public BleException(String message) { super(message); }

    public boolean isRetryable() { return true; }

    /** The device or the radio did not answer in time. */
    public static final class Timeout extends BleException {
        public Timeout(String message) { super(message); }
    }

    /** A retry now will not help: permission, Bluetooth off, not found, refused. */
    public static final class Fatal extends BleException {
        public Fatal(String message) { super(message); }
        @Override public boolean isRetryable() { return false; }
    }

    /** The user stopped it. */
    public static final class Cancelled extends BleException {
        public Cancelled() { super("cancelled"); }
        @Override public boolean isRetryable() { return false; }
    }
}
