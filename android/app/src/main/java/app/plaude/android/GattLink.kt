package app.plaude.android

import android.annotation.SuppressLint
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothStatusCodes
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.location.LocationManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import app.plaude.core.BleException
import app.plaude.core.DeviceClient
import app.plaude.core.Proto
import app.plaude.core.ScanTracker
import java.util.UUID
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/**
 * The radio side on Android: scan and device choice, connect, GATT setup, writes and link loss.
 * The protocol itself is [DeviceClient] in the core. All blocking calls run on the app's worker
 * thread; Android's GATT callbacks arrive on a binder thread and only release latches here.
 * Permissions are checked by the caller before any of this runs.
 */
@SuppressLint("MissingPermission")
class GattLink(private val context: Context, private val status: (String) -> Unit, private val trace: (String) -> Unit) :
    DeviceClient.BleLink {

    val client = DeviceClient(this)
    @Volatile var onLinkLost: (() -> Unit)? = null

    var discoveredName: String? = null; private set
    var discoveredSerial: String? = null; private set
    @Volatile var currentAddress: String? = null; private set

    private val manager = context.getSystemService(BluetoothManager::class.java)
    private val main = Handler(Looper.getMainLooper())

    @Volatile private var gatt: BluetoothGatt? = null
    @Volatile private var writeChar: BluetoothGattCharacteristic? = null
    @Volatile private var connected = false
    @Volatile private var mtu = 23

    // One GATT operation at a time, finished by its callback.
    private val opLock = Any()
    @Volatile private var opLatch: CountDownLatch? = null
    @Volatile private var opStatus = 0
    @Volatile private var connectLatch: CountDownLatch? = null
    @Volatile private var connectStatus = -1

    data class Candidate(val address: String, val name: String?, val serial: String?)

    override fun isConnected(): Boolean = connected && writeChar != null

    private fun log(s: String) { status(s); trace(s) }

    // ---- radio ----

    private fun ensureRadio() {
        val adapter = manager?.adapter ?: throw BleException.Fatal("This phone has no Bluetooth.")
        if (!adapter.isEnabled) throw BleException.Fatal("Bluetooth is turned off. Turn it on, then refresh.")
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            // Android 10 and 11 return no scan results while location is off.
            val lm = context.getSystemService(LocationManager::class.java)
            if (lm != null && !lm.isLocationEnabled)
                throw BleException.Fatal("Turn on Location: Android 10 and 11 only find Bluetooth devices while it is on.")
        }
    }

    // ---- scan ----

    private fun findDevice(knownAddress: String?, knownSerials: Set<String>, seconds: Int = 20): Candidate {
        discoveredName = null; discoveredSerial = null
        // A device this phone already holds a link to may not advertise. Check the last known one.
        if (knownAddress != null) {
            manager?.getConnectedDevices(BluetoothProfile.GATT)?.firstOrNull { it.address.equals(knownAddress, ignoreCase = true) }?.let {
                trace("using a link the phone already holds: ${it.address}")
                return Candidate(it.address, it.name, null)
            }
        }
        val scanner = manager?.adapter?.bluetoothLeScanner ?: throw BleException.Fatal("Bluetooth is turned off.")
        val tracker = ScanTracker().apply {
            this.knownAddress = knownAddress
            this.knownSerials = HashSet(knownSerials)
        }
        val result = CompletableFuture<Candidate>()
        var pickScheduled = false   // touched on the main thread only

        fun choose(d: ScanTracker.Device) {
            if (result.complete(Candidate(d.address, d.name, d.serial)))
                log("Found ${d.name ?: "device"}${d.serial?.let { " (serial $it)" } ?: ""}.")
        }

        val callback = object : ScanCallback() {
            override fun onScanResult(callbackType: Int, r: ScanResult) {
                val rec = r.scanRecord
                val mfr = HashMap<Int, ByteArray>()
                rec?.manufacturerSpecificData?.let { sa -> for (i in 0 until sa.size()) mfr[sa.keyAt(i)] = sa.valueAt(i) }
                val uuids = rec?.serviceUuids?.map { it.uuid.toString() } ?: emptyList()
                val d = tracker.add(r.device.address, rec?.deviceName, uuids, mfr, r.rssi) ?: return
                if (!tracker.isPlaud(d) || result.isDone) return
                if (tracker.isSureMatch(d)) { choose(d); return }
                // A device with another serial may be a new one to authorise: wait 1.5 s for a better
                // match, then take the strongest. A device without a serial is never taken.
                if (d.serial == null || pickScheduled) return
                pickScheduled = true
                main.postDelayed({
                    val best = tracker.best()
                    if (best != null) choose(best) else pickScheduled = false
                }, 1500)
            }

            override fun onScanFailed(errorCode: Int) {
                result.completeExceptionally(BleException("The Bluetooth scan failed (error $errorCode). Try again in a moment."))
            }
        }

        log("Looking for a Plaud device…")
        val settings = ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build()
        main.post {
            try { scanner.startScan(null, settings, callback) }
            catch (e: Exception) { result.completeExceptionally(BleException.Fatal("Could not start the Bluetooth scan: ${e.message}")) }
        }
        try {
            val c = result.get(seconds.toLong(), TimeUnit.SECONDS)
            tracker.summary(5).forEach(trace)
            return c
        } catch (e: TimeoutException) {
            tracker.summary(15).forEach(trace)
            throw BleException.Fatal(tracker.describeMiss(seconds))
        } catch (e: ExecutionException) {
            throw (e.cause as? BleException) ?: BleException(e.cause?.message ?: "the scan failed")
        } finally {
            main.post { try { scanner.stopScan(callback) } catch (_: Exception) { } }
        }
    }

    // ---- connect ----

    /** Find, connect and prepare the GATT link. Always starts clean; safe to call after any failure. */
    fun connect(knownAddress: String?, knownSerials: Set<String>) {
        disconnect()
        ensureRadio()
        val c = findDevice(knownAddress, knownSerials)
        discoveredName = c.name
        discoveredSerial = c.serial
        val device: BluetoothDevice = manager?.adapter?.getRemoteDevice(c.address) ?: throw BleException.Fatal("Bluetooth is turned off.")
        log("Connecting to ${c.name ?: "the device"}…")
        val latch = CountDownLatch(1)
        connectLatch = latch
        connectStatus = -1
        val g = device.connectGatt(context, false, callback, BluetoothDevice.TRANSPORT_LE)
            ?: throw BleException("Could not open a Bluetooth connection.")
        gatt = g
        currentAddress = c.address
        try {
            if (!latch.await(15, TimeUnit.SECONDS)) throw BleException.Timeout("The device did not accept the connection.")
            if (connectStatus != BluetoothGatt.GATT_SUCCESS) throw BleException("The connection failed (status $connectStatus).")
            Thread.sleep(300)   // some phones drop the first request sent right after connecting
            // A bigger MTU fits the 104-byte unlock chunks in one write. Not fatal if refused.
            runOp(5_000, "MTU request", allowFail = true) { g.requestMtu(247) }
            trace("mtu $mtu")
            runOp(15_000, "service discovery") { g.discoverServices() }
            val svc = g.getService(UUID.fromString(Proto.uuid16(Proto.SERVICE)))
                ?: throw BleException("Plaud service not found on the device.")
            val n = svc.getCharacteristic(UUID.fromString(Proto.uuid16(Proto.NOTIFY_CHAR)))
            val w = svc.getCharacteristic(UUID.fromString(Proto.uuid16(Proto.WRITE_CHAR)))
            if (n == null || w == null) throw BleException("The device is missing the Plaud characteristics.")
            if (!g.setCharacteristicNotification(n, true)) throw BleException("Could not turn on notifications.")
            val cccd = n.getDescriptor(UUID.fromString("00002902-0000-1000-8000-00805f9b34fb"))
                ?: throw BleException("The device has no notification switch.")
            runOp(10_000, "enabling notifications") { writeDescriptorCompat(g, cccd, BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE) }
            writeChar = w
            connected = true
            log("Connected to ${c.name ?: "the device"}.")
        } catch (e: BleException) {
            disconnect(); throw e
        } catch (e: Exception) {
            disconnect(); throw BleException("Bluetooth error: ${e.message}")
        }
    }

    /** Drop the link and every piece of per-connection state. Safe to call at any time. */
    fun disconnect() {
        connected = false
        writeChar = null
        val g = gatt
        gatt = null   // the callback ignores the old link from here on: no "link lost" for a planned disconnect
        if (g != null) {
            try { g.disconnect() } catch (_: Exception) { }
            try { g.close() } catch (_: Exception) { }
        }
        opStatus = -1
        opLatch?.countDown()
        connectLatch?.countDown()
        currentAddress = null
        client.reset()
    }

    // ---- GATT operations ----

    /** Start one GATT operation and wait for its callback. Retries a few times if the stack is busy. */
    private fun runOp(timeoutMs: Long, what: String, allowFail: Boolean = false, start: () -> Boolean) {
        synchronized(opLock) {
            val latch = CountDownLatch(1)
            opLatch = latch
            opStatus = -1
            var started = false
            for (i in 0 until 20) {
                if (start()) { started = true; break }
                Thread.sleep(25)
            }
            if (!started) {
                if (allowFail) { trace("$what: not started"); return }
                throw BleException("$what could not start")
            }
            if (!latch.await(timeoutMs, TimeUnit.MILLISECONDS)) {
                if (allowFail) { trace("$what: no answer"); return }
                throw BleException.Timeout("The device did not answer ($what).")
            }
            if (opStatus != BluetoothGatt.GATT_SUCCESS) {
                if (allowFail) { trace("$what: status $opStatus"); return }
                throw BleException("$what failed (status $opStatus)")
            }
        }
    }

    private fun finishOp(status: Int) {
        opStatus = status
        opLatch?.countDown()
    }

    override fun write(payload: ByteArray) {
        val g = gatt
        val w = writeChar
        if (g == null || w == null || !connected) throw BleException("not connected")
        val canNoRsp = w.properties and BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE != 0
        val canRsp = w.properties and BluetoothGattCharacteristic.PROPERTY_WRITE != 0
        val type = if (payload.size <= mtu - 3 && canNoRsp) BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE
                   else BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
        if (type == BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT && !canRsp)
            throw BleException("packet of ${payload.size} bytes is over the ${mtu - 3}-byte link limit")
        // Android splits a long write with response for us.
        runOp(if (type == BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE) 5_000 else 10_000, "write") {
            writeCharacteristicCompat(g, w, payload, type)
        }
    }

    @Suppress("DEPRECATION")
    private fun writeCharacteristicCompat(g: BluetoothGatt, c: BluetoothGattCharacteristic, value: ByteArray, type: Int): Boolean =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            g.writeCharacteristic(c, value, type) == BluetoothStatusCodes.SUCCESS
        } else {
            c.writeType = type
            c.value = value
            g.writeCharacteristic(c)
        }

    @Suppress("DEPRECATION")
    private fun writeDescriptorCompat(g: BluetoothGatt, d: BluetoothGattDescriptor, value: ByteArray): Boolean =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            g.writeDescriptor(d, value) == BluetoothStatusCodes.SUCCESS
        } else {
            d.value = value
            g.writeDescriptor(d)
        }

    private val callback = object : BluetoothGattCallback() {
        override fun onConnectionStateChange(g: BluetoothGatt, status: Int, newState: Int) {
            if (g != gatt) return
            if (newState == BluetoothProfile.STATE_CONNECTED) {
                connectStatus = status
                connectLatch?.countDown()
            } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                connectStatus = if (status == BluetoothGatt.GATT_SUCCESS) -2 else status
                connectLatch?.countDown()
                val wasUp = connected
                connected = false
                writeChar = null
                finishOp(-1)
                client.reset()
                try { g.close() } catch (_: Exception) { }
                gatt = null
                if (wasUp) {
                    trace("disconnected (status $status)")
                    this@GattLink.status("The device disconnected.")
                    onLinkLost?.invoke()
                }
            }
        }

        override fun onMtuChanged(g: BluetoothGatt, newMtu: Int, status: Int) {
            if (status == BluetoothGatt.GATT_SUCCESS) mtu = newMtu
            finishOp(status)
        }

        override fun onServicesDiscovered(g: BluetoothGatt, status: Int) = finishOp(status)

        override fun onDescriptorWrite(g: BluetoothGatt, d: BluetoothGattDescriptor, status: Int) = finishOp(status)

        override fun onCharacteristicWrite(g: BluetoothGatt, c: BluetoothGattCharacteristic, status: Int) = finishOp(status)

        // Android 13+ calls this one with the value...
        override fun onCharacteristicChanged(g: BluetoothGatt, c: BluetoothGattCharacteristic, value: ByteArray) {
            if (g == gatt) client.onNotification(value)
        }

        // ...and still calls the old one too, so only use the old one below Android 13.
        @Deprecated("Deprecated in Java")
        @Suppress("DEPRECATION")
        override fun onCharacteristicChanged(g: BluetoothGatt, c: BluetoothGattCharacteristic) {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU && g == gatt) c.value?.let { client.onNotification(it.clone()) }
        }
    }
}
