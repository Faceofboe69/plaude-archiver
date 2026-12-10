package app.plaude.android

import android.Manifest
import android.app.Application
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.content.ContextCompat
import androidx.lifecycle.AndroidViewModel
import app.plaude.core.BleException
import app.plaude.core.Crypto
import app.plaude.core.Downloader
import app.plaude.core.Models
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.io.File
import java.security.PrivateKey
import java.util.concurrent.Executors

enum class RecState { OnDevice, Downloaded, Deleted }

data class Rec(val sessionId: Long, val size: Long, val state: RecState, val uri: String?)

data class UiState(
    val signedIn: Boolean = false,
    val busy: Boolean = false,
    val downloading: Boolean = false,
    val status: String = "Not connected",
    val connected: Boolean = false,
    val deviceName: String? = null,
    val serial: String? = null,
    val battery: Models.Battery? = null,
    val storage: Models.StorageInfo? = null,
    val recordings: List<Rec> = emptyList(),
    val progress: Float? = null,
    val deleteAfter: Boolean = false,
)

/**
 * Drives the screen: owns the Bluetooth link, the API and the saved keys. Every device operation runs
 * on one worker thread, one at a time. Port of the Windows DeviceModel, download path included.
 */
class MainViewModel(app: Application) : AndroidViewModel(app) {
    private val ctx get() = getApplication<Application>()
    val log = AppLog(app)
    private val store = SecureStore(app, log)
    private var settings = store.load()
    private val worker = Executors.newSingleThreadExecutor { r -> Thread(r, "plaud-worker").apply { isDaemon = true } }
    private val link = GattLink(app, ::status, log::write)
    private var privKey: PrivateKey? = null
    @Volatile private var cancelRequested = false

    private val _state = MutableStateFlow(UiState(signedIn = settings.userToken != null, deleteAfter = settings.deleteAfter))
    val state: StateFlow<UiState> = _state.asStateFlow()

    init {
        link.onLinkLost = { _state.update { it.copy(connected = false) } }
    }

    private fun status(s: String) {
        _state.update { it.copy(status = s) }
    }

    // ---- permissions ----

    fun requiredPermissions(): Array<String> =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S)
            arrayOf(Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT)
        else arrayOf(Manifest.permission.ACCESS_FINE_LOCATION)

    fun hasPermissions(): Boolean = requiredPermissions().all {
        ContextCompat.checkSelfPermission(ctx, it) == PackageManager.PERMISSION_GRANTED
    }

    // ---- sign in / out ----

    fun onSignedIn(token: String) {
        settings.userToken = token
        settings.apiHost = PlaudApi.hostFromToken(token)
        store.save(settings)
        _state.update { it.copy(signedIn = true, status = "Signed in.") }
        if (hasPermissions()) refresh()
    }

    fun signOut() {
        cancelDownload()
        worker.execute {
            link.disconnect()
            settings = Settings()
            store.save(settings)
            privKey = null
        }
        LoginActivity.forgetWebSession()
        _state.value = UiState(status = "Signed out.")
    }

    fun setDeleteAfter(on: Boolean) {
        settings.deleteAfter = on
        store.save(settings)
        _state.update { it.copy(deleteAfter = on) }
    }

    // ---- running work ----

    private fun run(label: String, op: () -> Unit) {
        if (_state.value.busy) return
        _state.update { it.copy(busy = true) }
        worker.execute {
            try {
                op()
            } catch (e: BleException.Cancelled) {
                status("Download cancelled. The next download resumes where it stopped.")
            } catch (e: Exception) {
                log.write("$label failed: ${e.stackTraceToString()}")
                status("Error: ${e.message}")
                // A device that stopped answering leaves the link in an unknown state: start fresh next time.
                if (e is BleException.Timeout) link.disconnect()
            } finally {
                _state.update { it.copy(busy = false, downloading = false, progress = null, connected = link.client.isReady) }
            }
        }
    }

    // ---- connection ----

    private fun ensureReady() {
        if (!hasPermissions()) throw BleException.Fatal("Allow \"Nearby devices\" (or Location on Android 10 and 11) so the app can find the recorder.")
        val token = settings.userToken ?: throw ApiException("not signed in")
        val api = PlaudApi(token, settings.apiHost)
        if (settings.privatePem == null) {
            status("Fetching your encryption key…")
            val (priv, pub) = api.genKey()
            settings.privatePem = priv; settings.publicPem = pub
            settings.apiHost = api.host
            store.save(settings)
        }
        if (privKey == null) settings.privatePem?.let { privKey = Crypto.importRsaPrivateKey(it) }
        if (link.client.isReady) return
        _state.update { it.copy(connected = false) }
        // Bluetooth links fail for passing reasons. Each attempt starts from a clean link.
        val attempts = 3
        for (attempt in 1..attempts) {
            try {
                connectAndUnlock(api, token)
                return
            } catch (e: Exception) {
                link.disconnect()
                log.write("connect attempt $attempt failed: ${e.message}")
                val retryable = e is BleException && e.isRetryable
                if (!retryable || attempt >= attempts) throw e
                status("Connection failed (${e.message}). Retrying ${attempt + 1} of $attempts…")
                Thread.sleep(attempt * 1500L)
            }
        }
    }

    private fun connectAndUnlock(api: PlaudApi, token: String) {
        status("Connecting to the device…")
        link.connect(settings.knownAddress, settings.signatures.keys)
        // The serial may be missing from the advert (or the phone already held the link). The saved
        // serial is only right for the device it was saved with.
        val saved = if (link.currentAddress != null && link.currentAddress.equals(settings.knownAddress, ignoreCase = true)) settings.lastSerial else null
        val serial = link.discoveredSerial ?: saved ?: throw BleException("could not read the device serial")
        if (!settings.signatures.containsKey(serial)) {
            status("Authorising the device…")
            val sig = try { api.snSign(serial) } catch (e: Exception) {
                throw BleException.Fatal("Could not get the device signature from Plaud: ${e.message}")
            }
            settings.signatures[serial] = sig
            settings.apiHost = api.host
            store.save(settings)
        }
        val pub = settings.publicPem
        val key = privKey
        val sig = settings.signatures[serial]
        if (pub == null || key == null || sig == null) throw BleException("missing keys")
        link.client.unlockProtocol20(sig, key, pub)
        link.client.handshake(PlaudApi.subject(token) ?: serial)
        // Saved only now: a serial or address saved before a failed unlock would later pair with another device.
        settings.lastSerial = serial
        settings.knownAddress = link.currentAddress
        store.save(settings)
        _state.update { it.copy(connected = true, deviceName = link.discoveredName ?: it.deviceName, serial = serial) }
        // Recording ids are start times from the device clock; the official app sets it on every connect.
        try { link.client.syncClock() } catch (e: Exception) { log.write("clock sync failed: ${e.message}") }
    }

    // ---- actions ----

    fun refresh() = run("refresh") {
        ensureReady()
        status("Reading the recorder…")
        reloadList()
        status("${_state.value.recordings.count { it.state != RecState.Deleted }} recording(s) on the recorder.")
    }

    private fun reloadList() {
        val c = link.client
        val storage = try { c.storage } catch (_: Exception) { null }
        val battery = try { c.battery } catch (_: Exception) { null }
        val name = try { c.deviceName.ifEmpty { null } } catch (_: Exception) { null }
        val files = c.listSessions()
        // Forget downloads whose file was deleted from the phone.
        val gone = settings.downloaded.filterValues { !RecordingSaver.exists(ctx, it) }.keys
        if (gone.isNotEmpty()) { gone.forEach { settings.downloaded.remove(it) }; store.save(settings) }
        val recs = files.map { f ->
            val uri = settings.downloaded[f.sessionId]
            Rec(f.sessionId, f.size, if (uri != null) RecState.Downloaded else RecState.OnDevice, uri)
        }.sortedByDescending { it.sessionId }
        _state.update { it.copy(recordings = recs, storage = storage ?: it.storage, battery = battery ?: it.battery, deviceName = name ?: it.deviceName) }
    }

    fun downloadAll() = run("downloadAll") {
        ensureReady()
        cancelRequested = false
        var kept = 0
        val todo = _state.value.recordings.filter { it.state == RecState.OnDevice }.map { it.sessionId }
        for (sid in todo) {
            if (cancelRequested) throw BleException.Cancelled()
            if (!downloadOne(sid)) kept++
        }
        status(if (kept == 0) "Done." else "Done. $kept recording(s) stayed on the recorder: their size there did not match the copy.")
    }

    fun download(sessionId: Long) = run("download") {
        ensureReady()
        cancelRequested = false
        downloadOne(sessionId)
    }

    /** Stop the running download. Its part file stays, so the next download resumes from there. */
    fun cancelDownload() {
        if (!_state.value.downloading) return
        cancelRequested = true
        link.client.cancelTransfer()
    }

    fun delete(sessionId: Long) = run("delete") {
        ensureReady()
        link.client.deleteRecording(sessionId)
        File(partsDir(), "plaud_$sessionId.plaud.part").delete()
        mark(sessionId) { it.copy(state = RecState.Deleted) }
        _state.update { it.copy(storage = try { link.client.storage } catch (_: Exception) { it.storage }) }
        status("Deleted from the recorder.")
    }

    private fun partsDir() = File(ctx.filesDir, "parts")

    /** Returns false when the copy was kept on the device because the sizes did not match. */
    private fun downloadOne(sessionId: Long): Boolean {
        val rec = _state.value.recordings.firstOrNull { it.sessionId == sessionId } ?: return true
        val key = privKey ?: return true
        val info = Models.RecordingInfo(sessionId, rec.size)
        val label = RecordingSaver.fileName(sessionId)
        _state.update { it.copy(downloading = true, progress = 0f) }
        try {
            var lastPct = -1
            val verified = try {
                Downloader.fetchVerified(
                    link.client, info, key, File(partsDir(), "plaud_$sessionId.plaud.part"),
                    { link.disconnect(); ensureReady() },
                    { got, total ->
                        if (total > 0) {
                            val pct = (got * 100 / total).toInt()
                            if (pct != lastPct) {
                                lastPct = pct
                                _state.update { it.copy(progress = pct / 100f, status = "Downloading $label: $pct%") }
                            }
                        }
                    },
                    { s -> status(s) },
                    { s -> log.write(s) },
                )
            } catch (e: Downloader.UnexpectedFormatException) {
                status("The recorder sent a file in an unexpected format. It stays on the recorder.")
                return true
            } catch (e: Downloader.IntegrityException) {
                throw BleException("the download of $label failed its integrity check; it stays on the recorder. Please download it again.")
            }
            val uri = RecordingSaver.saveOgg(ctx, sessionId, verified.ogg).toString()
            settings.downloaded[sessionId] = uri
            store.save(settings)
            mark(sessionId) { it.copy(state = RecState.Downloaded, uri = uri) }
            if (!settings.deleteAfter) {
                status("Saved $label to Download/${RecordingSaver.FOLDER}.")
                return true
            }
            return when (Downloader.deleteIfSafe(link.client, info, verified.raw.size) { s -> log.write(s) }) {
                Downloader.DeleteOutcome.DELETED -> {
                    mark(sessionId) { it.copy(state = RecState.Deleted, uri = uri) }
                    status("Saved $label and removed it from the recorder.")
                    true
                }
                else -> {
                    status("Saved $label, but kept it on the recorder: its size there did not match the copy.")
                    false
                }
            }
        } finally {
            _state.update { it.copy(downloading = false, progress = null) }
        }
    }

    private fun mark(sessionId: Long, change: (Rec) -> Rec) {
        _state.update { s -> s.copy(recordings = s.recordings.map { if (it.sessionId == sessionId) change(it) else it }) }
    }

    override fun onCleared() {
        worker.execute { link.disconnect() }
        worker.shutdown()
        super.onCleared()
    }
}
