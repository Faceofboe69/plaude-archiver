package app.plaude.android

import android.app.Activity
import android.content.Context
import android.os.Bundle
import android.text.format.Formatter
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import java.text.DateFormat
import java.util.Date

class MainActivity : ComponentActivity() {
    private val vm: MainViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            MaterialTheme(colorScheme = if (isSystemInDarkTheme()) darkColorScheme() else lightColorScheme()) {
                AppScreen(vm)
            }
        }
    }
}

private fun dateText(sessionId: Long): String =
    DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(sessionId * 1000))

private fun sizeText(context: Context, bytes: Long): String = Formatter.formatShortFileSize(context, bytes)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AppScreen(vm: MainViewModel) {
    val s by vm.state.collectAsStateWithLifecycle()
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    var menuOpen by remember { mutableStateOf(false) }
    var confirmDelete by remember { mutableStateOf<Rec?>(null) }
    var confirmSignOut by remember { mutableStateOf(false) }

    // Keep the screen on while working: a download pauses if the phone sleeps mid-transfer.
    val view = LocalView.current
    DisposableEffect(s.busy) {
        view.keepScreenOn = s.busy
        onDispose { view.keepScreenOn = false }
    }

    val permissions = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { granted ->
        if (granted.values.all { it }) vm.refresh()
    }
    val login = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        val token = result.data?.getStringExtra(LoginActivity.EXTRA_TOKEN)
        if (result.resultCode == Activity.RESULT_OK && token != null) {
            vm.onSignedIn(token)
            if (!vm.hasPermissions()) permissions.launch(vm.requiredPermissions())   // connects once granted
        }
    }
    val refresh = {
        if (vm.hasPermissions()) vm.refresh() else permissions.launch(vm.requiredPermissions())
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Plaude Archiver") },
                actions = {
                    if (s.signedIn) TextButton(onClick = refresh, enabled = !s.busy) { Text("Refresh") }
                    Box {
                        TextButton(onClick = { menuOpen = true }) { Text("⋮") }
                        DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
                            DropdownMenuItem(text = { Text("Copy log") }, onClick = {
                                clipboard.setText(AnnotatedString(vm.log.tail()))
                                menuOpen = false
                            })
                            if (s.signedIn) DropdownMenuItem(text = { Text("Sign out") }, onClick = {
                                confirmSignOut = true
                                menuOpen = false
                            })
                        }
                    }
                },
            )
        },
    ) { padding ->
        Column(Modifier.padding(padding).fillMaxSize()) {
            if (!s.signedIn) {
                SignedOut(onSignIn = { login.launch(android.content.Intent(context, LoginActivity::class.java)) })
                return@Column
            }

            DeviceHeader(s)
            Row(
                Modifier.fillMaxWidth().padding(horizontal = 16.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("Delete from recorder after download", Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
                Switch(checked = s.deleteAfter, onCheckedChange = { vm.setDeleteAfter(it) })
            }
            Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (s.downloading) {
                    OutlinedButton(onClick = { vm.cancelDownload() }) { Text("Cancel download") }
                } else {
                    Button(
                        onClick = { vm.downloadAll() },
                        enabled = !s.busy && s.recordings.any { it.state == RecState.OnDevice },
                    ) { Text("Download all") }
                }
            }

            // Status line and progress.
            Column(Modifier.padding(horizontal = 16.dp)) {
                Text(s.status, style = MaterialTheme.typography.bodySmall)
                Spacer(Modifier.height(4.dp))
                val p = s.progress
                when {
                    p != null -> LinearProgressIndicator(progress = { p }, modifier = Modifier.fillMaxWidth())
                    s.busy -> LinearProgressIndicator(Modifier.fillMaxWidth())
                    else -> Spacer(Modifier.height(4.dp))
                }
            }

            if (s.recordings.isEmpty()) {
                Box(Modifier.fillMaxSize().padding(24.dp), contentAlignment = Alignment.Center) {
                    Text(
                        if (s.connected) "No recordings on the recorder." else "Tap Refresh to connect to the recorder and list its recordings.",
                        textAlign = TextAlign.Center,
                    )
                }
            } else {
                LazyColumn(contentPadding = PaddingValues(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    items(s.recordings, key = { it.sessionId }) { r ->
                        RecordingCard(
                            r, context, busy = s.busy,
                            onDownload = { vm.download(r.sessionId) },
                            onOpen = { r.uri?.let { RecordingSaver.open(context, it) } },
                            onShare = { r.uri?.let { RecordingSaver.share(context, it) } },
                            onDelete = { confirmDelete = r },
                        )
                    }
                }
            }
        }
    }

    confirmDelete?.let { r ->
        AlertDialog(
            onDismissRequest = { confirmDelete = null },
            title = { Text("Delete from the recorder?") },
            text = {
                Text(
                    "The recording from ${dateText(r.sessionId)} will be removed from the recorder. " +
                        if (r.state == RecState.Downloaded) "Your copy on this phone stays." else "It is not downloaded, so it will be gone for good.",
                )
            },
            confirmButton = { TextButton(onClick = { vm.delete(r.sessionId); confirmDelete = null }) { Text("Delete") } },
            dismissButton = { TextButton(onClick = { confirmDelete = null }) { Text("Cancel") } },
        )
    }

    if (confirmSignOut) {
        AlertDialog(
            onDismissRequest = { confirmSignOut = false },
            title = { Text("Sign out?") },
            text = { Text("This forgets the device keys on this phone. Recordings you already saved stay in Download/${RecordingSaver.FOLDER}.") },
            confirmButton = { TextButton(onClick = { vm.signOut(); confirmSignOut = false }) { Text("Sign out") } },
            dismissButton = { TextButton(onClick = { confirmSignOut = false }) { Text("Cancel") } },
        )
    }
}

@Composable
private fun SignedOut(onSignIn: () -> Unit) {
    Column(
        Modifier.fillMaxSize().padding(32.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text(
            "Sign in to Plaud once to fetch your device keys. After that, recordings come straight off the recorder over Bluetooth.",
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(16.dp))
        Button(onClick = onSignIn) { Text("Sign in to Plaud") }
    }
}

@Composable
private fun DeviceHeader(s: UiState) {
    val context = LocalContext.current
    Card(Modifier.fillMaxWidth().padding(12.dp)) {
        Column(Modifier.padding(16.dp)) {
            Text(s.deviceName ?: "Plaud recorder", fontWeight = FontWeight.Bold, style = MaterialTheme.typography.titleMedium)
            val line = listOfNotNull(
                if (s.connected) (s.serial ?: "connected") else "not connected",
                s.battery?.let { "battery ${it.level}%" + if (it.charging) " (charging)" else "" },
            ).joinToString("  ·  ")
            Text(line, style = MaterialTheme.typography.bodySmall)
            s.storage?.takeIf { it.total > 0 }?.let { st ->
                Spacer(Modifier.height(8.dp))
                val used = (st.total - minOf(st.free, st.total)).toFloat() / st.total
                LinearProgressIndicator(progress = { used }, modifier = Modifier.fillMaxWidth())
                Text("${sizeText(context, st.free)} free of ${sizeText(context, st.total)}", style = MaterialTheme.typography.bodySmall)
            }
        }
    }
}

@Composable
private fun RecordingCard(
    r: Rec, context: Context, busy: Boolean,
    onDownload: () -> Unit, onOpen: () -> Unit, onShare: () -> Unit, onDelete: () -> Unit,
) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp)) {
            Text(dateText(r.sessionId), fontWeight = FontWeight.SemiBold)
            val state = when (r.state) {
                RecState.OnDevice -> "on the recorder"
                RecState.Downloaded -> "saved on this phone"
                RecState.Deleted -> "saved; removed from the recorder"
            }
            Text("${sizeText(context, r.size)}  ·  $state", style = MaterialTheme.typography.bodySmall)
            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                if (r.state != RecState.Deleted)
                    TextButton(onClick = onDownload, enabled = !busy) { Text(if (r.state == RecState.Downloaded) "Download again" else "Download") }
                if (r.uri != null) {
                    TextButton(onClick = onOpen) { Text("Play") }
                    TextButton(onClick = onShare) { Text("Share") }
                }
                if (r.state != RecState.Deleted) {
                    Spacer(Modifier.width(4.dp))
                    TextButton(onClick = onDelete, enabled = !busy) { Text("Delete") }
                }
            }
        }
    }
}
