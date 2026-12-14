package dev.kerosene.app.ui

import android.Manifest
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Lock
import dev.kerosene.app.ui.theme.KeroseneIcons
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import java.security.SecureRandom
import java.text.DateFormat
import java.util.Date
import androidx.fragment.app.FragmentActivity
import dev.kerosene.app.KeroseneApp
import dev.kerosene.app.backup.CameraBackupService
import dev.kerosene.app.backup.CameraBackupWorker
import dev.kerosene.app.media.formatBytes
import dev.kerosene.app.ui.theme.KeroseneAmber
import dev.kerosene.app.ui.theme.KeroseneDanger
import dev.kerosene.app.ui.theme.KeroseneMuted
import dev.kerosene.app.ui.theme.KeroseneSuccess
import dev.kerosene.app.ui.theme.KeroseneSurface
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.kerosene_mobile.ActivityEntry
import uniffi.kerosene_mobile.AnchorInfo
import uniffi.kerosene_mobile.DeviceInfo
import uniffi.kerosene_mobile.PairedServer
import uniffi.kerosene_mobile.StorageSummary
import uniffi.kerosene_mobile.generateDeviceIdentity

@Composable
fun SettingsScreen(
    activity: FragmentActivity,
    app: KeroseneApp,
    paired: PairedServer,
    onLock: () -> Unit,
    onUnpair: () -> Unit,
    onMessage: (String) -> Unit,
    openActivity: Boolean = false,
    onActivityOpened: () -> Unit = {},
    onPanic: () -> Unit = {},
) {
    val scope = rememberCoroutineScope()
    val backupState by CameraBackupService.state.collectAsState()
    val workerState by CameraBackupWorker.state.collectAsState()

    var summary by remember { mutableStateOf<StorageSummary?>(null) }
    var anchor by remember { mutableStateOf<AnchorInfo?>(null) }
    var devices by remember { mutableStateOf<List<DeviceInfo>>(emptyList()) }
    var backedUpCount by remember { mutableStateOf(0L) }
    var enrolledMeta by remember { mutableStateOf(app.strongBox.enrolledDevice()) }
    var uploaderMeta by remember { mutableStateOf(app.strongBox.enrolledUploader()) }
    var hasPinnedDrop by remember { mutableStateOf(app.vault.hasPinnedDropTarget()) }

    var idleMinutes by remember { mutableIntStateOf(app.idleLockMinutes) }
    var backupEnabled by remember { mutableStateOf(app.cameraBackupEnabled) }
    var wifiOnly by remember { mutableStateOf(app.cameraBackupWifiOnly) }
    var chargingOnly by remember { mutableStateOf(app.cameraBackupChargingOnly) }
    var includeLocation by remember { mutableStateOf(app.cameraBackupIncludeLocation) }
    var selectedBuckets by remember { mutableStateOf(app.cameraBackupBuckets) }
    var pendingCount by remember { mutableIntStateOf(app.cameraBackupPendingCount) }
    var lastRunMs by remember { mutableStateOf(app.cameraBackupLastRunMs) }
    var lastBackupMsg by remember { mutableStateOf(app.cameraBackupLastMessage) }

    var showEnrollDialog by remember { mutableStateOf(false) }
    var showEnrollUploaderDialog by remember { mutableStateOf(false) }
    var showRotateRecoveryDialog by remember { mutableStateOf(false) }
    var showActivityDialog by remember { mutableStateOf(false) }
    var revokeTarget by remember { mutableStateOf<DeviceInfo?>(null) }
    var pendingActionAfterPerm by remember { mutableStateOf<String?>(null) }

    val mediaPerms = remember {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            arrayOf(
                Manifest.permission.READ_MEDIA_IMAGES,
                Manifest.permission.READ_MEDIA_VIDEO,
            )
        } else {
            arrayOf(Manifest.permission.READ_EXTERNAL_STORAGE)
        }
    }

    val mediaPermLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { grants ->
        val action = pendingActionAfterPerm
        pendingActionAfterPerm = null
        if (grants.values.any { it }) {
            when (action) {
                "schedule" -> CameraBackupWorker.schedule(activity, replace = true)
                else -> {
                    if (app.vault.isUnlocked()) {
                        CameraBackupService.start(activity)
                    } else {
                        CameraBackupWorker.runNow(activity)
                    }
                }
            }
        } else {
            onMessage("Media permission is needed to scan your camera roll.")
        }
    }

    fun reload() {
        scope.launch {
            withContext(Dispatchers.IO) {
                summary = runCatching { app.vault.storageSummary() }.getOrNull()
                anchor = runCatching { app.vault.currentAnchor() }.getOrNull()
                devices = runCatching { app.vault.listDevices() }.getOrDefault(emptyList())
                backedUpCount = runCatching { app.vault.backedUpCount().toLong() }.getOrDefault(0L)
            }
            enrolledMeta = app.strongBox.enrolledDevice()
            uploaderMeta = app.strongBox.enrolledUploader()
            hasPinnedDrop = app.vault.hasPinnedDropTarget()
            pendingCount = app.cameraBackupPendingCount
            lastRunMs = app.cameraBackupLastRunMs
            lastBackupMsg = app.cameraBackupLastMessage
        }
    }

    LaunchedEffect(Unit) { reload() }
    LaunchedEffect(backupState.running, workerState.running) {
        if (!backupState.running && !workerState.running) {
            pendingCount = app.cameraBackupPendingCount
            lastRunMs = app.cameraBackupLastRunMs
            lastBackupMsg = app.cameraBackupLastMessage
            backedUpCount = withContext(Dispatchers.IO) {
                runCatching { app.vault.backedUpCount().toLong() }.getOrDefault(backedUpCount)
            }
        }
    }
    LaunchedEffect(openActivity) {
        if (openActivity) {
            showActivityDialog = true
            onActivityOpened()
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Text("Settings", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)

        // Vault & TLS Card
        Card(colors = CardDefaults.cardColors(containerColor = KeroseneSurface), modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Icon(KeroseneIcons.Security, null, tint = KeroseneAmber)
                    Text("Vault & Transport", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                }
                Text("Server: ${paired.url}", style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
                Text(
                    "Pinned CA: ${paired.caFingerprint.take(24)}…",
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace,
                    color = KeroseneMuted,
                )
                Text(
                    "TLS 1.3 X25519MLKEM768 • RAM-only viewers • FLAG_SECURE active",
                    style = MaterialTheme.typography.labelSmall,
                    color = KeroseneSuccess,
                )
                anchor?.let { a ->
                    Text(
                        "Verified state counter: #${a.counter} • Roster v${a.rosterVersion}",
                        style = MaterialTheme.typography.bodySmall,
                        color = KeroseneMuted,
                    )
                }
                summary?.let { s ->
                    Text(
                        "Live: ${formatBytes(s.liveBytes.toLong())} (${s.fileCount} files, ${s.photoCount} photos, ${s.videoCount} videos) • Trash: ${formatBytes(s.trashBytes.toLong())}",
                        style = MaterialTheme.typography.bodySmall,
                        color = KeroseneMuted,
                    )
                }
            }
        }

        // Post-Quantum Hardware Device Key (StrongBox / Biometric)
        Card(colors = CardDefaults.cardColors(containerColor = KeroseneSurface), modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Icon(KeroseneIcons.Fingerprint, null, tint = KeroseneAmber)
                    Text("Post-Quantum Device Keys", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                }
                Text(
                    "Enroll this phone with a hybrid X25519+ML-KEM-768 / Ed25519+ML-DSA-65 keypair " +
                        "sealed in Android StrongBox hardware for biometric unlock. Revocable anytime.",
                    style = MaterialTheme.typography.bodySmall,
                    color = KeroseneMuted,
                )
                if (enrolledMeta != null) {
                    Text(
                        "This phone enrolled: ${enrolledMeta!!.deviceName} (${enrolledMeta!!.fingerprintShort}) • " +
                            if (enrolledMeta!!.strongBoxBacked) "StrongBox HSM" else "Hardware TEE",
                        style = MaterialTheme.typography.bodySmall,
                        color = KeroseneSuccess,
                    )
                } else {
                    Button(
                        onClick = { showEnrollDialog = true },
                        enabled = app.strongBox.isBiometricAvailable(),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            if (app.strongBox.isBiometricAvailable()) {
                                "Enroll this phone (StrongBox + Biometric)"
                            } else {
                                "Set up a screen lock + biometric to enroll"
                            }
                        )
                    }
                }

                if (devices.isNotEmpty()) {
                    Text("Enrolled vault devices (${devices.size})", style = MaterialTheme.typography.labelMedium, color = KeroseneMuted)
                    devices.forEach { dev ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(dev.name, style = MaterialTheme.typography.bodyMedium)
                                Text(
                                    "${dev.fingerprintShort} • ${dev.role}",
                                    style = MaterialTheme.typography.labelSmall,
                                    fontFamily = FontFamily.Monospace,
                                    color = KeroseneMuted,
                                )
                            }
                            IconButton(onClick = { revokeTarget = dev }) {
                                Icon(Icons.Default.Delete, contentDescription = "Revoke device", tint = KeroseneDanger)
                            }
                        }
                    }
                }
            }
        }

        // Recovery phrase rotation
        Card(colors = CardDefaults.cardColors(containerColor = KeroseneSurface), modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Icon(KeroseneIcons.Security, null, tint = KeroseneAmber)
                    Text("Recovery phrase", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                }
                Text(
                    "Generate a new 24-word recovery phrase if the old one was seen or stored somewhere unsafe. " +
                        "The old phrase stops working immediately.",
                    style = MaterialTheme.typography.bodySmall,
                    color = KeroseneMuted,
                )
                OutlinedButton(
                    onClick = { showRotateRecoveryDialog = true },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("New recovery phrase")
                }
            }
        }

        // Sealed activity log (FORMAT.md section 16)
        Card(colors = CardDefaults.cardColors(containerColor = KeroseneSurface), modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Icon(KeroseneIcons.Security, null, tint = KeroseneAmber)
                    Text("Activity", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                }
                Text(
                    "Unlocks, failed attempts, locks and key changes, sealed in the vault. " +
                        "The server only drops encrypted notes it cannot read.",
                    style = MaterialTheme.typography.bodySmall,
                    color = KeroseneMuted,
                )
                OutlinedButton(
                    onClick = { showActivityDialog = true },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("View activity")
                }
            }
        }

        // Camera-Roll Encrypted Backup (foreground + locked background WorkManager)
        Card(colors = CardDefaults.cardColors(containerColor = KeroseneSurface), modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Icon(KeroseneIcons.CloudUpload, null, tint = KeroseneAmber)
                    Text("Camera backup", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                }
                Text(
                    "Encrypts new photos & videos on this phone and uploads them into the sealed drop box even while the vault is locked. " +
                        "This key can only upload — it cannot unlock or read the vault.",
                    style = MaterialTheme.typography.bodySmall,
                    color = KeroseneMuted,
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Auto-upload while locked", style = MaterialTheme.typography.bodyMedium)
                        Text(
                            if (uploaderMeta != null && hasPinnedDrop) {
                                "Uploader key ${uploaderMeta!!.fingerprintShort} • " +
                                    if (uploaderMeta!!.strongBoxBacked) "StrongBox HSM" else "Hardware TEE"
                            } else {
                                "Enrolls an upload-only key on this phone"
                            },
                            style = MaterialTheme.typography.labelSmall,
                            color = if (uploaderMeta != null && hasPinnedDrop) KeroseneSuccess else KeroseneMuted,
                        )
                    }
                    Switch(
                        checked = backupEnabled,
                        onCheckedChange = { want ->
                            if (want) {
                                if (uploaderMeta == null || !hasPinnedDrop) {
                                    showEnrollUploaderDialog = true
                                } else {
                                    backupEnabled = true
                                    app.cameraBackupEnabled = true
                                    pendingActionAfterPerm = "schedule"
                                    mediaPermLauncher.launch(mediaPerms)
                                }
                            } else {
                                backupEnabled = false
                                app.cameraBackupEnabled = false
                                CameraBackupWorker.cancel(activity)
                            }
                        },
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text("Wi-Fi / LAN only", style = MaterialTheme.typography.bodyMedium)
                    Switch(
                        checked = wifiOnly,
                        onCheckedChange = {
                            wifiOnly = it
                            app.cameraBackupWifiOnly = it
                            if (backupEnabled) CameraBackupWorker.schedule(activity, replace = true)
                        },
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text("Only while charging", style = MaterialTheme.typography.bodyMedium)
                    Switch(
                        checked = chargingOnly,
                        onCheckedChange = {
                            chargingOnly = it
                            app.cameraBackupChargingOnly = it
                            if (backupEnabled) CameraBackupWorker.schedule(activity, replace = true)
                        },
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Include location", style = MaterialTheme.typography.bodyMedium)
                        Text(
                            "Off strips GPS coordinates from uploaded photos",
                            style = MaterialTheme.typography.labelSmall,
                            color = KeroseneMuted,
                        )
                    }
                    Switch(
                        checked = includeLocation,
                        onCheckedChange = {
                            includeLocation = it
                            app.cameraBackupIncludeLocation = it
                        },
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf("Camera", "Screenshots", "Download").forEach { bucket ->
                        val active = bucket in selectedBuckets
                        FilterChip(
                            selected = active,
                            onClick = {
                                val next = if (active) selectedBuckets - bucket else selectedBuckets + bucket
                                selectedBuckets = next
                                app.cameraBackupBuckets = next
                            },
                            label = { Text(bucket) },
                        )
                    }
                }
                val lastRunLabel = remember(lastRunMs) {
                    if (lastRunMs > 0L) {
                        DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(lastRunMs))
                    } else {
                        "Never"
                    }
                }
                Text(
                    "Pending: $pendingCount • Backed up: $backedUpCount • Last run: $lastRunLabel",
                    style = MaterialTheme.typography.labelSmall,
                    color = KeroseneMuted,
                )
                val activeMsg = backupState.message ?: workerState.message ?: lastBackupMsg
                activeMsg?.let { msg ->
                    Text(msg, style = MaterialTheme.typography.bodySmall, color = KeroseneAmber)
                }
                if (backupState.running) {
                    OutlinedButton(
                        onClick = { CameraBackupService.stop(activity) },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Stop backup")
                    }
                } else {
                    Button(
                        onClick = {
                            pendingActionAfterPerm = "now"
                            mediaPermLauncher.launch(mediaPerms)
                        },
                        enabled = !workerState.running,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(if (workerState.running) "Background backup running…" else "Back up camera roll now")
                    }
                }
            }
        }

        // Idle lock & session controls
        Card(colors = CardDefaults.cardColors(containerColor = KeroseneSurface), modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Auto-lock timeout", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf(5, 15, 30, 60).forEach { mins ->
                        FilterChip(
                            selected = idleMinutes == mins,
                            onClick = {
                                idleMinutes = mins
                                app.idleLockMinutes = mins
                            },
                            label = { Text("${mins}m") },
                        )
                    }
                }
                Spacer(Modifier.height(4.dp))
                Button(onClick = onLock, modifier = Modifier.fillMaxWidth()) {
                    Icon(Icons.Default.Lock, null)
                    Spacer(Modifier.padding(horizontal = 4.dp))
                    Text("Lock vault now")
                }
                OutlinedButton(onClick = onPanic, modifier = Modifier.fillMaxWidth()) {
                    Text("Panic: lock everywhere / block a device", color = KeroseneDanger)
                }
                OutlinedButton(onClick = onUnpair, modifier = Modifier.fillMaxWidth()) {
                    Text("Unpair server", color = KeroseneDanger)
                }
            }
        }
    }

    if (showEnrollDialog) {
        EnrollDeviceDialog(
            defaultName = "${Build.MANUFACTURER} ${Build.MODEL}".trim().take(48),
            onDismiss = { showEnrollDialog = false },
            onConfirm = { devName, password ->
                showEnrollDialog = false
                scope.launch {
                    val gen = withContext(Dispatchers.IO) { runCatching { generateDeviceIdentity() } }
                    gen.onFailure {
                        onMessage("Key generation failed: ${it.message}")
                        return@launch
                    }
                    val identity = gen.getOrThrow()
                    // Wrap 160-byte canonical seeds in StrongBox with BiometricPrompt first,
                    // then enroll the public bundle on the server with the vault password.
                    app.strongBox.wrapAndStoreSeeds(
                        activity = activity,
                        deviceId = identity.deviceId,
                        deviceName = devName,
                        fingerprintShort = identity.fingerprintShort,
                        seeds160 = identity.seeds160,
                        onSuccess = {
                            scope.launch {
                                val res = withContext(Dispatchers.IO) {
                                    runCatching {
                                        app.vault.enrollDevice(
                                            password = password,
                                            name = devName,
                                            publicBundle = identity.publicBundle,
                                            canUnlock = true,
                                        )
                                    }
                                }
                                res.onSuccess { updated ->
                                    devices = updated
                                    enrolledMeta = app.strongBox.enrolledDevice()
                                    onMessage("Enrolled $devName with PQ hardware key!")
                                }.onFailure { e ->
                                    app.strongBox.clearEnrolledDevice()
                                    onMessage("Enrollment failed: ${e.message}")
                                }
                            }
                        },
                        onError = { msg -> onMessage("Biometric seal cancelled: $msg") },
                    )
                }
            },
        )
    }

    if (showEnrollUploaderDialog) {
        PasswordConfirmDialog(
            title = "Enable background camera backup",
            subtitle = "Enter your vault password to enroll an upload-only key for this phone. " +
                "It can upload encrypted photos while the server is locked, and cannot unlock or read the vault.",
            confirmLabel = "Enable",
            onDismiss = { showEnrollUploaderDialog = false },
            onConfirm = { password ->
                showEnrollUploaderDialog = false
                scope.launch {
                    val devName = "${Build.MANUFACTURER} ${Build.MODEL} uploader".trim().take(48)
                    val res = withContext(Dispatchers.IO) {
                        runCatching {
                            val identity = generateDeviceIdentity()
                            try {
                                val updated = app.vault.enrollUploader(
                                    password = password,
                                    name = devName,
                                    publicBundle = identity.publicBundle,
                                )
                                val meta = app.strongBox.wrapAndStoreUploaderSeeds(
                                    deviceId = identity.deviceId,
                                    deviceName = devName,
                                    fingerprintShort = identity.fingerprintShort,
                                    seeds160 = identity.seeds160,
                                )
                                updated to meta
                            } catch (e: Exception) {
                                identity.seeds160.fill(0)
                                throw e
                            }
                        }
                    }
                    res.onSuccess { (updated, meta) ->
                        devices = updated
                        uploaderMeta = meta
                        hasPinnedDrop = app.vault.hasPinnedDropTarget()
                        backupEnabled = true
                        app.cameraBackupEnabled = true
                        pendingActionAfterPerm = "schedule"
                        mediaPermLauncher.launch(mediaPerms)
                        onMessage("Background camera backup enabled (${meta.fingerprintShort}).")
                    }.onFailure { e ->
                        onMessage("Could not enable camera backup: ${e.message}")
                    }
                }
            },
        )
    }

    if (showRotateRecoveryDialog) {
        RotateRecoveryDialog(
            onRotate = { password ->
                withContext(Dispatchers.IO) {
                    app.vault.rotateRecovery(password)
                }
            },
            onDone = {
                showRotateRecoveryDialog = false
                onMessage("Recovery phrase rotated. The old phrase no longer works.")
            },
            onDismiss = { showRotateRecoveryDialog = false },
        )
    }

    if (showActivityDialog) {
        ActivityDialog(app = app, onDismiss = { showActivityDialog = false })
    }

    revokeTarget?.let { target ->
        PasswordConfirmDialog(
            title = "Revoke ${target.name}?",
            subtitle = "Enter your vault password to remove this device's PQ keyslot from vault.header.",
            confirmLabel = "Revoke",
            onDismiss = { revokeTarget = null },
            onConfirm = { pw ->
                revokeTarget = null
                scope.launch {
                    val res = withContext(Dispatchers.IO) {
                        runCatching { app.vault.revokeDevice(pw, target.deviceId) }
                    }
                    res.onSuccess { updated ->
                        devices = updated
                        if (enrolledMeta?.deviceId == target.deviceId) {
                            app.strongBox.clearEnrolledDevice()
                            enrolledMeta = null
                        }
                        if (uploaderMeta?.deviceId == target.deviceId) {
                            app.strongBox.clearEnrolledUploader()
                            app.vault.clearPinnedDropTarget()
                            app.cameraBackupEnabled = false
                            CameraBackupWorker.cancel(activity)
                            uploaderMeta = null
                            hasPinnedDrop = false
                            backupEnabled = false
                        }
                        onMessage("Revoked ${target.name}")
                    }.onFailure { e ->
                        onMessage("Revoke failed: ${e.message}")
                    }
                }
            },
        )
    }
}

@Composable
private fun EnrollDeviceDialog(
    defaultName: String,
    onDismiss: () -> Unit,
    onConfirm: (deviceName: String, password: String) -> Unit,
) {
    var name by remember { mutableStateOf(defaultName) }
    var password by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Enroll this phone") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    "Your vault password authorizes adding this phone's ML-KEM-768 + X25519 keyslot to the vault header.",
                    style = MaterialTheme.typography.bodySmall,
                    color = KeroseneMuted,
                )
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    label = { Text("Device name") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = password,
                    onValueChange = { password = it },
                    label = { Text("Vault password") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        },
        confirmButton = {
            TextButton(
                onClick = { onConfirm(name.trim(), password) },
                enabled = name.isNotBlank() && password.isNotEmpty(),
            ) {
                Text("Continue")
            }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

@Composable
private fun PasswordConfirmDialog(
    title: String,
    subtitle: String,
    confirmLabel: String,
    onDismiss: () -> Unit,
    onConfirm: (String) -> Unit,
) {
    var password by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(subtitle, style = MaterialTheme.typography.bodySmall, color = KeroseneMuted)
                OutlinedTextField(
                    value = password,
                    onValueChange = { password = it },
                    label = { Text("Vault password") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        },
        confirmButton = {
            TextButton(
                onClick = { onConfirm(password) },
                enabled = password.isNotEmpty(),
            ) {
                Text(confirmLabel, color = KeroseneDanger)
            }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

@Composable
private fun RotateRecoveryDialog(
    onRotate: suspend (String) -> List<String>,
    onDone: () -> Unit,
    onDismiss: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    var step by remember { mutableStateOf("auth") }
    var password by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var words by remember { mutableStateOf<List<String>>(emptyList()) }
    var picks by remember { mutableStateOf<List<Int>>(emptyList()) }
    var answer0 by remember { mutableStateOf("") }
    var answer1 by remember { mutableStateOf("") }
    var answer2 by remember { mutableStateOf("") }

    fun wipe() {
        password = ""
        words = emptyList()
        picks = emptyList()
        answer0 = ""
        answer1 = ""
        answer2 = ""
    }

    DisposableEffect(Unit) {
        onDispose { wipe() }
    }

    AlertDialog(
        onDismissRequest = {
            if (!busy) {
                wipe()
                onDismiss()
            }
        },
        properties = DialogProperties(
            securePolicy = SecureFlagPolicy.SecureOn,
            dismissOnClickOutside = false,
        ),
        title = { Text("New recovery phrase") },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                when (step) {
                    "auth" -> {
                        Text(
                            "Enter your current vault password to generate a new 24-word recovery phrase. " +
                                "The old recovery phrase will stop working immediately.",
                            style = MaterialTheme.typography.bodySmall,
                            color = KeroseneMuted,
                        )
                        OutlinedTextField(
                            value = password,
                            onValueChange = { password = it },
                            label = { Text("Current password") },
                            visualTransformation = PasswordVisualTransformation(),
                            singleLine = true,
                            enabled = !busy,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        error?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = KeroseneDanger) }
                    }
                    "show" -> {
                        Text(
                            "This new phrase is active now and the old phrase no longer works. " +
                                "Write all 24 words down in order and keep them offline.",
                            style = MaterialTheme.typography.bodySmall,
                            color = KeroseneAmber,
                        )
                        error?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = KeroseneDanger) }
                        for (rowIdx in 0 until 12) {
                            val leftIdx = rowIdx * 2
                            val rightIdx = leftIdx + 1
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(12.dp),
                            ) {
                                Text(
                                    "${leftIdx + 1}. ${words.getOrElse(leftIdx) { "" }}",
                                    style = MaterialTheme.typography.bodySmall,
                                    fontFamily = FontFamily.Monospace,
                                    modifier = Modifier.weight(1f),
                                )
                                Text(
                                    "${rightIdx + 1}. ${words.getOrElse(rightIdx) { "" }}",
                                    style = MaterialTheme.typography.bodySmall,
                                    fontFamily = FontFamily.Monospace,
                                    modifier = Modifier.weight(1f),
                                )
                            }
                        }
                    }
                    else -> {
                        Text(
                            "Enter the three words below to confirm your written copy.",
                            style = MaterialTheme.typography.bodySmall,
                            color = KeroseneMuted,
                        )
                        if (picks.size == 3) {
                            OutlinedTextField(
                                value = answer0,
                                onValueChange = { answer0 = it },
                                label = { Text("Word #${picks[0] + 1}") },
                                singleLine = true,
                                keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                                modifier = Modifier.fillMaxWidth(),
                            )
                            OutlinedTextField(
                                value = answer1,
                                onValueChange = { answer1 = it },
                                label = { Text("Word #${picks[1] + 1}") },
                                singleLine = true,
                                keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                                modifier = Modifier.fillMaxWidth(),
                            )
                            OutlinedTextField(
                                value = answer2,
                                onValueChange = { answer2 = it },
                                label = { Text("Word #${picks[2] + 1}") },
                                singleLine = true,
                                keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                                modifier = Modifier.fillMaxWidth(),
                            )
                        }
                    }
                }
            }
        },
        confirmButton = {
            when (step) {
                "auth" -> TextButton(
                    enabled = !busy && password.isNotEmpty(),
                    onClick = {
                        val pw = password
                        password = ""
                        busy = true
                        error = null
                        scope.launch {
                            val res = runCatching { onRotate(pw) }
                            busy = false
                            res.onSuccess { w ->
                                words = w
                                val rng = SecureRandom()
                                val pool = (0 until 24).toMutableList()
                                for (i in 23 downTo 1) {
                                    val j = rng.nextInt(i + 1)
                                    val tmp = pool[i]
                                    pool[i] = pool[j]
                                    pool[j] = tmp
                                }
                                picks = pool.take(3).sorted()
                                answer0 = ""
                                answer1 = ""
                                answer2 = ""
                                step = "show"
                            }.onFailure { e ->
                                error = e.message ?: "Rotation failed"
                            }
                        }
                    },
                ) {
                    Text(if (busy) "Generating…" else "Generate")
                }
                "show" -> TextButton(
                    onClick = {
                        error = null
                        answer0 = ""
                        answer1 = ""
                        answer2 = ""
                        step = "verify"
                    },
                ) {
                    Text("I wrote them down")
                }
                else -> TextButton(
                    enabled = answer0.isNotBlank() && answer1.isNotBlank() && answer2.isNotBlank(),
                    onClick = {
                        val answers = listOf(answer0, answer1, answer2)
                        val ok = picks.size == 3 && picks.indices.all { i ->
                            answers[i].trim().equals(words[picks[i]], ignoreCase = true)
                        }
                        if (!ok) {
                            answer0 = ""
                            answer1 = ""
                            answer2 = ""
                            error = "One or more words did not match. Check the phrase and try again."
                            step = "show"
                        } else {
                            wipe()
                            onDone()
                        }
                    },
                ) {
                    Text("Confirm")
                }
            }
        },
        dismissButton = {
            when (step) {
                "verify" -> TextButton(onClick = {
                    error = null
                    step = "show"
                }) { Text("Show again") }
                else -> TextButton(
                    enabled = !busy,
                    onClick = {
                        wipe()
                        onDismiss()
                    },
                ) { Text("Close") }
            }
        },
    )
}

/** Human label for one sealed activity entry (mirrors web `strings.activityEvent`). */
internal fun activityLabel(e: ActivityEntry): String {
    val name = e.deviceName ?: e.deviceId?.take(8)
    val dev = if (name != null) " ($name)" else ""
    val d = e.detail.toLong()
    return when (e.event.toInt()) {
        1 -> "Unlocked with password"
        2 -> "Unlocked with recovery phrase"
        3 -> "Unlocked with device$dev"
        4 -> "Unlocked with password + hardware 2FA"
        5 -> "$d failed unlock ${if (d == 1L) "attempt" else "attempts"}"
        6 -> {
            val why = when (d) {
                1L -> "manual"
                2L -> "idle timeout"
                3L -> "system sleep"
                4L -> "panic"
                else -> "code $d"
            }
            "Vault locked ($why)"
        }
        7 -> "Password changed"
        8 -> "Recovery phrase rotated"
        9 -> "Device enrolled$dev"
        10 -> "Device revoked$dev"
        11 -> "Hardware 2FA enabled"
        12 -> "Hardware 2FA disabled"
        13 -> "Server started"
        14 -> "Drop box full ($d ${if (d == 1L) "item" else "items"} dropped)"
        15 -> if (e.deviceId != null) "Panic lock from device$dev" else "Panic lock"
        16 -> "Device blocked by panic$dev"
        17 -> "Blocked device kept$dev"
        21 -> {
            val why = when (d) {
                1L -> "malformed upload"
                2L -> "unknown or revoked uploader"
                3L -> "invalid signature"
                4L -> "missing or tampered file blob"
                else -> "reason $d"
            }
            "Refused background upload$dev ($why)"
        }
        22 -> "Ingested $d background ${if (d == 1L) "upload" else "uploads"}$dev"
        else -> "Event ${e.event}"
    }
}

@Composable
private fun ActivityDialog(app: KeroseneApp, onDismiss: () -> Unit) {
    val scope = rememberCoroutineScope()
    var entries by remember { mutableStateOf<List<ActivityEntry>?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    val fmt = remember { DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT) }

    fun load(ingest: Boolean) {
        scope.launch {
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    if (ingest) runCatching { app.vault.ingestDrop() }
                    app.vault.activityLog(500u)
                }
            }
            res.onSuccess { entries = it; error = null }.onFailure { error = it.message ?: "Could not load activity" }
        }
    }

    LaunchedEffect(Unit) { load(ingest = false) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Activity") },
        text = {
            Column(
                modifier = Modifier
                    .heightIn(max = 420.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text(
                    "Newest first. Stored encrypted in the vault.",
                    style = MaterialTheme.typography.bodySmall,
                    color = KeroseneMuted,
                )
                error?.let { Text(it, color = KeroseneDanger, style = MaterialTheme.typography.bodySmall) }
                val list = entries
                when {
                    list == null -> Text("Loading…", style = MaterialTheme.typography.bodySmall)
                    list.isEmpty() -> Text("No activity recorded yet.", style = MaterialTheme.typography.bodySmall)
                    else -> list.forEach { e ->
                        Column {
                            Text(
                                activityLabel(e),
                                style = MaterialTheme.typography.bodyMedium,
                                color = if (e.event.toInt() in setOf(5, 15, 16, 21)) KeroseneDanger else MaterialTheme.colorScheme.onSurface,
                            )
                            Text(
                                fmt.format(Date(e.timeMs)),
                                style = MaterialTheme.typography.labelSmall,
                                color = KeroseneMuted,
                            )
                        }
                    }
                }
            }
        },
        confirmButton = { TextButton(onClick = { load(ingest = true) }) { Text("Refresh") } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Close") } },
    )
}
