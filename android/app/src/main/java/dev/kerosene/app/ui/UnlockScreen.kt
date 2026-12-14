package dev.kerosene.app.ui

import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.res.painterResource
import dev.kerosene.app.R
import dev.kerosene.app.ui.theme.KeroseneIcons
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import dev.kerosene.app.security.StrongBoxKeyStore
import dev.kerosene.app.ui.theme.KeroseneAmber
import dev.kerosene.app.ui.theme.KeroseneDanger
import dev.kerosene.app.ui.theme.KeroseneMuted
import dev.kerosene.app.ui.theme.KeroseneSuccess
import dev.kerosene.app.ui.theme.KeroseneSurface
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.kerosene_mobile.MobileVault
import uniffi.kerosene_mobile.PairedServer
import uniffi.kerosene_mobile.ServerStatus
import uniffi.kerosene_mobile.VaultRoots

@Composable
fun UnlockScreen(
    activity: FragmentActivity,
    vault: MobileVault,
    paired: PairedServer,
    strongBox: StrongBoxKeyStore,
    pairingNotice: String? = null,
    onUnlocked: (VaultRoots) -> Unit,
    onUnpair: () -> Unit,
    onPanic: () -> Unit = {},
) {
    val scope = rememberCoroutineScope()
    var password by remember { mutableStateOf("") }
    var recoveryMode by remember { mutableStateOf(false) }
    var recoveryPhrase by remember { mutableStateOf("") }
    var showPassword by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var status by remember { mutableStateOf<ServerStatus?>(null) }
    var statusError by remember { mutableStateOf<String?>(null) }

    val enrolledMeta = remember(paired.url) { strongBox.enrolledDevice() }

    LaunchedEffect(paired.url) {
        val res = withContext(Dispatchers.IO) { runCatching { vault.serverStatus() } }
        res.onSuccess {
            status = it
            statusError = null
        }.onFailure {
            statusError = it.message ?: "Server unreachable on LAN"
        }
    }

    fun unlockWithPassword() {
        if (password.isEmpty() || busy) return
        val pw = password
        scope.launch {
            busy = true
            error = null
            val res = withContext(Dispatchers.IO) {
                runCatching { vault.unlockWithPassword(pw) }
            }
            busy = false
            res.onSuccess { roots ->
                password = ""
                onUnlocked(roots)
            }.onFailure { e ->
                error = e.message ?: "Unlock failed"
            }
        }
    }

    fun unlockWithRecovery() {
        if (recoveryPhrase.isBlank() || busy) return
        val phrase = recoveryPhrase
        scope.launch {
            busy = true
            error = null
            val res = withContext(Dispatchers.IO) {
                runCatching { vault.unlockWithRecovery(phrase) }
            }
            busy = false
            res.onSuccess { roots ->
                recoveryPhrase = ""
                onUnlocked(roots)
            }.onFailure { e ->
                error = e.message ?: "Recovery unlock failed"
            }
        }
    }

    fun unlockWithBiometricPq() {
        if (busy) return
        error = null
        strongBox.unwrapSeedsForUnlock(
            activity = activity,
            onSeeds = { deviceId, seeds160 ->
                // Make a local copy for the IO coroutine so StrongBoxKeyStore's
                // finally block can zero its buffer while we zero ours after Rust returns.
                val copy = seeds160.copyOf()
                scope.launch {
                    busy = true
                    val res = withContext(Dispatchers.IO) {
                        try {
                            runCatching { vault.unlockWithDeviceSeeds(deviceId, copy) }
                        } finally {
                            copy.fill(0)
                        }
                    }
                    busy = false
                    res.onSuccess(onUnlocked)
                        .onFailure { e -> error = e.message ?: "Device unlock failed" }
                }
            },
            onError = { msg -> error = msg },
        )
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(24.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Image(
            painter = painterResource(R.drawable.ic_kerosene_logo),
            contentDescription = "Kerosene",
            modifier = Modifier.size(64.dp),
        )
        Spacer(Modifier.height(12.dp))
        Text(
            "Kerosene",
            style = MaterialTheme.typography.headlineMedium,
            fontWeight = FontWeight.Bold,
        )
        Text(
            paired.url,
            style = MaterialTheme.typography.bodySmall,
            fontFamily = FontFamily.Monospace,
            color = KeroseneMuted,
        )
        Text(
            "CA ${paired.caFingerprint.take(16)}…",
            style = MaterialTheme.typography.labelSmall,
            fontFamily = FontFamily.Monospace,
            color = KeroseneMuted,
        )
        Spacer(Modifier.height(8.dp))
        status?.let { s ->
            Text(
                "TLS 1.3 pinned • Kerosene ${s.serverVersion} E2EE",
                style = MaterialTheme.typography.labelSmall,
                color = KeroseneSuccess,
            )
        }
        statusError?.let { msg ->
            Text(
                msg,
                style = MaterialTheme.typography.labelSmall,
                color = KeroseneDanger,
            )
        }
        pairingNotice?.let { note ->
            Spacer(Modifier.height(8.dp))
            Text(
                note,
                style = MaterialTheme.typography.bodySmall,
                color = KeroseneAmber,
            )
        }

        Spacer(Modifier.height(24.dp))

        if (enrolledMeta != null) {
            Button(
                onClick = ::unlockWithBiometricPq,
                enabled = !busy,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(54.dp),
            ) {
                Icon(KeroseneIcons.Fingerprint, contentDescription = null)
                Spacer(Modifier.padding(horizontal = 6.dp))
                Text(
                    if (enrolledMeta.strongBoxBacked) {
                        "Unlock with StrongBox PQ Key"
                    } else {
                        "Unlock with Hardware PQ Key"
                    }
                )
            }
            Spacer(Modifier.height(16.dp))
        }

        Card(
            colors = CardDefaults.cardColors(containerColor = KeroseneSurface),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                if (recoveryMode) {
                    OutlinedTextField(
                        value = recoveryPhrase,
                        onValueChange = { recoveryPhrase = it },
                        label = { Text("24-word recovery phrase") },
                        minLines = 3,
                        maxLines = 4,
                        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, imeAction = ImeAction.Done),
                        keyboardActions = KeyboardActions(onDone = { unlockWithRecovery() }),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedButton(
                        onClick = ::unlockWithRecovery,
                        enabled = !busy && recoveryPhrase.isNotBlank(),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        if (busy) {
                            CircularProgressIndicator(strokeWidth = 2.dp, modifier = Modifier.size(20.dp))
                            Spacer(Modifier.padding(horizontal = 6.dp))
                            Text("Verifying recovery phrase…")
                        } else {
                            Text("Unlock with recovery phrase")
                        }
                    }
                } else {
                    OutlinedTextField(
                        value = password,
                        onValueChange = { password = it },
                        label = { Text("Vault password") },
                        singleLine = true,
                        visualTransformation = if (showPassword) {
                            VisualTransformation.None
                        } else {
                            PasswordVisualTransformation()
                        },
                        trailingIcon = {
                            IconButton(onClick = { showPassword = !showPassword }) {
                                Icon(
                                    if (showPassword) KeroseneIcons.VisibilityOff else KeroseneIcons.Visibility,
                                    contentDescription = "Toggle password visibility",
                                )
                            }
                        },
                        keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
                        keyboardActions = KeyboardActions(onDone = { unlockWithPassword() }),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedButton(
                        onClick = ::unlockWithPassword,
                        enabled = !busy && password.isNotEmpty(),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        if (busy) {
                            CircularProgressIndicator(strokeWidth = 2.dp, modifier = Modifier.size(20.dp))
                            Spacer(Modifier.padding(horizontal = 6.dp))
                            Text("Deriving keys & verifying vault…")
                        } else {
                            Text("Unlock with password")
                        }
                    }
                }
            }
        }

        error?.let { msg ->
            Spacer(Modifier.height(12.dp))
            Text(
                msg,
                color = KeroseneDanger,
                style = MaterialTheme.typography.bodyMedium,
            )
        }

        Spacer(Modifier.height(16.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            TextButton(
                onClick = {
                    recoveryMode = !recoveryMode
                    error = null
                    password = ""
                    recoveryPhrase = ""
                },
                enabled = !busy,
            ) {
                Text(if (recoveryMode) "Use vault password" else "Recovery phrase", color = KeroseneMuted)
            }
            TextButton(onClick = onUnpair, enabled = !busy) {
                Text("Switch or unpair server", color = KeroseneMuted)
            }
        }
        if (enrolledMeta != null) {
            TextButton(onClick = onPanic, enabled = !busy) {
                Text("Panic: lock the server", color = KeroseneDanger)
            }
        }
    }
}
