package dev.kerosene.app.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import dev.kerosene.app.KeroseneApp
import dev.kerosene.app.ui.theme.KeroseneDanger
import dev.kerosene.app.ui.theme.KeroseneMuted
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.kerosene_mobile.panicTargets

/**
 * Panic lock: signs with this phone's hardware device key (biometric),
 * locks the server even while it is locked, and can block a lost device
 * picked from the roster this phone last saw. Needs no vault password.
 */
@Composable
fun PanicDialog(
    activity: FragmentActivity,
    app: KeroseneApp,
    onDismiss: () -> Unit,
    onDone: (message: String) -> Unit,
) {
    val scope = rememberCoroutineScope()
    val enrolled = remember { app.strongBox.enrolledDevice() }
    val targets = remember(enrolled) {
        if (enrolled == null) emptyList() else panicTargets(app.stateDir, enrolled.deviceId)
    }
    var block by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }

    fun send() {
        if (enrolled == null || busy) return
        error = null
        val target = block
        app.strongBox.unwrapSeedsForUnlock(
            activity = activity,
            onSeeds = { deviceId, seeds160 ->
                val copy = seeds160.copyOf()
                scope.launch {
                    busy = true
                    val res = withContext(Dispatchers.IO) {
                        try {
                            runCatching { app.vault.panicWithDeviceSeeds(deviceId, copy, target) }
                        } finally {
                            copy.fill(0)
                        }
                    }
                    busy = false
                    res.onSuccess {
                        val name = targets.firstOrNull { it.deviceId == target }?.name
                        onDone(
                            if (target == null) {
                                "Server locked everywhere."
                            } else {
                                "Server locked. ${name?.ifEmpty { null } ?: "The device"} is blocked."
                            },
                        )
                    }.onFailure { e -> error = e.message ?: "Panic failed" }
                }
            },
            onError = { msg -> error = msg },
        )
    }

    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        title = { Text("Panic lock", color = KeroseneDanger) },
        text = {
            Column(
                modifier = Modifier
                    .heightIn(max = 420.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                if (enrolled == null) {
                    Text(
                        "Panic signs with this phone's device key. Enroll this phone under Settings → " +
                            "Post-Quantum Device Keys first.",
                        style = MaterialTheme.typography.bodySmall,
                    )
                } else {
                    Text(
                        "Locks the server at once and ends every session, on every device. " +
                            "Works even while the vault is locked.",
                        style = MaterialTheme.typography.bodySmall,
                        color = KeroseneMuted,
                    )
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable(enabled = !busy) { block = null },
                    ) {
                        RadioButton(selected = block == null, onClick = { block = null }, enabled = !busy)
                        Text("Lock only")
                    }
                    targets.forEach { t ->
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable(enabled = !busy) { block = t.deviceId },
                        ) {
                            RadioButton(
                                selected = block == t.deviceId,
                                onClick = { block = t.deviceId },
                                enabled = !busy,
                            )
                            Text("Lock and block ${t.name.ifEmpty { t.deviceId.take(8) }}")
                        }
                    }
                    if (targets.isEmpty()) {
                        Text(
                            "Unlock once on this phone to be able to block another device.",
                            style = MaterialTheme.typography.labelSmall,
                            color = KeroseneMuted,
                        )
                    }
                    if (busy) CircularProgressIndicator()
                    error?.let { Text(it, color = KeroseneDanger, style = MaterialTheme.typography.bodySmall) }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = ::send, enabled = enrolled != null && !busy) {
                Text(if (block == null) "Lock now" else "Lock and block", color = KeroseneDanger)
            }
        },
        dismissButton = { TextButton(onClick = onDismiss, enabled = !busy) { Text("Cancel") } },
    )
}
