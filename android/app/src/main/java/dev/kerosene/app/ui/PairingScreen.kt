package dev.kerosene.app.ui

import android.Manifest
import android.content.pm.PackageManager
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.ui.res.painterResource
import dev.kerosene.app.R
import dev.kerosene.app.ui.theme.KeroseneIcons
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import dev.kerosene.app.ui.theme.KeroseneAmber
import dev.kerosene.app.ui.theme.KeroseneDanger
import dev.kerosene.app.ui.theme.KeroseneMuted
import dev.kerosene.app.ui.theme.KeroseneSuccess
import dev.kerosene.app.ui.theme.KeroseneSurface
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.kerosene_mobile.AnchorInfo
import uniffi.kerosene_mobile.PairedServer
import uniffi.kerosene_mobile.pairServer
import uniffi.kerosene_mobile.parsePairingQr

@Composable
fun PairingScreen(
    stateDir: String,
    onPaired: (PairedServer, String?) -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var scanning by remember { mutableStateOf(false) }
    var serverUrl by remember { mutableStateOf("") }
    var caFingerprint by remember { mutableStateOf("") }
    var anchor by remember { mutableStateOf<AnchorInfo?>(null) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }

    val cameraPermissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        if (granted) {
            scanning = true
            error = null
        } else {
            error = "Camera permission denied — paste the setup link or enter the URL and CA fingerprint below."
        }
    }

    BackHandler(enabled = scanning) {
        scanning = false
    }

    fun extractLocalHost(url: String): String? {
        val rest = url.trim().removePrefix("https://").substringBefore('/')
        val host = if (rest.startsWith("[")) {
            rest.substringAfter('[').substringBefore(']')
        } else {
            rest.substringBeforeLast(':')
        }
        return host.takeIf { it.endsWith(".local", ignoreCase = true) }
    }

    fun doPair(url: String, fp: String, anc: AnchorInfo?, fallbacks: List<String>) {
        val primary = url.trim().trimEnd('/')
        scope.launch {
            busy = true
            error = null
            val res = withContext(Dispatchers.IO) {
                runCatching { pairServer(stateDir, primary, fp.trim(), anc, fallbacks) }
            }
            busy = false
            res.onSuccess { paired ->
                val localHost = extractLocalHost(primary)
                val notice = if (localHost != null && paired.url != primary) {
                    "Paired by IP address. If the router gives the server a new address, pair again, or make $localHost work on this network."
                } else {
                    null
                }
                onPaired(paired, notice)
            }
                .onFailure { e -> error = e.message ?: "Pairing failed" }
        }
    }

    fun handleQrText(raw: String) {
        scanning = false
        runCatching { parsePairingQr(raw) }
            .onSuccess { info ->
                serverUrl = info.serverUrl
                caFingerprint = info.caFingerprint
                anchor = info.anchor
                doPair(info.serverUrl, info.caFingerprint, info.anchor, info.fallbackUrls)
            }
            .onFailure { e ->
                error = e.message ?: "Not a valid Kerosene pairing QR code"
            }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Spacer(Modifier.height(16.dp))
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Image(
                painter = painterResource(R.drawable.ic_kerosene_logo),
                contentDescription = "Kerosene",
                modifier = Modifier.size(36.dp),
            )
            Text(
                text = "Pair with Kerosene",
                style = MaterialTheme.typography.headlineSmall,
                fontWeight = FontWeight.Bold,
            )
        }
        Text(
            text = "Open Kerosene on your computer, click \"Add a device\", and scan the QR code. " +
                "Your phone pins the server's local CA inside the app over TLS 1.3 (X25519MLKEM768) " +
                "and captures the first-contact rollback anchor — no OS CA installation needed.",
            style = MaterialTheme.typography.bodyMedium,
            color = KeroseneMuted,
        )

        if (scanning) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(300.dp)
                    .clip(RoundedCornerShape(16.dp))
                    .background(KeroseneSurface),
            ) {
                QrScannerView(
                    modifier = Modifier.fillMaxSize(),
                    onQrScanned = ::handleQrText,
                )
            }
            OutlinedButton(
                onClick = { scanning = false },
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text("Cancel scan")
            }
        } else {
            Button(
                onClick = {
                    val granted = ContextCompat.checkSelfPermission(
                        context,
                        Manifest.permission.CAMERA,
                    ) == PackageManager.PERMISSION_GRANTED
                    if (granted) {
                        scanning = true
                        error = null
                    } else {
                        cameraPermissionLauncher.launch(Manifest.permission.CAMERA)
                    }
                },
                enabled = !busy,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(52.dp),
            ) {
                Icon(KeroseneIcons.QrCodeScanner, contentDescription = null)
                Spacer(Modifier.padding(horizontal = 4.dp))
                Text("Scan \"Add a device\" QR code")
            }
        }

        Card(
            colors = CardDefaults.cardColors(containerColor = KeroseneSurface),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text(
                    "Or enter manually",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                )
                OutlinedTextField(
                    value = serverUrl,
                    onValueChange = {
                        if (it.contains("#fp=")) {
                            handleQrText(it)
                        } else {
                            serverUrl = it
                        }
                    },
                    label = { Text("Server URL or full setup link") },
                    placeholder = { Text("https://server.local:8443") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = caFingerprint,
                    onValueChange = { caFingerprint = it },
                    label = { Text("CA SHA-256 fingerprint (64 hex)") },
                    textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                    modifier = Modifier.fillMaxWidth(),
                )
                anchor?.let { a ->
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Icon(KeroseneIcons.VerifiedUser, contentDescription = null, tint = KeroseneSuccess)
                        Text(
                            "Rollback anchor pinned (counter >= ${a.counter}, roster >= ${a.rosterVersion})",
                            style = MaterialTheme.typography.bodySmall,
                            color = KeroseneSuccess,
                        )
                    }
                }
                Button(
                    onClick = { doPair(serverUrl, caFingerprint, anchor, emptyList()) },
                    enabled = !busy && serverUrl.isNotBlank() && caFingerprint.isNotBlank(),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    if (busy) {
                        CircularProgressIndicator(strokeWidth = 2.dp, modifier = Modifier.height(20.dp))
                    } else {
                        Text("Verify CA & Pair")
                    }
                }
            }
        }

        error?.let { msg ->
            Text(
                text = msg,
                color = KeroseneDanger,
                style = MaterialTheme.typography.bodyMedium,
            )
        }
    }
}
