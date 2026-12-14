package dev.kerosene.app

import android.content.Intent
import android.os.Bundle
import android.widget.Toast
import android.os.SystemClock
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.Surface
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.fragment.app.FragmentActivity
import dev.kerosene.app.backup.CameraBackupWorker
import dev.kerosene.app.ui.PairingScreen
import dev.kerosene.app.ui.PanicDialog
import dev.kerosene.app.ui.UnlockScreen
import dev.kerosene.app.ui.VaultShell
import dev.kerosene.app.ui.theme.KeroseneObsidian
import dev.kerosene.app.ui.theme.KeroseneTheme
import uniffi.kerosene_mobile.PairedServer
import uniffi.kerosene_mobile.VaultRoots
import uniffi.kerosene_mobile.loadPairedServer
import uniffi.kerosene_mobile.unpairServer

class MainActivity : FragmentActivity() {

    private lateinit var app: KeroseneApp

    private var pairedServer by mutableStateOf<PairedServer?>(null)
    private var pairingNotice by mutableStateOf<String?>(null)
    private var unlockedRoots by mutableStateOf<VaultRoots?>(null)
    private var lastActivityElapsedMs: Long = 0L
    private var panicOpen by mutableStateOf(false)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Block screenshots, screen recording and recent-apps thumbnail snapshots.
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE,
        )

        app = application as KeroseneApp
        pairedServer = runCatching { loadPairedServer(app.stateDir) }.getOrNull()
        unlockedRoots = if (app.vault.isUnlocked()) runCatching { app.vault.roots() }.getOrNull() else null
        lastActivityElapsedMs = SystemClock.elapsedRealtime()
        handlePanicIntent(intent)

        setContent {
            KeroseneTheme {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = KeroseneObsidian,
                ) {
                    val srv = pairedServer
                    val roots = unlockedRoots
                    when {
                        srv == null -> PairingScreen(
                            stateDir = app.stateDir,
                            onPaired = { paired, notice ->
                                pairedServer = paired
                                pairingNotice = notice
                            },
                        )
                        roots == null -> UnlockScreen(
                            activity = this@MainActivity,
                            vault = app.vault,
                            paired = srv,
                            strongBox = app.strongBox,
                            pairingNotice = pairingNotice,
                            onUnlocked = { r ->
                                lastActivityElapsedMs = SystemClock.elapsedRealtime()
                                pairingNotice = null
                                unlockedRoots = r
                            },
                            onUnpair = ::handleUnpair,
                            onPanic = { panicOpen = true },
                        )
                        else -> VaultShell(
                            activity = this@MainActivity,
                            app = app,
                            paired = srv,
                            roots = roots,
                            onLock = ::handleLock,
                            onUnpair = ::handleUnpair,
                            onPanic = { panicOpen = true },
                        )
                    }
                    if (panicOpen && srv != null) {
                        PanicDialog(
                            activity = this@MainActivity,
                            app = app,
                            onDismiss = { panicOpen = false },
                            onDone = { msg ->
                                panicOpen = false
                                handleLock()
                                Toast.makeText(this@MainActivity, msg, Toast.LENGTH_LONG).show()
                            },
                        )
                    }
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handlePanicIntent(intent)
    }

    /** The Quick Settings tile opens the app with this action. */
    private fun handlePanicIntent(intent: Intent?) {
        if (intent?.action == ACTION_PANIC) panicOpen = true
    }

    companion object {
        const val ACTION_PANIC = "dev.kerosene.app.PANIC"
    }

    override fun onUserInteraction() {
        super.onUserInteraction()
        lastActivityElapsedMs = SystemClock.elapsedRealtime()
    }

    override fun onResume() {
        super.onResume()
        val idleLimitMs = app.idleLockMinutes.toLong() * 60_000L
        if (unlockedRoots != null && SystemClock.elapsedRealtime() - lastActivityElapsedMs >= idleLimitMs) {
            handleLock()
        }
    }

    private fun handleLock() {
        app.lockNow()
        unlockedRoots = null
    }

    private fun handleUnpair() {
        app.lockNow()
        app.strongBox.clearEnrolledDevice()
        app.strongBox.clearEnrolledUploader()
        app.cameraBackupEnabled = false
        CameraBackupWorker.cancel(this)
        runCatching { unpairServer(app.stateDir) }
        unlockedRoots = null
        pairingNotice = null
        pairedServer = null
    }
}
