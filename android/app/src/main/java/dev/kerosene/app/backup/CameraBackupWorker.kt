package dev.kerosene.app.backup

import android.content.Context
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import dev.kerosene.app.KeroseneApp
import dev.kerosene.app.media.NativeMedia
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.withContext
import uniffi.kerosene_mobile.MobileException
import java.util.concurrent.TimeUnit

/**
 * WorkManager worker for camera-roll auto-upload while the vault and server
 * are locked (`FORMAT.md` section 16.5).
 *
 * Security model:
 * - Holds ONLY the phone's `role = 3` (upload-only) identity unwrapped from
 *   StrongBox/TEE into a temporary buffer zeroed in `finally`, plus the pinned
 *   slot-7 `DropPublicKey` captured while the vault was unlocked.
 * - Cannot unlock the vault, read records, read blobs, or list drop items.
 * - Every file is encrypted with a fresh random `FileKey` (padded STREAM),
 *   hybrid-signed under `drop-upload`, and sealed under the pinned drop key.
 * - GPS coordinates are stripped unless the user opted into Include location.
 */
class CameraBackupWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        val app = applicationContext as KeroseneApp
        val vault = app.vault

        if (!app.cameraBackupEnabled) {
            return@withContext Result.success()
        }
        if (app.cameraBackupWifiOnly && !CameraBackupService.isOnWifi(applicationContext)) {
            recordStatus(app, "Waiting for Wi-Fi", running = false)
            return@withContext Result.retry()
        }
        if (app.strongBox.enrolledUploader() == null || !vault.hasPinnedDropTarget()) {
            recordStatus(app, "Auto-upload key not enrolled — open Settings to set up", running = false)
            return@withContext Result.success()
        }
        if (!vault.isServerReachable()) {
            recordStatus(app, "Server not reachable on LAN", running = false)
            return@withContext Result.retry()
        }

        _state.value = CameraBackupState(running = true, message = "Scanning camera roll…")

        val resolver = applicationContext.contentResolver
        val items = CameraBackupService.queryMediaItems(resolver, app.cameraBackupBuckets)
        var skipped = 0
        val pending = ArrayList<Pair<LocalMedia, String>>()
        for (media in items) {
            if (isStopped) {
                recordStatus(app, "Background backup paused", running = false)
                return@withContext Result.retry()
            }
            val hash = runCatching { CameraBackupService.sha256Uri(resolver, media.uri) }.getOrNull()
                ?: continue
            if (runCatching { vault.isHashBackedUp(hash) }.getOrDefault(false)) {
                skipped++
            } else {
                pending.add(media to hash)
            }
        }

        app.cameraBackupPendingCount = pending.size
        if (pending.isEmpty()) {
            app.cameraBackupLastRunMs = System.currentTimeMillis()
            recordStatus(app, "Up to date ($skipped already backed up)", running = false)
            return@withContext Result.success()
        }

        val dropSession = try {
            app.strongBox.unwrapUploaderSeeds { deviceId, seeds ->
                vault.openDropSession(deviceId, seeds)
            }
        } catch (e: MobileException.BadCredentials) {
            recordStatus(app, "Uploader key revoked or blocked — re-enroll in Settings", running = false)
            return@withContext Result.success()
        } catch (e: MobileException.RateLimited) {
            recordStatus(app, "Upload rate limit reached — will retry later", running = false)
            return@withContext Result.retry()
        } catch (e: MobileException.Locked) {
            recordStatus(app, "Uploads paused by panic lock until vault is unlocked", running = false)
            return@withContext Result.success()
        } catch (e: MobileException.Network) {
            val detail = e.detail
            if (detail.contains("503") || detail.contains("paused", ignoreCase = true)) {
                recordStatus(app, "Uploads paused by panic lock until vault is unlocked", running = false)
                return@withContext Result.success()
            }
            recordStatus(app, "Could not open upload session: $detail", running = false)
            return@withContext Result.retry()
        } catch (e: Exception) {
            recordStatus(app, "Upload session error: ${e.message ?: "unknown"}", running = false)
            return@withContext Result.retry()
        }

        val includeLocation = app.cameraBackupIncludeLocation
        var uploaded = 0
        var failed = 0

        for ((index, pair) in pending.withIndex()) {
            val (media, hash) = pair
            if (isStopped) {
                app.cameraBackupPendingCount = (pending.size - uploaded).coerceAtLeast(0)
                recordStatus(app, "Paused after $uploaded uploaded (${app.cameraBackupPendingCount} pending)", running = false)
                return@withContext Result.retry()
            }
            if (app.cameraBackupWifiOnly && !CameraBackupService.isOnWifi(applicationContext)) {
                app.cameraBackupPendingCount = (pending.size - uploaded).coerceAtLeast(0)
                recordStatus(app, "Left Wi-Fi after $uploaded uploaded", running = false)
                return@withContext Result.retry()
            }

            _state.value = CameraBackupState(
                running = true,
                scanned = index + 1,
                uploaded = uploaded,
                skipped = skipped,
                failed = failed,
                currentFile = media.name,
                message = "Uploading ${media.name} (${index + 1}/${pending.size})",
            )

            try {
                val meta = NativeMedia.extractForUri(resolver, media.uri, media.name)
                val uploader = dropSession.beginDropUpload(
                    name = media.name,
                    totalSize = media.size.toULong(),
                    modifiedMs = media.modifiedMs,
                )
                try {
                    resolver.openInputStream(media.uri)?.use { stream ->
                        val buf = ByteArray(256 * 1024)
                        while (true) {
                            val n = stream.read(buf)
                            if (n <= 0) break
                            val slice = if (n == buf.size) buf.copyOf() else buf.copyOf(n)
                            uploader.writeChunk(slice)
                        }
                        buf.fill(0)
                    } ?: error("Cannot open MediaStore item")
                    uploader.finish(meta, includeLocation)
                } catch (e: Exception) {
                    runCatching { uploader.cancel() }
                    throw e
                }
                vault.markHashBackedUp(hash)
                uploaded++
                app.cameraBackupPendingCount = (pending.size - uploaded).coerceAtLeast(0)
            } catch (e: MobileException.BadCredentials) {
                app.cameraBackupPendingCount = (pending.size - uploaded).coerceAtLeast(0)
                app.cameraBackupLastRunMs = System.currentTimeMillis()
                recordStatus(app, "Stopped: uploader revoked or session expired", running = false)
                return@withContext Result.success()
            } catch (e: MobileException.RateLimited) {
                app.cameraBackupPendingCount = (pending.size - uploaded).coerceAtLeast(0)
                app.cameraBackupLastRunMs = System.currentTimeMillis()
                recordStatus(app, "Paused ($uploaded uploaded): rate limit reached", running = false)
                return@withContext Result.retry()
            } catch (e: MobileException.Network) {
                val detail = e.detail
                if (detail.contains("507") || detail.contains("quota", ignoreCase = true)) {
                    app.cameraBackupPendingCount = (pending.size - uploaded).coerceAtLeast(0)
                    app.cameraBackupLastRunMs = System.currentTimeMillis()
                    recordStatus(app, "Stopped ($uploaded uploaded): server drop quota full — unlock to ingest", running = false)
                    return@withContext Result.success()
                }
                if (detail.contains("503") || detail.contains("paused", ignoreCase = true)) {
                    app.cameraBackupPendingCount = (pending.size - uploaded).coerceAtLeast(0)
                    app.cameraBackupLastRunMs = System.currentTimeMillis()
                    recordStatus(app, "Uploads paused by panic lock until vault is unlocked", running = false)
                    return@withContext Result.success()
                }
                failed++
            } catch (_: Exception) {
                failed++
            }
        }

        app.cameraBackupLastRunMs = System.currentTimeMillis()
        app.cameraBackupPendingCount = failed
        val summary = "Uploaded $uploaded in background" +
            (if (skipped > 0) ", $skipped already backed up" else "") +
            (if (failed > 0) ", $failed failed" else "")
        recordStatus(app, summary, running = false)
        Result.success()
    }

    private fun recordStatus(app: KeroseneApp, msg: String, running: Boolean) {
        app.cameraBackupLastMessage = msg
        _state.value = _state.value.copy(running = running, currentFile = null, message = msg)
    }

    companion object {
        private const val PERIODIC_WORK_NAME = "kerosene_camera_backup_periodic"
        private const val IMMEDIATE_WORK_NAME = "kerosene_camera_backup_now"

        private val _state = MutableStateFlow(CameraBackupState())
        val state: StateFlow<CameraBackupState> = _state

        private fun buildConstraints(app: KeroseneApp): Constraints =
            Constraints.Builder()
                .setRequiredNetworkType(
                    if (app.cameraBackupWifiOnly) NetworkType.UNMETERED else NetworkType.CONNECTED
                )
                .setRequiresCharging(app.cameraBackupChargingOnly)
                .build()

        fun schedule(context: Context, replace: Boolean = true) {
            val app = context.applicationContext as KeroseneApp
            val req = PeriodicWorkRequestBuilder<CameraBackupWorker>(15, TimeUnit.MINUTES)
                .setConstraints(buildConstraints(app))
                .build()
            WorkManager.getInstance(context.applicationContext).enqueueUniquePeriodicWork(
                PERIODIC_WORK_NAME,
                if (replace) ExistingPeriodicWorkPolicy.UPDATE else ExistingPeriodicWorkPolicy.KEEP,
                req,
            )
        }

        fun runNow(context: Context) {
            val app = context.applicationContext as KeroseneApp
            val constraints = Constraints.Builder()
                .setRequiredNetworkType(
                    if (app.cameraBackupWifiOnly) NetworkType.UNMETERED else NetworkType.CONNECTED
                )
                .build()
            val req = OneTimeWorkRequestBuilder<CameraBackupWorker>()
                .setConstraints(constraints)
                .build()
            WorkManager.getInstance(context.applicationContext).enqueueUniqueWork(
                IMMEDIATE_WORK_NAME,
                ExistingWorkPolicy.KEEP,
                req,
            )
        }

        fun cancel(context: Context) {
            val wm = WorkManager.getInstance(context.applicationContext)
            wm.cancelUniqueWork(PERIODIC_WORK_NAME)
            wm.cancelUniqueWork(IMMEDIATE_WORK_NAME)
            _state.value = CameraBackupState(running = false, message = null)
        }
    }
}
