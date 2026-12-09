package dev.kerosene.app.backup

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.ContentResolver
import android.content.ContentUris
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.os.IBinder
import android.provider.MediaStore
import androidx.core.app.NotificationCompat
import dev.kerosene.app.KeroseneApp
import dev.kerosene.app.media.NativeMedia
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import uniffi.kerosene_mobile.UploadMedia
import uniffi.kerosene_mobile.isMediaName
import java.security.MessageDigest

data class CameraBackupState(
    val running: Boolean = false,
    val scanned: Int = 0,
    val uploaded: Int = 0,
    val skipped: Int = 0,
    val failed: Int = 0,
    val currentFile: String? = null,
    val message: String? = null,
)

internal data class LocalMedia(
    val uri: android.net.Uri,
    val name: String,
    val size: Long,
    val modifiedMs: Long,
)

/**
 * Opt-in Wi-Fi-only encrypted camera-roll backup service.
 *
 * Security model: runs ONLY while the vault is already unlocked in RAM. Never
 * persists vault keys on disk. Deduplicates locally via opaque SHA-256 hashes
 * (`isHashBackedUp` / `markHashBackedUp`), generates native WebP thumbnails
 * and EXIF in RAM, and streams padded STREAM ciphertext directly into Photos.
 */
class CameraBackupService : Service() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var job: Job? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            job?.cancel()
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            _state.value = _state.value.copy(running = false, message = "Backup stopped")
            return START_NOT_STICKY
        }

        ensureChannel()
        startForeground(NOTIF_ID, buildNotification("Preparing encrypted camera backup…"))

        if (job?.isActive != true) {
            job = scope.launch { runBackup() }
        }
        return START_NOT_STICKY
    }

    private fun runBackup() {
        val app = application as KeroseneApp
        val vault = app.vault
        if (!vault.isUnlocked()) {
            finishWith("Vault is locked — unlock Kerosene to back up camera roll.")
            return
        }
        if (app.cameraBackupWifiOnly && !isOnWifi(this)) {
            finishWith("Waiting for Wi-Fi (Wi-Fi-only mode enabled).")
            return
        }

        val photosRootId = runCatching { vault.roots().photosRootId }.getOrElse {
            finishWith("Could not access Photos root: ${it.message}")
            return
        }
        val selectedBuckets = app.cameraBackupBuckets
        val includeLocation = app.cameraBackupIncludeLocation

        _state.value = CameraBackupState(running = true, message = "Scanning MediaStore…")

        val items = queryMediaItems(contentResolver, selectedBuckets)
        var scanned = 0
        var uploaded = 0
        var skipped = 0
        var failed = 0

        for (media in items) {
            if (!vault.isUnlocked()) {
                finishWith("Paused: vault locked.")
                return
            }
            if (app.cameraBackupWifiOnly && !isOnWifi(this)) {
                finishWith("Paused: left Wi-Fi network.")
                return
            }
            scanned++
            _state.value = CameraBackupState(
                running = true,
                scanned = scanned,
                uploaded = uploaded,
                skipped = skipped,
                failed = failed,
                currentFile = media.name,
                message = "Checking ${media.name} ($scanned/${items.size})",
            )

            try {
                val hash = sha256Uri(contentResolver, media.uri) ?: continue
                if (vault.isHashBackedUp(hash)) {
                    skipped++
                    continue
                }
                updateNotification("Encrypting & uploading ${media.name} (${uploaded + 1})")
                val rawMeta = NativeMedia.extractForUri(contentResolver, media.uri, media.name)
                val meta = stripLocationIfNeeded(rawMeta, includeLocation)
                val uploader = vault.beginUpload(
                    parentId = photosRootId,
                    name = media.name,
                    totalSize = media.size.toULong(),
                    modifiedMs = media.modifiedMs,
                )
                contentResolver.openInputStream(media.uri)?.use { stream ->
                    val buf = ByteArray(256 * 1024)
                    while (true) {
                        val n = stream.read(buf)
                        if (n <= 0) break
                        val slice = if (n == buf.size) buf.copyOf() else buf.copyOf(n)
                        uploader.writeChunk(slice)
                    }
                    buf.fill(0)
                } ?: error("Cannot open MediaStore item")
                uploader.finish(meta)
                vault.markHashBackedUp(hash)
                uploaded++
            } catch (_: Exception) {
                failed++
            }
        }

        app.cameraBackupLastRunMs = System.currentTimeMillis()
        app.cameraBackupPendingCount = failed
        val summary = "Backup complete: $uploaded uploaded, $skipped already backed up" +
            if (failed > 0) ", $failed failed" else ""
        app.cameraBackupLastMessage = summary
        finishWith(summary)
    }

    private fun finishWith(msg: String) {
        val cur = _state.value
        _state.value = cur.copy(running = false, currentFile = null, message = msg)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun ensureChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_ID,
                    "Camera Roll Backup",
                    NotificationManager.IMPORTANCE_LOW,
                )
            )
        }
    }

    private fun buildNotification(text: String): Notification =
        NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("Kerosene Encrypted Backup")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.stat_sys_upload)
            .setOngoing(true)
            .build()

    private fun updateNotification(text: String) {
        val nm = getSystemService(NotificationManager::class.java)
        nm.notify(NOTIF_ID, buildNotification(text))
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    companion object {
        private const val CHANNEL_ID = "kerosene_camera_backup"
        private const val NOTIF_ID = 4102
        const val ACTION_START = "dev.kerosene.app.START_BACKUP"
        const val ACTION_STOP = "dev.kerosene.app.STOP_BACKUP"

        private val _state = MutableStateFlow(CameraBackupState())
        val state: StateFlow<CameraBackupState> = _state

        fun isOnWifi(context: Context): Boolean {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val net = cm.activeNetwork ?: return false
            val caps = cm.getNetworkCapabilities(net) ?: return false
            return caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
        }

        fun start(context: Context) {
            val intent = Intent(context, CameraBackupService::class.java).setAction(ACTION_START)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            val intent = Intent(context, CameraBackupService::class.java).setAction(ACTION_STOP)
            context.startService(intent)
        }

        internal fun stripLocationIfNeeded(
            meta: UploadMedia?,
            includeLocation: Boolean,
        ): UploadMedia? {
            if (meta == null || includeLocation) return meta
            return meta.copy(latE7 = null, lonE7 = null)
        }

        internal fun queryMediaItems(
            resolver: ContentResolver,
            buckets: Set<String>,
        ): List<LocalMedia> {
            val out = ArrayList<LocalMedia>()
            val collections = listOf(
                MediaStore.Images.Media.EXTERNAL_CONTENT_URI,
                MediaStore.Video.Media.EXTERNAL_CONTENT_URI,
            )
            val projection = arrayOf(
                MediaStore.MediaColumns._ID,
                MediaStore.MediaColumns.DISPLAY_NAME,
                MediaStore.MediaColumns.SIZE,
                MediaStore.MediaColumns.DATE_MODIFIED,
                MediaStore.MediaColumns.BUCKET_DISPLAY_NAME,
            )
            for (collection in collections) {
                runCatching {
                    resolver.query(
                        collection,
                        projection,
                        null,
                        null,
                        "${MediaStore.MediaColumns.DATE_MODIFIED} DESC",
                    )?.use { c ->
                        val idIdx = c.getColumnIndexOrThrow(MediaStore.MediaColumns._ID)
                        val nameIdx = c.getColumnIndexOrThrow(MediaStore.MediaColumns.DISPLAY_NAME)
                        val sizeIdx = c.getColumnIndexOrThrow(MediaStore.MediaColumns.SIZE)
                        val modIdx = c.getColumnIndexOrThrow(MediaStore.MediaColumns.DATE_MODIFIED)
                        val bucketIdx = c.getColumnIndexOrThrow(MediaStore.MediaColumns.BUCKET_DISPLAY_NAME)
                        while (c.moveToNext()) {
                            val name = c.getString(nameIdx) ?: continue
                            val size = c.getLong(sizeIdx)
                            val bucket = c.getString(bucketIdx) ?: ""
                            if (size <= 0L || !isMediaName(name)) continue
                            if (buckets.isNotEmpty() && bucket !in buckets) continue
                            val id = c.getLong(idIdx)
                            val uri = ContentUris.withAppendedId(collection, id)
                            val modMs = c.getLong(modIdx) * 1000L
                            out.add(LocalMedia(uri, name, size, modMs))
                        }
                    }
                }
            }
            return out
        }

        internal fun sha256Uri(resolver: ContentResolver, uri: android.net.Uri): String? {
            val md = MessageDigest.getInstance("SHA-256")
            resolver.openInputStream(uri)?.use { stream ->
                val buf = ByteArray(128 * 1024)
                while (true) {
                    val n = stream.read(buf)
                    if (n <= 0) break
                    md.update(buf, 0, n)
                }
                buf.fill(0)
            } ?: return null
            return md.digest().joinToString("") { "%02x".format(it) }
        }
    }
}
