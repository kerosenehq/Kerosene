package dev.kerosene.app

import android.app.Application
import android.content.Context
import android.content.SharedPreferences
import dev.kerosene.app.backup.CameraBackupWorker
import dev.kerosene.app.security.RamThumbnailCache
import dev.kerosene.app.security.StrongBoxKeyStore
import uniffi.kerosene_mobile.MobileVault
import java.io.File

class KeroseneApp : Application() {
    lateinit var stateDir: String
        private set

    lateinit var vault: MobileVault
        private set

    lateinit var strongBox: StrongBoxKeyStore
        private set

    lateinit var thumbCache: RamThumbnailCache
        private set

    lateinit var prefs: SharedPreferences
        private set

    override fun onCreate() {
        super.onCreate()
        val dir = File(filesDir, "kerosene_state")
        dir.mkdirs()
        stateDir = dir.absolutePath
        vault = MobileVault(stateDir)
        strongBox = StrongBoxKeyStore(this)
        thumbCache = RamThumbnailCache(maxBytes = 48 * 1024 * 1024)
        prefs = getSharedPreferences("kerosene_prefs", Context.MODE_PRIVATE)
        if (cameraBackupEnabled && strongBox.enrolledUploader() != null && vault.hasPinnedDropTarget()) {
            CameraBackupWorker.schedule(this, replace = false)
        }
    }

    fun lockNow() {
        vault.lock()
        thumbCache.clear()
    }

    var idleLockMinutes: Int
        get() = prefs.getInt(KEY_IDLE_MINUTES, 15)
        set(value) = prefs.edit().putInt(KEY_IDLE_MINUTES, value.coerceIn(1, 120)).apply()

    var cameraBackupEnabled: Boolean
        get() = prefs.getBoolean(KEY_BACKUP_ENABLED, false)
        set(value) = prefs.edit().putBoolean(KEY_BACKUP_ENABLED, value).apply()

    var cameraBackupWifiOnly: Boolean
        get() = prefs.getBoolean(KEY_BACKUP_WIFI_ONLY, true)
        set(value) = prefs.edit().putBoolean(KEY_BACKUP_WIFI_ONLY, value).apply()

    var cameraBackupChargingOnly: Boolean
        get() = prefs.getBoolean(KEY_BACKUP_CHARGING_ONLY, false)
        set(value) = prefs.edit().putBoolean(KEY_BACKUP_CHARGING_ONLY, value).apply()

    /** Off by default: strip GPS coordinates unless the user opts in. */
    var cameraBackupIncludeLocation: Boolean
        get() = prefs.getBoolean(KEY_BACKUP_INCLUDE_LOCATION, false)
        set(value) = prefs.edit().putBoolean(KEY_BACKUP_INCLUDE_LOCATION, value).apply()

    var cameraBackupBuckets: Set<String>
        get() = prefs.getStringSet(KEY_BACKUP_BUCKETS, setOf("Camera")) ?: setOf("Camera")
        set(value) = prefs.edit().putStringSet(KEY_BACKUP_BUCKETS, value).apply()

    var cameraBackupLastRunMs: Long
        get() = prefs.getLong(KEY_BACKUP_LAST_RUN_MS, 0L)
        set(value) = prefs.edit().putLong(KEY_BACKUP_LAST_RUN_MS, value).apply()

    var cameraBackupLastMessage: String?
        get() = prefs.getString(KEY_BACKUP_LAST_MSG, null)
        set(value) = prefs.edit().putString(KEY_BACKUP_LAST_MSG, value).apply()

    var cameraBackupPendingCount: Int
        get() = prefs.getInt(KEY_BACKUP_PENDING_COUNT, 0)
        set(value) = prefs.edit().putInt(KEY_BACKUP_PENDING_COUNT, value.coerceAtLeast(0)).apply()

    companion object {
        private const val KEY_IDLE_MINUTES = "idle_lock_minutes"
        private const val KEY_BACKUP_ENABLED = "camera_backup_enabled"
        private const val KEY_BACKUP_WIFI_ONLY = "camera_backup_wifi_only"
        private const val KEY_BACKUP_CHARGING_ONLY = "camera_backup_charging_only"
        private const val KEY_BACKUP_INCLUDE_LOCATION = "camera_backup_include_location"
        private const val KEY_BACKUP_BUCKETS = "camera_backup_buckets"
        private const val KEY_BACKUP_LAST_RUN_MS = "camera_backup_last_run_ms"
        private const val KEY_BACKUP_LAST_MSG = "camera_backup_last_msg"
        private const val KEY_BACKUP_PENDING_COUNT = "camera_backup_pending_count"
    }
}
