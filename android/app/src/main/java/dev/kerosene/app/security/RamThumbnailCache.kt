package dev.kerosene.app.security

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.util.LruCache
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import uniffi.kerosene_mobile.MobileVault

/**
 * Strictly RAM-only LRU cache for decrypted thumbnails and previews.
 * Never writes a single byte to Android flash or cacheDir, and is completely
 * evicted when the vault locks.
 */
class RamThumbnailCache(maxBytes: Int) {

    private val cache = object : LruCache<String, Bitmap>(maxBytes) {
        override fun sizeOf(key: String, value: Bitmap): Int = value.allocationByteCount
    }

    fun get(nodeId: String, preview: Boolean): ImageBitmap? {
        val key = keyOf(nodeId, preview)
        return cache.get(key)?.asImageBitmap()
    }

    suspend fun load(vault: MobileVault, nodeId: String, preview: Boolean): ImageBitmap? {
        val key = keyOf(nodeId, preview)
        cache.get(key)?.let { return it.asImageBitmap() }
        return withContext(Dispatchers.IO) {
            runCatching {
                val bytes = vault.readThumbnail(nodeId, preview)
                try {
                    val bmp = BitmapFactory.decodeByteArray(bytes, 0, bytes.size) ?: return@runCatching null
                    cache.put(key, bmp)
                    bmp.asImageBitmap()
                } finally {
                    bytes.fill(0)
                }
            }.getOrNull()
        }
    }

    fun clear() {
        cache.evictAll()
    }

    private fun keyOf(nodeId: String, preview: Boolean) = if (preview) "p:$nodeId" else "t:$nodeId"
}
