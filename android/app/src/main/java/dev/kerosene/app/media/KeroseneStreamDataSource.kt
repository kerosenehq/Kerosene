package dev.kerosene.app.media

import android.net.Uri
import androidx.annotation.OptIn
import androidx.media3.common.C
import androidx.media3.common.util.UnstableApi
import androidx.media3.datasource.BaseDataSource
import androidx.media3.datasource.DataSource
import androidx.media3.datasource.DataSpec
import uniffi.kerosene_mobile.MobileVault
import java.io.IOException
import kotlin.math.min

/**
 * Media3 ExoPlayer [DataSource] that streams decrypted plaintext chunks
 * straight from Rust's random-access STREAM decryptor (`MobileVault.readFileRange`)
 * directly into RAM. Zero plaintext is ever written to Android flash.
 */
@OptIn(UnstableApi::class)
class KeroseneStreamDataSource(
    private val vault: MobileVault,
    private val nodeId: String,
    private val totalSize: Long,
) : BaseDataSource(/* isNetwork = */ true) {

    private var currentUri: Uri? = null
    private var position: Long = 0
    private var remaining: Long = 0
    private var opened = false

    override fun open(dataSpec: DataSpec): Long {
        transferInitializing(dataSpec)
        currentUri = dataSpec.uri
        position = dataSpec.position.coerceAtLeast(0L)
        if (position > totalSize) {
            throw IOException("Seek offset $position past end of file ($totalSize)")
        }
        val avail = totalSize - position
        remaining = if (dataSpec.length != C.LENGTH_UNSET.toLong()) {
            min(dataSpec.length, avail)
        } else {
            avail
        }
        opened = true
        transferStarted(dataSpec)
        return remaining
    }

    override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
        if (length == 0) return 0
        if (remaining <= 0L) return C.RESULT_END_OF_INPUT
        val want = min(length.toLong(), min(remaining, 256L * 1024L)).toInt()
        val chunk = try {
            vault.readFileRange(nodeId, position.toULong(), want.toUInt())
        } catch (e: Exception) {
            throw IOException("Kerosene STREAM read failed: ${e.message}", e)
        }
        if (chunk.isEmpty()) return C.RESULT_END_OF_INPUT
        try {
            val n = min(chunk.size, length)
            System.arraycopy(chunk, 0, buffer, offset, n)
            position += n
            remaining -= n
            bytesTransferred(n)
            return n
        } finally {
            chunk.fill(0)
        }
    }

    override fun getUri(): Uri? = currentUri

    override fun close() {
        currentUri = null
        if (opened) {
            opened = false
            transferEnded()
        }
    }

    class Factory(
        private val vault: MobileVault,
        private val nodeId: String,
        private val totalSize: Long,
    ) : DataSource.Factory {
        override fun createDataSource(): DataSource =
            KeroseneStreamDataSource(vault, nodeId, totalSize)
    }
}
