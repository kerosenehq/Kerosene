package dev.kerosene.app.media

import uniffi.kerosene_mobile.MobileZipStreamInterface
import java.io.OutputStream

/**
 * Streams a ZIP archive from [zip] directly into [out] without building the
 * archive in memory or writing plaintext to any cache or temporary file.
 * Every chunk returned across UniFFI is zeroed immediately after writing.
 */
fun streamZipToOutput(
    zip: MobileZipStreamInterface,
    out: OutputStream,
    onProgress: ((completed: Int, total: Int) -> Unit)? = null,
): Long {
    var totalWritten = 0L
    val total = zip.entryCount().toInt()
    var lastCompleted = -1
    try {
        while (true) {
            val chunk = zip.nextChunk()
            if (chunk.isEmpty()) break
            try {
                out.write(chunk)
                totalWritten += chunk.size
            } finally {
                chunk.fill(0)
            }
            val done = zip.completedEntries().toInt()
            if (done != lastCompleted) {
                lastCompleted = done
                onProgress?.invoke(done, total)
            }
        }
        out.flush()
    } catch (e: Throwable) {
        zip.cancel()
        throw e
    }
    return totalWritten
}
