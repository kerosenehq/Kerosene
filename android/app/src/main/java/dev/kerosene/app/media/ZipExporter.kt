package dev.kerosene.app.media

import android.content.ContentResolver
import android.net.Uri
import android.provider.DocumentsContract
import uniffi.kerosene_mobile.MobileZipStreamInterface
import java.io.OutputStream

/**
 * Writes the document the user picked at [uri] with [write]. The picker can
 * return an existing file, and mode "w" may keep what lies past the new end,
 * so "wt" truncates it first. A document left incomplete by an error is deleted.
 */
fun <T> writeDocument(resolver: ContentResolver, uri: Uri, write: (OutputStream) -> T): T {
    val out = resolver.openOutputStream(uri, "wt") ?: error("Cannot open destination")
    try {
        return out.use(write)
    } catch (e: Throwable) {
        runCatching { DocumentsContract.deleteDocument(resolver, uri) }
        throw e
    }
}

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
