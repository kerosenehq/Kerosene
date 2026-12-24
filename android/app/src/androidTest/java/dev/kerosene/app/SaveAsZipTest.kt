package dev.kerosene.app

import android.net.Uri
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.longClick
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTouchInput
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import dev.kerosene.app.media.streamZipToOutput
import dev.kerosene.app.media.writeDocument
import dev.kerosene.app.security.RamThumbnailCache
import dev.kerosene.app.ui.PhotosScreen
import dev.kerosene.app.ui.theme.KeroseneTheme
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.kerosene_mobile.AlbumInfo
import uniffi.kerosene_mobile.MobileVault
import uniffi.kerosene_mobile.MobileZipStreamInterface
import uniffi.kerosene_mobile.NoPointer
import uniffi.kerosene_mobile.NodeItem
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.OutputStream
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream

@RunWith(AndroidJUnit4::class)
class SaveAsZipTest {

    @get:Rule
    val composeRule = createComposeRule()

    private val placeholderHash = ByteArray(25) { if (it == 0) 0x20 else 0 }

    private fun fakePhoto(idx: Int, takenMs: Long): NodeItem = NodeItem(
        id = "%032x".format(idx),
        parentId = "0".repeat(32),
        name = "IMG_%04d.jpg".format(idx),
        isFolder = false,
        size = 4096uL,
        createdMs = takenMs,
        modifiedMs = takenMs,
        trashedMs = null,
        mime = "image/jpeg",
        mediaKind = 1u,
        takenMs = takenMs,
        width = 1600uL,
        height = 1200uL,
        durationMs = null,
        camera = null,
        latE7 = null,
        lonE7 = null,
        thumbhash = placeholderHash,
        hasThumb = false,
        hasPreview = false,
        pathDisplay = "Photos",
        favorite = false,
    )

    private class FakeVault(
        private val photos: List<NodeItem>,
        private val albums: List<AlbumInfo>,
        private val albumMembers: Map<String, List<NodeItem>>,
    ) : MobileVault(NoPointer) {
        override fun listPhotos(albumId: String?, filter: String): List<NodeItem> =
            if (albumId == null) photos else albumMembers[albumId].orEmpty()

        override fun listAlbums(): List<AlbumInfo> = albums
    }

    @Test
    fun multiSelectSaveAsZipAndAlbumDownloadActions() {
        val p1 = fakePhoto(1, 1_720_981_800_000L) // 2024-07-14
        val p2 = fakePhoto(2, 1_719_911_400_000L) // 2024-07-02
        val p3 = fakePhoto(3, 1_711_022_400_000L) // 2024-03-21
        val summer = AlbumInfo(
            id = "a".repeat(32),
            name = "Summer",
            count = 2u,
            coverId = p1.id,
            coverThumbhash = placeholderHash,
            coverHasThumb = false,
            chosenCoverId = null,
            newestMs = p1.takenMs,
            oldestMs = p2.takenMs,
        )
        val empty = AlbumInfo(
            id = "b".repeat(32),
            name = "Empty",
            count = 0u,
            coverId = null,
            coverThumbhash = null,
            coverHasThumb = false,
            chosenCoverId = null,
            newestMs = null,
            oldestMs = null,
        )
        val fakeVault = FakeVault(
            photos = listOf(p1, p2, p3),
            albums = listOf(summer, empty),
            albumMembers = mapOf(summer.id to listOf(p1, p2), empty.id to emptyList()),
        )

        var exportedSingle: NodeItem? = null
        var exportedZip: Pair<List<String>, String>? = null
        var exportedAlbum: AlbumInfo? = null

        composeRule.setContent {
            KeroseneTheme {
                PhotosScreen(
                    vault = fakeVault,
                    thumbCache = RamThumbnailCache(maxBytes = 4 * 1024 * 1024),
                    reloadKey = 0,
                    onOpenMedia = { _, _ -> },
                    onRefresh = {},
                    onUploadPhotos = {},
                    onExportSingle = { exportedSingle = it },
                    onExportZip = { ids, name -> exportedZip = ids to name },
                    onExportAlbum = { exportedAlbum = it },
                    onMoveToFiles = {},
                    onTrash = {},
                    onMessage = {},
                )
            }
        }

        // 1. Selecting one photo exposes single-file Download, not Save as ZIP.
        composeRule.onNodeWithContentDescription(p1.name).performTouchInput { longClick() }
        composeRule.onNodeWithContentDescription("Download").assertIsDisplayed().performClick()
        assertEquals(p1.id, exportedSingle?.id)

        // 2. Selecting multiple photos exposes Save as ZIP and emits Kerosene.zip.
        composeRule.onNodeWithContentDescription(p1.name).performTouchInput { longClick() }
        composeRule.onNodeWithContentDescription(p2.name).performClick()
        composeRule.onNodeWithContentDescription("Save as ZIP").assertIsDisplayed().performClick()
        assertEquals(listOf(p1.id, p2.id) to "Kerosene.zip", exportedZip)

        // 3. Album screen shows Download album for non-empty albums and hides it for empty ones.
        composeRule.onNodeWithText("Albums").performClick()
        composeRule.onNodeWithText("Summer").performClick()
        composeRule.onNodeWithContentDescription("Download album").assertIsDisplayed().performClick()
        assertEquals(summer.id, exportedAlbum?.id)

        composeRule.onNodeWithContentDescription("Albums").performClick()
        composeRule.onNodeWithText("Empty").performClick()
        composeRule.onNodeWithContentDescription("Download album").assertDoesNotExist()
    }

    @Test
    fun streamZipToOutputStreams200EntriesWipesChunksAndWritesNoTempFiles() {
        val ctx = InstrumentationRegistry.getInstrumentation().targetContext
        val cacheBefore = ctx.cacheDir.listFiles()?.map { it.name }?.toSet().orEmpty()

        // Build a 200-entry stored ZIP payload and stream it in 16 KiB chunks.
        val expected = LinkedHashMap<String, ByteArray>(200)
        val rawZip = ByteArrayOutputStream().apply {
            ZipOutputStream(this).use { zos ->
                zos.setMethod(ZipOutputStream.STORED)
                for (i in 0 until 200) {
                    val name = "IMG_%04d.jpg".format(i)
                    val body = ByteArray(1024 + (i * 29) % 2048) { j -> ((i * 31 + j * 17) and 0xFF).toByte() }
                    expected[name] = body
                    val crc = CRC32().apply { update(body) }.value
                    val entry = ZipEntry(name).apply {
                        size = body.size.toLong()
                        compressedSize = body.size.toLong()
                        this.crc = crc
                    }
                    zos.putNextEntry(entry)
                    zos.write(body)
                    zos.closeEntry()
                }
            }
        }.toByteArray()

        val emittedChunks = mutableListOf<ByteArray>()
        var offset = 0
        val chunkSize = 16 * 1024
        val fakeStream = object : MobileZipStreamInterface {
            var cancelled = false
            override fun filename(): String = "Kerosene.zip"
            override fun entryCount(): UInt = 200u
            override fun completedEntries(): UInt =
                ((offset.toLong() * 200L) / rawZip.size.coerceAtLeast(1)).toInt().coerceAtMost(200).toUInt()

            override fun nextChunk(): ByteArray {
                if (cancelled || offset >= rawZip.size) return ByteArray(0)
                val end = minOf(rawZip.size, offset + chunkSize)
                val slice = rawZip.copyOfRange(offset, end)
                offset = end
                emittedChunks.add(slice)
                return slice
            }

            override fun cancel() {
                cancelled = true
            }
        }

        val dest = ByteArrayOutputStream()
        var lastDone = 0
        var lastTotal = 0
        val written = streamZipToOutput(fakeStream, dest) { done, total ->
            lastDone = done
            lastTotal = total
        }

        assertEquals(rawZip.size.toLong(), written)
        assertEquals(200, lastDone)
        assertEquals(200, lastTotal)
        assertTrue("expected multiple streamed chunks", emittedChunks.size >= 10)
        for (buf in emittedChunks) {
            assertTrue("chunk buffer must be zeroed after writing", buf.all { it == 0.toByte() })
        }

        // Verify every single entry in the streamed ZIP matches byte for byte.
        val got = LinkedHashMap<String, ByteArray>(200)
        ZipInputStream(ByteArrayInputStream(dest.toByteArray())).use { zis ->
            while (true) {
                val entry = zis.nextEntry ?: break
                got[entry.name] = zis.readBytes()
                zis.closeEntry()
            }
        }
        assertEquals(expected.keys.toList(), got.keys.toList())
        for ((name, want) in expected) {
            assertArrayEquals("bytes differ for $name", want, got[name])
        }

        // No cache or temporary files created.
        val cacheAfter = ctx.cacheDir.listFiles()?.map { it.name }?.toSet().orEmpty()
        assertEquals(cacheBefore, cacheAfter)
    }

    @Test
    fun writeDocumentReplacesALongerFile() {
        val ctx = InstrumentationRegistry.getInstrumentation().targetContext
        val file = File(ctx.filesDir, "write-document-test.bin")
        try {
            file.writeBytes(ByteArray(5000) { 7 })
            writeDocument(ctx.contentResolver, Uri.fromFile(file)) { it.write(byteArrayOf(1, 2, 3)) }
            assertArrayEquals(byteArrayOf(1, 2, 3), file.readBytes())
        } finally {
            file.delete()
        }
    }

    @Test
    fun streamZipCancelsOnOutputError() {
        var cancelled = false
        val failingStream = object : MobileZipStreamInterface {
            override fun filename(): String = "Kerosene.zip"
            override fun entryCount(): UInt = 1u
            override fun completedEntries(): UInt = 0u
            override fun nextChunk(): ByteArray = byteArrayOf(1, 2, 3, 4)
            override fun cancel() {
                cancelled = true
            }
        }
        val failingOut = object : OutputStream() {
            override fun write(b: Int) {
                throw IOException("disk full")
            }
        }
        try {
            streamZipToOutput(failingStream, failingOut)
            fail("expected IOException")
        } catch (_: IOException) {
            assertTrue("stream must be cancelled on write failure", cancelled)
        }
    }
}
