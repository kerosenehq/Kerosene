package dev.kerosene.app.media

import android.content.ContentResolver
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Matrix
import android.media.MediaMetadataRetriever
import android.net.Uri
import android.os.Build
import androidx.exifinterface.media.ExifInterface
import uniffi.kerosene_mobile.UploadMedia
import uniffi.kerosene_mobile.isMediaName
import java.io.ByteArrayOutputStream
import java.text.SimpleDateFormat
import java.util.Locale
import java.util.TimeZone
import kotlin.math.max
import kotlin.math.roundToInt

/**
 * Generates thumbnails, previews, dimensions and EXIF metadata natively on
 * Android in RAM (supports JPEG, PNG, WebP, HEIC/HEIF, and Android video
 * codecs without touching app cache or external binaries).
 */
object NativeMedia {

    private val VIDEO_EXTS = setOf("mp4", "mov", "m4v", "webm", "mkv", "3gp")

    fun extractForUri(
        resolver: ContentResolver,
        uri: Uri,
        fileName: String,
    ): UploadMedia? {
        if (!isMediaName(fileName)) return null
        val ext = fileName.substringAfterLast('.', "").lowercase(Locale.ROOT)
        return if (ext in VIDEO_EXTS) {
            extractVideo(resolver, uri)
        } else {
            extractPhoto(resolver, uri)
        }
    }

    private fun extractPhoto(resolver: ContentResolver, uri: Uri): UploadMedia? {
        var takenMs: Long? = null
        var camera: String? = null
        var latE7: Long? = null
        var lonE7: Long? = null
        var orientation = ExifInterface.ORIENTATION_NORMAL

        runCatching {
            resolver.openInputStream(uri)?.use { stream ->
                val exif = ExifInterface(stream)
                orientation = exif.getAttributeInt(
                    ExifInterface.TAG_ORIENTATION,
                    ExifInterface.ORIENTATION_NORMAL,
                )
                val dateStr = exif.getAttribute(ExifInterface.TAG_DATETIME_ORIGINAL)
                    ?: exif.getAttribute(ExifInterface.TAG_DATETIME)
                takenMs = parseExifDateMs(dateStr)

                val make = exif.getAttribute(ExifInterface.TAG_MAKE)?.trim().orEmpty()
                val model = exif.getAttribute(ExifInterface.TAG_MODEL)?.trim().orEmpty()
                val cam = when {
                    model.isEmpty() -> make
                    make.isEmpty() -> model
                    model.startsWith(make, ignoreCase = true) -> model
                    else -> "$make $model"
                }
                if (cam.isNotEmpty()) camera = cam.take(120)

                exif.latLong?.let { ll ->
                    latE7 = (ll[0] * 1e7).roundToInt().toLong()
                    lonE7 = (ll[1] * 1e7).roundToInt().toLong()
                }
            }
        }

        // First probe bounds to avoid allocating full 50 MP bitmap in RAM.
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        resolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, bounds) }
        val origW = bounds.outWidth
        val origH = bounds.outHeight
        if (origW <= 0 || origH <= 0) return null

        val rotatedDims = orientation == ExifInterface.ORIENTATION_ROTATE_90 ||
            orientation == ExifInterface.ORIENTATION_ROTATE_270 ||
            orientation == ExifInterface.ORIENTATION_TRANSPOSE ||
            orientation == ExifInterface.ORIENTATION_TRANSVERSE
        val displayW = if (rotatedDims) origH else origW
        val displayH = if (rotatedDims) origW else origH

        val sample = computeInSampleSize(origW, origH, 1920)
        val decodeOpts = BitmapFactory.Options().apply { inSampleSize = sample }
        val rawBmp = resolver.openInputStream(uri)?.use {
            BitmapFactory.decodeStream(it, null, decodeOpts)
        } ?: return null

        val oriented = applyOrientation(rawBmp, orientation)
        if (oriented !== rawBmp) rawBmp.recycle()

        val previewBmp = scaleDown(oriented, 1920)
        val thumbBmp = scaleDown(previewBmp, 320)
        val previewBytes = encodeWebp(previewBmp, 84)
        val thumbBytes = encodeWebp(thumbBmp, 80)

        if (thumbBmp !== previewBmp) thumbBmp.recycle()
        if (previewBmp !== oriented) previewBmp.recycle()
        oriented.recycle()

        return UploadMedia(
            mediaKind = 1u,
            takenMs = takenMs,
            width = displayW.toULong(),
            height = displayH.toULong(),
            durationMs = null,
            camera = camera,
            latE7 = latE7,
            lonE7 = lonE7,
            thumbhash = null,
            thumbBytes = thumbBytes,
            previewBytes = previewBytes,
        )
    }

    private fun extractVideo(resolver: ContentResolver, uri: Uri): UploadMedia? {
        val mmr = MediaMetadataRetriever()
        return try {
            resolver.openFileDescriptor(uri, "r")?.use { pfd ->
                mmr.setDataSource(pfd.fileDescriptor)
                val durationMs = mmr.extractMetadata(MediaMetadataRetriever.METADATA_KEY_DURATION)
                    ?.toLongOrNull()
                val rawW = mmr.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_WIDTH)
                    ?.toIntOrNull()
                val rawH = mmr.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_HEIGHT)
                    ?.toIntOrNull()
                val rot = mmr.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_ROTATION)
                    ?.toIntOrNull() ?: 0
                val (w, h) = if (rot == 90 || rot == 270) Pair(rawH, rawW) else Pair(rawW, rawH)

                val frame = mmr.getFrameAtTime(0, MediaMetadataRetriever.OPTION_CLOSEST_SYNC)
                var thumbBytes: ByteArray? = null
                var previewBytes: ByteArray? = null
                if (frame != null) {
                    val prev = scaleDown(frame, 1920)
                    val thumb = scaleDown(prev, 320)
                    previewBytes = encodeWebp(prev, 82)
                    thumbBytes = encodeWebp(thumb, 78)
                    if (thumb !== prev) thumb.recycle()
                    if (prev !== frame) prev.recycle()
                    frame.recycle()
                }
                UploadMedia(
                    mediaKind = 2u,
                    takenMs = null,
                    width = w?.takeIf { it > 0 }?.toULong(),
                    height = h?.takeIf { it > 0 }?.toULong(),
                    durationMs = durationMs?.takeIf { it >= 0 }?.toULong(),
                    camera = null,
                    latE7 = null,
                    lonE7 = null,
                    thumbhash = null,
                    thumbBytes = thumbBytes,
                    previewBytes = previewBytes,
                )
            }
        } catch (_: Exception) {
            null
        } finally {
            runCatching { mmr.release() }
        }
    }

    private fun computeInSampleSize(w: Int, h: Int, maxDim: Int): Int {
        var s = 1
        while (max(w / s, h / s) > maxDim * 2) {
            s *= 2
        }
        return s
    }

    private fun scaleDown(src: Bitmap, maxDim: Int): Bitmap {
        val largest = max(src.width, src.height)
        if (largest <= maxDim) return src
        val ratio = maxDim.toFloat() / largest.toFloat()
        val w = (src.width * ratio).roundToInt().coerceAtLeast(1)
        val h = (src.height * ratio).roundToInt().coerceAtLeast(1)
        return Bitmap.createScaledBitmap(src, w, h, true)
    }

    private fun applyOrientation(src: Bitmap, orientation: Int): Bitmap {
        val m = Matrix()
        when (orientation) {
            ExifInterface.ORIENTATION_ROTATE_90 -> m.postRotate(90f)
            ExifInterface.ORIENTATION_ROTATE_180 -> m.postRotate(180f)
            ExifInterface.ORIENTATION_ROTATE_270 -> m.postRotate(270f)
            ExifInterface.ORIENTATION_FLIP_HORIZONTAL -> m.postScale(-1f, 1f)
            ExifInterface.ORIENTATION_FLIP_VERTICAL -> m.postScale(1f, -1f)
            ExifInterface.ORIENTATION_TRANSPOSE -> {
                m.postRotate(90f)
                m.postScale(-1f, 1f)
            }
            ExifInterface.ORIENTATION_TRANSVERSE -> {
                m.postRotate(270f)
                m.postScale(-1f, 1f)
            }
            else -> return src
        }
        return Bitmap.createBitmap(src, 0, 0, src.width, src.height, m, true)
    }

    @Suppress("DEPRECATION")
    private fun encodeWebp(bmp: Bitmap, quality: Int): ByteArray {
        val out = ByteArrayOutputStream()
        val fmt = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Bitmap.CompressFormat.WEBP_LOSSY
        } else {
            Bitmap.CompressFormat.WEBP
        }
        bmp.compress(fmt, quality, out)
        return out.toByteArray()
    }

    private fun parseExifDateMs(raw: String?): Long? {
        if (raw.isNullOrBlank()) return null
        return runCatching {
            val fmt = SimpleDateFormat("yyyy:MM:dd HH:mm:ss", Locale.US).apply {
                timeZone = TimeZone.getTimeZone("UTC")
            }
            fmt.parse(raw.trim())?.time
        }.getOrNull()
    }
}
