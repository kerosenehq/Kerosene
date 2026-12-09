package dev.kerosene.app.media

import android.graphics.Bitmap
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.max
import kotlin.math.min
import kotlin.math.roundToInt

/**
 * Pure Kotlin ThumbHash decoder (evanw/thumbhash specification) for instant
 * in-memory blur placeholders in the Photos timeline.
 */
object ThumbHash {

    fun decodeToBitmap(hash: ByteArray): Bitmap? {
        if (hash.size < 5) return null
        val header24 = (hash[0].toInt() and 0xff) or
            ((hash[1].toInt() and 0xff) shl 8) or
            ((hash[2].toInt() and 0xff) shl 16)
        val header16 = (hash[3].toInt() and 0xff) or ((hash[4].toInt() and 0xff) shl 8)

        val lDc = (header24 and 63) / 63.0f
        val pDc = ((header24 shr 6) and 63) / 31.5f - 1.0f
        val qDc = ((header24 shr 12) and 63) / 31.5f - 1.0f
        val lScale = ((header24 shr 18) and 31) / 31.0f
        val hasAlpha = ((header24 shr 23) and 1) != 0
        val pScale = ((header16 shr 3) and 63) / 63.0f
        val qScale = ((header16 shr 9) and 63) / 63.0f
        val isLandscape = ((header16 shr 15) and 1) != 0

        val lx = max(3, if (isLandscape) if (hasAlpha) 5 else 7 else header16 and 7)
        val ly = max(3, if (isLandscape) header16 and 7 else if (hasAlpha) 5 else 7)
        val aDc = if (hasAlpha) (hash.getOrNull(5)?.toInt()?.and(15) ?: 15) / 15.0f else 1.0f
        val aScale = if (hasAlpha) ((hash.getOrNull(5)?.toInt()?.and(240) ?: 0) shr 4) / 15.0f else 0.0f

        var acStart = if (hasAlpha) 6 else 5
        var acIndex = 0

        fun decodeChannel(nx: Int, ny: Int, scale: Float): FloatArray {
            val ac = ArrayList<Float>()
            for (cy in 0 until ny) {
                var cx = if (cy > 0) 0 else 1
                while (cx * ny < nx * (ny - cy)) {
                    val byteIdx = acStart + (acIndex shr 1)
                    if (byteIdx >= hash.size) {
                        ac.add(0f)
                    } else {
                        val raw = (hash[byteIdx].toInt() and 0xff) shr ((acIndex and 1) * 4)
                        ac.add((((raw and 15) / 7.5f) - 1.0f) * scale)
                    }
                    acIndex++
                    cx++
                }
            }
            return ac.toFloatArray()
        }

        val lAc = decodeChannel(lx, ly, lScale)
        val pAc = decodeChannel(3, 3, pScale * 1.25f)
        val qAc = decodeChannel(3, 3, qScale * 1.25f)
        val aAc = if (hasAlpha) decodeChannel(5, 5, aScale) else FloatArray(0)

        val ratio = lx.toFloat() / ly.toFloat()
        val w = if (ratio > 1f) 32 else (32f * ratio).roundToInt().coerceAtLeast(1)
        val h = if (ratio > 1f) (32f / ratio).roundToInt().coerceAtLeast(1) else 32
        val pixels = IntArray(w * h)

        val fx = FloatArray(max(lx, 5))
        val fy = FloatArray(max(ly, 5))

        for (y in 0 until h) {
            for (x in 0 until w) {
                var l = lDc
                var p = pDc
                var q = qDc
                var a = aDc

                for (cx in 0 until max(lx, if (hasAlpha) 5 else 3)) {
                    fx[cx] = cos((PI / w) * (x + 0.5) * cx).toFloat()
                }
                for (cy in 0 until max(ly, if (hasAlpha) 5 else 3)) {
                    fy[cy] = cos((PI / h) * (y + 0.5) * cy).toFloat()
                }

                var j = 0
                for (cy in 0 until ly) {
                    val fy2 = fy[cy] * 2f
                    var cx = if (cy > 0) 0 else 1
                    while (cx * ly < lx * (ly - cy)) {
                        l += lAc[j++] * fx[cx] * fy2
                        cx++
                    }
                }

                j = 0
                for (cy in 0 until 3) {
                    val fy2 = fy[cy] * 2f
                    var cx = if (cy > 0) 0 else 1
                    while (cx < 3 - cy) {
                        val f = fx[cx] * fy2
                        p += pAc[j] * f
                        q += qAc[j] * f
                        j++
                        cx++
                    }
                }

                if (hasAlpha) {
                    j = 0
                    for (cy in 0 until 5) {
                        val fy2 = fy[cy] * 2f
                        var cx = if (cy > 0) 0 else 1
                        while (cx < 5 - cy) {
                            a += aAc[j++] * fx[cx] * fy2
                            cx++
                        }
                    }
                }

                val b = l - (2f / 3f) * p
                val r = (3f * l - b + q) / 2f
                val g = r - q

                val ri = (min(1f, max(0f, r)) * 255f).roundToInt()
                val gi = (min(1f, max(0f, g)) * 255f).roundToInt()
                val bi = (min(1f, max(0f, b)) * 255f).roundToInt()
                val ai = (min(1f, max(0f, a)) * 255f).roundToInt()
                pixels[y * w + x] = (ai shl 24) or (ri shl 16) or (gi shl 8) or bi
            }
        }
        return Bitmap.createBitmap(pixels, w, h, Bitmap.Config.ARGB_8888)
    }
}
