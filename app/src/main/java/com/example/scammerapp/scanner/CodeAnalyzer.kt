package com.example.scammerapp.scanner

import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import com.example.scammerapp.analysis.CodeFormat

/**
 * Reads every symbology the app supports out of the camera stream.
 *
 * The frame is expected to be upright - [ScanActivity] makes sure of that, because ZXing's
 * one-dimensional readers only walk horizontal rows.
 */
class CodeAnalyzer(private val onDecoded: (payload: String, format: CodeFormat) -> Unit) : ImageAnalysis.Analyzer {

    private val decoder = CodeDecoder()

    override fun analyze(image: ImageProxy) {
        try {
            val luminance = image.toLuminanceBytes()
            val decoded = decoder.decode(luminance, image.width, image.height) ?: return
            onDecoded(decoded.payload, decoded.format)
        } catch (e: Exception) {
            // unreadable frame, keep scanning
        } finally {
            decoder.reset()
            image.close()
        }
    }

    private fun ImageProxy.toLuminanceBytes(): ByteArray {
        val plane = planes[0]
        val buffer = plane.buffer
        val rowStride = plane.rowStride
        val pixelStride = plane.pixelStride
        val output = ByteArray(width * height)

        if (pixelStride == 1 && rowStride == width) {
            buffer.get(output)
            return output
        }

        val row = ByteArray(rowStride)
        var outputIndex = 0
        for (y in 0 until height) {
            val count = minOf(rowStride, buffer.remaining())
            buffer.get(row, 0, count)
            var x = 0
            var i = 0
            while (x < width && i < count) {
                output[outputIndex++] = row[i]
                i += pixelStride
                x++
            }
            while (x < width) {
                output[outputIndex++] = 0
                x++
            }
        }
        return output
    }
}
