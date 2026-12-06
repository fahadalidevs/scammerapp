package com.example.scammerapp.scanner

import com.example.scammerapp.analysis.CodeFormat
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.Result
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.oned.MultiFormatOneDReader

/** A decoded code: the raw payload plus the symbology it was read from. */
data class DecodedCode(val payload: String, val format: CodeFormat)

/**
 * Turns a grayscale frame into a decoded code.
 *
 * ZXing's one-dimensional readers only walk horizontal rows, so a barcode is only readable when
 * the frame is upright and the bars run across it. The frame therefore gets a second pass over a
 * quarter-turned copy, which is what catches barcodes printed sideways on a label.
 */
class CodeDecoder {

    private val reader = MultiFormatReader().apply {
        setHints(mapOf(DecodeHintType.POSSIBLE_FORMATS to ALL_FORMATS))
    }

    private val linearReader = MultiFormatOneDReader(
        mapOf(DecodeHintType.POSSIBLE_FORMATS to LINEAR_FORMATS)
    )

    fun decode(luminance: ByteArray, width: Int, height: Int): DecodedCode? {
        val result = decodeWith(reader, luminance, width, height)
            ?: decodeWith(linearReader, rotate90(luminance, width, height), height, width)
            ?: return null

        val payload = result.text?.takeIf { it.isNotBlank() } ?: return null
        return DecodedCode(payload, result.barcodeFormat.toCodeFormat())
    }

    fun reset() {
        reader.reset()
    }

    private fun decodeWith(
        reader: com.google.zxing.Reader,
        luminance: ByteArray,
        width: Int,
        height: Int
    ): Result? {
        return try {
            val source = PlanarYUVLuminanceSource(luminance, width, height, 0, 0, width, height, false)
            val bitmap = BinaryBitmap(HybridBinarizer(source))
            if (reader is MultiFormatReader) {
                reader.decodeWithState(bitmap)
            } else {
                reader.decode(bitmap)
            }
        } catch (e: Exception) {
            null
        }
    }

    private fun rotate90(data: ByteArray, width: Int, height: Int): ByteArray {
        val rotated = ByteArray(width * height)
        for (y in 0 until height) {
            val sourceRow = y * width
            for (x in 0 until width) {
                rotated[x * height + (height - 1 - y)] = data[sourceRow + x]
            }
        }
        return rotated
    }

    companion object {
        val LINEAR_FORMATS = listOf(
            BarcodeFormat.EAN_13,
            BarcodeFormat.EAN_8,
            BarcodeFormat.UPC_A,
            BarcodeFormat.UPC_E,
            BarcodeFormat.CODE_128,
            BarcodeFormat.CODE_39,
            BarcodeFormat.CODE_93,
            BarcodeFormat.CODABAR,
            BarcodeFormat.ITF,
            BarcodeFormat.RSS_14,
            BarcodeFormat.RSS_EXPANDED
        )

        val MATRIX_FORMATS = listOf(
            BarcodeFormat.QR_CODE,
            BarcodeFormat.DATA_MATRIX,
            BarcodeFormat.PDF_417,
            BarcodeFormat.AZTEC,
            BarcodeFormat.MAXICODE
        )

        val ALL_FORMATS = MATRIX_FORMATS + LINEAR_FORMATS
    }
}

/** Maps a decoded symbology onto the app's own vocabulary. */
fun BarcodeFormat.toCodeFormat(): CodeFormat = when (this) {
    BarcodeFormat.QR_CODE -> CodeFormat.QR_CODE
    BarcodeFormat.DATA_MATRIX -> CodeFormat.DATA_MATRIX
    BarcodeFormat.PDF_417 -> CodeFormat.PDF_417
    BarcodeFormat.AZTEC -> CodeFormat.AZTEC
    BarcodeFormat.MAXICODE -> CodeFormat.MAXICODE
    BarcodeFormat.EAN_13 -> CodeFormat.EAN_13
    BarcodeFormat.EAN_8 -> CodeFormat.EAN_8
    BarcodeFormat.UPC_A -> CodeFormat.UPC_A
    BarcodeFormat.UPC_E -> CodeFormat.UPC_E
    BarcodeFormat.CODE_128 -> CodeFormat.CODE_128
    BarcodeFormat.CODE_39 -> CodeFormat.CODE_39
    BarcodeFormat.CODE_93 -> CodeFormat.CODE_93
    BarcodeFormat.CODABAR -> CodeFormat.CODABAR
    BarcodeFormat.ITF -> CodeFormat.ITF
    BarcodeFormat.RSS_14 -> CodeFormat.RSS_14
    BarcodeFormat.RSS_EXPANDED -> CodeFormat.RSS_EXPANDED
    else -> CodeFormat.UNKNOWN
}
