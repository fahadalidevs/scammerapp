package com.example.scammerapp.scanner

import com.example.scammerapp.analysis.CodeFormat
import com.google.zxing.BarcodeFormat
import com.google.zxing.MultiFormatWriter
import com.google.zxing.common.BitMatrix
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Test

class CodeDecoderTest {

    private val decoder = CodeDecoder()

    @Test
    fun `a qr code is decoded`() {
        val image = barcode(BarcodeFormat.QR_CODE, "https://example.com")

        val decoded = decoder.decode(image.luminance, image.width, image.height)

        assertNotNull(decoded)
        assertEquals("https://example.com", decoded?.payload)
        assertEquals(CodeFormat.QR_CODE, decoded?.format)
    }

    @Test
    fun `an ean 13 retail barcode is decoded`() {
        val image = barcode(BarcodeFormat.EAN_13, "5901234123457")

        val decoded = decoder.decode(image.luminance, image.width, image.height)

        assertNotNull(decoded)
        assertEquals("5901234123457", decoded?.payload)
        assertEquals(CodeFormat.EAN_13, decoded?.format)
    }

    @Test
    fun `a code 128 barcode is decoded`() {
        val image = barcode(BarcodeFormat.CODE_128, "SKU-4821-B")

        val decoded = decoder.decode(image.luminance, image.width, image.height)

        assertNotNull(decoded)
        assertEquals("SKU-4821-B", decoded?.payload)
        assertEquals(CodeFormat.CODE_128, decoded?.format)
    }

    @Test
    fun `a data matrix code is decoded`() {
        val image = barcode(BarcodeFormat.DATA_MATRIX, "matrix payload")

        val decoded = decoder.decode(image.luminance, image.width, image.height)

        assertNotNull(decoded)
        assertEquals("matrix payload", decoded?.payload)
        assertEquals(CodeFormat.DATA_MATRIX, decoded?.format)
    }

    @Test
    fun `a barcode printed sideways is still decoded`() {
        val image = barcode(BarcodeFormat.CODE_128, "SKU-4821-B")
        val sideways = image.rotated()

        val decoded = decoder.decode(sideways.luminance, sideways.width, sideways.height)

        assertNotNull(decoded)
        assertEquals("SKU-4821-B", decoded?.payload)
        assertEquals(CodeFormat.CODE_128, decoded?.format)
    }

    @Test
    fun `an empty frame decodes to nothing`() {
        val luminance = ByteArray(200 * 200) { 0xFF.toByte() }

        assertEquals(null, decoder.decode(luminance, 200, 200))
    }

    @Test
    fun `zxing symbologies map onto the app vocabulary`() {
        assertEquals(CodeFormat.QR_CODE, BarcodeFormat.QR_CODE.toCodeFormat())
        assertEquals(CodeFormat.EAN_8, BarcodeFormat.EAN_8.toCodeFormat())
        assertEquals(CodeFormat.UPC_A, BarcodeFormat.UPC_A.toCodeFormat())
        assertEquals(CodeFormat.PDF_417, BarcodeFormat.PDF_417.toCodeFormat())
        assertEquals(CodeFormat.AZTEC, BarcodeFormat.AZTEC.toCodeFormat())
        assertEquals(CodeFormat.RSS_EXPANDED, BarcodeFormat.RSS_EXPANDED.toCodeFormat())
        assertEquals(CodeFormat.CODE_93, BarcodeFormat.CODE_93.toCodeFormat())
    }

    private class Frame(val luminance: ByteArray, val width: Int, val height: Int) {
        fun rotated(): Frame {
            val out = ByteArray(luminance.size)
            for (y in 0 until height) {
                for (x in 0 until width) {
                    out[x * height + (height - 1 - y)] = luminance[y * width + x]
                }
            }
            return Frame(out, height, width)
        }
    }

    private fun barcode(format: BarcodeFormat, content: String): Frame {
        val matrix: BitMatrix = MultiFormatWriter().encode(content, format, 320, 160)
        val padding = 12
        val outWidth = matrix.width + padding * 2
        val outHeight = matrix.height + padding * 2
        val luminance = ByteArray(outWidth * outHeight) { 0xFF.toByte() }
        for (y in 0 until matrix.height) {
            for (x in 0 until matrix.width) {
                luminance[(y + padding) * outWidth + (x + padding)] =
                    if (matrix.get(x, y)) 0 else 0xFF.toByte()
            }
        }
        return Frame(luminance, outWidth, outHeight)
    }
}
