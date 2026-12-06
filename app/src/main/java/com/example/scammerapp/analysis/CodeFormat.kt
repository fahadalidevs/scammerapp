package com.example.scammerapp.analysis

/**
 * The symbologies the scanner can read.
 *
 * Kept separate from ZXing's `BarcodeFormat` so the analysis layer and the UI never depend on
 * the decoding library.
 */
enum class CodeFormat(val label: String, val isLinear: Boolean) {
    QR_CODE("QR code", false),
    DATA_MATRIX("Data Matrix", false),
    PDF_417("PDF417", false),
    AZTEC("Aztec", false),
    MAXICODE("MaxiCode", false),
    EAN_13("EAN-13", true),
    EAN_8("EAN-8", true),
    UPC_A("UPC-A", true),
    UPC_E("UPC-E", true),
    CODE_128("Code 128", true),
    CODE_39("Code 39", true),
    CODE_93("Code 93", true),
    CODABAR("Codabar", true),
    ITF("ITF", true),
    RSS_14("RSS-14", true),
    RSS_EXPANDED("RSS Expanded", true),
    UNKNOWN("Code", false);

    /** Retail symbologies only ever carry a manufacturer product number. */
    val isRetail: Boolean
        get() = this == EAN_13 || this == EAN_8 || this == UPC_A || this == UPC_E
}
