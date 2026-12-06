package com.example.scammerapp.analysis

enum class Severity {
    SAFE,
    LOW,
    MEDIUM,
    HIGH
}

enum class PayloadKind {
    URL,
    PHONE,
    WIFI,
    PAYMENT,
    OTP_SECRET,
    TEXT,
    PRODUCT,
    UNKNOWN
}

data class Finding(
    val severity: Severity,
    val title: String,
    val detail: String,
    val weight: Int
)

data class ScanReport(
    val payload: String,
    val kind: PayloadKind,
    val target: String?,
    val host: String?,
    val score: Int,
    val findings: List<Finding>,
    val format: CodeFormat = CodeFormat.UNKNOWN
) {
    val severity: Severity get() = findings.maxOfOrNull { it.severity } ?: Severity.SAFE
    val isSafe: Boolean get() = severity == Severity.SAFE
}
