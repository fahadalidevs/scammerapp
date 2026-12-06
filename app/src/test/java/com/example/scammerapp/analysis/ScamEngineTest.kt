package com.example.scammerapp.analysis

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ScamEngineTest {

    private fun analyze(payload: String) = ScamEngine.analyze(payload)

    @Test
    fun `ordinary shopping link is safe`() {
        val report = analyze("https://www.amazon.com/gp/product/B01")

        assertEquals(PayloadKind.URL, report.kind)
        assertEquals(Severity.SAFE, report.severity)
        assertTrue(report.findings.isEmpty())
    }

    @Test
    fun `brand name in front of the real domain is an impersonation`() {
        val report = analyze("https://paypal.com.secure-login.tk/verify")

        assertEquals(Severity.HIGH, report.severity)
        assertTrue(report.findings.any { it.title.contains("Impersonates", ignoreCase = true) })
        assertTrue(report.findings.any { it.title.contains("Throwaway domain") })
    }

    @Test
    fun `look-alike misspelled brand is caught`() {
        val report = analyze("https://amazn-support.com/account/login")

        assertEquals(Severity.HIGH, report.severity)
        assertTrue(report.findings.any { it.title.contains("Look-alike", ignoreCase = true) })
    }

    @Test
    fun `punycode host is high risk`() {
        val report = analyze("https://xn--pypal-4ve.com/signin")

        assertEquals(Severity.HIGH, report.severity)
        assertTrue(report.findings.any { it.title.contains("Punycode") })
    }

    @Test
    fun `raw ip address is high risk`() {
        val report = analyze("http://192.168.1.50:8080/login.php")

        assertEquals(Severity.HIGH, report.severity)
        assertTrue(report.findings.any { it.title.contains("Raw IP address") })
        assertTrue(report.findings.any { it.title.contains("Unusual port") })
    }

    @Test
    fun `shortened link is suspicious but not automatically a scam`() {
        val report = analyze("https://bit.ly/3xYzAbC")

        assertEquals(Severity.MEDIUM, report.severity)
        assertTrue(report.findings.any { it.title.contains("Shortened link") })
    }

    @Test
    fun `deceptive at sign is high risk`() {
        val report = analyze("https://www.paypal.com@evil-login.xyz/")

        assertEquals(Severity.HIGH, report.severity)
        assertTrue(report.findings.any { it.title.contains("Deceptive link address") })
    }

    @Test
    fun `otp request is the highest risk text scam`() {
        val report = analyze("Your account will be suspended. Send the OTP to 9876543210")

        assertEquals(PayloadKind.TEXT, report.kind)
        assertEquals(Severity.HIGH, report.severity)
        assertTrue(report.findings.any { it.title.contains("one-time password") })
    }

    @Test
    fun `gift card and remote access requests are high risk`() {
        val report = analyze("Buy a Google Play gift card and install this app via AnyDesk")

        assertEquals(Severity.HIGH, report.severity)
        assertTrue(report.findings.any { it.title.contains("gift cards") })
        assertTrue(report.findings.any { it.title.contains("remote-access") })
    }

    @Test
    fun `prize message is medium risk`() {
        val report = analyze("Congratulations! You have won a free iPhone. Claim your prize now")

        assertEquals(PayloadKind.TEXT, report.kind)
        assertEquals(Severity.MEDIUM, report.severity)
    }

    @Test
    fun `ordinary message stays safe`() {
        val report = analyze("Meeting at 5pm tomorrow in room 4")

        assertEquals(PayloadKind.TEXT, report.kind)
        assertEquals(Severity.SAFE, report.severity)
        assertFalse(report.isSafe.not())
    }

    @Test
    fun `upi payment payload is medium risk`() {
        val report = analyze("upi://pay?pa=merchant@upi&pn=Shop&am=500")

        assertEquals(PayloadKind.PAYMENT, report.kind)
        assertEquals(Severity.MEDIUM, report.severity)
    }

    @Test
    fun `authenticator secret is high risk`() {
        val report = analyze("otpauth://totp/Example:user?secret=JBSWY3DPEHPK3PXP&issuer=Example")

        assertEquals(PayloadKind.OTP_SECRET, report.kind)
        assertEquals(Severity.HIGH, report.severity)
    }

    @Test
    fun `wifi payload with password is medium risk`() {
        val report = analyze("WIFI:T:WPA;S:FreeAirportWiFi;P:letmein123;;")

        assertEquals(PayloadKind.WIFI, report.kind)
        assertEquals(Severity.MEDIUM, report.severity)
    }

    @Test
    fun `phone number payload is recognised`() {
        val report = analyze("+91 98765 43210")

        assertEquals(PayloadKind.PHONE, report.kind)
    }

    @Test
    fun `a retail barcode is a product number and not a phone number`() {
        val report = ScamEngine.analyze("5901234123457", CodeFormat.EAN_13)

        assertEquals(PayloadKind.PRODUCT, report.kind)
        assertEquals(Severity.SAFE, report.severity)
        assertTrue(report.findings.isEmpty())
    }

    @Test
    fun `a numeric barcode is a product number`() {
        val report = ScamEngine.analyze("123456789012", CodeFormat.CODE_128)

        assertEquals(PayloadKind.PRODUCT, report.kind)
        assertEquals(Severity.SAFE, report.severity)
    }

    @Test
    fun `a barcode carrying a link is still checked as a link`() {
        val report = ScamEngine.analyze("https://bit.ly/3xYzAbC", CodeFormat.CODE_128)

        assertEquals(PayloadKind.URL, report.kind)
        assertEquals(Severity.MEDIUM, report.severity)
        assertTrue(report.findings.any { it.title.contains("Shortened link") })
    }

    @Test
    fun `a barcode carrying a login secret is still high risk`() {
        val report = ScamEngine.analyze("otpauth://totp/Example:user?secret=JBSWY3DPEHPK3PXP", CodeFormat.QR_CODE)

        assertEquals(PayloadKind.OTP_SECRET, report.kind)
        assertEquals(Severity.HIGH, report.severity)
    }

    @Test
    fun `the scanned symbology travels with the report`() {
        val report = ScamEngine.analyze("5901234123457", CodeFormat.EAN_13)

        assertEquals(CodeFormat.EAN_13, report.format)
    }

    @Test
    fun `a typed payload has no symbology`() {
        val report = analyze("https://example.com")

        assertEquals(CodeFormat.UNKNOWN, report.format)
    }
}
