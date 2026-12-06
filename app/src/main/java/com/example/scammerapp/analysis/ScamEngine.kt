package com.example.scammerapp.analysis

/**
 * Offline heuristics that decide how risky a scanned QR payload is.
 *
 * The engine never touches the network: everything is derived from the payload
 * string itself, so it works on a phone with no signal and cannot leak the
 * scanned content anywhere.
 */
object ScamEngine {

    private val URL_REGEX = Regex("""(?i)\b(?:https?://|www\.)[^\s<>"']+""")
    private val BARE_DOMAIN_REGEX = Regex(
        """(?i)\b((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:co\.uk|org\.uk|com\.au|com\.br|com\.in|com\.ng|co\.jp|co\.za|com|net|org|edu|gov|int|info|biz|name|pro|mil|io|co|in|us|uk|de|fr|jp|ru|cn|br|au|ca|ch|it|nl|se|no|es|pl|xyz|top|tk|ml|ga|cf|gq|zip|mov|click|work|quest|icu|buzz|link|site|online|shop|store|blog|news|live|app|dev|me|tv|cc))(?::\d{2,5})?(?:/[^\s<>"']*)?"""
    )
    private val IPV4_REGEX = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")
    private val PHONE_REGEX = Regex("""^\+?[0-9][0-9\s\-().]{6,}$""")
    private val PRODUCT_CODE_REGEX = Regex("""^\d{6,14}$""")

    fun analyze(payload: String, format: CodeFormat = CodeFormat.UNKNOWN): ScanReport {
        val raw = payload.trim()
        val findings = mutableListOf<Finding>()

        val kind = classify(raw, format)
        var target: String? = null
        var host: String? = null

        when (kind) {
            PayloadKind.URL -> {
                val url = extractUrl(raw) ?: raw
                target = url
                host = analyzeUrl(url, findings)
                val surrounding = raw.replace(url, " ")
                applyTextRules(surrounding, findings)
            }

            PayloadKind.PHONE -> {
                target = raw
                findings += Finding(
                    Severity.LOW,
                    "Phone number payload",
                    "This code dials a number instead of opening a page. Scammers use these to collect one-time passwords over the phone.",
                    5
                )
            }

            PayloadKind.PRODUCT -> {
                target = raw
            }

            PayloadKind.WIFI -> {
                target = raw
                val hasPassword = raw.contains(Regex("(?i);P:")) || raw.contains(Regex("""(?i)password[:=]"""))
                findings += if (hasPassword) {
                    Finding(
                        Severity.MEDIUM,
                        "Shares a Wi-Fi password",
                        "Joining this network hands its owner your traffic. 'Evil twin' hotspots use the name of a real network to steal logins.",
                        25
                    )
                } else {
                    Finding(
                        Severity.LOW,
                        "Wi-Fi network payload",
                        "Joining an unknown hotspot exposes everything you send over it.",
                        10
                    )
                }
            }

            PayloadKind.PAYMENT -> {
                target = raw
                findings += Finding(
                    Severity.MEDIUM,
                    "Payment request",
                    "Payment codes move money instantly and cannot be reversed. Confirm the payee name and amount with the person in front of you.",
                    25
                )
            }

            PayloadKind.OTP_SECRET -> {
                target = raw
                findings += Finding(
                    Severity.HIGH,
                    "Contains a login secret",
                    "This code carries an authentication key. Scanning it into an authenticator app can hand your account to whoever created the code.",
                    45
                )
            }

            PayloadKind.UNKNOWN -> {
                target = raw
                findings += Finding(
                    Severity.LOW,
                    "Unrecognised payload",
                    "This code is not a link or a phone number, so it cannot be checked automatically. Only continue if you recognise exactly what it is.",
                    5
                )
            }

            PayloadKind.TEXT -> {
                target = raw
                applyTextRules(raw, findings)
            }
        }

        val score = findings.sumOf { it.weight }.coerceIn(0, 100)
        return ScanReport(
            payload = raw,
            kind = kind,
            target = target,
            host = host,
            score = score,
            findings = findings.sortedByDescending { it.weight },
            format = format
        )
    }

    private fun classify(raw: String, format: CodeFormat): PayloadKind {
        val lower = raw.lowercase()
        return when {
            lower.startsWith("otpauth://") -> PayloadKind.OTP_SECRET
            lower.startsWith("wifi:") -> PayloadKind.WIFI
            lower.startsWith("upi:") || lower.startsWith("payto:") -> PayloadKind.PAYMENT
            lower.startsWith("tel:") || lower.startsWith("smsto:") -> PayloadKind.PHONE
            lower.startsWith("mailto:") -> PayloadKind.TEXT
            URL_REGEX.containsMatchIn(raw) -> PayloadKind.URL
            BARE_DOMAIN_REGEX.containsMatchIn(raw) -> PayloadKind.URL
            format.isRetail -> PayloadKind.PRODUCT
            format.isLinear && PRODUCT_CODE_REGEX.matches(raw) -> PayloadKind.PRODUCT
            PHONE_REGEX.matches(raw) -> PayloadKind.PHONE
            else -> PayloadKind.TEXT
        }
    }

    private fun extractUrl(raw: String): String? {
        URL_REGEX.find(raw)?.let { return it.value.trimEnd('.', ',', ')', ']', '!', '?', ';') }
        BARE_DOMAIN_REGEX.find(raw)?.let { return it.value }
        return null
    }

    private fun analyzeUrl(url: String, findings: MutableList<Finding>): String? {
        val lower = url.lowercase()
        val scheme = lower.substringBefore("://", "").ifEmpty { "http" }
        val authority = if (lower.contains("://")) lower.substringAfter("://") else lower

        if (authority.substringBefore('/').contains('@')) {
            findings += Finding(
                Severity.HIGH,
                "Deceptive link address",
                "Everything before the @ is ignored by your browser. The real site is what follows it, and it is not the site this link looks like.",
                40
            )
        }

        when (scheme) {
            "javascript" -> findings += Finding(
                Severity.HIGH,
                "Runs code in the browser",
                "This link executes a script instead of opening a page. Only a scam would send one.",
                45
            )

            "data" -> findings += Finding(
                Severity.HIGH,
                "Self-contained data link",
                "This link carries its own content and hides its real destination completely.",
                35
            )

            "intent", "android-app" -> findings += Finding(
                Severity.HIGH,
                "Launches another app",
                "This link can open another app and hand it data, including payment details.",
                35
            )

            "file" -> findings += Finding(
                Severity.HIGH,
                "Points at a local file",
                "This link refers to a file on this device.",
                30
            )

            "http" -> findings += Finding(
                Severity.LOW,
                "Not encrypted",
                "The connection is plain http, so anyone on the same network can read and change what is sent.",
                15
            )
        }

        val host = extractHost(authority) ?: return null
        if (host.isEmpty()) return null

        if (host.contains("xn--")) {
            findings += Finding(
                Severity.HIGH,
                "Punycode address",
                "Punycode hides look-alike characters inside the address. This is a standard way of faking a bank's domain.",
                45
            )
        }

        if (host.any { it.code > 127 }) {
            findings += Finding(
                Severity.HIGH,
                "Non-Latin characters in the address",
                "Foreign characters in a domain are used to imitate a familiar brand name.",
                40
            )
        }

        if (IPV4_REGEX.matches(host)) {
            findings += Finding(
                Severity.HIGH,
                "Raw IP address",
                "Real sites use a domain name. A bare number usually means a throwaway server that cannot be traced to a company.",
                40
            )
        }

        if (host == "localhost" || host.startsWith("127.")) {
            findings += Finding(
                Severity.HIGH,
                "Points at a device on your network",
                "This link targets a device on the local network rather than a website.",
                45
            )
        }

        if (!host.contains('.')) {
            findings += Finding(
                Severity.MEDIUM,
                "Not a real domain",
                "A legitimate site address always contains a dot and a top-level domain.",
                25
            )
            return host
        }

        val labels = host.split(".").filter { it.isNotEmpty() }
        val tld = labels.last()
        val registrable = registrableDomain(labels)

        if (tld in ScamRules.RISKY_TLDS) {
            findings += Finding(
                Severity.MEDIUM,
                "Throwaway domain ending",
                ".$tld is free or near-free and is heavily used for short-lived scam sites.",
                25
            )
        }

        if (host in ScamRules.URL_SHORTENERS) {
            findings += Finding(
                Severity.MEDIUM,
                "Shortened link",
                "The destination is hidden behind a redirect service, which is exactly where phishing pages live.",
                25
            )
        }

        ScamRules.SCAM_HOST_WORDS.forEach { word ->
            if (host.contains(word)) {
                findings += Finding(
                    Severity.HIGH,
                    "Address advertises the scam",
                    "The domain itself contains '$word'.",
                    35
                )
            }
        }

        val impersonated = ScamRules.BRANDS.filter { brand ->
            host.contains(brand) && !registrable.contains(brand)
        }
        if (impersonated.isNotEmpty()) {
            findings += Finding(
                Severity.HIGH,
                "Impersonates ${impersonated.first()}",
                "The brand name sits in front of the real domain (${registrable}), so the address belongs to someone else.",
                35
            )
        }

        val lookAlike = labels.dropLast(1).firstNotNullOfOrNull { label -> lookAlikeBrand(label) }
        if (lookAlike != null) {
            findings += Finding(
                Severity.HIGH,
                "Look-alike '$lookAlike' address",
                "This domain is a deliberate misspelling of $lookAlike, built to pass a quick glance.",
                32
            )
        }

        val hyphens = host.count { it == '-' }
        if (hyphens >= 3) {
            findings += Finding(
                Severity.LOW,
                "Crammed address",
                "Addresses stuffed with hyphens are typical of disposable scam domains.",
                12
            )
        }

        if (Regex("""\d{3,}""").containsMatchIn(host)) {
            findings += Finding(
                Severity.LOW,
                "Numbers in the domain",
                "Numeric domains are usually generated in bulk for fake shops and phishing pages.",
                12
            )
        }

        if (labels.size >= 5) {
            findings += Finding(
                Severity.LOW,
                "Deeply nested address",
                "Many levels of sub-domains are used to bury the real domain out of sight.",
                12
            )
        }

        val port = Regex(""":(\d{2,5})(?=/|$|\?)""").find(authority)?.groupValues?.get(1)?.toIntOrNull()
        if (port != null && port !in setOf(80, 443)) {
            findings += Finding(
                Severity.LOW,
                "Unusual port",
                "Legitimate sites use the standard web ports; unusual ports often serve a custom phishing page.",
                15
            )
        }

        val pathAndQuery = lower.substringAfter(host, "")
        val credentialHit = ScamRules.CREDENTIAL_KEYWORDS.firstOrNull { pathAndQuery.contains(it) }
        if (credentialHit != null) {
            findings += Finding(
                Severity.LOW,
                "Link goes to a sign-in or verification page",
                "The link ends in '/$credentialHit', where fake login pages collect passwords, PINs and OTPs.",
                18
            )
        }

        val executable = ScamRules.EXECUTABLE_EXTENSIONS.firstOrNull { pathAndQuery.contains(it) }
        if (executable != null) {
            findings += Finding(
                Severity.HIGH,
                "Downloads a file",
                "The link offers a $executable file. Installing it can give a stranger control of your phone.",
                35
            )
        }

        if (Regex("""%(2f|3a|40|00|25|2e)""").containsMatchIn(lower)) {
            findings += Finding(
                Severity.MEDIUM,
                "Obfuscated address",
                "Encoded characters in a link are used to hide the true destination from a casual reader.",
                22
            )
        }

        if (url.length > 120) {
            findings += Finding(
                Severity.LOW,
                "Unusually long link",
                "Very long links are used to push the real domain out of view on a phone screen.",
                8
            )
        }

        return host
    }

    private fun applyTextRules(text: String, findings: MutableList<Finding>) {
        if (text.isBlank()) return
        ScamRules.TEXT_RULES.forEach { rule ->
            if (rule.pattern.containsMatchIn(text)) {
                findings += Finding(rule.severity, rule.title, rule.detail, rule.weight)
            }
        }
    }

    private fun extractHost(authority: String): String? {
        var host = authority.substringBefore('/').substringBefore('?').substringBefore('#')
        host = host.substringAfterLast('@')
        host = host.substringBefore(':')
        return host.trim().trimEnd('.').lowercase().ifEmpty { null }
    }

    private fun registrableDomain(labels: List<String>): String {
        if (labels.size <= 2) return labels.joinToString(".")
        val lastTwo = labels.takeLast(2).joinToString(".")
        if (lastTwo in ScamRules.MULTI_PART_SUFFIXES && labels.size >= 3) {
            return labels.takeLast(3).joinToString(".")
        }
        return lastTwo
    }

    private fun lookAlikeBrand(label: String): String? {
        val candidates = (label.split('-') + label).filter { it.length >= 5 }
        candidates.forEach { candidate ->
            val brand = ScamRules.BRANDS.firstOrNull { known ->
                known.length >= 5 && known != candidate && levenshtein(candidate, known) in 1..2
            }
            if (brand != null) return brand
        }
        return null
    }

    private fun levenshtein(a: String, b: String): Int {
        if (a == b) return 0
        if (a.isEmpty()) return b.length
        if (b.isEmpty()) return a.length

        var previous = IntArray(b.length + 1) { it }
        val current = IntArray(b.length + 1)

        for (i in 1..a.length) {
            current[0] = i
            for (j in 1..b.length) {
                val substitution = previous[j - 1] + if (a[i - 1] == b[j - 1]) 0 else 1
                current[j] = minOf(previous[j] + 1, current[j - 1] + 1, substitution)
            }
            previous = current.copyOf()
        }
        return previous[b.length]
    }
}
