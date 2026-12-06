package com.example.scammerapp.analysis

/**
 * Static knowledge used by [ScamEngine]. Everything here is a heuristic list kept
 * deliberately small and readable so it can be extended without touching the rule logic.
 */
object ScamRules {

    /** TLDs that are heavily abused for throwaway scam domains. */
    val RISKY_TLDS = setOf(
        "tk", "ml", "ga", "cf", "gq", "xyz", "top", "zip", "mov", "click", "work", "rest",
        "quest", "sbs", "cyou", "icu", "buzz", "link", "bond", "fit", "monster", "lol", "autos",
        "surf", "download", "stream", "racing", "party", "science", "gdn", "review", "country",
        "kim", "men", "win", "bid", "trade", "date", "faith", "cricket", "accountant", "rest"
    )

    /** Link shorteners hide the real destination, which is where the scam usually is. */
    val URL_SHORTENERS = setOf(
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "shorturl.at",
        "rebrand.ly", "tiny.cc", "s.id", "t.ly", "v.gd", "ow.ly", "buff.ly", "adf.ly", "shorte.st",
        "blink.ac", "lnkd.in", "tiny.one", "soo.gd", "clck.ru", "qr.ae", "u.to", "x.co"
    )

    /** Brands commonly impersonated in QR phishing. */
    val BRANDS = listOf(
        "paypal", "facebook", "instagram", "whatsapp", "telegram", "amazon", "netflix", "google",
        "apple", "microsoft", "linkedin", "twitter", "tiktok", "snapchat", "spotify", "youtube",
        "uber", "airbnb", "coinbase", "binance", "metamask", "ledger", "blockchain", "kraken",
        "sbi", "hdfc", "icici", "axis", "kotak", "yesbank", "pnb", "paytm", "phonepe", "freecharge",
        "cred", "bank", "wallet", "kyc", "upi", "irctc", "epfo", "incometax", "uidai", "aadhaar"
    )

    /** Path or query fragments that mean "we want your credentials". */
    val CREDENTIAL_KEYWORDS = listOf(
        "login", "signin", "sign-in", "log-in", "verify", "verification", "confirm", "account",
        "update", "secure", "security", "auth", "wallet", "kyc", "payment", "billing", "recover",
        "unlock", "otp", "password", "passcode", "credential", "suspend", "reactivate", "refund"
    )

    /** Executable-ish payloads delivered straight from a QR code. */
    val EXECUTABLE_EXTENSIONS = listOf(
        ".exe", ".apk", ".jar", ".scr", ".bat", ".cmd", ".ps1", ".msi", ".vbs", ".hta", ".dll"
    )

    /** Multi-part public suffixes, so the registrable domain is computed correctly. */
    val MULTI_PART_SUFFIXES = setOf(
        "co.uk", "org.uk", "ac.uk", "gov.uk", "co.in", "net.in", "org.in", "gov.in", "ac.in",
        "com.au", "net.au", "org.au", "co.jp", "ne.jp", "or.jp", "com.br", "com.mx", "com.ar",
        "co.nz", "co.za", "com.sg", "com.my", "com.tr", "com.cn", "com.hk", "com.tw", "co.kr"
    )

    /** Domains that themselves advertise the scam. */
    val SCAM_HOST_WORDS = listOf(
        "scam", "phish", "malware", "spyware", "keylog", "freemoney", "doubletrouble", "doubl-your",
        "jackpot", "lucky-winner", "giveaway", "airdrop", "claim", "bonus", "reward", "free-gift"
    )

    data class TextRule(
        val pattern: Regex,
        val severity: Severity,
        val title: String,
        val detail: String,
        val weight: Int
    )

    /** Language patterns used for plain-text QR payloads (SMS, WhatsApp forwards). */
    val TEXT_RULES = listOf(
        TextRule(
            Regex("""(?i)\b(otp|one[\s-]?time\s?(code|password|pin)|verification\s+code)\b.{0,40}\b(send|share|provide|forward|enter|confirm|tell|give)\b"""),
            Severity.HIGH,
            "Asks for a one-time password",
            "Legitimate apps and banks never ask you to read out or forward an OTP or verification code.",
            45
        ),
        TextRule(
            Regex("""(?i)\b(send|share|provide|enter|confirm|tell|give|forward)\b.{0,40}\b(otp|one[\s-]?time\s?(code|password|pin)|verification\s+code|atm\s+pin|cvv|card\s+pin|mpin|net\s?banking\s+password)\b"""),
            Severity.HIGH,
            "Asks for a one-time password",
            "Legitimate apps and banks never ask you to read out or forward an OTP or verification code.",
            45
        ),
        TextRule(
            Regex("""(?i)\b(gift\s?card|itunes\s?card|google\s?play\s?card|steam\s?card|amazon\s?gift\s?card|voucher\s?code)\b"""),
            Severity.HIGH,
            "Mentions gift cards",
            "Scammers ask you to buy gift cards and read out the codes. No legitimate organisation works this way.",
            40
        ),
        TextRule(
            Regex("""(?i)\b(anydesk|teamviewer|quick\s?support|ultimately|rustdesk|remote\s?desktop|remote\s?access|screen\s?sharing|install\s+this\s+(app|software|link)|downloader)\b"""),
            Severity.HIGH,
            "Asks you to install remote-access software",
            "Remote-access tools let the sender control your screen and enter your banking details.",
            40
        ),
        TextRule(
            Regex("""(?i)\b(you\s?'?ve\s+won|you\s+won|winner|congratulations\s+you|claim\s+your\s+(reward|prize|gift|cash|bonus)|lottery|jackpot|free\s+(iphone|recharge|crypto|cash|gift))\b"""),
            Severity.MEDIUM,
            "Prize or reward claim",
            "Unexpected prize notifications are the most common opening move of a scam.",
            30
        ),
        TextRule(
            Regex("""(?i)\b(wire\s+transfer|western\s+union|moneygram|bank\s+transfer|processing\s+fee|registration\s+fee|customs\s+fee|clearance\s+fee|tax\s+fee|send\s+(the\s+)?(amount|rs\.?|inr|₹|\$))\b"""),
            Severity.HIGH,
            "Requests a money transfer",
            "Advance-fee scams require an upfront payment that is never recovered.",
            32
        ),
        TextRule(
            Regex("""(?i)\b(bitcoin|btc|ethereum|eth\b|usdt|binance|crypto|guaranteed\s+(daily\s+)?(profit|returns?|income)|double\s+your\s+(money|investment|bitcoin)|investment\s+(plan|returns?)|mining\s+(pool|contract))\b"""),
            Severity.MEDIUM,
            "Crypto or investment pitch",
            "Guaranteed returns are never real. Crypto giveaway and recovery scams are widespread.",
            28
        ),
        TextRule(
            Regex("""(?i)\b(urgent|immediately|right\s+now|act\s+now|final\s+warning|last\s+chance|within\s+\d+\s+(hours?|minutes?)|before\s+.{0,20}(expire|closed))\b"""),
            Severity.LOW,
            "Creates urgency",
            "Pressure tactics are used to stop you thinking things through.",
            15
        ),
        TextRule(
            Regex("""(?i)\b(your\s+account\s+(will\s+be|has\s+been|is)\s+(suspended|closed|deactivated|blocked|frozen)|account\s+will\s+be\s+closed|verify\s+your\s+account\s+or)\b"""),
            Severity.MEDIUM,
            "Threatens account closure",
            "Banks and services do not threaten to close accounts over a QR code or a message.",
            28
        ),
        TextRule(
            Regex("""(?i)\b(bank\s+account\s+number|aad?har\s+(number|card)|pan\s+card|card\s+number|passport\s+number|social\s+security\s+number|atm\s+card\s+details)\b"""),
            Severity.HIGH,
            "Asks for personal banking details",
            "Nobody legitimate needs your full banking details over a QR code.",
            30
        ),
        TextRule(
            Regex("""(?i)\b(work\s+from\s+home|part[\s-]?time\s+job|no\s+experience\s+needed|guaranteed\s+job|earn\s+₹?\s?\d+.{0,20}per\s+day)\b"""),
            Severity.MEDIUM,
            "Too-good-to-be-true job offer",
            "Job scams ask for a registration or security deposit before any work is given.",
            22
        ),
        TextRule(
            Regex("""(?i)\b(contact\s+us\s+on\s+(whatsapp|telegram)|reply\s+on\s+(whatsapp|telegram)|whatsapp\s+(me|us)\s+on)\b"""),
            Severity.MEDIUM,
            "Moves the conversation to a messaging app",
            "Moving you to WhatsApp or Telegram removes the protections of the platform you were on.",
            20
        ),
        TextRule(
            Regex("""(?i)\b(paypal|facebook|instagram|whatsapp|telegram|amazon|netflix|google|apple|microsoft|sbi|hdfc|icici|axis\s+bank|kotak|paytm|phonepe|kyc)\b"""),
            Severity.LOW,
            "Mentions a well-known brand",
            "Scammers frequently borrow the identity of a company you trust.",
            12
        )
    )
}
