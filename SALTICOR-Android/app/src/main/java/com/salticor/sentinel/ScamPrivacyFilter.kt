package com.salticor.sentinel

import android.app.Notification
import android.os.Bundle

enum class MonitoredChannel(val displayName: String) {
    WHATSAPP("WHATSAPP"),
    SMS("SMS"),
    TELEGRAM("TELEGRAM"),
    CHROME("CHROME")
}

data class PrivacyFilterResult(
    val shouldInspect: Boolean,
    val matchedRule: String? = null
)

/**
 * Zero-leak on-device privacy filter and notification text extractor.
 * Only messages containing URLs, .apk mentions, or high-risk scam keywords
 * are permitted to leave the device for Command Center analysis.
 */
object ScamPrivacyFilter {

    private val WHATSAPP_PACKAGES = setOf(
        "com.whatsapp",
        "com.whatsapp.w4b"
    )

    private val SMS_PACKAGES = setOf(
        "com.google.android.apps.messaging",
        "com.android.mms",
        "com.samsung.android.messaging",
        "com.oneplus.mms",
        "com.miui.mms",
        "com.sonyericsson.conversations",
        "com.motorola.messaging",
        "com.htc.sense.mms",
        "com.asus.message",
        "com.lge.message"
    )

    private val TELEGRAM_PACKAGES = setOf(
        "org.telegram.messenger",
        "org.telegram.messenger.web",
        "org.telegram.plus",
        "nekox.messenger",
        "tw.nekomimi.nekogram"
    )

    private val BROWSER_PACKAGES = setOf(
        "com.android.chrome",
        "com.chrome.beta",
        "com.chrome.dev",
        "com.chrome.canary",
        "com.sec.android.app.sbrowser",
        "org.mozilla.firefox",
        "com.microsoft.emmx",
        "com.brave.browser",
        "com.opera.browser"
    )

    private val URL_REGEX = Regex("https?://\\S*", RegexOption.IGNORE_CASE)
    private val APK_REGEX = Regex("\\.apk(?:\\b|$)", RegexOption.IGNORE_CASE)
    private val CHALLAN_REGEX = Regex("challan", RegexOption.IGNORE_CASE)
    private val KYC_REGEX = Regex("kyc", RegexOption.IGNORE_CASE)
    private val DIGITAL_ARREST_REGEX = Regex("digital\\s+arrest", RegexOption.IGNORE_CASE)
    private val CBI_REGEX = Regex("(?<![a-z])cbi(?![a-z])", RegexOption.IGNORE_CASE)
    private val LOTTERY_REGEX = Regex("lottery", RegexOption.IGNORE_CASE)
    private val PM_YOJANA_REGEX = Regex("pm[-\\s_]+yojana", RegexOption.IGNORE_CASE)
    private val ACCOUNT_BLOCKED_REGEX = Regex(
        "account\\s+(?:is\\s+|has\\s+been\\s+)?blocked",
        RegexOption.IGNORE_CASE
    )
    private val OTP_REGEX = Regex("(?<![a-z])otp(?![a-z])", RegexOption.IGNORE_CASE)

    fun classifyPackage(
        packageName: String?,
        defaultSmsPackage: String? = null
    ): MonitoredChannel? {
        if (packageName.isNullOrBlank()) return null
        return when {
            packageName in WHATSAPP_PACKAGES -> MonitoredChannel.WHATSAPP
            packageName == defaultSmsPackage || packageName in SMS_PACKAGES -> MonitoredChannel.SMS
            packageName in TELEGRAM_PACKAGES -> MonitoredChannel.TELEGRAM
            packageName in BROWSER_PACKAGES -> MonitoredChannel.CHROME
            else -> null
        }
    }

    fun evaluate(text: String?): PrivacyFilterResult {
        if (text.isNullOrBlank()) return PrivacyFilterResult(shouldInspect = false)
        val normalized = text.trim()
        if (normalized.length < 3) return PrivacyFilterResult(shouldInspect = false)

        return when {
            URL_REGEX.containsMatchIn(normalized) ->
                PrivacyFilterResult(true, "URL (http/https)")
            APK_REGEX.containsMatchIn(normalized) ->
                PrivacyFilterResult(true, ".apk installer mention")
            CHALLAN_REGEX.containsMatchIn(normalized) ->
                PrivacyFilterResult(true, "Keyword: challan")
            KYC_REGEX.containsMatchIn(normalized) ->
                PrivacyFilterResult(true, "Keyword: kyc")
            DIGITAL_ARREST_REGEX.containsMatchIn(normalized) ->
                PrivacyFilterResult(true, "Keyword: digital arrest")
            CBI_REGEX.containsMatchIn(normalized) ->
                PrivacyFilterResult(true, "Keyword: cbi")
            LOTTERY_REGEX.containsMatchIn(normalized) ->
                PrivacyFilterResult(true, "Keyword: lottery")
            PM_YOJANA_REGEX.containsMatchIn(normalized) ->
                PrivacyFilterResult(true, "Keyword: pm yojana")
            ACCOUNT_BLOCKED_REGEX.containsMatchIn(normalized) ->
                PrivacyFilterResult(true, "Keyword: account blocked")
            OTP_REGEX.containsMatchIn(normalized) ->
                PrivacyFilterResult(true, "Keyword: otp")
            else -> PrivacyFilterResult(shouldInspect = false)
        }
    }

    fun extractNotificationText(extras: Bundle?): String {
        if (extras == null) return ""

        val title = extras.getCharSequence(Notification.EXTRA_TITLE_BIG)?.toString()?.trim()
            ?.takeIf { it.isNotEmpty() }
            ?: extras.getCharSequence(Notification.EXTRA_TITLE)?.toString()?.trim().orEmpty()

        val shortText = extras.getCharSequence(Notification.EXTRA_TEXT)?.toString()?.trim().orEmpty()
        val bigText = extras.getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString()?.trim().orEmpty()
        val subText = extras.getCharSequence(Notification.EXTRA_SUB_TEXT)?.toString()?.trim().orEmpty()

        val lines = extras.getCharSequenceArray(Notification.EXTRA_TEXT_LINES)
            ?.mapNotNull { it?.toString()?.trim()?.takeIf(String::isNotEmpty) }
            .orEmpty()

        val primaryBody = when {
            bigText.isNotEmpty() -> bigText
            lines.isNotEmpty() -> lines.joinToString("\n")
            else -> shortText
        }

        val parts = linkedSetOf<String>()
        if (title.isNotEmpty()) parts.add(title)
        if (primaryBody.isNotEmpty()) parts.add(primaryBody)
        if (shortText.isNotEmpty() && !primaryBody.contains(shortText)) {
            parts.add(shortText)
        }
        if (subText.isNotEmpty() && subText != title && !primaryBody.contains(subText)) {
            parts.add(subText)
        }

        return parts.joinToString(" — ").trim()
    }
}
