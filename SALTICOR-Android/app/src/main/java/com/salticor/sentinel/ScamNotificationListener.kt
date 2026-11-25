package com.salticor.sentinel

import android.Manifest
import android.annotation.SuppressLint
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.location.Location
import android.location.LocationManager
import android.os.Build
import android.provider.Telephony
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors

/**
 * Background NotificationListenerService that intercepts incoming notifications from
 * WhatsApp, SMS, Telegram, and browsers, applies a strict on-device privacy filter,
 * attaches last-known GPS telemetry, and reports threats to SALTICOR Command Center.
 */
class ScamNotificationListener : NotificationListenerService() {

    private val backgroundExecutor = Executors.newSingleThreadExecutor()
    private val recentHashes = ConcurrentHashMap<String, Long>()

    override fun onCreate() {
        super.onCreate()
        SentinelLogStore.init(applicationContext)
        ensureAlertChannel()
    }

    override fun onDestroy() {
        backgroundExecutor.shutdownNow()
        super.onDestroy()
    }

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        if (sbn == null) return

        // Ignore our own warning alerts and non-actionable ongoing/summary notifications.
        if (sbn.packageName == packageName) return
        val notification = sbn.notification ?: return
        if ((notification.flags and Notification.FLAG_GROUP_SUMMARY) != 0) return
        if ((notification.flags and Notification.FLAG_ONGOING_EVENT) != 0) return

        val defaultSmsPkg = runCatching {
            Telephony.Sms.getDefaultSmsPackage(applicationContext)
        }.getOrNull()

        val channel = ScamPrivacyFilter.classifyPackage(sbn.packageName, defaultSmsPkg) ?: return
        val extractedText = ScamPrivacyFilter.extractNotificationText(notification.extras)
        val filterResult = ScamPrivacyFilter.evaluate(extractedText)

        // Strict privacy barrier: private personal chats never leave the device.
        if (!filterResult.shouldInspect) return

        val dedupKey = "${sbn.packageName}|$extractedText"
        if (isRecentDuplicate(dedupKey)) return

        val matchedRule = filterResult.matchedRule ?: "Threat pattern"
        val sourcePkg = sbn.packageName

        backgroundExecutor.execute {
            val location = getLastKnownLocationSafely()
            val localId = SentinelLogStore.recordPending(
                context = applicationContext,
                channel = channel,
                packageName = sourcePkg,
                capturedText = extractedText,
                matchedRule = matchedRule
            )

            ThreatApiClient.scanThreatAsync(
                text = extractedText,
                latitude = location?.latitude,
                longitude = location?.longitude,
                onSuccess = { result ->
                    SentinelLogStore.markPinned(applicationContext, localId, result)
                    if (result.riskLevel == "HIGH_RISK" || result.riskLevel == "SUSPICIOUS") {
                        showScamWarningNotification(channel, result)
                    }
                },
                onError = { errorMsg ->
                    Log.w(TAG, "Threat telemetry upload failed: $errorMsg")
                    SentinelLogStore.markFailed(applicationContext, localId, errorMsg)
                }
            )
        }
    }

    private fun isRecentDuplicate(key: String): Boolean {
        val now = System.currentTimeMillis()
        val previous = recentHashes.put(key, now)
        if (recentHashes.size > 64) {
            recentHashes.entries.removeIf { now - it.value > DEDUP_WINDOW_MS }
        }
        return previous != null && (now - previous) < DEDUP_WINDOW_MS
    }

    @SuppressLint("MissingPermission")
    private fun getLastKnownLocationSafely(): Location? {
        val hasFine = ContextCompat.checkSelfPermission(
            this,
            Manifest.permission.ACCESS_FINE_LOCATION
        ) == PackageManager.PERMISSION_GRANTED
        val hasCoarse = ContextCompat.checkSelfPermission(
            this,
            Manifest.permission.ACCESS_COARSE_LOCATION
        ) == PackageManager.PERMISSION_GRANTED

        if (!hasFine && !hasCoarse) return null

        val locationManager = getSystemService(Context.LOCATION_SERVICE) as? LocationManager
            ?: return null

        val candidateProviders = buildList {
            if (hasFine) add(LocationManager.GPS_PROVIDER)
            add(LocationManager.NETWORK_PROVIDER)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                add(LocationManager.FUSED_PROVIDER)
            }
            add(LocationManager.PASSIVE_PROVIDER)
        }

        var bestLocation: Location? = null
        for (provider in candidateProviders) {
            val loc = runCatching { locationManager.getLastKnownLocation(provider) }.getOrNull()
                ?: continue
            if (isBetterLocation(loc, bestLocation)) {
                bestLocation = loc
            }
        }
        return bestLocation
    }

    private fun isBetterLocation(candidate: Location, currentBest: Location?): Boolean {
        if (currentBest == null) return true
        val timeDelta = candidate.time - currentBest.time
        if (timeDelta > TWO_MINUTES_MS) return true
        if (timeDelta < -TWO_MINUTES_MS) return false

        val accuracyDelta = candidate.accuracy - currentBest.accuracy
        return accuracyDelta < 0 || (timeDelta > 0 && accuracyDelta <= 50f)
    }

    private fun showScamWarningNotification(channel: MonitoredChannel, result: ScanApiResult) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                Log.w(TAG, "POST_NOTIFICATIONS not granted; skipping local warning banner.")
                return
            }
        }

        ensureAlertChannel()

        val tapIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pendingIntent = PendingIntent.getActivity(
            this,
            result.id,
            tapIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val isHighRisk = result.riskLevel == "HIGH_RISK"
        val alertTitle = if (isHighRisk) {
            "HIGH RISK SCAM (${channel.displayName}): ${result.scamType}"
        } else {
            "SUSPICIOUS LINK (${channel.displayName}): ${result.scamType}"
        }
        val shortActionAdvice = "DO NOT click the link or install any APK. Tap for SALTICOR safety details."
        val expandedText = result.warningEnglish.takeIf { it.isNotBlank() } ?: shortActionAdvice

        val accentColor = ContextCompat.getColor(
            this,
            if (isHighRisk) R.color.risk_high else R.color.risk_suspicious
        )

        val warningNotification = NotificationCompat.Builder(this, ALERT_CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_warning_alert)
            .setColor(accentColor)
            .setContentTitle(alertTitle)
            .setContentText(shortActionAdvice)
            .setStyle(NotificationCompat.BigTextStyle().bigText(expandedText))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(
                if (isHighRisk) NotificationCompat.CATEGORY_ALARM
                else NotificationCompat.CATEGORY_RECOMMENDATION
            )
            .setDefaults(NotificationCompat.DEFAULT_ALL)
            .setAutoCancel(true)
            .setContentIntent(pendingIntent)
            .build()

        val notificationManager = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
            ?: return
        val notificationId = ALERT_NOTIFICATION_BASE_ID + (result.id.takeIf { it > 0 } ?: (System.currentTimeMillis() % 10000).toInt())
        notificationManager.notify(notificationId, warningNotification)
    }

    private fun ensureAlertChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val manager = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
            if (manager.getNotificationChannel(ALERT_CHANNEL_ID) != null) return

            val channel = NotificationChannel(
                ALERT_CHANNEL_ID,
                getString(R.string.channel_scam_alerts_name),
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = getString(R.string.channel_scam_alerts_desc)
                enableLights(true)
                enableVibration(true)
            }
            manager.createNotificationChannel(channel)
        }
    }

    companion object {
        private const val TAG = "ScamNotificationListener"
        private const val ALERT_CHANNEL_ID = "salticor_scam_alerts"
        private const val ALERT_NOTIFICATION_BASE_ID = 4100
        private const val DEDUP_WINDOW_MS = 20_000L
        private const val TWO_MINUTES_MS = 120_000L
    }
}
