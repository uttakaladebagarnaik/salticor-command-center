package com.salticor.sentinel

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.media.AudioAttributes
import android.media.MediaPlayer
import android.net.Uri
import android.os.Build
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat

/**
 * Shared Cyber-Alert Siren notification and direct MediaPlayer fallback helper
 * used by both ScamNotificationListener (live interceptions) and MainActivity
 * (Simulate Scam verification).
 */
object CyberSirenAlertHelper {

    private const val TAG = "CyberSirenAlertHelper"
    const val SIREN_CHANNEL_ID = "salticor_critical_siren_v2"
    private const val LEGACY_CHANNEL_ID = "salticor_scam_alerts"
    private const val ALERT_NOTIFICATION_BASE_ID = 4100

    private val SIREN_VIBRATION_PATTERN = longArrayOf(0, 400, 150, 400, 150, 600)

    private val playerLock = Any()
    private var activePlayer: MediaPlayer? = null

    fun ensureSirenChannel(context: Context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val appCtx = context.applicationContext
        val manager = appCtx.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
            ?: return

        // Remove legacy channel if upgrading from an older install so Settings shows one clean channel.
        runCatching {
            if (manager.getNotificationChannel(LEGACY_CHANNEL_ID) != null) {
                manager.deleteNotificationChannel(LEGACY_CHANNEL_ID)
            }
        }

        if (manager.getNotificationChannel(SIREN_CHANNEL_ID) != null) return

        val sirenUri = buildSirenUri(appCtx)
        val audioAttributes = AudioAttributes.Builder()
            .setUsage(AudioAttributes.USAGE_ALARM)
            .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
            .build()

        val channel = NotificationChannel(
            SIREN_CHANNEL_ID,
            appCtx.getString(R.string.channel_scam_alerts_name),
            NotificationManager.IMPORTANCE_HIGH
        ).apply {
            description = appCtx.getString(R.string.channel_scam_alerts_desc)
            setSound(sirenUri, audioAttributes)
            enableVibration(true)
            vibrationPattern = SIREN_VIBRATION_PATTERN
            enableLights(true)
            lightColor = ContextCompat.getColor(appCtx, R.color.risk_high)
            lockscreenVisibility = Notification.VISIBILITY_PUBLIC
        }
        manager.createNotificationChannel(channel)
    }

    fun triggerScamAlert(
        context: Context,
        sourceLabel: String,
        scamType: String,
        riskLevel: String,
        warningEnglish: String,
        reportId: Int = 0
    ) {
        val appCtx = context.applicationContext
        ensureSirenChannel(appCtx)

        val isHighRisk = riskLevel.equals("HIGH_RISK", ignoreCase = true)
        if (isHighRisk) {
            playSirenFallback(appCtx)
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                appCtx,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                Log.w(TAG, "POST_NOTIFICATIONS not granted; siren played without status bar banner.")
                return
            }
        }

        val tapIntent = Intent(appCtx, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val requestCode = if (reportId > 0) reportId else (System.currentTimeMillis() % 10000).toInt()
        val pendingIntent = PendingIntent.getActivity(
            appCtx,
            requestCode,
            tapIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val alertTitle = if (isHighRisk) {
            "CRITICAL SCAM SIREN ($sourceLabel): $scamType"
        } else {
            "SUSPICIOUS ALERT ($sourceLabel): $scamType"
        }
        val shortAdvice = "DO NOT click the link or install any APK. Tap for SALTICOR safety details."
        val expandedText = warningEnglish.takeIf { it.isNotBlank() } ?: shortAdvice
        val accentColor = ContextCompat.getColor(
            appCtx,
            if (isHighRisk) R.color.risk_high else R.color.risk_suspicious
        )

        val notification = NotificationCompat.Builder(appCtx, SIREN_CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_warning_alert)
            .setColor(accentColor)
            .setContentTitle(alertTitle)
            .setContentText(shortAdvice)
            .setStyle(NotificationCompat.BigTextStyle().bigText(expandedText))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(
                if (isHighRisk) NotificationCompat.CATEGORY_ALARM
                else NotificationCompat.CATEGORY_RECOMMENDATION
            )
            .setSound(buildSirenUri(appCtx))
            .setVibrate(SIREN_VIBRATION_PATTERN)
            .setLights(accentColor, 500, 500)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setAutoCancel(true)
            .setContentIntent(pendingIntent)
            .build()

        val manager = appCtx.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
            ?: return
        val notificationId = ALERT_NOTIFICATION_BASE_ID + requestCode
        manager.notify(notificationId, notification)
    }

    fun playSirenFallback(context: Context) {
        val appCtx = context.applicationContext
        try {
            synchronized(playerLock) {
                releaseActivePlayerLocked()
                val player = MediaPlayer.create(appCtx, R.raw.salticor_alert) ?: return
                activePlayer = player
                player.setOnCompletionListener { mp ->
                    synchronized(playerLock) {
                        if (activePlayer === mp) {
                            activePlayer = null
                        }
                    }
                    runCatching { mp.release() }
                }
                player.setOnErrorListener { mp, _, _ ->
                    synchronized(playerLock) {
                        if (activePlayer === mp) {
                            activePlayer = null
                        }
                    }
                    runCatching { mp.release() }
                    true
                }
                player.start()
            }
        } catch (ex: Exception) {
            Log.w(TAG, "Direct siren playback failed: ${ex.message}")
        }
    }

    private fun releaseActivePlayerLocked() {
        val current = activePlayer ?: return
        activePlayer = null
        runCatching {
            if (current.isPlaying) {
                current.stop()
            }
        }
        runCatching { current.release() }
    }

    private fun buildSirenUri(context: Context): Uri {
        return Uri.parse("android.resource://${context.packageName}/${R.raw.salticor_alert}")
    }
}
