package com.salticor.sentinel

import android.Manifest
import android.annotation.SuppressLint
import android.app.Notification
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.location.Address
import android.location.Geocoder
import android.location.Location
import android.location.LocationManager
import android.os.Build
import android.os.CancellationSignal
import android.provider.Telephony
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import android.util.Log
import androidx.core.content.ContextCompat
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

data class LocationSnapshot(
    val location: Location?,
    val area: String
)

/**
 * Background NotificationListenerService that intercepts incoming notifications from
 * WhatsApp, SMS, Telegram, and browsers, applies a strict on-device privacy filter,
 * acquires indoor/outdoor location + reverse-geocoded locality, reports telemetry to
 * SALTICOR Command Center, triggers the cyber-siren alert on risky messages, and
 * broadcasts verification updates to MainActivity.
 */
class ScamNotificationListener : NotificationListenerService() {

    private val telemetryExecutor = Executors.newCachedThreadPool()
    private val locationCallbackExecutor = Executors.newSingleThreadExecutor()
    private val recentHashes = ConcurrentHashMap<String, Long>()

    override fun onCreate() {
        super.onCreate()
        SentinelLogStore.init(applicationContext)
        CyberSirenAlertHelper.ensureSirenChannel(applicationContext)
    }

    override fun onDestroy() {
        telemetryExecutor.shutdownNow()
        locationCallbackExecutor.shutdownNow()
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

        telemetryExecutor.execute {
            val snapshot = resolveLocationSnapshot(applicationContext, locationCallbackExecutor)
            val location = snapshot.location
            val lat = location?.latitude
            val lon = location?.longitude
            val resolvedArea = snapshot.area

            val localId = SentinelLogStore.recordPending(
                context = applicationContext,
                channel = channel,
                packageName = sourcePkg,
                capturedText = extractedText,
                matchedRule = matchedRule,
                capturedLatitude = lat,
                capturedLongitude = lon,
                capturedArea = resolvedArea,
                locationProvider = location?.provider
            )

            broadcastThreatEvent(
                context = applicationContext,
                localId = localId,
                snippet = extractedText.take(320),
                latitude = lat,
                longitude = lon,
                area = resolvedArea,
                serverStatus = "SENDING TO SERVER...",
                syncState = SyncState.PENDING
            )

            ThreatApiClient.scanThreatAsync(
                text = extractedText,
                latitude = lat,
                longitude = lon,
                area = resolvedArea,
                onSuccess = { result ->
                    SentinelLogStore.markPinned(applicationContext, localId, result)
                    val statusMsg = if (result.httpStatusCode == 200) {
                        "200 OK - PINNED TO MAP"
                    } else {
                        "${result.httpStatusCode} OK - PINNED TO MAP"
                    }
                    broadcastThreatEvent(
                        context = applicationContext,
                        localId = localId,
                        snippet = extractedText.take(320),
                        latitude = lat ?: result.latitude,
                        longitude = lon ?: result.longitude,
                        area = result.wardArea,
                        serverStatus = statusMsg,
                        syncState = SyncState.PINNED
                    )
                    if (result.riskLevel == "HIGH_RISK" || result.riskLevel == "SUSPICIOUS") {
                        CyberSirenAlertHelper.triggerScamAlert(
                            context = applicationContext,
                            sourceLabel = channel.displayName,
                            scamType = result.scamType,
                            riskLevel = result.riskLevel,
                            warningEnglish = result.warningEnglish,
                            reportId = result.id
                        )
                    }
                },
                onError = { errorMsg ->
                    Log.w(TAG, "Threat telemetry upload failed: $errorMsg")
                    SentinelLogStore.markFailed(applicationContext, localId, errorMsg)
                    broadcastThreatEvent(
                        context = applicationContext,
                        localId = localId,
                        snippet = extractedText.take(320),
                        latitude = lat,
                        longitude = lon,
                        area = resolvedArea,
                        serverStatus = errorMsg,
                        syncState = SyncState.FAILED
                    )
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

    companion object {
        private const val TAG = "ScamNotificationListener"
        private const val DEDUP_WINDOW_MS = 20_000L
        private const val FRESH_LOCATION_MAX_AGE_MS = 60_000L
        private const val CURRENT_LOCATION_TIMEOUT_MS = 3_000L
        private const val GEOCODER_TIMEOUT_MS = 2_000L

        const val ACTION_THREAT_EVENT = "com.salticor.sentinel.ACTION_THREAT_EVENT"
        const val EXTRA_LOCAL_ID = "extra_local_id"
        const val EXTRA_MESSAGE_SNIPPET = "extra_message_snippet"
        const val EXTRA_LATITUDE = "extra_latitude"
        const val EXTRA_LONGITUDE = "extra_longitude"
        const val EXTRA_AREA = "extra_area"
        const val EXTRA_SERVER_STATUS = "extra_server_status"
        const val EXTRA_SYNC_STATE = "extra_sync_state"

        fun broadcastThreatEvent(
            context: Context,
            localId: String,
            snippet: String,
            latitude: Double?,
            longitude: Double?,
            area: String,
            serverStatus: String,
            syncState: SyncState
        ) {
            val appCtx = context.applicationContext
            val intent = Intent(ACTION_THREAT_EVENT).apply {
                setPackage(appCtx.packageName)
                putExtra(EXTRA_LOCAL_ID, localId)
                putExtra(EXTRA_MESSAGE_SNIPPET, snippet)
                if (latitude != null && longitude != null) {
                    putExtra(EXTRA_LATITUDE, latitude)
                    putExtra(EXTRA_LONGITUDE, longitude)
                }
                putExtra(EXTRA_AREA, area)
                putExtra(EXTRA_SERVER_STATUS, serverStatus)
                putExtra(EXTRA_SYNC_STATE, syncState.name)
            }
            appCtx.sendBroadcast(intent)
        }

        fun resolveLocationSnapshot(
            context: Context,
            callbackExecutor: Executor
        ): LocationSnapshot {
            val appCtx = context.applicationContext
            val location = resolveReliableLocation(appCtx, callbackExecutor)
            val area = if (location != null) {
                reverseGeocodeArea(appCtx, location.latitude, location.longitude)
            } else {
                ThreatApiClient.AREA_LIVE_SENTINEL
            }
            return LocationSnapshot(location = location, area = area)
        }

        /**
         * Resolves device coordinates reliably indoors and outdoors:
         * 1. Scans FUSED_PROVIDER (API 31+), NETWORK_PROVIDER (Wi-Fi/Cell), GPS_PROVIDER,
         *    and PASSIVE_PROVIDER for the most recent non-null lastKnownLocation.
         * 2. If missing or older than 60s on Android 11+ (API 30+), requests a fresh fix via
         *    LocationManager.getCurrentLocation(...) with a strict 3-second timeout.
         */
        @SuppressLint("MissingPermission")
        private fun resolveReliableLocation(
            context: Context,
            callbackExecutor: Executor
        ): Location? {
            val hasFine = ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.ACCESS_FINE_LOCATION
            ) == PackageManager.PERMISSION_GRANTED
            val hasCoarse = ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.ACCESS_COARSE_LOCATION
            ) == PackageManager.PERMISSION_GRANTED

            if (!hasFine && !hasCoarse) return null

            val locationManager = context.getSystemService(Context.LOCATION_SERVICE) as? LocationManager
                ?: return null

            val lastKnown = getMostRecentLastKnownLocation(locationManager, hasFine)
            val isFresh = lastKnown != null &&
                (System.currentTimeMillis() - lastKnown.time) <= FRESH_LOCATION_MAX_AGE_MS

            if (isFresh) {
                return lastKnown
            }

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val freshLocation = fetchCurrentLocationWithTimeout(
                    locationManager,
                    hasFine,
                    callbackExecutor
                )
                if (freshLocation != null) {
                    return freshLocation
                }
            }

            return lastKnown
        }

        @SuppressLint("MissingPermission")
        private fun getMostRecentLastKnownLocation(
            locationManager: LocationManager,
            hasFine: Boolean
        ): Location? {
            val providers = buildList {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    add(LocationManager.FUSED_PROVIDER)
                }
                add(LocationManager.NETWORK_PROVIDER)
                if (hasFine) {
                    add(LocationManager.GPS_PROVIDER)
                }
                add(LocationManager.PASSIVE_PROVIDER)
            }

            var mostRecent: Location? = null
            for (provider in providers) {
                val candidate = runCatching {
                    locationManager.getLastKnownLocation(provider)
                }.getOrNull() ?: continue

                if (isMoreRecentLocation(candidate, mostRecent)) {
                    mostRecent = candidate
                }
            }
            return mostRecent
        }

        private fun isMoreRecentLocation(candidate: Location, currentBest: Location?): Boolean {
            if (currentBest == null) return true
            val timeDelta = candidate.time - currentBest.time
            if (timeDelta > 15_000L) return true
            if (timeDelta < -15_000L) return false
            return candidate.accuracy < currentBest.accuracy
        }

        @SuppressLint("MissingPermission")
        private fun fetchCurrentLocationWithTimeout(
            locationManager: LocationManager,
            hasFine: Boolean,
            callbackExecutor: Executor
        ): Location? {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return null

            val preferredProviders = buildList {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
                    runCatching { locationManager.hasProvider(LocationManager.FUSED_PROVIDER) }.getOrDefault(false) &&
                    runCatching { locationManager.isProviderEnabled(LocationManager.FUSED_PROVIDER) }.getOrDefault(false)
                ) {
                    add(LocationManager.FUSED_PROVIDER)
                }
                if (runCatching { locationManager.isProviderEnabled(LocationManager.NETWORK_PROVIDER) }.getOrDefault(false)) {
                    add(LocationManager.NETWORK_PROVIDER)
                }
                if (hasFine &&
                    runCatching { locationManager.isProviderEnabled(LocationManager.GPS_PROVIDER) }.getOrDefault(false)
                ) {
                    add(LocationManager.GPS_PROVIDER)
                }
            }

            if (preferredProviders.isEmpty()) return null

            val deadlineMs = System.currentTimeMillis() + CURRENT_LOCATION_TIMEOUT_MS
            for (provider in preferredProviders) {
                val remainingMs = deadlineMs - System.currentTimeMillis()
                if (remainingMs <= 150L) break

                val resultRef = AtomicReference<Location?>(null)
                val latch = CountDownLatch(1)
                val cancellationSignal = CancellationSignal()

                try {
                    locationManager.getCurrentLocation(
                        provider,
                        cancellationSignal,
                        callbackExecutor
                    ) { loc ->
                        resultRef.set(loc)
                        latch.countDown()
                    }

                    val completed = latch.await(remainingMs, TimeUnit.MILLISECONDS)
                    if (!completed) {
                        cancellationSignal.cancel()
                    }

                    val loc = resultRef.get()
                    if (loc != null) {
                        return loc
                    }
                } catch (ex: Exception) {
                    cancellationSignal.cancel()
                    Log.w(TAG, "getCurrentLocation failed for provider $provider: ${ex.message}")
                }
            }
            return null
        }

        private fun reverseGeocodeArea(
            context: Context,
            latitude: Double,
            longitude: Double
        ): String {
            return try {
                if (!Geocoder.isPresent()) return ThreatApiClient.AREA_LIVE_SENTINEL
                val geocoder = Geocoder(context.applicationContext, Locale.getDefault())

                val address: Address? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    val resultRef = AtomicReference<Address?>(null)
                    val latch = CountDownLatch(1)
                    geocoder.getFromLocation(
                        latitude,
                        longitude,
                        1,
                        object : Geocoder.GeocodeListener {
                            override fun onGeocode(addresses: MutableList<Address>) {
                                resultRef.set(addresses.firstOrNull())
                                latch.countDown()
                            }

                            override fun onError(errorMessage: String?) {
                                latch.countDown()
                            }
                        }
                    )
                    latch.await(GEOCODER_TIMEOUT_MS, TimeUnit.MILLISECONDS)
                    resultRef.get()
                } else {
                    @Suppress("DEPRECATION")
                    geocoder.getFromLocation(latitude, longitude, 1)?.firstOrNull()
                }

                val localityName = listOfNotNull(
                    address?.locality,
                    address?.subLocality,
                    address?.subAdminArea,
                    address?.adminArea
                )
                    .map { it.trim() }
                    .firstOrNull { it.isNotEmpty() }

                localityName ?: ThreatApiClient.AREA_LIVE_SENTINEL
            } catch (ex: Exception) {
                Log.w(TAG, "Reverse geocoding skipped: ${ex.message}")
                ThreatApiClient.AREA_LIVE_SENTINEL
            }
        }
    }
}
