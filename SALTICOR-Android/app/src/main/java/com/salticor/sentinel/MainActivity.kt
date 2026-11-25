package com.salticor.sentinel

import android.Manifest
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.location.LocationManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.view.View
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import androidx.recyclerview.widget.LinearLayoutManager
import com.salticor.sentinel.databinding.ActivityMainBinding
import kotlinx.coroutines.launch
import java.util.Locale
import java.util.concurrent.Executors

/**
 * SALTICOR Sentinel main cyber-defense dashboard.
 * Provides 1-tap setup for Notification Listener and GPS permissions,
 * receives live threat broadcasts, includes a 1-tap Simulate Scam siren test,
 * and displays intercepted snippets, exact GPS coordinates, and server sync status.
 */
class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private val threatLogAdapter = ThreatLogAdapter()

    private val simulationExecutor = Executors.newSingleThreadExecutor()
    private val locationCallbackExecutor = Executors.newSingleThreadExecutor()

    private var requestedLocationOnce = false
    private var requestedAlertPermOnce = false
    private var isReceiverRegistered = false

    private val threatBroadcastReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action != ScamNotificationListener.ACTION_THREAT_EVENT) return

            SentinelLogStore.reloadFromStorage(applicationContext)

            val snippet = intent.getStringExtra(ScamNotificationListener.EXTRA_MESSAGE_SNIPPET)
                ?.replace("\n", " ")
                ?.take(70)
                .orEmpty()
            val hasLat = intent.hasExtra(ScamNotificationListener.EXTRA_LATITUDE)
            val hasLon = intent.hasExtra(ScamNotificationListener.EXTRA_LONGITUDE)
            val coordsText = if (hasLat && hasLon) {
                val lat = intent.getDoubleExtra(ScamNotificationListener.EXTRA_LATITUDE, 0.0)
                val lon = intent.getDoubleExtra(ScamNotificationListener.EXTRA_LONGITUDE, 0.0)
                String.format(Locale.US, "%.6f, %.6f", lat, lon)
            } else {
                "Unavailable"
            }
            val area = intent.getStringExtra(ScamNotificationListener.EXTRA_AREA).orEmpty()
            val status = intent.getStringExtra(ScamNotificationListener.EXTRA_SERVER_STATUS)
                ?: "PROCESSING"
            val syncState = intent.getStringExtra(ScamNotificationListener.EXTRA_SYNC_STATE)

            val areaSuffix = if (area.isNotBlank()) " ($area)" else ""
            binding.tvLiveBroadcastBanner.visibility = View.VISIBLE
            binding.tvLiveBroadcastBanner.text =
                "LIVE EVENT: \"$snippet\" | Lat, Lon: $coordsText$areaSuffix | Status: $status"

            when (syncState) {
                SyncState.PINNED.name -> {
                    binding.tvLiveBroadcastBanner.setBackgroundResource(R.drawable.bg_pill_active)
                    binding.tvLiveBroadcastBanner.setTextColor(getColor(R.color.status_active))
                }
                SyncState.FAILED.name -> {
                    binding.tvLiveBroadcastBanner.setBackgroundResource(R.drawable.bg_pill_inactive)
                    binding.tvLiveBroadcastBanner.setTextColor(getColor(R.color.status_warn))
                }
                else -> {
                    binding.tvLiveBroadcastBanner.setBackgroundResource(R.drawable.bg_pill_cyan)
                    binding.tvLiveBroadcastBanner.setTextColor(getColor(R.color.accent_cyan))
                }
            }
        }
    }

    private val locationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) {
        requestedLocationOnce = true
        refreshPermissionIndicators()
    }

    private val alertPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) {
        requestedAlertPermOnce = true
        refreshPermissionIndicators()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        SentinelLogStore.init(applicationContext)
        CyberSirenAlertHelper.ensureSirenChannel(applicationContext)
        applySystemBarInsets()
        setupThreatLogList()
        setupButtons()
        observeThreatLogs()
        refreshPermissionIndicators()
    }

    override fun onStart() {
        super.onStart()
        registerThreatReceiver()
        SentinelLogStore.reloadFromStorage(applicationContext)
    }

    override fun onStop() {
        unregisterThreatReceiver()
        super.onStop()
    }

    override fun onResume() {
        super.onResume()
        refreshPermissionIndicators()
        SentinelLogStore.reloadFromStorage(applicationContext)
    }

    override fun onDestroy() {
        simulationExecutor.shutdownNow()
        locationCallbackExecutor.shutdownNow()
        super.onDestroy()
    }

    private fun registerThreatReceiver() {
        if (isReceiverRegistered) return
        val filter = IntentFilter(ScamNotificationListener.ACTION_THREAT_EVENT)
        ContextCompat.registerReceiver(
            this,
            threatBroadcastReceiver,
            filter,
            ContextCompat.RECEIVER_NOT_EXPORTED
        )
        isReceiverRegistered = true
    }

    private fun unregisterThreatReceiver() {
        if (!isReceiverRegistered) return
        runCatching { unregisterReceiver(threatBroadcastReceiver) }
        isReceiverRegistered = false
    }

    private fun applySystemBarInsets() {
        val baseLeft = binding.mainContainer.paddingLeft
        val baseTop = binding.mainContainer.paddingTop
        val baseRight = binding.mainContainer.paddingRight
        val baseBottom = binding.mainContainer.paddingBottom

        ViewCompat.setOnApplyWindowInsetsListener(binding.rootScrollView) { _, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            binding.mainContainer.setPadding(
                baseLeft + bars.left,
                baseTop + bars.top,
                baseRight + bars.right,
                baseBottom + bars.bottom
            )
            insets
        }
    }

    private fun setupThreatLogList() {
        binding.rvThreatLogs.apply {
            layoutManager = LinearLayoutManager(this@MainActivity)
            adapter = threatLogAdapter
            itemAnimator = null
        }
    }

    private fun setupButtons() {
        binding.btnNotificationSettings.setOnClickListener {
            startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
        }

        binding.btnLocationPermission.setOnClickListener {
            handleLocationActionClick()
        }

        binding.btnAlertPermission.setOnClickListener {
            handleAlertPermissionClick()
        }

        binding.btnSimulateScam.setOnClickListener {
            triggerSimulatedScamTest()
        }

        binding.btnClearLogs.setOnClickListener {
            SentinelLogStore.clearAll(applicationContext)
            binding.tvLiveBroadcastBanner.visibility = View.GONE
        }
    }

    private fun triggerSimulatedScamTest() {
        binding.btnSimulateScam.isEnabled = false
        val appCtx = applicationContext
        val sampleScamText =
            "OD-RTO Notice: Pending Traffic Challan Rs 1500. Pay via mParivahan_Challan.apk at http://rto-challan-odisha.xyz"

        // Fire the emergency cyber-siren notification + MediaPlayer siren immediately on user test tap.
        CyberSirenAlertHelper.triggerScamAlert(
            context = appCtx,
            sourceLabel = "SIMULATED",
            scamType = "Fake RTO Challan APK",
            riskLevel = "HIGH_RISK",
            warningEnglish = "HIGH RISK: Fake RTO e-Challan scam simulation. Never install .apk files or pay links from WhatsApp/SMS.",
            reportId = 999
        )

        simulationExecutor.execute {
            val snapshot = ScamNotificationListener.resolveLocationSnapshot(appCtx, locationCallbackExecutor)
            val lat = snapshot.location?.latitude
            val lon = snapshot.location?.longitude
            val area = snapshot.area

            val localId = SentinelLogStore.recordPending(
                context = appCtx,
                channel = MonitoredChannel.WHATSAPP,
                packageName = packageName,
                capturedText = sampleScamText,
                matchedRule = "Simulated High-Risk Scam",
                capturedLatitude = lat,
                capturedLongitude = lon,
                capturedArea = area,
                locationProvider = snapshot.location?.provider
            )

            ScamNotificationListener.broadcastThreatEvent(
                context = appCtx,
                localId = localId,
                snippet = sampleScamText,
                latitude = lat,
                longitude = lon,
                area = area,
                serverStatus = "SENDING TO SERVER...",
                syncState = SyncState.PENDING
            )

            ThreatApiClient.scanThreatAsync(
                text = sampleScamText,
                latitude = lat,
                longitude = lon,
                area = area,
                onSuccess = { result ->
                    SentinelLogStore.markPinned(appCtx, localId, result)
                    val statusMsg = if (result.httpStatusCode == 200) {
                        "200 OK - PINNED TO MAP"
                    } else {
                        "${result.httpStatusCode} OK - PINNED TO MAP"
                    }
                    ScamNotificationListener.broadcastThreatEvent(
                        context = appCtx,
                        localId = localId,
                        snippet = sampleScamText,
                        latitude = lat ?: result.latitude,
                        longitude = lon ?: result.longitude,
                        area = result.wardArea,
                        serverStatus = statusMsg,
                        syncState = SyncState.PINNED
                    )
                    runOnUiThread {
                        if (!isFinishing && !isDestroyed) {
                            binding.btnSimulateScam.isEnabled = true
                        }
                    }
                },
                onError = { errorMsg ->
                    SentinelLogStore.markFailed(appCtx, localId, errorMsg)
                    ScamNotificationListener.broadcastThreatEvent(
                        context = appCtx,
                        localId = localId,
                        snippet = sampleScamText,
                        latitude = lat,
                        longitude = lon,
                        area = area,
                        serverStatus = errorMsg,
                        syncState = SyncState.FAILED
                    )
                    runOnUiThread {
                        if (!isFinishing && !isDestroyed) {
                            binding.btnSimulateScam.isEnabled = true
                        }
                    }
                }
            )
        }
    }

    private fun observeThreatLogs() {
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                SentinelLogStore.logs.collect { entries ->
                    threatLogAdapter.submitList(entries)

                    val hasLogs = entries.isNotEmpty()
                    binding.rvThreatLogs.visibility = if (hasLogs) View.VISIBLE else View.GONE
                    binding.layoutEmptyLogs.visibility = if (hasLogs) View.GONE else View.VISIBLE
                    binding.btnClearLogs.visibility = if (hasLogs) View.VISIBLE else View.GONE

                    binding.tvInterceptedCount.text = entries.size.toString()
                    binding.tvPinnedCount.text = entries.count { it.syncState == SyncState.PINNED }.toString()
                }
            }
        }
    }

    private fun handleLocationActionClick() {
        val hasFine = hasPermission(Manifest.permission.ACCESS_FINE_LOCATION)
        val hasCoarse = hasPermission(Manifest.permission.ACCESS_COARSE_LOCATION)

        if (hasFine || hasCoarse) {
            if (!isDeviceLocationEnabled()) {
                startActivity(Intent(Settings.ACTION_LOCATION_SOURCE_SETTINGS))
            } else {
                openAppSettings()
            }
            return
        }

        val showRationale = shouldShowRequestPermissionRationale(Manifest.permission.ACCESS_FINE_LOCATION) ||
            shouldShowRequestPermissionRationale(Manifest.permission.ACCESS_COARSE_LOCATION)

        if (!requestedLocationOnce || showRationale) {
            locationPermissionLauncher.launch(
                arrayOf(
                    Manifest.permission.ACCESS_FINE_LOCATION,
                    Manifest.permission.ACCESS_COARSE_LOCATION
                )
            )
        } else {
            openAppSettings()
        }
    }

    private fun handleAlertPermissionClick() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            openAppSettings()
            return
        }

        if (hasPermission(Manifest.permission.POST_NOTIFICATIONS)) {
            openAppSettings()
            return
        }

        val showRationale = shouldShowRequestPermissionRationale(Manifest.permission.POST_NOTIFICATIONS)
        if (!requestedAlertPermOnce || showRationale) {
            alertPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else {
            openAppSettings()
        }
    }

    private fun openAppSettings() {
        val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
            data = Uri.fromParts("package", packageName, null)
        }
        startActivity(intent)
    }

    private fun refreshPermissionIndicators() {
        val listenerEnabled = isNotificationListenerEnabled()
        val hasFine = hasPermission(Manifest.permission.ACCESS_FINE_LOCATION)
        val hasCoarse = hasPermission(Manifest.permission.ACCESS_COARSE_LOCATION)
        val gpsHardwareEnabled = isDeviceLocationEnabled()
        val alertsGranted = Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
            hasPermission(Manifest.permission.POST_NOTIFICATIONS)

        // 1. Notification Listener status
        if (listenerEnabled) {
            binding.tvListenerStatus.text = getString(R.string.status_active)
            binding.tvListenerStatus.setBackgroundResource(R.drawable.bg_pill_active)
            binding.tvListenerStatus.setTextColor(getColor(R.color.status_active))
            binding.btnNotificationSettings.text = getString(R.string.btn_enabled_listener)
        } else {
            binding.tvListenerStatus.text = getString(R.string.status_action_required)
            binding.tvListenerStatus.setBackgroundResource(R.drawable.bg_pill_inactive)
            binding.tvListenerStatus.setTextColor(getColor(R.color.status_warn))
            binding.btnNotificationSettings.text = getString(R.string.btn_enable_listener)
        }

        // 2. GPS Location status
        when {
            (hasFine || hasCoarse) && gpsHardwareEnabled -> {
                binding.tvLocationStatus.text = if (hasFine) {
                    getString(R.string.status_active)
                } else {
                    getString(R.string.status_coarse_only)
                }
                binding.tvLocationStatus.setBackgroundResource(
                    if (hasFine) R.drawable.bg_pill_active else R.drawable.bg_pill_inactive
                )
                binding.tvLocationStatus.setTextColor(
                    getColor(if (hasFine) R.color.status_active else R.color.status_warn)
                )
                binding.tvLocationDesc.text = getString(R.string.desc_location_perm)
                binding.btnLocationPermission.text = getString(R.string.btn_location_settings)
            }

            (hasFine || hasCoarse) && !gpsHardwareEnabled -> {
                binding.tvLocationStatus.text = "GPS OFF"
                binding.tvLocationStatus.setBackgroundResource(R.drawable.bg_pill_inactive)
                binding.tvLocationStatus.setTextColor(getColor(R.color.status_warn))
                binding.tvLocationDesc.text = "Permission granted, but device GPS is turned off."
                binding.btnLocationPermission.text = getString(R.string.btn_location_settings)
            }

            else -> {
                binding.tvLocationStatus.text = getString(R.string.status_action_required)
                binding.tvLocationStatus.setBackgroundResource(R.drawable.bg_pill_inactive)
                binding.tvLocationStatus.setTextColor(getColor(R.color.status_warn))
                binding.tvLocationDesc.text = getString(R.string.desc_location_perm)
                binding.btnLocationPermission.text = getString(R.string.btn_grant_location)
            }
        }

        // 3. Alert Notification Banner status (Android 13+)
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            binding.layoutAlertPermSection.visibility = View.GONE
        } else {
            binding.layoutAlertPermSection.visibility = View.VISIBLE
            if (alertsGranted) {
                binding.tvAlertPermStatus.text = getString(R.string.status_active)
                binding.tvAlertPermStatus.setBackgroundResource(R.drawable.bg_pill_active)
                binding.tvAlertPermStatus.setTextColor(getColor(R.color.status_active))
                binding.btnAlertPermission.text = getString(R.string.btn_enabled_listener)
            } else {
                binding.tvAlertPermStatus.text = getString(R.string.status_action_required)
                binding.tvAlertPermStatus.setBackgroundResource(R.drawable.bg_pill_inactive)
                binding.tvAlertPermStatus.setTextColor(getColor(R.color.status_warn))
                binding.btnAlertPermission.text = getString(R.string.btn_grant_alerts)
            }
        }

        // Overall Hero Shield badge
        val fullyArmed = listenerEnabled && (hasFine || hasCoarse) && alertsGranted
        if (fullyArmed) {
            binding.tvOverallShieldStatus.text = "SHIELD ARMED"
            binding.tvOverallShieldStatus.setBackgroundResource(R.drawable.bg_pill_active)
            binding.tvOverallShieldStatus.setTextColor(getColor(R.color.status_active))
        } else {
            binding.tvOverallShieldStatus.text = getString(R.string.status_action_required)
            binding.tvOverallShieldStatus.setBackgroundResource(R.drawable.bg_pill_inactive)
            binding.tvOverallShieldStatus.setTextColor(getColor(R.color.status_warn))
        }
    }

    private fun isNotificationListenerEnabled(): Boolean {
        return NotificationManagerCompat.getEnabledListenerPackages(this).contains(packageName)
    }

    private fun isDeviceLocationEnabled(): Boolean {
        val locationManager = getSystemService(Context.LOCATION_SERVICE) as? LocationManager
            ?: return false
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            locationManager.isLocationEnabled
        } else {
            locationManager.isProviderEnabled(LocationManager.GPS_PROVIDER) ||
                locationManager.isProviderEnabled(LocationManager.NETWORK_PROVIDER)
        }
    }

    private fun hasPermission(permission: String): Boolean {
        return ContextCompat.checkSelfPermission(this, permission) == PackageManager.PERMISSION_GRANTED
    }
}
