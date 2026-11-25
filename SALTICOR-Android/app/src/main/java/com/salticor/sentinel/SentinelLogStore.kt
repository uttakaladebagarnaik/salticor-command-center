package com.salticor.sentinel

import android.content.Context
import android.content.SharedPreferences
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

enum class SyncState {
    PENDING,
    PINNED,
    FAILED
}

data class ThreatLogEntry(
    val localId: String,
    val sourceLabel: String,
    val packageName: String,
    val capturedText: String,
    val matchedRule: String,
    val createdAtMillis: Long,
    val syncState: SyncState,
    val capturedLatitude: Double? = null,
    val capturedLongitude: Double? = null,
    val capturedArea: String? = null,
    val locationProvider: String? = null,
    val httpStatusCode: Int? = null,
    val reportId: Int? = null,
    val riskLevel: String? = null,
    val riskScore: Int? = null,
    val scamType: String? = null,
    val warningEnglish: String? = null,
    val latitude: Double? = null,
    val longitude: Double? = null,
    val wardArea: String? = null,
    val errorMessage: String? = null
)

/**
 * Thread-safe local store backed by SharedPreferences and StateFlow so both
 * background listener broadcasts and MainActivity display live threat verification logs.
 */
object SentinelLogStore {

    private const val PREFS_NAME = "salticor_sentinel_prefs"
    private const val KEY_THREAT_LOGS = "threat_logs_json"
    private const val MAX_LOG_ENTRIES = 50

    private val lock = Any()
    private var prefs: SharedPreferences? = null

    private val _logs = MutableStateFlow<List<ThreatLogEntry>>(emptyList())
    val logs: StateFlow<List<ThreatLogEntry>> = _logs.asStateFlow()

    fun init(context: Context) {
        synchronized(lock) {
            if (prefs == null) {
                prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                _logs.value = readFromPrefs()
            }
        }
    }

    fun reloadFromStorage(context: Context) {
        init(context)
        synchronized(lock) {
            _logs.value = readFromPrefs()
        }
    }

    fun recordPending(
        context: Context,
        channel: MonitoredChannel,
        packageName: String,
        capturedText: String,
        matchedRule: String,
        capturedLatitude: Double?,
        capturedLongitude: Double?,
        capturedArea: String,
        locationProvider: String?
    ): String {
        init(context)
        val localId = UUID.randomUUID().toString()
        val entry = ThreatLogEntry(
            localId = localId,
            sourceLabel = channel.displayName,
            packageName = packageName,
            capturedText = capturedText.take(320),
            matchedRule = matchedRule,
            createdAtMillis = System.currentTimeMillis(),
            syncState = SyncState.PENDING,
            capturedLatitude = capturedLatitude,
            capturedLongitude = capturedLongitude,
            capturedArea = capturedArea,
            locationProvider = locationProvider
        )
        synchronized(lock) {
            val updated = (listOf(entry) + _logs.value).take(MAX_LOG_ENTRIES)
            persistAndEmit(updated)
        }
        return localId
    }

    fun markPinned(context: Context, localId: String, result: ScanApiResult) {
        init(context)
        synchronized(lock) {
            val updated = _logs.value.map { item ->
                if (item.localId == localId) {
                    item.copy(
                        syncState = SyncState.PINNED,
                        httpStatusCode = result.httpStatusCode,
                        reportId = result.id,
                        riskLevel = result.riskLevel,
                        riskScore = result.riskScore,
                        scamType = result.scamType,
                        warningEnglish = result.warningEnglish,
                        latitude = result.latitude,
                        longitude = result.longitude,
                        wardArea = result.wardArea,
                        errorMessage = null
                    )
                } else {
                    item
                }
            }
            persistAndEmit(updated)
        }
    }

    fun markFailed(context: Context, localId: String, error: String) {
        init(context)
        synchronized(lock) {
            val updated = _logs.value.map { item ->
                if (item.localId == localId) {
                    item.copy(
                        syncState = SyncState.FAILED,
                        errorMessage = error
                    )
                } else {
                    item
                }
            }
            persistAndEmit(updated)
        }
    }

    fun clearAll(context: Context) {
        init(context)
        synchronized(lock) {
            persistAndEmit(emptyList())
        }
    }

    private fun persistAndEmit(entries: List<ThreatLogEntry>) {
        val array = JSONArray()
        for (entry in entries) {
            array.put(entryToJson(entry))
        }
        prefs?.edit()?.putString(KEY_THREAT_LOGS, array.toString())?.apply()
        _logs.value = entries
    }

    private fun readFromPrefs(): List<ThreatLogEntry> {
        val raw = prefs?.getString(KEY_THREAT_LOGS, null) ?: return emptyList()
        return try {
            val array = JSONArray(raw)
            buildList {
                for (i in 0 until array.length()) {
                    val obj = array.optJSONObject(i) ?: continue
                    add(jsonToEntry(obj))
                }
            }
        } catch (_: Exception) {
            emptyList()
        }
    }

    private fun entryToJson(entry: ThreatLogEntry): JSONObject {
        return JSONObject().apply {
            put("localId", entry.localId)
            put("sourceLabel", entry.sourceLabel)
            put("packageName", entry.packageName)
            put("capturedText", entry.capturedText)
            put("matchedRule", entry.matchedRule)
            put("createdAtMillis", entry.createdAtMillis)
            put("syncState", entry.syncState.name)
            entry.capturedLatitude?.let { put("capturedLatitude", it) }
            entry.capturedLongitude?.let { put("capturedLongitude", it) }
            entry.capturedArea?.let { put("capturedArea", it) }
            entry.locationProvider?.let { put("locationProvider", it) }
            entry.httpStatusCode?.let { put("httpStatusCode", it) }
            entry.reportId?.let { put("reportId", it) }
            entry.riskLevel?.let { put("riskLevel", it) }
            entry.riskScore?.let { put("riskScore", it) }
            entry.scamType?.let { put("scamType", it) }
            entry.warningEnglish?.let { put("warningEnglish", it) }
            entry.latitude?.let { put("latitude", it) }
            entry.longitude?.let { put("longitude", it) }
            entry.wardArea?.let { put("wardArea", it) }
            entry.errorMessage?.let { put("errorMessage", it) }
        }
    }

    private fun jsonToEntry(obj: JSONObject): ThreatLogEntry {
        val stateName = obj.optString("syncState", SyncState.PENDING.name)
        val syncState = runCatching { SyncState.valueOf(stateName) }.getOrDefault(SyncState.PENDING)
        return ThreatLogEntry(
            localId = obj.optString("localId", UUID.randomUUID().toString()),
            sourceLabel = obj.optString("sourceLabel", "SHIELD"),
            packageName = obj.optString("packageName", ""),
            capturedText = obj.optString("capturedText", ""),
            matchedRule = obj.optString("matchedRule", ""),
            createdAtMillis = obj.optLong("createdAtMillis", 0L),
            syncState = syncState,
            capturedLatitude = if (obj.has("capturedLatitude")) obj.optDouble("capturedLatitude") else null,
            capturedLongitude = if (obj.has("capturedLongitude")) obj.optDouble("capturedLongitude") else null,
            capturedArea = obj.optString("capturedArea").takeIf { it.isNotEmpty() },
            locationProvider = obj.optString("locationProvider").takeIf { it.isNotEmpty() },
            httpStatusCode = if (obj.has("httpStatusCode")) obj.optInt("httpStatusCode") else null,
            reportId = if (obj.has("reportId")) obj.optInt("reportId") else null,
            riskLevel = obj.optString("riskLevel").takeIf { it.isNotEmpty() },
            riskScore = if (obj.has("riskScore")) obj.optInt("riskScore") else null,
            scamType = obj.optString("scamType").takeIf { it.isNotEmpty() },
            warningEnglish = obj.optString("warningEnglish").takeIf { it.isNotEmpty() },
            latitude = if (obj.has("latitude")) obj.optDouble("latitude") else null,
            longitude = if (obj.has("longitude")) obj.optDouble("longitude") else null,
            wardArea = obj.optString("wardArea").takeIf { it.isNotEmpty() },
            errorMessage = obj.optString("errorMessage").takeIf { it.isNotEmpty() }
        )
    }
}
