package com.salticor.sentinel

import okhttp3.Call
import okhttp3.Callback
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import org.json.JSONObject
import java.io.IOException
import java.util.concurrent.TimeUnit

data class ScanApiResult(
    val id: Int,
    val wardArea: String,
    val latitude: Double,
    val longitude: Double,
    val timestamp: String,
    val riskScore: Int,
    val riskLevel: String,
    val scamType: String,
    val warningEnglish: String,
    val analysisSource: String
)

/**
 * Asynchronous telemetry client posting matched scam payloads to the live
 * SALTICOR Command Center FastAPI backend.
 */
object ThreatApiClient {

    const val SCAN_ENDPOINT = "https://salticor-command-center.onrender.com/api/scan"
    const val AREA_LIVE_SENTINEL = "Live Mobile Sentinel"

    private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()

    private val httpClient: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .connectTimeout(15, TimeUnit.SECONDS)
            .readTimeout(30, TimeUnit.SECONDS)
            .writeTimeout(15, TimeUnit.SECONDS)
            .build()
    }

    fun scanThreatAsync(
        text: String,
        latitude: Double?,
        longitude: Double?,
        onSuccess: (ScanApiResult) -> Unit,
        onError: (String) -> Unit
    ) {
        val payload = buildRequestPayload(text, latitude, longitude)
        val requestBody = payload.toString().toRequestBody(JSON_MEDIA_TYPE)
        val request = Request.Builder()
            .url(SCAN_ENDPOINT)
            .post(requestBody)
            .header("Accept", "application/json")
            .build()

        httpClient.newCall(request).enqueue(object : Callback {
            override fun onFailure(call: Call, e: IOException) {
                onError(e.message ?: "Network error reaching SALTICOR Command Center")
            }

            override fun onResponse(call: Call, response: Response) {
                response.use { res ->
                    val rawBody = res.body?.string().orEmpty()
                    if (!res.isSuccessful) {
                        onError("HTTP ${res.code}: ${rawBody.take(120)}")
                        return
                    }
                    try {
                        val parsed = parseScanResponse(rawBody)
                        onSuccess(parsed)
                    } catch (ex: Exception) {
                        onError("Invalid API response: ${ex.message}")
                    }
                }
            }
        })
    }

    internal fun buildRequestPayload(
        text: String,
        latitude: Double?,
        longitude: Double?
    ): JSONObject {
        return JSONObject().apply {
            put("text", text)
            if (latitude != null && longitude != null &&
                latitude in -90.0..90.0 && longitude in -180.0..180.0
            ) {
                put("latitude", latitude)
                put("longitude", longitude)
            } else {
                put("latitude", JSONObject.NULL)
                put("longitude", JSONObject.NULL)
            }
            put("area", AREA_LIVE_SENTINEL)
        }
    }

    internal fun parseScanResponse(rawJson: String): ScanApiResult {
        val json = JSONObject(rawJson)
        return ScanApiResult(
            id = json.optInt("id", 0),
            wardArea = json.optString("ward_area", AREA_LIVE_SENTINEL),
            latitude = json.optDouble("latitude", 0.0),
            longitude = json.optDouble("longitude", 0.0),
            timestamp = json.optString("timestamp", ""),
            riskScore = json.optInt("risk_score", 0),
            riskLevel = json.optString("risk_level", "SAFE").uppercase(),
            scamType = json.optString("scam_type", "Unknown Threat"),
            warningEnglish = json.optString("warning_english", ""),
            analysisSource = json.optString("analysis_source", "backend")
        )
    }
}
