package com.salticor.sentinel

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ScamPrivacyFilterTest {

    @Test
    fun `personal chats are ignored by on-device privacy filter`() {
        val personalMessages = listOf(
            "Mom: Reach home safely and call me",
            "Friend: Let's meet on the footpath near college at 5 pm",
            "Team: Please review the quarterly presentation slides",
            "Ok",
            ""
        )

        for (msg in personalMessages) {
            val result = ScamPrivacyFilter.evaluate(msg)
            assertFalse("Expected personal message to be ignored: $msg", result.shouldInspect)
        }
    }

    @Test
    fun `urls apk mentions and scam keywords trigger inspection`() {
        val scamMessages = listOf(
            "Check your pending invoice at http://verify-bank-login.xyz",
            "Claim reward here https://bit.ly/claim-now",
            "Download Traffic_Challan_OD05.apk to view fine",
            "Urgent RTO e-challan penalty pending Rs 1500",
            "Your SBI PAN KYC has expired, update immediately",
            "Mumbai Police Digital Arrest Warrant issued on Aadhaar",
            "Call from CBI Cyber Cell regarding parcel",
            "Congratulations! You won KBC Lottery Rs 25 Lakh",
            "Register for PM Yojana Rs 6000 installment now",
            "Alert: Your bank account blocked within 2 hours",
            "Share 6-digit OTP to cancel unauthorized debit"
        )

        for (msg in scamMessages) {
            val result = ScamPrivacyFilter.evaluate(msg)
            assertTrue("Expected threat pattern to be inspected: $msg", result.shouldInspect)
        }
    }

    @Test
    fun `package classification maps WhatsApp SMS Telegram Chrome and ignores others`() {
        assertEquals(MonitoredChannel.WHATSAPP, ScamPrivacyFilter.classifyPackage("com.whatsapp"))
        assertEquals(MonitoredChannel.WHATSAPP, ScamPrivacyFilter.classifyPackage("com.whatsapp.w4b"))
        assertEquals(MonitoredChannel.SMS, ScamPrivacyFilter.classifyPackage("com.google.android.apps.messaging"))
        assertEquals(
            MonitoredChannel.SMS,
            ScamPrivacyFilter.classifyPackage("com.oem.customsms", defaultSmsPackage = "com.oem.customsms")
        )
        assertEquals(MonitoredChannel.TELEGRAM, ScamPrivacyFilter.classifyPackage("org.telegram.messenger"))
        assertEquals(MonitoredChannel.CHROME, ScamPrivacyFilter.classifyPackage("com.android.chrome"))
        assertNull(ScamPrivacyFilter.classifyPackage("com.spotify.music"))
        assertNull(ScamPrivacyFilter.classifyPackage("com.salticor.sentinel"))
    }

    @Test
    fun `api payload includes geocoded area and parses http status code`() {
        val payload = ThreatApiClient.buildRequestPayload(
            text = "Pay RTO Challan via http://fake-rto.xyz",
            latitude = 20.528314,
            longitude = 85.626402,
            area = "Athagarh"
        )
        assertEquals("Pay RTO Challan via http://fake-rto.xyz", payload.getString("text"))
        assertEquals("Athagarh", payload.getString("area"))
        assertEquals(20.528314, payload.getDouble("latitude"), 0.00001)
        assertEquals(85.626402, payload.getDouble("longitude"), 0.00001)

        val fallbackAreaPayload = ThreatApiClient.buildRequestPayload("Verify KYC now", null, null, "   ")
        assertEquals(ThreatApiClient.AREA_LIVE_SENTINEL, fallbackAreaPayload.getString("area"))
        assertTrue(fallbackAreaPayload.isNull("latitude"))
        assertTrue(fallbackAreaPayload.isNull("longitude"))

        val sampleResponse = """
            {
              "id": 142,
              "ward_area": "Athagarh",
              "latitude": 20.528314,
              "longitude": 85.626402,
              "timestamp": "2026-11-25 07:05:00",
              "source_type": "LIVE_FIELD",
              "risk_score": 96,
              "risk_level": "HIGH_RISK",
              "scam_type": "Fake RTO Challan APK",
              "warning_english": "HIGH RISK: Fake RTO e-Challan scam detected.",
              "warning_hindi": "...",
              "warning_odia": "...",
              "analysis_source": "rule-based-fallback"
            }
        """.trimIndent()

        val parsed = ThreatApiClient.parseScanResponse(sampleResponse, httpStatusCode = 200)
        assertEquals(142, parsed.id)
        assertEquals(200, parsed.httpStatusCode)
        assertEquals("Athagarh", parsed.wardArea)
        assertEquals("HIGH_RISK", parsed.riskLevel)
        assertEquals(96, parsed.riskScore)
        assertEquals("Fake RTO Challan APK", parsed.scamType)
        assertEquals(20.528314, parsed.latitude, 0.00001)
    }
}
