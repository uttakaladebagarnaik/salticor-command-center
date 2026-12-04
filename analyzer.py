"""AI (Gemini 2.5 Flash) and deterministic rule-based scam & vision triage engine."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from datetime import datetime, timezone
import hashlib
import ipaddress
import logging
import os
import re
import socket
import ssl
import time
from urllib.parse import urlparse
import zipfile
from pathlib import Path
from typing import Any, Literal

import requests
import whois
from dotenv import load_dotenv
from google import genai
from google.genai import types
from pydantic import BaseModel, Field

from locales import get_country_guidance, get_locale, normalize_language_code

ENV_PATH = Path(__file__).resolve().parent / ".env"
load_dotenv(dotenv_path=ENV_PATH, override=True)

logger = logging.getLogger("salticor.analyzer")
if not logger.handlers:
    _handler = logging.StreamHandler()
    _handler.setFormatter(logging.Formatter("[SALTICOR-AI] %(levelname)s: %(message)s"))
    logger.addHandler(_handler)
    logger.setLevel(logging.INFO)

# Ordered preference: skips cached 404/quota-cooldown models automatically
GEMINI_MODEL_CANDIDATES = (
    "gemini-2.5-flash",
    "gemini-3.1-flash-lite",
    "gemini-3.8-flash",
    "gemini-3-flash-preview",
)
_UNAVAILABLE_MODELS: set[str] = set()
_MODEL_COOLDOWN_UNTIL: dict[str, float] = {}
_PREFERRED_MODEL: str | None = None


class ScanAnalysisSchema(BaseModel):
    risk_score: int = Field(..., ge=0, le=100)
    risk_level: Literal["SAFE", "SUSPICIOUS", "HIGH_RISK"]
    scam_type: str
    warning_english: str
    warning_hindi: str
    warning_odia: str
    warning_native: str = Field(default="")


class TriageVisionSchema(BaseModel):
    extracted_utr: list[str] = Field(default_factory=list)
    scammer_upi: list[str] = Field(default_factory=list)
    transaction_timestamps: list[str] = Field(default_factory=list)
    total_amount: float = Field(default=0.0)
    incident_summary: str
    incident_summary_native: str = Field(default="")


class AudioScanSchema(BaseModel):
    risk_score: int = Field(..., ge=0, le=100)
    risk_level: Literal["SAFE", "SUSPICIOUS", "HIGH_RISK"]
    scam_type: str
    transcript_excerpt: str
    red_flag_phrases: list[str] = Field(default_factory=list)
    warning_english: str
    warning_hindi: str
    warning_odia: str
    warning_native: str = Field(default="")


def _get_gemini_client(timeout_ms: int = 12000) -> genai.Client | None:
    """Return an initialized Gemini client if a real API key is configured."""
    load_dotenv(dotenv_path=ENV_PATH, override=True)
    api_key = (os.getenv("GEMINI_API_KEY") or "").strip().strip('"').strip("'")
    if not api_key or api_key == "your_api_key_here" or api_key.startswith("your_"):
        logger.warning("GEMINI_API_KEY missing or placeholder; using rule-based-fallback.")
        return None
    return genai.Client(
        api_key=api_key,
        http_options=types.HttpOptions(
            timeout=max(10000, int(timeout_ms)),
            retry_options=types.HttpRetryOptions(attempts=1),
        ),
    )


def _generate_with_fallback_models(
    client: genai.Client,
    contents: Any,
    schema: type[BaseModel],
    deadline_monotonic: float | None = None,
) -> tuple[str, str]:
    """Try configured Gemini Flash models in order; skip 404/cooldown models cleanly."""
    global _PREFERRED_MODEL
    now = time.monotonic()
    ordered: list[str] = []
    if (
        _PREFERRED_MODEL
        and _PREFERRED_MODEL not in _UNAVAILABLE_MODELS
        and _MODEL_COOLDOWN_UNTIL.get(_PREFERRED_MODEL, 0.0) <= now
    ):
        ordered.append(_PREFERRED_MODEL)
    for m in GEMINI_MODEL_CANDIDATES:
        if m not in _UNAVAILABLE_MODELS and _MODEL_COOLDOWN_UNTIL.get(m, 0.0) <= now and m not in ordered:
            ordered.append(m)

    if not ordered:
        # All candidates temporarily cooling down; reset expired/fallback cycle check cleanly
        ordered = [m for m in GEMINI_MODEL_CANDIDATES if m not in _UNAVAILABLE_MODELS]

    last_exc: Exception | None = None
    for model_name in ordered:
        if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
            break
        try:
            response = client.models.generate_content(
                model=model_name,
                contents=contents,
                config=types.GenerateContentConfig(
                    temperature=0.1,
                    response_mime_type="application/json",
                    response_schema=schema,
                ),
            )
            raw_text = (response.text or "").strip()
            if not raw_text:
                raise ValueError(f"Empty response text from {model_name}")
            _PREFERRED_MODEL = model_name
            _MODEL_COOLDOWN_UNTIL.pop(model_name, None)
            return raw_text, model_name
        except Exception as exc:
            last_exc = exc
            if _PREFERRED_MODEL == model_name:
                _PREFERRED_MODEL = None
            err_msg = f"{type(exc).__name__}: {exc}"
            print(f"[SALTICOR-AI ERROR] Model '{model_name}' failed -> {err_msg}", flush=True)
            logger.error("Model '%s' failed -> %s", model_name, err_msg)
            upper_err = str(exc).upper()
            if "404" in upper_err or "NOT_FOUND" in upper_err:
                _UNAVAILABLE_MODELS.add(model_name)
            elif "429" in upper_err or "RESOURCE_EXHAUSTED" in upper_err:
                _MODEL_COOLDOWN_UNTIL[model_name] = time.monotonic() + 300.0
    raise RuntimeError(f"All Gemini models failed. Last error: {last_exc}")


def _clamp_risk_level(score: int, level: str | None = None) -> tuple[int, str]:
    """Ensure risk_score is 0..100 and risk_level matches standard thresholds."""
    score = max(0, min(100, int(score)))
    if level in {"SAFE", "SUSPICIOUS", "HIGH_RISK"}:
        return score, level
    if score >= 70:
        return score, "HIGH_RISK"
    if score >= 35:
        return score, "SUSPICIOUS"
    return score, "SAFE"


def _rule_based_scan(text: str, area: str) -> dict[str, Any]:
    """Smart multi-pattern local fallback detector when Gemini API is unavailable."""
    lower = text.lower().strip()

    has_apk = bool(re.search(r"\.apk\b", lower))
    has_short_url = bool(re.search(r"(bit\.ly|tinyurl\.com|rb\.gy|t\.ly|is\.gd|cutt\.ly|shorturl)", lower))
    has_suspicious_tld = bool(re.search(r"https?://[^\s]+\.(xyz|top|live|click|info|shop|in\.net|club|buzz|vip)\b", lower))
    has_any_url = bool(re.search(r"(https?://|hxxps?://|www\.)", lower))
    has_remote_app = any(k in lower for k in ["anydesk", "teamviewer", "quicksupport", "rustdesk", "airdroid", "screen share"])
    has_call_forward = bool(re.search(r"(\*401\*|\*21\*|\*61\*|call forward)", lower))

    # 1. Fake RTO Challan APK
    if any(k in lower for k in ["challan", "echallan", "e-challan", "parivahan", "mparivahan", "vahan", "rto", "traffic fine"]):
        score = 96 if has_apk else 86
        return {
            "risk_score": score,
            "risk_level": "HIGH_RISK",
            "scam_type": "Fake RTO Challan APK" if has_apk else "Fake RTO Challan Phishing",
            "warning_english": (
                f"HIGH RISK ({area} Alert): Fake RTO e-Challan scam detected. "
                "Transport departments never send .apk files or payment links via personal WhatsApp/SMS. "
                "Do NOT install any file or pay; verify challans only on echallan.parivahan.gov.in."
            ),
            "warning_hindi": (
                "उच्च जोखिम: यह नकली RTO ई-चालान धोखाधड़ी है। परिवहन विभाग कभी भी WhatsApp या SMS पर .apk फ़ाइल नहीं भेजता। "
                "इसे इंस्टॉल न करें, वरना आपके फोन से OTP और बैंक खाते की जानकारी चोरी हो सकती है।"
            ),
            "warning_odia": (
                "ଉଚ୍ଚ ବିପଦ: ଏହା ଏକ ନକଲି RTO ଇ-ଚାଲାଣ ଠକେଇ ଅଟେ। ପରିବହନ ବିଭାଗ କେବେବି WhatsApp କିମ୍ବା SMS ରେ .apk ଫାଇଲ୍ ପଠାଏ ନାହିଁ। "
                "ଏହାକୁ ଇନଷ୍ଟଲ୍ କରନ୍ତୁ ନାହିଁ — ଏହା ଆପଣଙ୍କ OTP ଏବଂ ବ୍ୟାଙ୍କ ତଥ୍ୟ ଚୋରି କରିପାରେ।"
            ),
            "analysis_source": "rule-based-fallback",
        }

    # 2. Digital Arrest / Law Enforcement Impersonation
    if any(k in lower for k in ["digital arrest", "cbi", "narcotics", "ncb", "customs", "crime branch", "trai", "fedex", "money laundering", "hawala", "arrest warrant", "skype interrogation", "mumbai police", "delhi police"]):
        return {
            "risk_score": 97,
            "risk_level": "HIGH_RISK",
            "scam_type": "Digital Arrest",
            "warning_english": (
                "CRITICAL ALERT: 'Digital Arrest' extortion scam detected! Police, CBI, TRAI, Customs, or RBI NEVER conduct "
                "video-call interrogations or demand verification transfers. Disconnect immediately and call 1930."
            ),
            "warning_hindi": (
                "अत्यधिक सावधान: यह 'डिजिटल अरेस्ट' साइबर धोखाधड़ी है। पुलिस, CBI, कस्टम या TRAI कभी भी वीडियो कॉल पर पूछताछ नहीं करते "
                "और न ही सत्यापन के लिए पैसे मांगते हैं। तुरंत कॉल काटें और 1930 पर शिकायत करें।"
            ),
            "warning_odia": (
                "ଗୁରୁତର ସତର୍କତା: ଏହା ଏକ 'ଡିଜିଟାଲ ଆରେଷ୍ଟ' ସାଇବର ଠକେଇ ଅଟେ। ପୋଲିସ, CBI, କଷ୍ଟମ୍ସ କିମ୍ବା TRAI କେବେବି ଭିଡିଓ କଲରେ ଜେରା କରନ୍ତି ନାହିଁ "
                "କିମ୍ବା ଯାଞ୍ଚ ପାଇଁ ଟଙ୍କା ମାଗନ୍ତି ନାହିଁ। ତୁରନ୍ତ କଲ୍ କାଟି ୧୯୩୦ (1930) ରେ ଅଭିଯୋଗ କରନ୍ତୁ।"
            ),
            "analysis_source": "rule-based-fallback",
        }

    # 3. Government Scheme APK / Phishing (Subhadra, PM Kisan, KALIA, etc.)
    if any(k in lower for k in ["subhadra", "pm kisan", "pm-kisan", "kalia", "yojana", "dbt", "ration card", "free laptop", "awas yojana"]):
        if has_apk or has_any_url or has_short_url or "otp" in lower or "fee" in lower:
            return {
                "risk_score": 93 if has_apk else 82,
                "risk_level": "HIGH_RISK",
                "scam_type": "Govt Scheme APK / Phishing Fraud",
                "warning_english": (
                    "HIGH RISK: Fake Government Scheme trap detected. Official Odisha and Central welfare portals "
                    "never circulate .apk installers on WhatsApp or ask for registration fees/OTPs to release DBT funds."
                ),
                "warning_hindi": (
                    "उच्च जोखिम: सरकारी योजना (सुभद्रा / पीएम किसान आदि) के नाम पर फर्जी धोखाधड़ी का पता चला है। "
                    "किसी भी अनजान APK फ़ाइल को डाउनलोड न करें और न ही किसी को OTP या शुल्क दें।"
                ),
                "warning_odia": (
                    "ଉଚ୍ଚ ବିପଦ: ସରକାରୀ ଯୋଜନା (ଯଥା ସୁଭଦ୍ରା ଯୋଜନା / PM-KISAN) ନାମରେ ଏକ ନକଲି ଠକେଇ ଚିହ୍ନଟ ହୋଇଛି। "
                    "କେବେବି ଅଜଣା APK ଆପ୍ ଡାଉନଲୋଡ୍ କରନ୍ତୁ ନାହିଁ କିମ୍ବା OTP ଏବଂ ଟଙ୍କା ଦିଅନ୍ତୁ ନାହିଁ।"
                ),
                "analysis_source": "rule-based-fallback",
            }

    # 4. Electricity Bill Disconnection Scam
    if any(k in lower for k in ["tpcodl", "cesu", "electricity", "power connection", "power will be disconnected", "electric bill", "meter update"]):
        return {
            "risk_score": 91,
            "risk_level": "HIGH_RISK",
            "scam_type": "Electricity Bill Scam",
            "warning_english": (
                "HIGH RISK: Fake Electricity Disconnection Scam detected. Power distribution utilities (like TPCODL) "
                "never threaten same-night disconnection via personal 10-digit mobile numbers or remote-access apps."
            ),
            "warning_hindi": (
                "उच्च जोखिम: यह नकली बिजली बिल काटने की धमकी वाला स्कैम है। बिजली विभाग (TPCODL) कभी भी रात में कनेक्शन काटने के लिए "
                "व्यक्तिगत मोबाइल नंबर पर कॉल करने को नहीं कहता। केवल आधिकारिक ऐप से भुगतान करें।"
            ),
            "warning_odia": (
                "ଉଚ୍ଚ ବିପଦ: ଏହା ଏକ ନକଲି ବିଦ୍ୟୁତ୍ ବିଲ୍ ଠକେଇ (TPCODL) ଅଟେ। ବିଦ୍ୟୁତ୍ ବିଭାଗ କେବେବି ରାତିରେ ଲାଇନ୍ କାଟିବା ଧମକ ଦେଇ "
                "ବ୍ୟକ୍ତିଗତ ମୋବାଇଲ୍ ନମ୍ବରରେ କଲ୍ କରିବାକୁ କହେ ନାହିଁ। କେବଳ ସରକାରୀ ଆପ୍‌ରେ ବିଲ୍ ପୈଠ କରନ୍ତୁ।"
            ),
            "analysis_source": "rule-based-fallback",
        }

    # 5. KYC / Bank / Card Suspension / Reward Points Fraud
    if any(k in lower for k in ["kyc", "yono", "pan update", "aadhaar update", "account blocked", "account suspended", "reward point", "redeem", "credit card limit", "bob world", "sbi", "hdfc", "icici", "axis", "canara"]):
        if has_apk or has_any_url or has_short_url or has_remote_app or any(w in lower for w in ["blocked", "suspended", "expired", "expiring", "urgent", "click", "call", "update"]):
            score = 94 if has_apk else 88
            return {
                "risk_score": score,
                "risk_level": "HIGH_RISK",
                "scam_type": "KYC Fraud",
                "warning_english": (
                    "HIGH RISK: Banking KYC / Reward Phishing attempt detected. Banks never ask customers to update PAN/KYC "
                    "through external links, short URLs, or APK downloads. Never share OTP, PIN, or CVV."
                ),
                "warning_hindi": (
                    "उच्च जोखिम: यह नकली बैंक KYC या रिवॉर्ड पॉइंट फ़िशिंग धोखाधड़ी है। कोई भी बैंक SMS लिंक या APK के माध्यम से "
                    "KYC अपडेट करने को नहीं कहता। लिंक पर क्लिक न करें और अपना OTP/PIN साझा न करें।"
                ),
                "warning_odia": (
                    "ଉଚ୍ଚ ବିପଦ: ଏହା ଏକ ନକଲି ବ୍ୟାଙ୍କ KYC କିମ୍ବା ରିୱାର୍ଡ ପଏଣ୍ଟ ଠକେଇ ଅଟେ। କୌଣସି ବ୍ୟାଙ୍କ SMS ଲିଙ୍କ୍ କିମ୍ବା APK ମାଧ୍ୟମରେ "
                    "KYC ଅପଡେଟ୍ କରିବାକୁ କହେ ନାହିଁ। ଲିଙ୍କରେ କ୍ଲିକ୍ କରନ୍ତୁ ନାହିଁ ଏବଂ OTP କିମ୍ବା PIN କାହାକୁ ଦିଅନ୍ତୁ ନାହିଁ।"
                ),
                "analysis_source": "rule-based-fallback",
            }

    # 6. Job / Part-time Task / Telegram Fraud
    if any(k in lower for k in ["part-time", "part time", "work from home", "youtube", "like video", "rate hotel", "google maps", "telegram", "data entry", "daily earn", "earn rs", "recruitment agent", "packaging job"]):
        return {
            "risk_score": 85,
            "risk_level": "HIGH_RISK",
            "scam_type": "Job Scam",
            "warning_english": (
                "HIGH RISK: Online Task / Part-Time Job Scam detected. Scammers pay small amounts initially to gain trust "
                "for liking videos or rating hotels, then trap victims into paying prepaid 'tasks' or registration fees."
            ),
            "warning_hindi": (
                "उच्च जोखिम: यह ऑनलाइन पार्ट-टाइम जॉब या टेलीग्राम टास्क स्कैम है। ठग शुरू में छोटे भुगतान कर भरोसा जीतते हैं "
                "और फिर प्रीपेड टास्क या रजिस्ट्रेशन के नाम पर बड़ी रकम ठग लेते हैं। किसी भी नौकरी के लिए पैसे न भेजें।"
            ),
            "warning_odia": (
                "ଉଚ୍ଚ ବିପଦ: ଏହା ଏକ ନକଲି ଅନଲାଇନ୍ ପାର୍ଟ-ଟାଇମ୍ ଚାକିରି କିମ୍ବା ଟେଲିଗ୍ରାମ୍ ଟାସ୍କ ଠକେଇ ଅଟେ। ଠକମାନେ ପ୍ରଥମେ ଛୋଟ ଟଙ୍କା ଦେଇ "
                "ବିଶ୍ୱାସ ଜିତନ୍ତି ଏବଂ ପରେ ବଡ଼ ଟଙ୍କା ଲୁଟି ନିଅନ୍ତି। ଚାକିରି ପାଇଁ କୌଣସି ଅଗ୍ରୀମ ଟଙ୍କା ଦିଅନ୍ତୁ ନାହିଁ।"
            ),
            "analysis_source": "rule-based-fallback",
        }

    # 7. Generic Malicious APK / Remote Access / Call Forwarding
    if has_apk or has_remote_app or has_call_forward:
        scam_name = (
            "Remote Access / Screen-Share Scam"
            if has_remote_app
            else ("SIM Swap / Call Forwarding Scam" if has_call_forward else "Malicious APK Malware")
        )
        return {
            "risk_score": 93,
            "risk_level": "HIGH_RISK",
            "scam_type": scam_name,
            "warning_english": (
                f"HIGH RISK: {scam_name} indicator detected. Unknown .apk installers, screen-sharing tools, or USSD forwarding "
                "codes (*401*/*21*) allow fraudsters to intercept banking OTPs and empty your bank account."
            ),
            "warning_hindi": (
                "उच्च जोखिम: खतरनाक APK फ़ाइल, रिमोट एक्सेस ऐप या कॉल फ़ॉरवर्डिंग कोड का पता चला है। "
                "इससे ठग आपके बैंक OTP पढ़ सकते हैं और खाते से पैसे निकाल सकते हैं। इसे तुरंत अस्वीकार करें।"
            ),
            "warning_odia": (
                "ଉଚ୍ଚ ବିପଦ: ଏକ ବିପଦଜନକ APK ଫାଇଲ୍, ରିମୋଟ୍ ଆକ୍ସେସ୍ ଆପ୍ କିମ୍ବା କଲ୍ ଫରୱାର୍ଡିଂ କୋଡ୍ ଚିହ୍ନଟ ହୋଇଛି। "
                "ଏହା ଦ୍ୱାରା ଠକମାନେ ଆପଣଙ୍କ ବ୍ୟାଙ୍କ OTP ଦେଖି ଟଙ୍କା ଲୁଟି ପାରିବେ। ଏହାକୁ ତୁରନ୍ତ ବନ୍ଦ କରନ୍ତୁ।"
            ),
            "analysis_source": "rule-based-fallback",
        }

    # 8. UPI Cashback / QR / Lottery / Loan / Investment / Crypto / Suspicious Links
    if any(k in lower for k in ["lottery", "won rs", "lucky draw", "kbc", "cashback", "enter upi pin", "scan qr", "instant loan", "zero cibil", "crypto", "usdt", "stock tips", "guaranteed return", "free recharge", "jio tower"]):
        score = 84 if any(k in lower for k in ["upi pin", "scan qr", "deposit", "fee", "lottery", "usdt", "loan"]) else 68
        level = "HIGH_RISK" if score >= 70 else "SUSPICIOUS"
        return {
            "risk_score": score,
            "risk_level": level,
            "scam_type": "Financial / UPI Lure Fraud",
            "warning_english": (
                f"{'HIGH RISK' if level == 'HIGH_RISK' else 'SUSPICIOUS'}: Financial lure or UPI trap detected. "
                "Remember: entering your UPI PIN or scanning a QR code ALWAYS sends money—never receives money. "
                "Never pay processing fees for lotteries, loans, or prizes."
            ),
            "warning_hindi": (
                "चेतावनी: यह वित्तीय लालच, लॉटरी, फर्जी लोन या UPI पिन धोखाधड़ी है। याद रखें: UPI पिन डालने या QR कोड स्कैन करने से "
                "पैसे कटते हैं, मिलते नहीं हैं। किसी भी इनाम या लोन के लिए प्रोसेसिंग फीस न दें।"
            ),
            "warning_odia": (
                "ସତର୍କତା: ଏହା ଏକ ଆର୍ଥିକ ପ୍ରଲୋଭନ, ଲଟେରୀ, ନକଲି ଋଣ କିମ୍ବା UPI ପିନ୍ ଠକେଇ ଅଟେ। ମନେରଖନ୍ତୁ: UPI ପିନ୍ ଦେଲେ କିମ୍ବା "
                "QR କୋଡ୍ ସ୍କାନ୍ କଲେ ଟଙ୍କା କଟେ, ଆସେ ନାହିଁ। କୌଣସି ପୁରସ୍କାର କିମ୍ବା ଋଣ ପାଇଁ ପ୍ରୋସେସିଂ ଫି ଦିଅନ୍ତୁ ନାହିଁ।"
            ),
            "analysis_source": "rule-based-fallback",
        }

    # 9. Suspicious shortened / untrusted domain URLs
    if has_short_url or has_suspicious_tld:
        return {
            "risk_score": 66,
            "risk_level": "SUSPICIOUS",
            "scam_type": "Suspicious Phishing Link",
            "warning_english": (
                "SUSPICIOUS: This message contains a shortened or unverified high-risk web link. "
                "Do not enter banking credentials, Aadhaar details, or OTPs on unfamiliar websites."
            ),
            "warning_hindi": (
                "संदिग्ध: इस संदेश में एक छोटा किया हुआ या संदिग्ध वेब लिंक है। "
                "अनजान वेबसाइट पर अपनी बैंकिंग जानकारी, आधार विवरण या OTP दर्ज न करें।"
            ),
            "warning_odia": (
                "ସନ୍ଦେହଜନକ: ଏହି ବାର୍ତ୍ତାରେ ଏକ ସନ୍ଦେହଜନକ କିମ୍ବା ଅଜଣା ୱେବ୍ ଲିଙ୍କ୍ ରହିଛି। "
                "ଅଜଣା ୱେବସାଇଟରେ ଆପଣଙ୍କର ବ୍ୟାଙ୍କ ତଥ୍ୟ, ଆଧାର କିମ୍ବା OTP ଦିଅନ୍ତୁ ନାହିଁ।"
            ),
            "analysis_source": "rule-based-fallback",
        }

    if has_any_url and any(w in lower for w in ["urgent", "verify", "claim", "expire", "suspend", "click"]):
        return {
            "risk_score": 58,
            "risk_level": "SUSPICIOUS",
            "scam_type": "Potential Phishing SMS",
            "warning_english": (
                "SUSPICIOUS: Urgent action language combined with a web link was detected. "
                "Verify independently using the official service app or helpline before clicking."
            ),
            "warning_hindi": (
                "संदिग्ध: इस संदेश में जल्दबाज़ी दिखाने वाले शब्द और एक वेब लिंक शामिल हैं। "
                "लिंक पर क्लिक करने से पहले आधिकारिक ऐप या हेल्पलाइन से इसकी पुष्टि करें।"
            ),
            "warning_odia": (
                "ସନ୍ଦେହଜନକ: ଏହି ବାର୍ତ୍ତାରେ ତୁରନ୍ତ କାର୍ଯ୍ୟାନୁଷ୍ଠାନ ନେବାକୁ କୁହାଯାଇଥିବା ଶବ୍ଦ ଏବଂ ଏକ ଲିଙ୍କ୍ ଅଛି। "
                "କ୍ଲିକ୍ କରିବା ପୂର୍ବରୁ ସରକାରୀ ଆପ୍ କିମ୍ବା ହେଲ୍ପଲାଇନ୍ ମାଧ୍ୟମରେ ଯାଞ୍ଚ କରନ୍ତୁ।"
            ),
            "analysis_source": "rule-based-fallback",
        }

    # 9b. Worldwide Parcel Delivery, Tax Authority, Crypto Wallet & Payment App Phishing
    if any(
        k in lower
        for k in [
            "dhl",
            "usps",
            "fedex delivery",
            "royal mail",
            "customs fee",
            "unpaid postage",
            "irs",
            "hmrc",
            "tax refund",
            "paypal",
            "zelle",
            "cashapp",
            "venmo",
            "sepa",
            "iban",
            "seed phrase",
            "metamask",
            "recovery phrase",
            "binance verify",
            "coinbase",
            "microsoft support",
        ]
    ):
        return {
            "risk_score": 87,
            "risk_level": "HIGH_RISK",
            "scam_type": "Global Phishing / Account Takeover Lure",
            "warning_english": (
                f"HIGH RISK ({area} Alert): International parcel, tax, payment-app, or crypto-wallet phishing indicator detected. "
                "Never pay unexpected customs fees, enter recovery seed phrases, or sign in via message links."
            ),
            "warning_hindi": (
                "उच्च जोखिम: यह अंतर्राष्ट्रीय पार्सल, टैक्स, पेमेंट ऐप या क्रिप्टो वॉलेट फ़िशिंग धोखाधड़ी का संकेत है। "
                "अनजान लिंक से लॉगिन न करें और न ही रिकवरी सीड वाक्यांश या शुल्क दें।"
            ),
            "warning_odia": (
                "ଉଚ୍ଚ ବିପଦ: ଏହା ଏକ ଅନ୍ତର୍ଜାତୀୟ ପାର୍ସଲ୍, ଟ୍ୟାକ୍ସ, ପେମେଣ୍ଟ ଆପ୍ କିମ୍ବା କ୍ରିପ୍ଟୋ ୱାଲେଟ୍ ଫିସିଂ ଠକେଇ ସଙ୍କେତ ଅଟେ। "
                "ଅଜଣା ଲିଙ୍କରେ ଲଗଇନ୍ କରନ୍ତୁ ନାହିଁ କିମ୍ବା ସିଡ୍ ଫ୍ରେଜ୍ / ଫି ଦିଅନ୍ତୁ ନାହିଁ।"
            ),
            "analysis_source": "rule-based-fallback",
        }

    # 10. Default SAFE
    return {
        "risk_score": 8,
        "risk_level": "SAFE",
        "scam_type": "No Threat Detected",
        "warning_english": (
            "SAFE: No clear phishing, malware APK, or social engineering indicators were found in this text. "
            "Continue to stay cautious and never share OTPs, passwords, or UPI PINs."
        ),
        "warning_hindi": (
            "सुरक्षित: इस संदेश में धोखाधड़ी या फ़िशिंग का कोई स्पष्ट संकेत नहीं मिला है। "
            "फिर भी सतर्क रहें और अपना OTP, पासवर्ड या UPI PIN किसी को न बताएं।"
        ),
        "warning_odia": (
            "ନିରାପଦ: ଏହି ବାର୍ତ୍ତାରେ କୌଣସି ସାଇବର ଠକେଇ କିମ୍ବା ଫିସିଂର ସ୍ପଷ୍ଟ ସଙ୍କେତ ମିଳିନାହିଁ। "
            "ତଥାପି ସତର୍କ ରୁହନ୍ତୁ ଏବଂ ନିଜର OTP, ପାସୱାର୍ଡ କିମ୍ବା UPI PIN କାହାକୁ ଦିଅନ୍ତୁ ନାହିଁ।"
        ),
        "analysis_source": "rule-based-fallback",
    }


def _enrich_bilingual_scan_result(
    res: dict[str, Any],
    *,
    area: str,
    country: str = "Global",
    language: str = "en",
    template_key: str | None = None,
    filename: str = "",
    perms: str = "",
) -> dict[str, Any]:
    """Attach bilingual (English + selected Native Language) warning, verdict, and checklist fields."""
    lang = normalize_language_code(language)
    loc_en = get_locale("en")
    loc_native = get_locale(lang)
    guidance = get_country_guidance(country)

    ctx = {
        "scam_type": str(res.get("scam_type") or "Cyber Threat"),
        "area": f"{area} ({country})" if country and country != "Global" and country.lower() not in area.lower() else area,
        "authority": guidance["authority"],
        "helpline": guidance["helpline"],
        "portal": guidance["portal"],
        "filename": filename or "uploaded_file",
        "perms": perms or "elevated access",
    }

    en_checklist = [
        item.format(helpline=guidance["helpline"], portal=guidance["portal"])
        for item in loc_en.get("scan_checklist", [])
    ]
    native_checklist = [
        item.format(helpline=guidance["helpline"], portal=guidance["portal"])
        for item in loc_native.get("scan_checklist", loc_en.get("scan_checklist", []))
    ]

    native_warning = str(res.get("warning_native") or "").strip()
    if lang == "en":
        native_warning = str(res.get("warning_english") or "")
    elif lang == "or" and not native_warning:
        native_warning = str(res.get("warning_odia") or "")
    elif lang == "hi" and not native_warning:
        native_warning = str(res.get("warning_hindi") or "")

    if not native_warning:
        templates = loc_native.get("scan_templates", {})
        if not template_key:
            level = str(res.get("risk_level") or "SUSPICIOUS")
            template_key = "high_risk" if level == "HIGH_RISK" else ("safe" if level == "SAFE" else "suspicious")
        tmpl = templates.get(template_key) or templates.get("high_risk") or ""
        try:
            native_warning = tmpl.format(**ctx)
        except Exception:
            native_warning = str(res.get("warning_english") or "")

    verdicts_map = loc_native.get("verdicts", loc_en.get("verdicts", {}))
    res["selected_language"] = lang
    res["selected_language_name"] = str(loc_native.get("name", "English"))
    res["selected_language_native"] = str(loc_native.get("native_name", "English"))
    res["selected_language_dir"] = str(loc_native.get("direction", "ltr"))
    res["verdict_native"] = str(verdicts_map.get(res.get("risk_level", "SUSPICIOUS"), res.get("risk_level", "SUSPICIOUS")))
    res["warning_native"] = native_warning
    res["checklist_english"] = en_checklist
    res["checklist_native"] = native_checklist
    return res


def analyze_scam(
    text: str,
    area: str = "Global",
    country: str = "Global",
    language: str = "en",
) -> dict[str, Any]:
    """Analyze a URL, SMS, or APK name using Gemini Flash with worldwide bilingual fallback."""
    lang = normalize_language_code(language)
    loc_native = get_locale(lang)
    guidance = get_country_guidance(country)
    client = _get_gemini_client()
    if client is None:
        res = _rule_based_scan(text, area)
        if country and country.lower() != "india" and res["risk_level"] != "SAFE":
            res["warning_english"] = res["warning_english"].replace(
                "call 1930", f"contact {guidance['authority']} ({guidance['helpline']} / {guidance['portal']})"
            )
        return _enrich_bilingual_scan_result(res, area=area, country=country, language=lang)

    target_lang_name = loc_native.get("name", "English")
    prompt = (
        "You are SALTICOR Cyber Defense AI protecting citizens globally "
        f"(current scan jurisdiction: {area}, Country: {country}; Local emergency reporting: {guidance['authority']} / {guidance['helpline']} / {guidance['portal']}). "
        "Analyze the following SMS, message, URL, or APK filename for cyber fraud.\n\n"
        f"INPUT:\n{text}\n\n"
        "Return strict JSON matching the schema with:\n"
        "- risk_score: integer 0 to 100\n"
        "- risk_level: one of SAFE, SUSPICIOUS, HIGH_RISK\n"
        "- scam_type: concise threat category (e.g., Fake Traffic/Delivery APK, Digital Arrest / Coercion, Bank KYC Phishing, Job Scam, Wire/Card Fraud, Crypto Phishing, or No Threat Detected)\n"
        f"- warning_english: clear, actionable warning in English tailored to {country} reporting channels\n"
        "- warning_hindi: clear, natural warning in Hindi (Devanagari script)\n"
        "- warning_odia: clear, natural warning in proper Odia script (ଓଡ଼ିଆ ଲିପି)\n"
        f"- warning_native: clear, natural warning written strictly in {target_lang_name} ({loc_native.get('native_name', target_lang_name)}, language code '{lang}') using its proper native script."
    )

    pool = ThreadPoolExecutor(max_workers=1)
    try:
        future = pool.submit(
            _generate_with_fallback_models,
            client,
            prompt,
            ScanAnalysisSchema,
            time.monotonic() + 7.5,
        )
        raw_text, used_model = future.result(timeout=7.5)
        parsed = ScanAnalysisSchema.model_validate_json(raw_text)
        score, level = _clamp_risk_level(parsed.risk_score, parsed.risk_level)
        res = {
            "risk_score": score,
            "risk_level": level,
            "scam_type": parsed.scam_type.strip() or "Unclassified Threat",
            "warning_english": parsed.warning_english.strip(),
            "warning_hindi": parsed.warning_hindi.strip(),
            "warning_odia": parsed.warning_odia.strip(),
            "warning_native": parsed.warning_native.strip(),
            "analysis_source": used_model,
        }
        return _enrich_bilingual_scan_result(res, area=area, country=country, language=lang)
    except Exception as exc:
        err_msg = f"{type(exc).__name__}: {exc or 'Gemini scan deadline exceeded (7.5s)'}"
        print(f"[SALTICOR-AI FALLBACK] analyze_scam falling back -> {err_msg}", flush=True)
        logger.error("analyze_scam falling back to rule-based-fallback: %s", err_msg)
        res = _rule_based_scan(text, area)
        return _enrich_bilingual_scan_result(res, area=area, country=country, language=lang)
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


def _fallback_vision_triage(
    images: list[tuple[bytes, str, str]],
    victim_name: str,
    victim_phone: str,
    bank_name: str,
    country: str = "India",
    language: str = "en",
    currency: str = "INR",
) -> dict[str, Any]:
    """Deterministic worldwide fallback extractor when Gemini Vision API key is absent or unavailable."""
    utrs: list[str] = []
    upis: list[str] = []
    timestamps: list[str] = []
    amounts: list[float] = []
    guidance = get_country_guidance(country)

    for img_bytes, _, filename in images:
        searchable = filename + " " + img_bytes[:8192].decode("latin-1", errors="ignore")
        for match in re.findall(r"\b\d{12}\b", searchable):
            if match not in utrs:
                utrs.append(match)
        for match in re.findall(r"\b(?:TXN|REF|WIRE|ACH|SWIFT)[A-Z0-9\-]{5,20}\b", searchable):
            if match not in utrs:
                utrs.append(match)
        for match in re.findall(r"\b[a-zA-Z0-9.\-_]{2,40}@[a-zA-Z0-9.\-]{2,20}\b", searchable):
            if match not in upis:
                upis.append(match)
        for match in re.findall(r"(?:Rs\.?|INR|USD|EUR|GBP|AED|SGD|\$|€|£)\s*([0-9,]+(?:\.\d{1,2})?)", searchable, flags=re.I):
            try:
                amounts.append(float(match.replace(",", "")))
            except ValueError:
                pass

    if not utrs:
        utrs = ["Pending Manual Verification"]
    if not upis:
        upis = ["Pending Manual Verification"]
    if not timestamps:
        timestamps = ["See attached payment screenshot(s)"]

    total_amt = round(sum(amounts), 2) if amounts else 0.0
    file_names = ", ".join(fn for _, _, fn in images)
    summary = (
        f"Golden-Hour triage initiated for {victim_name} ({victim_phone}) regarding {bank_name} ({country}). "
        f"Processed {len(images)} evidence screenshot(s) ({file_names}) via local fallback parser. "
        f"Extracted reference(s): {', '.join(utrs)}; Beneficiary handle(s): {', '.join(upis)}. "
        f"Immediate bank fraud recall/freeze & escalation to {guidance['authority']} ({guidance['helpline']}) recommended."
    )

    lang = normalize_language_code(language)
    loc_pack = get_locale(lang)
    pdf_pack = loc_pack.get("pdf", {})
    native_summary = str(pdf_pack.get("about_text") or summary)
    if lang == "en":
        native_summary = summary

    return {
        "extracted_utr": utrs,
        "scammer_upi": upis,
        "transaction_timestamps": timestamps,
        "total_amount": total_amt,
        "incident_summary": summary,
        "incident_summary_native": native_summary,
        "analysis_source": "rule-based-fallback",
    }


def triage_screenshots(
    images: list[tuple[bytes, str, str]],
    victim_name: str,
    victim_phone: str,
    bank_name: str,
    country: str = "India",
    language: str = "en",
    currency: str = "INR",
) -> dict[str, Any]:
    """Use Gemini Vision to extract transaction IDs, beneficiary accounts, timestamps & bilingual summary."""
    lang = normalize_language_code(language)
    loc_native = get_locale(lang)
    guidance = get_country_guidance(country)
    client = _get_gemini_client()
    if client is None:
        return _fallback_vision_triage(images, victim_name, victim_phone, bank_name, country=country, language=lang, currency=currency)

    target_lang_name = loc_native.get("name", "English")
    prompt = (
        "You are a Golden-Hour Cyber Fraud Forensic Triage Analyst supporting global victims, banks, and cybercrime agencies "
        f"(Jurisdiction: {country}; Reporting Authority: {guidance['authority']} / {guidance['helpline']} / {guidance['portal']}).\n"
        f"Victim Name: {victim_name}\nVictim Contact: {victim_phone}\nVictim Bank / Institution: {bank_name}\nCurrency: {currency}\n\n"
        f"Analyze the attached {len(images)} payment screenshot(s) (UPI/PhonePe/GPay/Paytm, SWIFT/SEPA wire, Zelle/CashApp, card alert, or bank receipt).\n"
        "Extract carefully:\n"
        "1. extracted_utr: all UTR, RRN, UPI Transaction IDs, SWIFT/Wire/ACH references, or transaction IDs visible.\n"
        "2. scammer_upi: all beneficiary/recipient UPI IDs, IBANs, PayTags, wallet addresses, or recipient phone/account identifiers.\n"
        "3. transaction_timestamps: exact date and time strings visible for each transaction (include timezone if shown).\n"
        f"4. total_amount: numeric sum of all disputed amounts in {currency} (float, e.g. 24500.0).\n"
        "5. incident_summary: clear, formal 2-4 sentence forensic timeline summary in English suitable for a bank fraud freeze request & cyber police dossier.\n"
        f"6. incident_summary_native: accurate 2-3 sentence summary strictly in {target_lang_name} ({loc_native.get('native_name', target_lang_name)}) using its proper script.\n"
        "Return strict JSON matching the schema. Do not invent references that are not visible."
    )

    contents: list[Any] = [prompt]
    for img_bytes, mime_type, _ in images:
        safe_mime = mime_type if mime_type and mime_type.startswith("image/") else "image/png"
        contents.append(types.Part.from_bytes(data=img_bytes, mime_type=safe_mime))

    pool = ThreadPoolExecutor(max_workers=1)
    try:
        future = pool.submit(
            _generate_with_fallback_models,
            client,
            contents,
            TriageVisionSchema,
            time.monotonic() + 14.0,
        )
        raw_text, used_model = future.result(timeout=14.0)
        parsed = TriageVisionSchema.model_validate_json(raw_text)
        return {
            "extracted_utr": parsed.extracted_utr or ["Not Clearly Visible"],
            "scammer_upi": parsed.scammer_upi or ["Not Clearly Visible"],
            "transaction_timestamps": parsed.transaction_timestamps or ["Not Clearly Visible"],
            "total_amount": round(float(parsed.total_amount), 2),
            "incident_summary": parsed.incident_summary.strip(),
            "incident_summary_native": parsed.incident_summary_native.strip(),
            "analysis_source": used_model,
        }
    except Exception as exc:
        err_msg = f"{type(exc).__name__}: {exc or 'Gemini vision deadline exceeded (14s)'}"
        print(f"[SALTICOR-AI FALLBACK] triage_screenshots falling back -> {err_msg}", flush=True)
        logger.error("triage_screenshots falling back to rule-based-fallback: %s", err_msg)
        return _fallback_vision_triage(images, victim_name, victim_phone, bank_name, country=country, language=lang, currency=currency)
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


# ---------------------------------------------------------------------------
# Zero-Execution Static APK Inspector & Image Scam Scanner
# ---------------------------------------------------------------------------

HIGH_RISK_APK_PERMISSIONS = (
    "RECEIVE_SMS",
    "READ_SMS",
    "SEND_SMS",
    "BIND_ACCESSIBILITY_SERVICE",
    "SYSTEM_ALERT_WINDOW",
    "REQUEST_INSTALL_PACKAGES",
)

_BENIGN_URL_HOSTS = (
    "schemas.android.com",
    "www.w3.org",
    "ns.adobe.com",
    "purl.org",
    "www.apache.org/licenses",
    "developer.android.com",
)

_IGNORED_IPS = {"0.0.0.0", "127.0.0.1", "255.255.255.255", "1.0.0.0"}
_MAX_ZIP_ENTRY_BYTES = 25 * 1024 * 1024
MAX_APK_INSPECT_UNCOMPRESSED_BYTES = 40 * 1024 * 1024  # 40 MB strict anti-zip-bomb ceiling
MAX_APK_ENTRY_COUNT = 5000


class ZipBombDetectedError(ValueError):
    """Raised when an uploaded APK/ZIP violates entry count or uncompressed size ceilings."""


def validate_apk_archive_safety(file_path: Path) -> None:
    """Enforce anti-zip-bomb limits before deep inspection of an uploaded .apk archive."""
    if not zipfile.is_zipfile(file_path):
        raise ZipBombDetectedError("Uploaded .apk archive does not have a valid ZIP structure.")
    with zipfile.ZipFile(file_path, "r") as zf:
        infos = zf.infolist()
        if len(infos) > MAX_APK_ENTRY_COUNT:
            raise ZipBombDetectedError(
                f"Anti-Zip-Bomb Guard: archive entry count ({len(infos)}) exceeds {MAX_APK_ENTRY_COUNT} limit."
            )
        declared_uncompressed = sum(max(0, int(info.file_size or 0)) for info in infos)
        if declared_uncompressed > MAX_APK_INSPECT_UNCOMPRESSED_BYTES:
            raise ZipBombDetectedError(
                "Anti-Zip-Bomb Guard: uncompressed APK size exceeds the 40 MB safety limit."
            )


def compute_sha256(file_path: Path) -> str:
    """Stream file in 64KB chunks to compute SHA-256 without loading entire file at once."""
    digest = hashlib.sha256()
    with open(file_path, "rb") as fh:
        while chunk := fh.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def _extract_apk_strings(raw_bytes: bytes) -> str:
    """Decode both UTF-8/Latin-1 and UTF-16LE strings (for compiled Android binary XML & DEX)."""
    latin = raw_bytes.decode("latin-1", errors="ignore")
    # Also scan UTF-16LE representation for Android binary XML string pools
    trimmed = raw_bytes[: len(raw_bytes) - (len(raw_bytes) % 2)]
    utf16 = trimmed.decode("utf-16le", errors="ignore")
    return latin + "\n" + utf16


def analyze_apk_file(
    file_path: Path,
    filename: str,
    area: str = "Global",
    country: str = "Global",
    language: str = "en",
) -> dict[str, Any]:
    """Perform 100% safe, zero-execution static inspection of an Android .apk ZIP archive."""
    sha256_hash = compute_sha256(file_path)
    detected_perms: list[str] = []
    leaked_urls: list[str] = []
    seen_urls: set[str] = set()

    if not zipfile.is_zipfile(file_path):
        return {
            "risk_score": 88,
            "risk_level": "HIGH_RISK",
            "scam_type": "Corrupted / Tampered APK Archive",
            "forensics": {
                "file_type": "APK",
                "filename": filename,
                "sha256": sha256_hash,
                "detected_permissions": [],
                "leaked_urls": [],
            },
            "warning_english": (
                f"HIGH RISK ({area} Alert): '{filename}' is not a valid Android APK ZIP structure and appears corrupted or obfuscated. "
                "Do NOT attempt to install this file on any mobile phone."
            ),
            "warning_hindi": (
                f"उच्च जोखिम: '{filename}' एक संदिग्ध या छेड़छाड़ की गई APK फ़ाइल है। इसे अपने मोबाइल फोन में इंस्टॉल न करें।"
            ),
            "warning_odia": (
                f"ଉଚ୍ଚ ବିପଦ: '{filename}' ଏକ ସନ୍ଦେହଜନକ କିମ୍ବା ନକଲି APK ଫାଇଲ୍ ଅଟେ। ଏହାକୁ କେବେବି ନିଜ ମୋବାଇଲରେ ଇନଷ୍ଟଲ୍ କରନ୍ତୁ ନାହିଁ।"
            ),
            "analysis_source": "static-apk-inspector",
        }

    with zipfile.ZipFile(file_path, "r") as zf:
        all_infos = zf.infolist()
        if len(all_infos) > MAX_APK_ENTRY_COUNT:
            raise ZipBombDetectedError(
                f"Anti-Zip-Bomb Guard: archive entry count ({len(all_infos)}) exceeds {MAX_APK_ENTRY_COUNT} limit."
            )
        declared_uncompressed = sum(max(0, int(info.file_size or 0)) for info in all_infos)
        if declared_uncompressed > MAX_APK_INSPECT_UNCOMPRESSED_BYTES:
            raise ZipBombDetectedError(
                "Anti-Zip-Bomb Guard: uncompressed APK size exceeds the 40 MB safety limit."
            )

        target_members = [
            info
            for info in all_infos
            if info.filename == "AndroidManifest.xml"
            or (info.filename.startswith("classes") and info.filename.endswith(".dex"))
        ]
        # Fallback: if a custom test APK places manifest/strings elsewhere, still scan top-level xml/txt/dex
        if not target_members:
            target_members = [
                info for info in all_infos
                if not info.is_dir() and info.file_size <= _MAX_ZIP_ENTRY_BYTES
            ][:15]

        combined_chunks: list[str] = []
        streamed_total = 0
        for info in target_members:
            if info.file_size > _MAX_ZIP_ENTRY_BYTES:
                continue
            member_parts: list[bytes] = []
            with zf.open(info, "r") as member_stream:
                while buf := member_stream.read(65536):
                    streamed_total += len(buf)
                    if streamed_total > MAX_APK_INSPECT_UNCOMPRESSED_BYTES:
                        raise ZipBombDetectedError(
                            "Anti-Zip-Bomb Guard: decompressed inspection payload exceeded 40 MB."
                        )
                    member_parts.append(buf)
            combined_chunks.append(_extract_apk_strings(b"".join(member_parts)))

    corpus = "\n".join(combined_chunks)

    # 1. High-risk permission detection
    for perm in HIGH_RISK_APK_PERMISSIONS:
        if re.search(rf"(?:android\.permission\.)?{re.escape(perm)}\b", corpus):
            detected_perms.append(perm)

    # 2. Scan for leaked C2 URLs, Telegram bot endpoints, and hardcoded IPs
    for match in re.findall(r"https?://[A-Za-z0-9.\-_/:?=&%+#@~]{4,180}", corpus):
        cleaned = match.rstrip(".,;:\"')]}<>")
        lower_u = cleaned.lower()
        if any(benign in lower_u for benign in _BENIGN_URL_HOSTS):
            continue
        if cleaned not in seen_urls:
            seen_urls.add(cleaned)
            leaked_urls.append(cleaned)

    for match in re.findall(r"\bapi\.telegram\.org/[A-Za-z0-9.\-_/:?=&%]+", corpus):
        full_tg = f"https://{match}" if not match.startswith("http") else match
        if full_tg not in seen_urls and not any(full_tg in u for u in seen_urls):
            seen_urls.add(full_tg)
            leaked_urls.append(full_tg)

    for ip_match in re.findall(
        r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)(?::\d{2,5})?\b",
        corpus,
    ):
        ip_only = ip_match.split(":")[0]
        if ip_only in _IGNORED_IPS:
            continue
        if ip_match not in seen_urls:
            seen_urls.add(ip_match)
            leaked_urls.append(ip_match)

    # 3. Calculate risk score & scam type
    perm_set = set(detected_perms)
    sms_hits = len({"RECEIVE_SMS", "READ_SMS", "SEND_SMS"} & perm_set)
    has_accessibility = "BIND_ACCESSIBILITY_SERVICE" in perm_set
    has_overlay_or_install = bool({"SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES"} & perm_set)
    has_telegram = any("api.telegram.org" in u.lower() for u in leaked_urls)
    lower_name = filename.lower()

    if sms_hits > 0 or has_accessibility or has_telegram:
        score = 85 + (sms_hits * 3) + (4 if has_accessibility else 0) + (4 if has_telegram else 0)
        score += 2 if has_overlay_or_install else 0
        score += 1 if len(leaked_urls) > (1 if has_telegram else 0) else 0
        score = min(99, score)
        risk_level = "HIGH_RISK"

        if any(k in lower_name for k in ["challan", "rto", "parivahan", "vahan", "traffic"]):
            scam_type = "Malicious RTO Challan Spyware APK"
        elif has_telegram and sms_hits > 0:
            scam_type = "SMS/OTP Stealer & Telegram C2 APK"
        elif has_accessibility:
            scam_type = "Accessibility Banking Trojan APK"
        elif sms_hits > 0:
            scam_type = "SMS / OTP Hijack Malware APK"
        else:
            scam_type = "Telegram Exfiltration C2 APK"

        perms_summary = ", ".join(detected_perms) if detected_perms else "Hidden C2 Exfiltration"
        warning_english = (
            f"HIGH RISK ({area} Malware Alert): Static inspection of '{filename}' detected dangerous capabilities "
            f"({perms_summary})"
            f"{' and leaked Telegram/C2 endpoints' if leaked_urls else ''}. "
            "Do NOT install this APK—it can intercept banking OTPs and drain accounts. Delete it immediately."
        )
        warning_hindi = (
            f"उच्च जोखिम: '{filename}' APK की सुरक्षित जांच में खतरनाक अनुमतियाँ ({perms_summary}) पाई गई हैं। "
            "यह ऐप आपके बैंक OTP चुराकर खाते से पैसे निकाल सकता है। इसे बिल्कुल इंस्टॉल न करें और तुरंत डिलीट करें।"
        )
        warning_odia = (
            f"ଉଚ୍ଚ ବିପଦ: '{filename}' APK ର ନିରାପଦ ଯାଞ୍ଚରୁ ବିପଦଜନକ ଅନୁମତି ({perms_summary}) ମିଳିଛି। "
            "ଏହି ଆପ୍ ଆପଣଙ୍କ ବ୍ୟାଙ୍କ OTP ଚୋରି କରି ଆକାଉଣ୍ଟରୁ ଟଙ୍କା ଲୁଟି ପାରିବ। ଏହାକୁ କେବେବି ଇନଷ୍ଟଲ୍ କରନ୍ତୁ ନାହିଁ ଏବଂ ତୁରନ୍ତ ଡିଲିଟ୍ କରନ୍ତୁ।"
        )
    elif has_overlay_or_install or leaked_urls:
        score = min(82, 54 + (12 if has_overlay_or_install else 0) + min(16, len(leaked_urls) * 8))
        risk_level = "HIGH_RISK" if score >= 70 else "SUSPICIOUS"
        scam_type = "Suspicious Sideloaded APK"
        warning_english = (
            f"{risk_level.replace('_', ' ')}: '{filename}' requests elevated overlay/install privileges or connects to external URLs/IPs. "
            "Avoid installing APK files outside the official Google Play Store."
        )
        warning_hindi = (
            f"संदिग्ध APK: '{filename}' में संदिग्ध बाहरी लिंक या विशेष सिस्टम अनुमतियाँ पाई गई हैं। "
            "Google Play Store के बाहर से कोई भी APK इंस्टॉल न करें।"
        )
        warning_odia = (
            f"ସନ୍ଦେହଜନକ APK: '{filename}' ରେ ସନ୍ଦେହଜନକ ବାହ୍ୟ ଲିଙ୍କ୍ କିମ୍ବା ବିଶେଷ ଅନୁମତି ମିଳିଛି। "
            "Google Play Store ବାହାରୁ କୌଣସି APK ଫାଇଲ୍ ଇନଷ୍ଟଲ୍ କରନ୍ତୁ ନାହିଁ।"
        )
    elif any(k in lower_name for k in ["challan", "rto", "subhadra", "yojana", "kisan", "kyc", "loan", "reward", "update"]):
        score = 68
        risk_level = "SUSPICIOUS"
        scam_type = "Suspicious Lure-Named APK"
        warning_english = (
            f"SUSPICIOUS: Although no explicit manifest SMS permissions were plaintext-extracted, '{filename}' uses a common scam lure name. "
            "Government portals and banks never distribute .apk installers via WhatsApp."
        )
        warning_hindi = (
            f"संदिग्ध: '{filename}' का नाम सरकारी योजना या चालान धोखाधड़ी जैसा है। WhatsApp से मिली कोई भी APK फ़ाइल इंस्टॉल न करें।"
        )
        warning_odia = (
            f"ସନ୍ଦେହଜନକ: '{filename}' ର ନାମ ସରକାରୀ ଯୋଜନା କିମ୍ବା ଚାଲାଣ ଠକେଇ ଭଳି ଜଣାପଡ଼ୁଛି। WhatsApp ରେ ଆସିଥିବା କୌଣସି APK ଇନଷ୍ଟଲ୍ କରନ୍ତୁ ନାହିଁ।"
        )
    else:
        score = 14
        risk_level = "SAFE"
        scam_type = "Clean APK (No Malware Signatures)"
        warning_english = (
            f"SAFE: Zero-execution static inspection of '{filename}' found none of the monitored high-risk SMS/Accessibility permissions or leaked C2 URLs. "
            "Still verify developer authenticity before installing sideloaded apps."
        )
        warning_hindi = (
            f"सुरक्षित: '{filename}' की स्टैटिक जांच में कोई खतरनाक SMS/Accessibility अनुमति या संदिग्ध सर्वर लिंक नहीं मिला। "
            "फिर भी अनजान स्रोत से ऐप इंस्टॉल करने से पहले सावधानी बरतें।"
        )
        warning_odia = (
            f"ନିରାପଦ: '{filename}' ର ଷ୍ଟାଟିକ୍ ଯାଞ୍ଚରେ କୌଣସି ବିପଦଜନକ SMS/Accessibility ଅନୁମତି କିମ୍ବା ସନ୍ଦେହଜନକ ସର୍ଭର ଲିଙ୍କ୍ ମିଳିନାହିଁ। "
            "ତଥାପି ଅଜଣା ଉତ୍ସରୁ ଆପ୍ ଇନଷ୍ଟଲ୍ କରିବା ପୂର୍ବରୁ ସତର୍କ ରୁହନ୍ତୁ।"
        )

    res_apk = {
        "risk_score": score,
        "risk_level": risk_level,
        "scam_type": scam_type,
        "forensics": {
            "file_type": "APK",
            "filename": filename,
            "sha256": sha256_hash,
            "detected_permissions": detected_perms,
            "leaked_urls": leaked_urls[:20],
        },
        "warning_english": warning_english,
        "warning_hindi": warning_hindi,
        "warning_odia": warning_odia,
        "analysis_source": "static-apk-inspector",
    }
    tmpl_key = "apk_high_risk" if risk_level == "HIGH_RISK" else ("safe" if risk_level == "SAFE" else "suspicious")
    return _enrich_bilingual_scan_result(
        res_apk,
        area=area,
        country=country,
        language=language,
        template_key=tmpl_key,
        filename=filename,
        perms=", ".join(detected_perms) if detected_perms else "suspicious capability",
    )


def _fallback_image_scan(
    image_bytes: bytes,
    filename: str,
    sha256_hash: str,
    area: str,
    country: str = "Global",
    language: str = "en",
) -> dict[str, Any]:
    """Safe deterministic fallback when Gemini Vision is unavailable for image scam scanning."""
    ascii_snippet = image_bytes[:8192].decode("latin-1", errors="ignore")
    combined_text = f"{filename} {ascii_snippet}".strip()
    rule_res = _rule_based_scan(combined_text, area)
    tmpl_key: str | None = None

    if rule_res["risk_level"] == "SAFE":
        tmpl_key = "image_fallback"
        rule_res = {
            "risk_score": 45,
            "risk_level": "SUSPICIOUS",
            "scam_type": "Unverified Screenshot (Offline Fallback)",
            "warning_english": (
                f"SUSPICIOUS ({area} Offline Fallback): Gemini Vision API is currently unavailable to inspect pixels inside '{filename}'. "
                "Do NOT scan unfamiliar QR codes or pay links shown in screenshots without official verification."
            ),
            "warning_hindi": (
                f"संदिग्ध (ऑफ़लाइन फ़ॉलबैक): '{filename}' की इमेज जांच के लिए Gemini Vision उपलब्ध नहीं है। "
                "बिना पुष्टि किए स्क्रीनशॉट में दिए गए किसी भी QR कोड को स्कैन न करें और न ही पैसे भेजें।"
            ),
            "warning_odia": (
                f"ସନ୍ଦେହଜନକ (ଅଫଲାଇନ୍ ଫଲବ୍ୟାକ୍): '{filename}' ଚିତ୍ର ଯାଞ୍ଚ ପାଇଁ ବର୍ତ୍ତମାନ Gemini Vision ଉପଲବ୍ଧ ନାହିଁ। "
                "ଯାଞ୍ଚ ନ କରି ସ୍କ୍ରିନସଟରେ ଥିବା କୌଣସି QR କୋଡ୍ ସ୍କାନ୍ କରନ୍ତୁ ନାହିଁ କିମ୍ବା ଟଙ୍କା ପଠାନ୍ତୁ ନାହିଁ।"
            ),
            "analysis_source": "rule-based-fallback",
        }

    rule_res["forensics"] = {
        "file_type": "IMAGE",
        "filename": filename,
        "sha256": sha256_hash,
        "detected_permissions": [],
        "leaked_urls": [],
    }
    return _enrich_bilingual_scan_result(
        rule_res,
        area=area,
        country=country,
        language=language,
        template_key=tmpl_key,
        filename=filename,
    )


def analyze_scam_image(
    file_path: Path,
    mime_type: str,
    filename: str,
    area: str = "Global",
    country: str = "Global",
    language: str = "en",
) -> dict[str, Any]:
    """Inspect a suspicious screenshot image for cyber fraud using Gemini Vision with bilingual fallback."""
    sha256_hash = compute_sha256(file_path)
    image_bytes = file_path.read_bytes()
    lang = normalize_language_code(language)
    loc_native = get_locale(lang)
    guidance = get_country_guidance(country)

    client = _get_gemini_client()
    if client is None:
        return _fallback_image_scan(image_bytes, filename, sha256_hash, area, country=country, language=lang)

    target_lang_name = loc_native.get("name", "English")
    prompt = (
        "You are SALTICOR Cyber Defense AI protecting citizens globally "
        f"(Jurisdiction: {area}, {country}; Reporting Authority: {guidance['authority']} / {guidance['helpline']}). "
        "Inspect this uploaded screenshot/image carefully for cyber fraud indicators:\n"
        "- Fake delivery, tax, traffic challan, or billing notices prompting APK/link action\n"
        "- Fake UPI / wire / card payment receipts or tampered bank screenshots\n"
        "- Malicious QR codes asking to scan & enter PIN/credentials\n"
        "- Phishing SMS, fake bank KYC suspension, or impersonation extortion warrants\n\n"
        "Return strict JSON matching the schema with:\n"
        "- risk_score: integer 0 to 100\n"
        "- risk_level: one of SAFE, SUSPICIOUS, HIGH_RISK\n"
        "- scam_type: concise threat category\n"
        "- warning_english: clear citizen warning in English mentioning local bank/cyber helpline if risky\n"
        "- warning_hindi: clear natural warning in Hindi (Devanagari script)\n"
        "- warning_odia: clear natural warning in proper Odia script (ଓଡ଼ିଆ ଲିପି)\n"
        f"- warning_native: clear natural warning strictly in {target_lang_name} ({loc_native.get('native_name', target_lang_name)}) script."
    )

    safe_mime = mime_type if mime_type and mime_type.startswith("image/") else "image/png"
    contents: list[Any] = [prompt, types.Part.from_bytes(data=image_bytes, mime_type=safe_mime)]

    pool = ThreadPoolExecutor(max_workers=1)
    try:
        future = pool.submit(
            _generate_with_fallback_models,
            client,
            contents,
            ScanAnalysisSchema,
            time.monotonic() + 14.0,
        )
        raw_text, used_model = future.result(timeout=14.0)
        parsed = ScanAnalysisSchema.model_validate_json(raw_text)
        score, level = _clamp_risk_level(parsed.risk_score, parsed.risk_level)
        res = {
            "risk_score": score,
            "risk_level": level,
            "scam_type": parsed.scam_type.strip() or "Visual Scam Indicator",
            "forensics": {
                "file_type": "IMAGE",
                "filename": filename,
                "sha256": sha256_hash,
                "detected_permissions": [],
                "leaked_urls": [],
            },
            "warning_english": parsed.warning_english.strip(),
            "warning_hindi": parsed.warning_hindi.strip(),
            "warning_odia": parsed.warning_odia.strip(),
            "warning_native": parsed.warning_native.strip(),
            "analysis_source": used_model,
        }
        return _enrich_bilingual_scan_result(res, area=area, country=country, language=lang, filename=filename)
    except Exception as exc:
        err_msg = f"{type(exc).__name__}: {exc or 'Gemini image deadline exceeded (14s)'}"
        print(f"[SALTICOR-AI FALLBACK] analyze_scam_image falling back -> {err_msg}", flush=True)
        logger.error("analyze_scam_image falling back to rule-based-fallback: %s", err_msg)
        return _fallback_image_scan(image_bytes, filename, sha256_hash, area, country=country, language=lang)
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


def _fallback_audio_scan(
    audio_bytes: bytes,
    filename: str,
    sha256_hash: str,
    area: str,
    country: str = "Global",
    language: str = "en",
) -> dict[str, Any]:
    """Deterministic fallback when Gemini Audio API is unavailable."""
    meta_text = filename + " " + audio_bytes[:8192].decode("latin-1", errors="ignore")
    rule_res = _rule_based_scan(meta_text, area)
    red_flags: list[str] = []
    tmpl_key: str | None = None
    guidance = get_country_guidance(country)

    if rule_res["risk_level"] == "HIGH_RISK":
        red_flags = [f"Matched threat metadata in '{filename}': {rule_res['scam_type']}"]
        excerpt = f"Audio metadata/filename triggered {rule_res['scam_type']} rule detection."
    else:
        tmpl_key = "audio_fallback"
        rule_res = {
            "risk_score": 56,
            "risk_level": "SUSPICIOUS",
            "scam_type": "Unverified Voice Call Recording",
            "warning_english": (
                f"CAUTION ({area} Offline Audio Fallback): Live Gemini audio transcription is unavailable for '{filename}'. "
                "Remember: Law enforcement, regulators, and banks NEVER arrest citizens over phone/video calls "
                f"or demand instant verification transfers. Hang up immediately and report to {guidance['authority']} ({guidance['helpline']})."
            ),
            "warning_hindi": (
                f"सावधानी: '{filename}' कॉल रिकॉर्डिंग का लाइव ऑडियो विश्लेषण उपलब्ध नहीं है। "
                "याद रखें: पुलिस, CBI, TRAI या RBI कभी भी फोन या वीडियो कॉल पर 'डिजिटल अरेस्ट' नहीं करते और न ही पैसे मांगते हैं। तुरंत 1930 पर कॉल करें।"
            ),
            "warning_odia": (
                f"ସତର୍କତା: '{filename}' କଲ୍ ରେକର୍ଡିଂର ଲାଇଭ୍ ଅଡିଓ ଯାଞ୍ଚ ବର୍ତ୍ତମାନ ଉପଲବ୍ଧ ନାହିଁ। "
                "ମନେରଖନ୍ତୁ: ପୋଲିସ, CBI, TRAI କିମ୍ବା RBI କେବେବି ଫୋନ୍ କିମ୍ବା ଭିଡିଓ କଲରେ 'ଡିଜିଟାଲ ଆରେଷ୍ଟ' କରନ୍ତି ନାହିଁ କିମ୍ବା ଟଙ୍କା ମାଗନ୍ତି ନାହିଁ। ତୁରନ୍ତ ୧୯୩୦ (1930) କୁ କଲ୍ କରନ୍ତୁ।"
            ),
            "analysis_source": "rule-based-fallback",
        }
        red_flags = ["Offline audio verification: watch for impersonation coercion, fake arrest threats, or urgent transfer demands."]
        excerpt = "Live audio model unavailable; standard impersonation & vishing safety advisory issued."

    rule_res["forensics"] = {
        "file_type": "AUDIO",
        "filename": filename,
        "sha256": sha256_hash,
        "detected_permissions": [],
        "leaked_urls": [],
        "red_flag_phrases": red_flags,
        "transcript_excerpt": excerpt,
    }
    return _enrich_bilingual_scan_result(
        rule_res,
        area=area,
        country=country,
        language=language,
        template_key=tmpl_key,
        filename=filename,
    )


def analyze_scam_audio(
    file_path: Path,
    mime_type: str,
    filename: str,
    area: str = "Global",
    country: str = "Global",
    language: str = "en",
) -> dict[str, Any]:
    """Inspect a recorded phone call (.mp3/.wav/.m4a/.ogg) using Gemini Audio with bilingual support."""
    sha256_hash = compute_sha256(file_path)
    audio_bytes = file_path.read_bytes()
    lang = normalize_language_code(language)
    loc_native = get_locale(lang)
    guidance = get_country_guidance(country)

    client = _get_gemini_client(timeout_ms=24000)
    if client is None:
        return _fallback_audio_scan(audio_bytes, filename, sha256_hash, area, country=country, language=lang)

    target_lang_name = loc_native.get("name", "English")
    prompt = (
        "You are SALTICOR Cyber Defense AI protecting citizens globally "
        f"(Jurisdiction: {area}, {country}; Reporting Authority: {guidance['authority']} / {guidance['helpline']}). "
        "Listen carefully to this uploaded phone call recording.\n"
        "Detect if it is an impersonation coercion script (police, federal/tax agency, bank fraud officer, telecom regulator, Digital Arrest threat), "
        "vishing scam, or legitimate conversation.\n\n"
        "Return strict JSON matching the schema with:\n"
        "- risk_score: integer 0 to 100\n"
        "- risk_level: one of SAFE, SUSPICIOUS, HIGH_RISK\n"
        "- scam_type: concise threat category\n"
        "- transcript_excerpt: concise 1-3 sentence summary/transcription of what was spoken in the audio\n"
        "- red_flag_phrases: list of verbatim or near-verbatim coercive/threatening sentences detected (empty list if safe)\n"
        "- warning_english: clear citizen advisory in English citing local reporting channel if risky\n"
        "- warning_hindi: clear natural advisory in Hindi (Devanagari script)\n"
        "- warning_odia: clear natural advisory in proper Odia script (ଓଡ଼ିଆ ଲିପି)\n"
        f"- warning_native: clear natural advisory strictly in {target_lang_name} ({loc_native.get('native_name', target_lang_name)}) script."
    )

    safe_mime = mime_type if mime_type and mime_type.startswith("audio/") else "audio/mpeg"
    contents: list[Any] = [prompt, types.Part.from_bytes(data=audio_bytes, mime_type=safe_mime)]

    pool = ThreadPoolExecutor(max_workers=1)
    try:
        future = pool.submit(
            _generate_with_fallback_models,
            client,
            contents,
            AudioScanSchema,
            time.monotonic() + 18.0,
        )
        raw_text, used_model = future.result(timeout=18.0)
        parsed = AudioScanSchema.model_validate_json(raw_text)
        score, level = _clamp_risk_level(parsed.risk_score, parsed.risk_level)
        res = {
            "risk_score": score,
            "risk_level": level,
            "scam_type": parsed.scam_type.strip() or "Voice Call Scam Analysis",
            "forensics": {
                "file_type": "AUDIO",
                "filename": filename,
                "sha256": sha256_hash,
                "detected_permissions": [],
                "leaked_urls": [],
                "red_flag_phrases": [p.strip() for p in parsed.red_flag_phrases if p.strip()],
                "transcript_excerpt": parsed.transcript_excerpt.strip(),
            },
            "warning_english": parsed.warning_english.strip(),
            "warning_hindi": parsed.warning_hindi.strip(),
            "warning_odia": parsed.warning_odia.strip(),
            "warning_native": parsed.warning_native.strip(),
            "analysis_source": used_model,
        }
        return _enrich_bilingual_scan_result(res, area=area, country=country, language=lang, filename=filename)
    except Exception as exc:
        err_msg = f"{type(exc).__name__}: {exc or 'Gemini audio deadline exceeded (18s)'}"
        print(f"[SALTICOR-AI FALLBACK] analyze_scam_audio falling back -> {err_msg}", flush=True)
        logger.error("analyze_scam_audio falling back to rule-based-fallback: %s", err_msg)
        return _fallback_audio_scan(audio_bytes, filename, sha256_hash, area, country=country, language=lang)
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


# ---------------------------------------------------------------------------
# Live Network, DNS, SSL & WHOIS Domain Telemetry (Strict 3-Second Budget)
# ---------------------------------------------------------------------------

_COMMON_BARE_TLDS = (
    "com|in|org|net|gov|edu|co|io|xyz|top|live|click|info|shop|club|buzz|vip|"
    "app|me|ly|gy|gd|link|site|online|tech|store|biz|uk|us|ai|dev|cloud|cc|tk"
)
_TWO_LEVEL_SLDS = {"co.in", "gov.in", "org.in", "ac.in", "nic.in", "in.net", "co.uk", "org.uk", "com.au"}


def _extract_target_url_and_host(text: str) -> tuple[str | None, str | None]:
    """Extract the first real URL or domain name from arbitrary SMS/URL text."""
    # Ignore UPI handles and email addresses before matching bare domains
    sanitized = re.sub(r"\b[A-Za-z0-9.\-_]+@[A-Za-z0-9.\-_]+\b", " ", text)

    url_match = re.search(r"\b(hxxps?|https?)://[^\s\"'<>()]+", sanitized, flags=re.I)
    if url_match:
        raw_url = url_match.group(0)
        raw_url = re.sub(r"^hxxp", "http", raw_url, flags=re.I).rstrip(".,;:)")
        parsed = urlparse(raw_url)
        host = (parsed.hostname or "").strip(".").lower()
        if host and not host.endswith(".apk"):
            return raw_url, host

    bare_match = re.search(
        rf"\b((?:[a-zA-Z0-9-]+\.)+(?:{_COMMON_BARE_TLDS}))(?::\d{{2,5}})?(?:[/?#][^\s\"'<>)]*)?",
        sanitized,
        flags=re.I,
    )
    if bare_match:
        matched = bare_match.group(0).rstrip(".,;:)")
        host = bare_match.group(1).lower()
        return f"https://{matched}", host

    return None, None


def _registrable_domain(host: str) -> str:
    """Reduce subdomains (e.g. login.sbi.co.in -> sbi.co.in) for WHOIS lookup."""
    parts = [p for p in host.split(".") if p]
    if len(parts) <= 2:
        return host
    last_two = ".".join(parts[-2:])
    if last_two in _TWO_LEVEL_SLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def _parse_creation_date(val: Any) -> datetime | None:
    """Normalize python-whois creation_date (datetime, list, or ISO string) to UTC."""
    if isinstance(val, list):
        candidates = [d for d in (_parse_creation_date(item) for item in val) if d is not None]
        return min(candidates) if candidates else None
    if isinstance(val, datetime):
        return val.replace(tzinfo=timezone.utc) if val.tzinfo is None else val.astimezone(timezone.utc)
    if isinstance(val, str):
        cleaned = val.strip().replace("Z", "+00:00")
        try:
            dt = datetime.fromisoformat(cleaned[:19])
            return dt.replace(tzinfo=timezone.utc)
        except ValueError:
            return None
    return None


def _lookup_domain_age_days(host: str, timeout_s: float) -> int | None:
    """Attempt WHOIS lookup (with quick RDAP fallback) within strict timeout."""
    domain = _registrable_domain(host)
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass

    start = time.monotonic()
    try:
        w = whois.whois(domain)
        created = _parse_creation_date(getattr(w, "creation_date", None))
        if created is not None:
            return max(0, (datetime.now(timezone.utc) - created).days)
    except Exception:
        pass

    remaining = timeout_s - (time.monotonic() - start)
    if remaining > 0.6:
        try:
            resp = requests.get(
                f"https://rdap.org/domain/{domain}",
                timeout=min(2.0, remaining),
                headers={"Accept": "application/rdap+json, application/json"},
            )
            if resp.status_code == 200:
                for ev in resp.json().get("events", []):
                    if ev.get("eventAction") == "registration":
                        created = _parse_creation_date(ev.get("eventDate"))
                        if created is not None:
                            return max(0, (datetime.now(timezone.utc) - created).days)
        except Exception:
            pass
    return None


def _is_blocked_literal_host(host: str) -> bool:
    """Block literal private/loopback/link-local IPs and localhost before outbound probes."""
    if host in {"localhost", "localhost.localdomain"}:
        return True
    try:
        ip_obj = ipaddress.ip_address(host)
        return ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved
    except ValueError:
        return False


def _lookup_ssl_and_http(url: str, host: str, timeout_s: float) -> tuple[bool, int | None]:
    """Verify valid HTTPS/TLS connectivity and HTTP response status within strict timeout."""
    if _is_blocked_literal_host(host):
        return False, None

    ssl_active = False
    http_status: int | None = None
    headers = {"User-Agent": "SALTICOR-CyberRadar/1.0"}
    https_target = url if url.lower().startswith("https://") else f"https://{host}"

    start = time.monotonic()
    try:
        resp = requests.head(
            https_target,
            timeout=min(2.6, timeout_s),
            allow_redirects=True,
            verify=True,
            headers=headers,
        )
        if resp.url.lower().startswith("https://"):
            ssl_active = True
        http_status = int(resp.status_code)
        return ssl_active, http_status
    except requests.exceptions.SSLError:
        ssl_active = False
    except Exception:
        rem = timeout_s - (time.monotonic() - start)
        if rem > 0.4:
            try:
                ctx = ssl.create_default_context()
                with socket.create_connection((host, 443), timeout=min(1.5, rem)) as sock:
                    with ctx.wrap_socket(sock, server_hostname=host):
                        ssl_active = True
            except Exception:
                ssl_active = False

    rem = timeout_s - (time.monotonic() - start)
    if http_status is None and rem > 0.4:
        http_target = url if url.lower().startswith("http://") else f"http://{host}"
        try:
            resp = requests.head(
                http_target,
                timeout=min(1.5, rem),
                allow_redirects=True,
                headers=headers,
            )
            http_status = int(resp.status_code)
            if resp.url.lower().startswith("https://"):
                ssl_active = True
        except Exception:
            pass

    return ssl_active, http_status


def inspect_network_telemetry(text: str, timeout_budget: float = 3.0) -> dict[str, Any] | None:
    """Perform concurrent DNS, SSL/HTTP, and WHOIS domain-age lookup bounded to <= 3 seconds."""
    target_url, host = _extract_target_url_and_host(text)
    if not host or not target_url:
        return None

    deadline = time.monotonic() + timeout_budget
    resolved_ip: str | None = None
    domain_age_days: int | None = None
    ssl_active = False
    http_status: int | None = None

    pool = ThreadPoolExecutor(max_workers=3)
    try:
        dns_future = pool.submit(socket.gethostbyname, host)
        ssl_future = pool.submit(_lookup_ssl_and_http, target_url, host, max(0.8, timeout_budget - 0.2))
        whois_future = pool.submit(_lookup_domain_age_days, host, max(0.8, timeout_budget - 0.2))

        try:
            resolved_ip = dns_future.result(timeout=max(0.2, min(1.8, deadline - time.monotonic())))
        except Exception:
            resolved_ip = None

        rem_ssl = deadline - time.monotonic()
        if rem_ssl > 0.05:
            try:
                ssl_active, http_status = ssl_future.result(timeout=rem_ssl)
            except (FuturesTimeoutError, Exception):
                pass

        rem_whois = deadline - time.monotonic()
        if rem_whois > 0.05:
            try:
                domain_age_days = whois_future.result(timeout=rem_whois)
            except (FuturesTimeoutError, Exception):
                domain_age_days = None
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    return {
        "domain": host,
        "resolved_ip": resolved_ip,
        "domain_age_days": domain_age_days,
        "ssl_active": ssl_active,
        "http_status": http_status,
    }


def quick_rule_scan(
    text: str,
    area: str = "Global",
    country: str = "Global",
    language: str = "en",
) -> dict[str, Any]:
    """Instant zero-latency rule-based classification for 1-Tap Quick Siren citizen reports."""
    res = _rule_based_scan(text, area)
    res["analysis_source"] = "1-tap-quick-siren"
    return _enrich_bilingual_scan_result(res, area=area, country=country, language=language)


def fetch_live_threat_entries(timeout_s: float = 5.0, max_items: int = 10) -> tuple[list[dict[str, Any]], str]:
    """Fetch top newly discovered phishing/malware URLs from public no-auth feeds within timeout."""
    headers = {"User-Agent": "SALTICOR-ThreatGrid/1.0"}
    raw_urls: list[str] = []
    source_name = "openphish.com"

    try:
        resp = requests.get(
            "https://openphish.com/feed.txt",
            timeout=(min(2.5, timeout_s), min(2.5, timeout_s)),
            headers=headers,
        )
        if resp.status_code == 200 and resp.text:
            for line in resp.text.splitlines():
                cleaned = line.strip()
                if cleaned.startswith(("http://", "https://")) and cleaned not in raw_urls:
                    raw_urls.append(cleaned)
                    if len(raw_urls) >= 120:
                        break
    except Exception as exc:
        logger.warning("OpenPhish live feed fetch failed: %s", exc)

    # Optional secondary check on URLhaus (if auth key configured or endpoint returns 200)
    if len(raw_urls) < max_items:
        try:
            urlhaus_headers = dict(headers)
            auth_key = (os.getenv("URLHAUS_AUTH_KEY") or "").strip()
            if auth_key:
                urlhaus_headers["Auth-Key"] = auth_key
            r2 = requests.get(
                "https://urlhaus-api.abuse.ch/v1/urls/recent/",
                timeout=min(3.0, timeout_s),
                headers=urlhaus_headers,
            )
            if r2.status_code == 200:
                for item in r2.json().get("urls", []):
                    u = str(item.get("url") or "").strip()
                    if u.startswith(("http://", "https://")) and u not in raw_urls:
                        raw_urls.append(u)
                source_name = "openphish+urlhaus" if source_name else "urlhaus"
        except Exception:
            pass

    if not raw_urls:
        return [], source_name

    # Prioritize .apk and banking/UPI/phishing/credential URLs
    def _priority(url: str) -> tuple[int, str]:
        low = url.lower()
        if ".apk" in low:
            return (0, url)
        if any(k in low for k in ("bank", "sbi", "hdfc", "icici", "axis", "upi", "paytm", "phonepe", "kyc", "wallet", "paypal", "chase")):
            return (1, url)
        if any(k in low for k in ("login", "signin", "verify", "secure", "account", "auth", "update", "telekom")):
            return (2, url)
        return (3, url)

    prioritized = sorted(raw_urls, key=_priority)[:max_items]
    global_hubs = (
        ("United States", "New York", "New York", 40.7128, -74.0060),
        ("United Kingdom", "England", "London", 51.5072, -0.1276),
        ("Germany", "Berlin", "Berlin", 52.5200, 13.4050),
        ("India", "Maharashtra", "Mumbai", 19.0760, 72.8777),
        ("Singapore", "Central", "Singapore", 1.3521, 103.8198),
        ("France", "Ile-de-France", "Paris", 48.8566, 2.3522),
        ("United Arab Emirates", "Dubai", "Dubai", 25.2048, 55.2708),
        ("Spain", "Madrid", "Madrid", 40.4168, -3.7038),
        ("Canada", "Ontario", "Toronto", 43.6532, -79.3832),
        ("Japan", "Tokyo", "Tokyo", 35.6762, 139.6503),
    )

    entries: list[dict[str, Any]] = []
    for idx, u in enumerate(prioritized):
        low = u.lower()
        if ".apk" in low:
            scam_type = "Live Malware APK Feed"
            score = 97
        elif any(k in low for k in ("bank", "sbi", "hdfc", "icici", "upi", "paytm", "phonepe", "kyc", "wallet", "paypal")):
            scam_type = "Live Banking / Credential Phishing"
            score = 94
        elif any(k in low for k in ("login", "signin", "verify", "secure", "account", "auth", "update")):
            scam_type = "Live Credential Phishing Feed"
            score = 92
        else:
            scam_type = "Live Global Phishing Feed"
            score = 90

        cntry, reg, city, h_lat, h_lon = global_hubs[idx % len(global_hubs)]
        entries.append(
            {
                "input_text": u,
                "risk_score": score,
                "scam_type": scam_type,
                "ward_area": city,
                "country": cntry,
                "region": reg,
                "city": city,
                "latitude": h_lat,
                "longitude": h_lon,
            }
        )

    return entries, source_name
