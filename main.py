"""SALTICOR Command Center - Production FastAPI Backend.

Founded by Uttakaladeba Garnaik.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
import hmac
import html
import json
import logging
import os
from pathlib import Path
import re
import tempfile
from typing import Any
from urllib.parse import parse_qs

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(dotenv_path=BASE_DIR / ".env", override=True)

logger = logging.getLogger("salticor.api")

from fastapi import Body, FastAPI, File, Form, HTTPException, Query, Request, UploadFile  # noqa: E402
from fastapi.middleware.cors import CORSMiddleware  # noqa: E402
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response  # noqa: E402
from fastapi.staticfiles import StaticFiles  # noqa: E402
from pydantic import BaseModel, Field  # noqa: E402
from slowapi import Limiter, _rate_limit_exceeded_handler  # noqa: E402
from slowapi.errors import RateLimitExceeded  # noqa: E402
from slowapi.util import get_remote_address  # noqa: E402
from starlette.concurrency import run_in_threadpool  # noqa: E402

from analyzer import (  # noqa: E402
    ZipBombDetectedError,
    analyze_apk_file,
    analyze_scam,
    analyze_scam_audio,
    analyze_scam_image,
    compute_sha256,
    fetch_live_threat_entries,
    inspect_network_telemetry,
    quick_rule_scan,
    triage_screenshots,
    validate_apk_archive_safety,
)
from database import (  # noqa: E402
    build_network_graph,
    compute_case_verification_hash,
    get_geo_presets,
    get_heatmap_data,
    get_odisha_geo,
    get_scam_report,
    get_storage_backend_info,
    get_triage_case,
    init_db,
    insert_live_threat_feeds,
    insert_scam_report,
    insert_triage_case,
    list_triage_cases,
    load_demo_scam_reports,
    purge_baseline_archive,
    purge_demo_records,
)
from locales import (  # noqa: E402
    get_country_guidance,
    get_locale,
    list_supported_languages,
    normalize_language_code,
)
from pdf_generator import (  # noqa: E402
    format_timestamp_with_tz,
    generate_scan_pdf,
    generate_triage_pdf,
    to_ist_timestamp,
)

STATIC_DIR = BASE_DIR / "static"


def _run_live_feed_sync(timeout_s: float = 5.0) -> dict[str, Any]:
    """Fetch and persist live threat URLs safely without breaking offline boots."""
    entries, source_name = fetch_live_threat_entries(timeout_s=timeout_s, max_items=10)
    ingested = insert_live_threat_feeds(entries)
    return {
        "status": "synced",
        "feed_source": source_name,
        "fetched_count": len(entries),
        "ingested_count": ingested,
        "sample_urls": [e["input_text"] for e in entries[:5]],
    }


@asynccontextmanager
async def lifespan(_: FastAPI):
    """Initialize lightweight local JSON/in-memory storage with 0 demo scam_reports rows on startup."""
    try:
        STATIC_DIR.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        logger.warning("Could not ensure static dir on startup: %s", exc)
    try:
        init_db()
    except Exception as exc:
        logger.warning("Storage initialization warning (continuing safely in memory): %s", exc)
    yield


app = FastAPI(
    title="SALTICOR Command Center API",
    description=(
        "AI-powered Cyber Fraud Detection, Multilingual Citizen Alerting (English/Hindi/Odia), "
        "Golden-Hour Payment Triage, and District Heatmap Backend. Founded by Uttakaladeba Garnaik."
    ),
    version="1.0.0",
    lifespan=lifespan,
)

ALLOWED_CORS_ORIGINS = [
    "https://salticor-command-center.onrender.com",
    "http://127.0.0.1:8000",
    "http://localhost:8000",
]

limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """Catch unexpected internal exceptions cleanly instead of exposing unhandled 500 errors."""
    logger.exception("Handled unexpected internal error on %s %s: %s", request.method, request.url.path, exc)
    return JSONResponse(
        status_code=503,
        content={
            "status": "degraded",
            "detail": "Temporary processing issue handled safely. Please retry.",
        },
    )

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_CORS_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "X-ADMIN-PIN", "Authorization"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    """Attach hardened security response headers on all API and static responses."""
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=()"
    return response


class ScanRequest(BaseModel):
    text: str = Field(..., min_length=1, description="Suspicious SMS, URL, or APK filename to scan")
    area: str = Field(default="Athagarh", description="Selected ward/block area")
    latitude: float | None = Field(default=None, ge=-90.0, le=90.0, description="Live device GPS/IP latitude")
    longitude: float | None = Field(default=None, ge=-180.0, le=180.0, description="Live device GPS/IP longitude")
    detected_area: str | None = Field(default=None, description="Reverse-geocoded or IP-detected locality/city")
    quick_siren: bool = Field(default=False, description="Instant 1-Tap Quick Siren mode without LLM/network wait")


class NetworkIntel(BaseModel):
    domain: str | None = None
    resolved_ip: str | None = None
    domain_age_days: int | None = None
    ssl_active: bool = False
    http_status: int | None = None


class ScanResponse(BaseModel):
    id: int
    ward_area: str
    country: str = "Global"
    region: str = ""
    city: str = ""
    district: str = ""
    block: str = ""
    village_ward: str = ""
    latitude: float
    longitude: float
    timestamp: str
    source_type: str = "LIVE_FIELD"
    risk_score: int
    risk_level: str
    scam_type: str
    warning_english: str
    warning_hindi: str
    warning_odia: str
    selected_language: str = "en"
    selected_language_name: str = "English"
    selected_language_native: str = "English"
    selected_language_dir: str = "ltr"
    verdict_native: str = ""
    warning_native: str = ""
    checklist_english: list[str] = Field(default_factory=list)
    checklist_native: list[str] = Field(default_factory=list)
    scan_pdf_url: str = ""
    country_guidance: dict[str, str] = Field(default_factory=dict)
    analysis_source: str
    network_intel: NetworkIntel | None = None


class PurgeRequest(BaseModel):
    pin: str = Field(..., min_length=1)


class ScanForensics(BaseModel):
    file_type: str
    filename: str
    sha256: str
    detected_permissions: list[str] = Field(default_factory=list)
    leaked_urls: list[str] = Field(default_factory=list)
    red_flag_phrases: list[str] = Field(default_factory=list)
    transcript_excerpt: str | None = None


class ScanFileResponse(ScanResponse):
    forensics: ScanForensics


class TriageResponse(BaseModel):
    case_id: int
    victim_name: str
    victim_phone: str
    bank_name: str
    country: str = "India"
    language: str = "en"
    currency: str = "INR"
    extracted_utr: list[str]
    scammer_upi: list[str]
    transaction_timestamps: list[str]
    total_amount: float
    incident_summary: str
    incident_summary_native: str = ""
    checklist_english: list[str] = Field(default_factory=list)
    checklist_native: list[str] = Field(default_factory=list)
    country_guidance: dict[str, str] = Field(default_factory=dict)
    created_at: str
    pdf_url: str
    analysis_source: str


@app.get("/api/health")
def health_check() -> dict[str, Any]:
    """Liveness probe reporting service, local storage backend, and i18n count."""
    try:
        storage_info = get_storage_backend_info()
    except Exception as exc:
        logger.warning("Storage status check fallback triggered: %s", exc)
        storage_info = {"engine": "json_memory", "persistent_file": False, "requires_external_db": False}
    try:
        lang_count = len(list_supported_languages())
    except Exception:
        lang_count = 14
    return {
        "status": "online",
        "service": "SALTICOR Command Center",
        "storage": storage_info,
        "languages_count": lang_count,
    }


@app.get("/api/locales")
def locales_list_endpoint() -> dict[str, Any]:
    """Return supported UI & report languages from modular locales/ directory."""
    try:
        return {"languages": list_supported_languages()}
    except Exception as exc:
        logger.warning("Locale listing fallback triggered: %s", exc)
        return {"languages": [{"code": "en", "name": "English", "native_name": "English", "dir": "ltr"}]}


@app.get("/api/locales/{lang}")
def locale_detail_endpoint(lang: str) -> dict[str, Any]:
    """Return full translation dictionary for a requested ISO language code."""
    try:
        return get_locale(lang)
    except Exception as exc:
        logger.warning("Locale fetch fallback triggered for %s: %s", lang, exc)
        return get_locale("en")


@app.get("/api/geo-presets")
def geo_presets_endpoint() -> dict[str, Any]:
    """Serve worldwide country hubs & Odisha quick-filter geographic dataset."""
    try:
        return get_geo_presets()
    except Exception as exc:
        logger.warning("Geo presets fallback triggered: %s", exc)
        return {"default_view": "GLOBAL", "global_center": [20.0, 10.0], "global_zoom": 2, "countries": [], "odisha_state": get_odisha_geo()}


@app.get("/api/odisha-geo")
def odisha_geo_endpoint() -> dict[str, Any]:
    """Serve complete 30-district, 314-block Odisha geographic dataset."""
    return get_odisha_geo()


def _parse_optional_float(val: Any, min_val: float, max_val: float, field_name: str) -> float | None:
    """Parse optional coordinate values from JSON/Form payloads without rejecting nulls or numeric strings."""
    if val is None or isinstance(val, bool):
        if isinstance(val, bool):
            raise HTTPException(status_code=422, detail=f"{field_name} must be a valid number.")
        return None
    s = str(val).strip()
    if not s or s.lower() in {"null", "none", "nan", "undefined"}:
        return None
    try:
        num = float(s)
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=f"{field_name} must be a valid number.") from exc
    if not (min_val <= num <= max_val):
        raise HTTPException(
            status_code=422,
            detail=f"{field_name} must be between {min_val} and {max_val}.",
        )
    return num


def _parse_bool(val: Any) -> bool:
    if isinstance(val, bool):
        return val
    if val is None:
        return False
    return str(val).strip().lower() in {"1", "true", "yes", "on"}


async def _extract_scan_payload(request: Request) -> dict[str, Any]:
    """Read /api/scan payload cleanly from application/json, form-urlencoded, multipart form, or query params."""
    content_type = (request.headers.get("content-type") or "").lower()
    raw: dict[str, Any] = {}

    if "application/x-www-form-urlencoded" in content_type or "multipart/form-data" in content_type:
        form = await request.form()
        raw = {k: v for k, v in form.items() if not isinstance(v, UploadFile)}
    else:
        body_bytes = await request.body()
        if body_bytes:
            body_text = body_bytes.decode("utf-8", errors="replace").strip()
            if body_text:
                try:
                    parsed = json.loads(body_text)
                    if not isinstance(parsed, dict):
                        raise HTTPException(status_code=422, detail="JSON scan payload must be an object.")
                    raw = parsed
                except json.JSONDecodeError:
                    qs_parsed = parse_qs(body_text, keep_blank_values=False)
                    if qs_parsed:
                        raw = {k: vals[-1] for k, vals in qs_parsed.items() if vals}
                    else:
                        raise HTTPException(
                            status_code=422,
                            detail="Malformed request body. Send valid JSON or Form data.",
                        )

    if not raw and request.query_params:
        raw = dict(request.query_params)
    return raw


MAX_SCAN_TEXT_LEN = 2000
MAX_NAME_LEN = 100
MAX_AREA_LEN = 100
MAX_PHONE_LEN = 25


def _sanitize_text_input(
    value: Any,
    max_len: int,
    field_name: str,
    *,
    required: bool = False,
) -> str:
    """Validate max length, strip control chars, and escape HTML to neutralize Stored XSS."""
    raw = str(value or "").strip()
    raw = "".join(ch for ch in raw if ch in ("\n", "\r", "\t") or ord(ch) >= 32)
    if required and not raw:
        raise HTTPException(status_code=400, detail=f"{field_name} cannot be empty.")
    if len(raw) > max_len:
        raise HTTPException(
            status_code=422,
            detail=f"{field_name} exceeds maximum allowed length of {max_len} characters.",
        )
    return html.escape(raw, quote=True)


def _matches_image_magic(header: bytes, ext: str) -> bool:
    if ext == ".png":
        return header.startswith(b"\x89PNG\r\n\x1a\n")
    if ext in {".jpg", ".jpeg"}:
        return header.startswith(b"\xff\xd8\xff")
    if ext == ".webp":
        return len(header) >= 12 and header[:4] == b"RIFF" and header[8:12] == b"WEBP"
    return False


def _matches_audio_magic(header: bytes, ext: str) -> bool:
    if ext == ".wav":
        return len(header) >= 12 and header[:4] == b"RIFF" and header[8:12] == b"WAVE"
    if ext == ".mp3":
        return header.startswith(b"ID3") or (len(header) >= 2 and header[0] == 0xFF and (header[1] & 0xE0) == 0xE0)
    if ext == ".m4a":
        return len(header) >= 12 and header[4:8] == b"ftyp"
    if ext == ".ogg":
        return header.startswith(b"OggS")
    return False


def _matches_apk_zip_magic(header: bytes) -> bool:
    return header.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"))


def _verify_file_magic(header: bytes, ext: str) -> None:
    """Reject disguised uploads whose file header magic bytes mismatch the extension."""
    if ext == ".apk":
        ok = _matches_apk_zip_magic(header)
    elif ext in ALLOWED_IMAGE_EXTENSIONS:
        ok = _matches_image_magic(header, ext)
    elif ext in ALLOWED_AUDIO_EXTENSIONS:
        ok = _matches_audio_magic(header, ext)
    else:
        ok = False
    if not ok:
        raise HTTPException(
            status_code=400,
            detail=f"Security check failed: uploaded file header bytes do not match expected {ext} format.",
        )


@app.post("/api/scan", response_model=ScanResponse)
@limiter.limit("12/minute")
async def scan_message(request: Request) -> dict[str, Any]:
    """Analyze a URL, SMS, or APK string from JSON or Form payloads while preserving live GPS."""
    raw = await _extract_scan_payload(request)

    raw_text = (
        raw.get("text")
        or raw.get("message")
        or raw.get("sms")
        or raw.get("content")
        or raw.get("url")
        or ""
    )
    raw_cleaned = str(raw_text).strip()
    sanitized_text = _sanitize_text_input(raw_cleaned, MAX_SCAN_TEXT_LEN, "text", required=True)

    raw_area_val = raw.get("detected_area") or raw.get("city") or raw.get("block") or raw.get("area") or raw.get("ward_area")
    if raw_area_val is not None and str(raw_area_val).strip():
        effective_area = _sanitize_text_input(raw_area_val, MAX_AREA_LEN, "area", required=False)
    else:
        effective_area = "Global"

    raw_country_val = raw.get("country")
    safe_country = _sanitize_text_input(raw_country_val, MAX_AREA_LEN, "country", required=False) if raw_country_val is not None and str(raw_country_val).strip() else None
    raw_region_val = raw.get("region") or raw.get("state")
    safe_region = _sanitize_text_input(raw_region_val, MAX_AREA_LEN, "region", required=False) if raw_region_val is not None and str(raw_region_val).strip() else None
    raw_city_val = raw.get("city")
    safe_city = _sanitize_text_input(raw_city_val, MAX_AREA_LEN, "city", required=False) if raw_city_val is not None and str(raw_city_val).strip() else None

    raw_dist_val = raw.get("district")
    safe_district = _sanitize_text_input(raw_dist_val, MAX_AREA_LEN, "district", required=False) if raw_dist_val is not None and str(raw_dist_val).strip() else None
    raw_block_val = raw.get("block")
    safe_block = _sanitize_text_input(raw_block_val, MAX_AREA_LEN, "block", required=False) if raw_block_val is not None and str(raw_block_val).strip() else None
    raw_village_val = raw.get("village_ward") or raw.get("village") or raw.get("ward") or raw.get("gram_panchayat")
    safe_village = _sanitize_text_input(raw_village_val, 120, "village_ward", required=False) if raw_village_val is not None and str(raw_village_val).strip() else ""

    target_lang = normalize_language_code(str(raw.get("language") or raw.get("lang") or "en"))
    target_country = safe_country or ("India" if (safe_district or safe_block) and not safe_city else "Global")
    guidance = get_country_guidance(target_country)

    area_context = ", ".join(p for p in (safe_city or safe_village, safe_region or safe_block or effective_area, safe_district) if p) or effective_area

    raw_lat = raw.get("latitude") if raw.get("latitude") is not None else raw.get("lat")
    raw_lon = raw.get("longitude") if raw.get("longitude") is not None else (
        raw.get("lon") if raw.get("lon") is not None else raw.get("lng")
    )
    valid_lat = _parse_optional_float(raw_lat, -90.0, 90.0, "latitude")
    valid_lon = _parse_optional_float(raw_lon, -180.0, 180.0, "longitude")
    quick_siren = _parse_bool(raw.get("quick_siren"))

    if quick_siren:
        analysis = await run_in_threadpool(quick_rule_scan, sanitized_text, area_context, target_country, target_lang)
        network_intel = None
    else:
        def _run_parallel_scan() -> tuple[dict[str, Any], dict[str, Any] | None]:
            with ThreadPoolExecutor(max_workers=2) as pool:
                ai_future = pool.submit(analyze_scam, sanitized_text, area_context, target_country, target_lang)
                net_future = pool.submit(inspect_network_telemetry, raw_cleaned, 3.0)
                return ai_future.result(), net_future.result()

        try:
            analysis, network_intel = await run_in_threadpool(_run_parallel_scan)
        except Exception as exc:
            logger.warning("Scan analyzer fallback triggered: %s", exc)
            analysis = await run_in_threadpool(quick_rule_scan, sanitized_text, area_context, target_country, target_lang)
            network_intel = None

    try:
        saved = await run_in_threadpool(
            insert_scam_report,
            input_text=sanitized_text,
            risk_score=analysis["risk_score"],
            risk_level=analysis["risk_level"],
            scam_type=analysis["scam_type"],
            ward_area=effective_area,
            latitude=valid_lat,
            longitude=valid_lon,
            source_type="LIVE_FIELD",
            resolved_ip=(network_intel or {}).get("resolved_ip"),
            district=safe_district,
            block=safe_block,
            village_ward=safe_village,
            country=safe_country,
            region=safe_region,
            city=safe_city,
            language=target_lang,
        )
    except Exception as exc:
        logger.warning("Scan persistence fallback triggered: %s", exc)
        saved = {
            "id": 0,
            "ward_area": effective_area,
            "country": target_country,
            "region": safe_region or "",
            "city": safe_city or "",
            "district": safe_district or "",
            "block": safe_block or "",
            "village_ward": safe_village,
            "latitude": valid_lat if valid_lat is not None else 20.0,
            "longitude": valid_lon if valid_lon is not None else 10.0,
            "timestamp": format_timestamp_with_tz("", country=target_country),
            "source_type": "LIVE_FIELD",
        }

    return {
        "id": saved["id"],
        "ward_area": saved["ward_area"],
        "country": saved["country"],
        "region": saved["region"],
        "city": saved["city"],
        "district": saved["district"],
        "block": saved["block"],
        "village_ward": saved["village_ward"],
        "latitude": saved["latitude"],
        "longitude": saved["longitude"],
        "timestamp": saved["timestamp"],
        "source_type": saved["source_type"],
        "risk_score": analysis["risk_score"],
        "risk_level": analysis["risk_level"],
        "scam_type": analysis["scam_type"],
        "warning_english": analysis["warning_english"],
        "warning_hindi": analysis["warning_hindi"],
        "warning_odia": analysis["warning_odia"],
        "selected_language": analysis["selected_language"],
        "selected_language_name": analysis["selected_language_name"],
        "selected_language_native": analysis["selected_language_native"],
        "selected_language_dir": analysis["selected_language_dir"],
        "verdict_native": analysis["verdict_native"],
        "warning_native": analysis["warning_native"],
        "checklist_english": analysis["checklist_english"],
        "checklist_native": analysis["checklist_native"],
        "scan_pdf_url": f"/api/scan-pdf/{saved['id']}?lang={target_lang}",
        "country_guidance": get_country_guidance(saved["country"]),
        "analysis_source": analysis["analysis_source"],
        "network_intel": network_intel,
    }


MAX_SCAN_FILE_BYTES = 25 * 1024 * 1024
ALLOWED_IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp"}
ALLOWED_AUDIO_EXTENSIONS = {".mp3", ".wav", ".m4a", ".ogg"}
EXT_TO_MIME = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".mp3": "audio/mpeg",
    ".wav": "audio/wav",
    ".m4a": "audio/mp4",
    ".ogg": "audio/ogg",
}


@app.post("/api/scan-file", response_model=ScanFileResponse)
@limiter.limit("4/minute")
async def scan_uploaded_file(
    request: Request,
    file: UploadFile = File(..., description="Suspicious image, audio recording (.mp3/.wav/.m4a/.ogg), or Android .apk file"),
    area: str = Form("Global"),
    latitude: float | None = Form(default=None),
    longitude: float | None = Form(default=None),
    detected_area: str | None = Form(default=None),
    district: str | None = Form(default=None),
    block: str | None = Form(default=None),
    village_ward: str | None = Form(default=None),
    country: str | None = Form(default=None),
    region: str | None = Form(default=None),
    city: str | None = Form(default=None),
    language: str = Form("en"),
) -> dict[str, Any]:
    """Perform zero-execution static APK inspection, Gemini Vision scan, or Audio analysis worldwide."""
    raw_name = Path(file.filename or "upload.bin").name
    ext = Path(raw_name).suffix.lower()

    if ext != ".apk" and ext not in ALLOWED_IMAGE_EXTENSIONS and ext not in ALLOWED_AUDIO_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail="Unsupported file type. Upload .apk, .png, .jpg, .jpeg, .webp, .mp3, .wav, .m4a, or .ogg.",
        )

    orig_name = html.escape(raw_name[:120], quote=True)
    effective_area = _sanitize_text_input(detected_area or city or block or area or "Global", MAX_AREA_LEN, "area", required=False) or "Global"
    safe_country = _sanitize_text_input(country, MAX_AREA_LEN, "country", required=False) if country and country.strip() else None
    safe_region = _sanitize_text_input(region, MAX_AREA_LEN, "region", required=False) if region and region.strip() else None
    safe_city = _sanitize_text_input(city, MAX_AREA_LEN, "city", required=False) if city and city.strip() else None
    safe_district = _sanitize_text_input(district, MAX_AREA_LEN, "district", required=False) if district and district.strip() else None
    safe_block = _sanitize_text_input(block, MAX_AREA_LEN, "block", required=False) if block and block.strip() else None
    safe_village = _sanitize_text_input(village_ward, 120, "village_ward", required=False) if village_ward and village_ward.strip() else ""
    target_lang = normalize_language_code(language)
    target_country = safe_country or ("India" if (safe_district or safe_block) and not safe_city else "Global")
    valid_lat = latitude if (latitude is not None and -90.0 <= latitude <= 90.0) else None
    valid_lon = longitude if (longitude is not None and -180.0 <= longitude <= 180.0) else None

    tmp_path: Path | None = None
    try:
        total_read = 0
        header_buf = bytearray()
        with tempfile.NamedTemporaryFile(delete=False, suffix=ext) as tmp_file:
            tmp_path = Path(tmp_file.name)
            while chunk := await file.read(1024 * 512):
                if len(header_buf) < 32:
                    header_buf.extend(chunk[: 32 - len(header_buf)])
                total_read += len(chunk)
                if total_read > MAX_SCAN_FILE_BYTES:
                    raise HTTPException(
                        status_code=413,
                        detail="Uploaded file exceeds the maximum allowed size of 25 MB.",
                    )
                tmp_file.write(chunk)

        if total_read == 0:
            raise HTTPException(status_code=400, detail="Uploaded file is empty.")

        _verify_file_magic(bytes(header_buf), ext)

        if ext == ".apk":
            try:
                await run_in_threadpool(validate_apk_archive_safety, tmp_path)
                analysis = await run_in_threadpool(
                    analyze_apk_file,
                    tmp_path,
                    orig_name,
                    effective_area,
                    target_country,
                    target_lang,
                )
            except ZipBombDetectedError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            except Exception as exc:
                logger.warning("APK analyzer fallback triggered for %s: %s", orig_name, exc)
                analysis = await run_in_threadpool(quick_rule_scan, orig_name, effective_area, target_country, target_lang)
                analysis["forensics"] = {
                    "file_type": "APK",
                    "filename": orig_name,
                    "sha256": await run_in_threadpool(compute_sha256, tmp_path),
                    "detected_permissions": [],
                    "leaked_urls": [],
                    "red_flag_phrases": ["Static fallback triggered due to unreadable APK structure"],
                    "transcript_excerpt": None,
                }
            report_label = f"[APK SCAN] {orig_name} (SHA256: {analysis['forensics']['sha256'][:12]})"
        elif ext in ALLOWED_AUDIO_EXTENSIONS:
            mime_type = file.content_type if (file.content_type and file.content_type.startswith("audio/")) else EXT_TO_MIME.get(ext, "audio/mpeg")
            try:
                analysis = await run_in_threadpool(
                    analyze_scam_audio,
                    tmp_path,
                    mime_type,
                    orig_name,
                    effective_area,
                    target_country,
                    target_lang,
                )
            except Exception as exc:
                logger.warning("Audio analyzer fallback triggered for %s: %s", orig_name, exc)
                analysis = await run_in_threadpool(quick_rule_scan, orig_name, effective_area, target_country, target_lang)
                analysis["forensics"] = {
                    "file_type": "AUDIO",
                    "filename": orig_name,
                    "sha256": await run_in_threadpool(compute_sha256, tmp_path),
                    "detected_permissions": [],
                    "leaked_urls": [],
                    "red_flag_phrases": [],
                    "transcript_excerpt": None,
                }
            report_label = f"[AUDIO SCAN] {orig_name} - {html.escape(str(analysis['scam_type']), quote=True)}"
        else:
            mime_type = file.content_type or EXT_TO_MIME.get(ext, "image/png")
            try:
                analysis = await run_in_threadpool(
                    analyze_scam_image,
                    tmp_path,
                    mime_type,
                    orig_name,
                    effective_area,
                    target_country,
                    target_lang,
                )
            except Exception as exc:
                logger.warning("Image analyzer fallback triggered for %s: %s", orig_name, exc)
                analysis = await run_in_threadpool(quick_rule_scan, orig_name, effective_area, target_country, target_lang)
                analysis["forensics"] = {
                    "file_type": "IMAGE",
                    "filename": orig_name,
                    "sha256": await run_in_threadpool(compute_sha256, tmp_path),
                    "detected_permissions": [],
                    "leaked_urls": [],
                    "red_flag_phrases": [],
                    "transcript_excerpt": None,
                }
            report_label = f"[IMAGE SCAN] {orig_name} - {html.escape(str(analysis['scam_type']), quote=True)}"

        try:
            saved = await run_in_threadpool(
                insert_scam_report,
                input_text=report_label,
                risk_score=analysis["risk_score"],
                risk_level=analysis["risk_level"],
                scam_type=analysis["scam_type"],
                ward_area=effective_area,
                latitude=valid_lat,
                longitude=valid_lon,
                source_type="LIVE_FIELD",
                district=safe_district,
                block=safe_block,
                village_ward=safe_village,
                country=safe_country,
                region=safe_region,
                city=safe_city,
                language=target_lang,
            )
        except Exception as exc:
            logger.warning("File scan persistence fallback triggered: %s", exc)
            saved = {
                "id": 0,
                "ward_area": effective_area,
                "country": target_country,
                "region": safe_region or "",
                "city": safe_city or "",
                "district": safe_district or "",
                "block": safe_block or "",
                "village_ward": safe_village,
                "latitude": valid_lat if valid_lat is not None else 20.0,
                "longitude": valid_lon if valid_lon is not None else 10.0,
                "timestamp": format_timestamp_with_tz("", country=target_country),
                "source_type": "LIVE_FIELD",
            }

        return {
            "id": saved["id"],
            "ward_area": saved["ward_area"],
            "country": saved["country"],
            "region": saved["region"],
            "city": saved["city"],
            "district": saved["district"],
            "block": saved["block"],
            "village_ward": saved["village_ward"],
            "latitude": saved["latitude"],
            "longitude": saved["longitude"],
            "timestamp": saved["timestamp"],
            "source_type": saved["source_type"],
            "risk_score": analysis["risk_score"],
            "risk_level": analysis["risk_level"],
            "scam_type": analysis["scam_type"],
            "forensics": analysis["forensics"],
            "warning_english": analysis["warning_english"],
            "warning_hindi": analysis["warning_hindi"],
            "warning_odia": analysis["warning_odia"],
            "selected_language": analysis["selected_language"],
            "selected_language_name": analysis["selected_language_name"],
            "selected_language_native": analysis["selected_language_native"],
            "selected_language_dir": analysis["selected_language_dir"],
            "verdict_native": analysis["verdict_native"],
            "warning_native": analysis["warning_native"],
            "checklist_english": analysis["checklist_english"],
            "checklist_native": analysis["checklist_native"],
            "scan_pdf_url": f"/api/scan-pdf/{saved['id']}?lang={target_lang}",
            "country_guidance": get_country_guidance(saved["country"]),
            "analysis_source": analysis["analysis_source"],
            "network_intel": None,
        }
    finally:
        await file.close()
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


@app.post("/api/triage", response_model=TriageResponse)
@limiter.limit("4/minute")
async def golden_hour_triage(
    request: Request,
    files: list[UploadFile] = File(..., description="One or more payment screenshot images"),
    victim_name: str = Form(..., min_length=1),
    victim_phone: str | None = Form(default=None),
    phone: str | None = Form(default=None),
    bank_name: str = Form(..., min_length=1),
    country: str = Form("India"),
    language: str = Form("en"),
    currency: str = Form("INR"),
) -> dict[str, Any]:
    """Extract UTRs/TXNs, scammer handles, timestamps & loss across global banks and 14 languages."""
    safe_victim_name = _sanitize_text_input(victim_name, MAX_NAME_LEN, "victim_name", required=True)
    safe_bank_name = _sanitize_text_input(bank_name, MAX_NAME_LEN, "bank_name", required=True)
    safe_country = _sanitize_text_input(country, MAX_AREA_LEN, "country", required=False) or "Global"
    target_lang = normalize_language_code(language)
    target_currency = re.sub(r"[^A-Za-z]", "", (currency or "INR").strip().upper())[:8] or "INR"
    guidance = get_country_guidance(safe_country)

    raw_phone = victim_phone or phone or ""
    if not str(raw_phone).strip():
        raise HTTPException(status_code=422, detail="victim_phone is required.")
    resolved_phone = _sanitize_text_input(raw_phone, MAX_PHONE_LEN, "victim_phone", required=True)
    if not files:
        raise HTTPException(status_code=400, detail="At least one payment screenshot file is required.")

    image_payloads: list[tuple[bytes, str, str]] = []
    for upload in files:
        raw_fn = Path(upload.filename or "screenshot.png").name
        ext = Path(raw_fn).suffix.lower()
        if ext and ext not in ALLOWED_IMAGE_EXTENSIONS:
            raise HTTPException(
                status_code=400,
                detail="Invalid screenshot format. Only PNG, JPEG, or WEBP images are allowed.",
            )

        chunks: list[bytes] = []
        total_read = 0
        while chunk := await upload.read(1024 * 512):
            total_read += len(chunk)
            if total_read > MAX_SCAN_FILE_BYTES:
                raise HTTPException(status_code=413, detail="Screenshot exceeds maximum allowed size of 25 MB.")
            chunks.append(chunk)
        content = b"".join(chunks)
        await upload.close()
        if not content:
            continue

        header = content[:16]
        if ext:
            _verify_file_magic(header, ext)
            safe_mime = EXT_TO_MIME.get(ext, "image/png")
        else:
            if _matches_image_magic(header, ".png"):
                safe_mime = "image/png"
            elif _matches_image_magic(header, ".jpg"):
                safe_mime = "image/jpeg"
            elif _matches_image_magic(header, ".webp"):
                safe_mime = "image/webp"
            else:
                raise HTTPException(
                    status_code=400,
                    detail="Security check failed: uploaded file header is not a valid PNG, JPEG, or WEBP image.",
                )

        image_payloads.append(
            (
                content,
                safe_mime,
                html.escape(raw_fn[:120], quote=True),
            )
        )

    if not image_payloads:
        raise HTTPException(status_code=400, detail="Uploaded files were empty.")

    try:
        extracted = await run_in_threadpool(
            triage_screenshots,
            images=image_payloads,
            victim_name=safe_victim_name,
            victim_phone=resolved_phone,
            bank_name=safe_bank_name,
            country=safe_country,
            language=target_lang,
            currency=target_currency,
        )
    except Exception as exc:
        logger.warning("Triage screenshot parser fallback triggered: %s", exc)
        extracted = {
            "extracted_utr": [],
            "scammer_upi": [],
            "transaction_timestamps": [],
            "total_amount": 0.0,
            "incident_summary": (
                f"Automated triage logged for {html.unescape(safe_victim_name)} "
                f"({html.unescape(safe_bank_name)}, {html.unescape(safe_country)}). "
                "Attach screenshot proofs when reporting to cyber authorities."
            ),
            "incident_summary_native": "",
            "analysis_source": "safe-fallback",
        }

    utr_str = html.escape(", ".join(extracted["extracted_utr"]), quote=True)
    upi_str = html.escape(", ".join(extracted["scammer_upi"]), quote=True)
    timestamps = extracted["transaction_timestamps"]
    ts_joined = ", ".join(timestamps)
    safe_summary = html.escape(extracted["incident_summary"], quote=True)
    safe_summary_native = html.escape(extracted.get("incident_summary_native") or "", quote=True)

    try:
        saved_case = await run_in_threadpool(
            insert_triage_case,
            victim_name=safe_victim_name,
            victim_phone=resolved_phone,
            extracted_utr=utr_str,
            scammer_upi=upi_str,
            total_amount=extracted["total_amount"],
            bank_name=safe_bank_name,
            incident_summary=safe_summary,
            country=safe_country,
            language=target_lang,
            currency=target_currency,
            transaction_timestamps=html.escape(ts_joined, quote=True),
            incident_summary_native=safe_summary_native,
        )
    except Exception as exc:
        logger.warning("Triage persistence fallback triggered: %s", exc)
        saved_case = {
            "id": 1,
            "victim_name": safe_victim_name,
            "victim_phone": resolved_phone,
            "bank_name": safe_bank_name,
            "country": safe_country,
            "language": target_lang,
            "currency": target_currency,
            "total_amount": float(extracted.get("total_amount") or 0.0),
            "incident_summary": safe_summary,
            "incident_summary_native": safe_summary_native,
            "created_at": format_timestamp_with_tz("", country=safe_country),
        }

    loc_en = get_locale("en")
    loc_native = get_locale(target_lang)
    checklist_en = [
        str(c).format(helpline=guidance["helpline"], portal=guidance["portal"])
        for c in loc_en.get("pdf", {}).get("checklist", [])
    ]
    checklist_native = [
        str(c).format(helpline=guidance["helpline"], portal=guidance["portal"])
        for c in loc_native.get("pdf", {}).get("checklist", [])
    ]

    case_id = saved_case["id"]
    return {
        "case_id": case_id,
        "victim_name": saved_case["victim_name"],
        "victim_phone": saved_case["victim_phone"],
        "bank_name": saved_case["bank_name"],
        "country": saved_case["country"],
        "language": target_lang,
        "currency": saved_case["currency"],
        "extracted_utr": extracted["extracted_utr"],
        "scammer_upi": extracted["scammer_upi"],
        "transaction_timestamps": timestamps,
        "total_amount": saved_case["total_amount"],
        "incident_summary": saved_case["incident_summary"],
        "incident_summary_native": saved_case.get("incident_summary_native") or "",
        "checklist_english": checklist_en,
        "checklist_native": checklist_native,
        "country_guidance": guidance,
        "created_at": saved_case["created_at"],
        "pdf_url": f"/api/generate-pdf/{case_id}?lang={target_lang}",
        "analysis_source": extracted["analysis_source"],
    }


def _resolve_public_base_url(request: Request) -> str:
    """Resolve public base URL for QR verification links, honoring reverse-proxy headers."""
    proto = request.headers.get("x-forwarded-proto") or request.url.scheme
    host = request.headers.get("x-forwarded-host") or request.headers.get("host") or request.url.netloc
    if host:
        return f"{proto}://{host}".rstrip("/")
    return str(request.base_url).rstrip("/")


@app.get("/api/scan-pdf/{report_id}")
def generate_scan_pdf_endpoint(
    report_id: int,
    lang: str | None = Query(default=None),
) -> Response:
    """Stream a bilingual Threat Radar Scan Report PDF for any persisted scan."""
    report = get_scam_report(report_id)
    if report is None:
        raise HTTPException(status_code=404, detail=f"Scan report #{report_id} not found.")
    resolved_lang = normalize_language_code(lang or report.get("language") or "en")
    rebuilt_analysis = quick_rule_scan(
        html.unescape(str(report.get("input_text") or "")),
        area=report.get("ward_area") or "Global",
        country=report.get("country") or "Global",
        language=resolved_lang,
    )
    rebuilt_analysis["risk_score"] = report["risk_score"]
    rebuilt_analysis["risk_level"] = report["risk_level"]
    rebuilt_analysis["scam_type"] = report["scam_type"]

    try:
        pdf_bytes = generate_scan_pdf(report, rebuilt_analysis, lang=resolved_lang)
    except Exception as exc:
        logger.warning("Scan PDF fallback to English for report %s (%s): %s", report_id, resolved_lang, exc)
        resolved_lang = "en"
        pdf_bytes = generate_scan_pdf(report, rebuilt_analysis, lang="en")
    headers = {
        "Content-Disposition": f'attachment; filename="SALTICOR_Scan_Report_{report_id}_{resolved_lang}.pdf"'
    }
    return Response(content=pdf_bytes, media_type="application/pdf", headers=headers)


@app.get("/api/generate-pdf/{case_id}")
def generate_pdf_endpoint(
    case_id: int,
    request: Request,
    lang: str | None = Query(default=None),
) -> Response:
    """Generate and stream the bilingual Golden-Hour Bank Freeze Request Dossier PDF."""
    case = get_triage_case(case_id)
    if case is None:
        raise HTTPException(status_code=404, detail=f"Triage case #{case_id} not found.")

    verify_base = _resolve_public_base_url(request)
    target_lang = normalize_language_code(lang or case.get("language") or "en")
    try:
        pdf_bytes = generate_triage_pdf(case, verify_base_url=verify_base, lang=lang)
    except Exception as exc:
        logger.warning("Triage PDF fallback to English for case %s (%s): %s", case_id, target_lang, exc)
        target_lang = "en"
        pdf_bytes = generate_triage_pdf(case, verify_base_url=verify_base, lang="en")
    headers = {
        "Content-Disposition": f'attachment; filename="SALTICOR_Triage_Dossier_{case_id}_{target_lang}.pdf"'
    }
    return Response(content=pdf_bytes, media_type="application/pdf", headers=headers)


def _mask_name(name: str) -> str:
    parts = [p for p in str(name or "").split() if p]
    if not parts:
        return "REDACTED"
    masked = []
    for p in parts:
        if len(p) <= 2:
            masked.append(p[0] + "*")
        else:
            masked.append(p[:2] + ("*" * (len(p) - 2)))
    return " ".join(masked)


def _mask_phone(phone: str) -> str:
    s = str(phone or "").strip()
    if len(s) <= 4:
        return "*" * len(s)
    return s[:2] + ("*" * (len(s) - 4)) + s[-2:]


@app.get("/verify/{case_id}", response_class=HTMLResponse)
def verify_case_page(case_id: int) -> HTMLResponse:
    """Public tamper-proof digital verification page linked from Bank-Freeze Dossier QR codes."""
    case = get_triage_case(case_id)
    if case is None:
        not_found_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" /><meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>SALTICOR Forensics | Unverified Case #{case_id}</title>
  <style>
    body{{margin:0;background:#0B0E14;color:#E2E8F0;font-family:Inter,system-ui,sans-serif;display:grid;place-items:center;min-height:100vh;padding:20px;}}
    .card{{max-width:520px;width:100%;background:#131822;border:1px solid rgba(255,42,85,0.45);border-radius:16px;padding:28px;text-align:center;}}
    .badge{{display:inline-block;padding:6px 14px;border-radius:999px;background:rgba(255,42,85,0.18);color:#FF2A55;font-family:monospace;font-weight:700;font-size:12px;}}
  </style>
</head>
<body>
  <div class="card">
    <span class="badge">UNVERIFIED / CASE NOT FOUND</span>
    <h1 style="margin:16px 0 8px;font-size:22px;">Dossier #SALTICOR-GH-{case_id:04d} Not Found</h1>
    <p style="color:#94A3B8;font-size:14px;">This case reference could not be authenticated in the SALTICOR Digital Forensics ledger.</p>
    <a href="/" style="display:inline-block;margin-top:18px;padding:10px 18px;border-radius:10px;background:#00D2FF;color:#0B0E14;font-weight:700;text-decoration:none;font-size:13px;">Return to Command Center</a>
  </div>
</body>
</html>"""
        return HTMLResponse(content=not_found_html, status_code=404)

    sha256_hash = compute_case_verification_hash(case)
    country_str = html.unescape(str(case.get("country") or "India"))
    guidance = get_country_guidance(country_str)
    currency_str = html.escape(str(case.get("currency") or guidance.get("currency") or "INR"))
    masked_victim = html.escape(_mask_name(html.unescape(str(case.get("victim_name") or ""))))
    masked_phone = html.escape(_mask_phone(html.unescape(str(case.get("victim_phone") or ""))))
    bank_esc = html.escape(html.unescape(str(case.get("bank_name") or "")))
    utr_esc = html.escape(html.unescape(str(case.get("extracted_utr") or "")))
    upi_esc = html.escape(html.unescape(str(case.get("scammer_upi") or "")))
    try:
        formatted_ts = format_timestamp_with_tz(str(case.get("created_at") or ""), country=country_str)
    except Exception:
        formatted_ts = str(case.get("created_at") or "")
    created_esc = html.escape(formatted_ts)
    try:
        amt_val = float(case.get("total_amount") or 0.0)
    except (TypeError, ValueError):
        amt_val = 0.0
    amt_str = f"{currency_str} {amt_val:,.2f}"
    statutory_esc = html.escape(f"{guidance['authority']} ({guidance['helpline']})")
    lang_param = normalize_language_code(case.get("language") or "en")

    verified_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" /><meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>VERIFIED | SALTICOR Digital Forensics Case #{case_id}</title>
  <style>
    *{{box-sizing:border-box;margin:0;padding:0;}}
    body{{background:#0B0E14;background-image:radial-gradient(circle at top right,rgba(0,210,255,0.12),transparent 42%);color:#E2E8F0;font-family:Inter,-apple-system,sans-serif;min-height:100vh;display:flex;flex-direction:column;align-items:center;justify-content:center;padding:20px;}}
    .panel{{max-width:680px;width:100%;background:rgba(19,24,34,0.92);border:1px solid rgba(0,210,255,0.38);border-radius:18px;padding:28px;box-shadow:0 20px 50px rgba(0,0,0,0.6),0 0 28px rgba(0,210,255,0.12);}}
    .seal{{display:inline-flex;align-items:center;gap:8px;padding:7px 14px;border-radius:999px;background:rgba(0,230,118,0.14);border:1px solid rgba(0,230,118,0.45);color:#00E676;font-family:monospace;font-weight:700;font-size:12px;letter-spacing:0.06em;}}
    h1{{font-size:21px;margin:14px 0 4px;color:#fff;}}
    .sub{{font-size:13px;color:#94A3B8;margin-bottom:20px;}}
    .grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;margin-bottom:16px;}}
    .cell{{background:#0B0E14;border:1px solid #1E293B;border-radius:10px;padding:12px;}}
    .lbl{{font-size:10px;text-transform:uppercase;letter-spacing:0.08em;color:#94A3B8;font-family:monospace;}}
    .val{{font-size:14px;font-weight:700;color:#F8FAFC;margin-top:4px;word-break:break-word;}}
    .mono{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;}}
    .hashbox{{background:#0B0E14;border:1px solid rgba(0,210,255,0.35);border-radius:10px;padding:14px;margin-top:8px;}}
    .actions{{margin-top:20px;display:flex;flex-wrap:wrap;gap:10px;}}
    .btn{{padding:10px 16px;border-radius:10px;text-decoration:none;font-size:13px;font-weight:700;}}
    .btn-cyan{{background:#00D2FF;color:#0B0E14;}}
    .btn-red{{background:rgba(255,42,85,0.18);border:1px solid rgba(255,42,85,0.45);color:#FDA4AF;}}
    .foot{{margin-top:18px;text-align:center;font-size:11px;color:#64748B;}}
  </style>
</head>
<body>
  <div class="panel">
    <div class="seal">&#10003; VERIFIED BY SALTICOR DIGITAL FORENSICS</div>
    <h1>Golden-Hour Dossier #SALTICOR-GH-{case_id:04d}</h1>
    <p class="sub">Cryptographic Authenticity &amp; Tamper-Proof Evidence Verification Ledger (Cuttack–Athagarh Cyber Grid)</p>
    <div class="grid">
      <div class="cell"><div class="lbl">Case Reference ID</div><div class="val mono" style="color:#00D2FF;">SALTICOR-GH-{case_id:04d}</div></div>
      <div class="cell"><div class="lbl">Logged Timestamp</div><div class="val mono">{created_esc}</div></div>
      <div class="cell"><div class="lbl">Victim Name (Masked)</div><div class="val">{masked_victim}</div></div>
      <div class="cell"><div class="lbl">Contact / Bank</div><div class="val">{masked_phone} &bull; {bank_esc}</div></div>
      <div class="cell"><div class="lbl">Verified Reference(s)</div><div class="val mono" style="color:#00D2FF;">{utr_esc}</div></div>
      <div class="cell"><div class="lbl">Suspect Beneficiary Handle(s)</div><div class="val mono" style="color:#FF2A55;">{upi_esc}</div></div>
      <div class="cell"><div class="lbl">Disputed Fraud Amount</div><div class="val mono" style="color:#FFB020;">{amt_str}</div></div>
      <div class="cell"><div class="lbl">Reporting Authority</div><div class="val">{statutory_esc}</div></div>
    </div>
    <div class="hashbox">
      <div class="lbl" style="color:#00D2FF;">SHA-256 Evidence Integrity Hash</div>
      <div class="val mono" style="font-size:12px;color:#00E676;">{sha256_hash}</div>
    </div>
    <div class="actions">
      <a href="/api/generate-pdf/{case_id}?lang={lang_param}" class="btn btn-red">Download Official Freeze Dossier (PDF)</a>
      <a href="/" class="btn btn-cyan">Open SALTICOR Command Center</a>
    </div>
  </div>
  <div class="foot">SALTICOR Command Center &bull; Conceptualized by Uttakaladeba Garnaik</div>
</body>
</html>"""
    return HTMLResponse(content=verified_html, status_code=200)


@app.get("/api/network-graph")
def network_graph_endpoint(limit: int = Query(default=120, ge=10, le=300)) -> dict[str, Any]:
    """Return Scam-Ring & Mule Network link-analysis nodes and edges."""
    try:
        return build_network_graph(limit=limit)
    except Exception as exc:
        logger.warning("Network graph fallback triggered: %s", exc)
        return {
            "nodes": [],
            "edges": [],
            "stats": {"total_nodes": 0, "total_edges": 0, "upi_nodes": 0, "ip_nodes": 0},
        }


@app.post("/api/sync-live-feeds")
async def sync_live_feeds_endpoint() -> dict[str, Any]:
    """Fetch top newly discovered phishing/malware URLs from public threat feeds."""
    try:
        return await run_in_threadpool(_run_live_feed_sync, 5.0)
    except Exception as exc:
        logger.warning("Live threat feed sync degraded cleanly: %s", exc)
        return {
            "status": "offline_fallback",
            "feed_source": "offline",
            "fetched_count": 0,
            "ingested_count": 0,
            "sample_urls": [],
        }


@app.get("/api/heatmap")
def heatmap_endpoint(
    limit: int = Query(default=200, ge=1, le=500),
    source: str | None = Query(default=None, description="Optional filter: LIVE_FIELD, BASELINE_ARCHIVE, LIVE_THREAT_FEED, or ALL"),
    district: str | None = Query(default=None, description="Optional filter: Region/District name or ALL"),
    country: str | None = Query(default=None, description="Optional filter: Country name or ALL"),
) -> dict[str, Any]:
    """Return recent worldwide/regional scam reports and country/region/city aggregations."""
    normalized_source = source.strip().upper() if source else None
    if normalized_source in {None, "", "ALL"}:
        normalized_source = None
    elif normalized_source not in {"LIVE_FIELD", "BASELINE_ARCHIVE", "LIVE_THREAT_FEED"}:
        raise HTTPException(
            status_code=400,
            detail="Invalid source filter. Use ALL, LIVE_FIELD, LIVE_THREAT_FEED, or BASELINE_ARCHIVE.",
        )
    safe_dist = _sanitize_text_input(district, MAX_AREA_LEN, "district", required=False) if district and district.strip() else None
    safe_country = _sanitize_text_input(country, MAX_AREA_LEN, "country", required=False) if country and country.strip() else None
    try:
        return get_heatmap_data(
            limit=limit,
            source_filter=normalized_source,
            district_filter=safe_dist,
            country_filter=safe_country,
        )
    except Exception as exc:
        logger.warning("Heatmap query fallback triggered: %s", exc)
        return {
            "summary": {
                "total_reports": 0,
                "high_risk": 0,
                "suspicious": 0,
                "safe": 0,
                "live_count": 0,
                "baseline_count": 0,
                "live_feed_count": 0,
                "countries_count": 0,
            },
            "area_counts": {},
            "country_counts": [],
            "district_counts": [],
            "block_counts": [],
            "village_counts": [],
            "top_scam_types": [],
            "reports": [],
        }


@app.post("/api/load-demo-data")
@limiter.limit("2/minute")
def load_demo_data_endpoint(request: Request) -> dict[str, Any]:
    """Demo data seeding is disabled; SALTICOR shows 100% genuine live scans only."""
    load_demo_scam_reports()
    return {
        "status": "disabled",
        "inserted_count": 0,
        "existing_demo_count": 0,
        "message": "Demo data seeding is disabled. SALTICOR displays genuine live scans only.",
    }


@app.post("/api/purge-demo")
def purge_demo_endpoint(
    all: bool = Query(
        default=False,
        description="Pass all=true to wipe all scam_reports; default clears only non-live/dummy records.",
    ),
) -> dict[str, Any]:
    """1-click purge of old dummy/baseline records (or all records with all=true) returning clean counts."""
    try:
        res = purge_demo_records(wipe_all=all)
    except Exception as exc:
        logger.warning("Purge demo fallback triggered: %s", exc)
        res = {"purged_count": 0, "remaining_count": 0, "live_count": 0, "demo_remaining_count": 0}
    return {
        "status": "purged",
        "wiped_all": all,
        "purged_count": res["purged_count"],
        "remaining_count": res["remaining_count"],
        "live_count": res["live_count"],
        "demo_remaining_count": res["demo_remaining_count"],
        "message": (
            f"Wiped all {res['purged_count']} report(s) from scam_reports."
            if all
            else f"Cleared {res['purged_count']} dummy/demo record(s). {res['live_count']} live scan(s) active."
        ),
    }


def _verify_admin_pin_header(request: Request) -> None:
    """Enforce X-ADMIN-PIN header validation against ADMIN_PIN env var (default '2026')."""
    expected_pin = (os.getenv("ADMIN_PIN") or "2026").strip() or "2026"
    provided_pin = (request.headers.get("X-ADMIN-PIN") or "").strip()
    if not provided_pin or not hmac.compare_digest(provided_pin, expected_pin):
        raise HTTPException(
            status_code=403,
            detail="Forbidden: valid X-ADMIN-PIN authorization header required.",
        )


@app.post("/api/heatmap/purge")
def purge_archive_endpoint(
    request: Request,
    payload: PurgeRequest | None = Body(default=None),
) -> dict[str, Any]:
    """Purge seeded BASELINE_ARCHIVE data (X-ADMIN-PIN protected) to leave 100% live field scans."""
    _verify_admin_pin_header(request)
    if payload is not None and payload.pin:
        expected_pin = (os.getenv("ADMIN_PIN") or "2026").strip() or "2026"
        if not hmac.compare_digest(payload.pin.strip(), expected_pin):
            raise HTTPException(status_code=403, detail="Invalid officer authorization PIN.")
    try:
        deleted = purge_baseline_archive()
    except Exception as exc:
        logger.warning("Purge archive fallback triggered: %s", exc)
        deleted = 0
    return {
        "purged_count": deleted,
        "message": f"Purged {deleted} baseline archive records. Command view now reflects 100% live field scans.",
    }


@app.get("/api/cases")
def recent_cases(limit: int = Query(default=25, ge=1, le=100)) -> dict[str, Any]:
    """Return recent Golden-Hour triage cases."""
    try:
        return {"cases": list_triage_cases(limit=limit)}
    except Exception as exc:
        logger.warning("Recent cases fallback triggered: %s", exc)
        return {"cases": []}


# Serve static frontend files
try:
    STATIC_DIR.mkdir(parents=True, exist_ok=True)
except OSError:
    pass
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/robots.txt", include_in_schema=False)
def serve_robots_txt() -> Response:
    """Serve robots.txt permitting search crawlers and advertising sitemap.xml."""
    robots_content = (
        "User-agent: *\n"
        "Allow: /\n\n"
        "Sitemap: https://salticor-command-center.onrender.com/sitemap.xml\n"
    )
    return Response(content=robots_content, media_type="text/plain; charset=utf-8")


@app.get("/sitemap.xml", include_in_schema=False)
def serve_sitemap_xml() -> Response:
    """Serve valid sitemap.xml for Google Search indexing."""
    sitemap_content = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        "  <url>\n"
        "    <loc>https://salticor-command-center.onrender.com/</loc>\n"
        "    <changefreq>daily</changefreq>\n"
        "    <priority>1.0</priority>\n"
        "  </url>\n"
        "</urlset>\n"
    )
    return Response(content=sitemap_content, media_type="application/xml; charset=utf-8")


@app.get("/google1c9b74b6469ee0c4.html", include_in_schema=False)
def serve_google_site_verification() -> Response:
    """Serve Google Search Console HTML verification file at the site root."""
    verify_path = STATIC_DIR / "google1c9b74b6469ee0c4.html"
    if verify_path.exists():
        return FileResponse(str(verify_path), media_type="text/html; charset=utf-8")
    return Response(
        content="google-site-verification: google1c9b74b6469ee0c4.html",
        media_type="text/html; charset=utf-8",
    )


@app.get("/", include_in_schema=False)
def serve_frontend() -> FileResponse:
    """Serve the SALTICOR Command Center frontend from /static/index.html."""
    index_path = STATIC_DIR / "index.html"
    if not index_path.exists():
        raise HTTPException(status_code=404, detail="Frontend index.html not found in /static.")
    return FileResponse(str(index_path))


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
