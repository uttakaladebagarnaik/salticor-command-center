"""Lightweight in-memory + optional local JSON persistence layer for SALTICOR Command Center."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
import hashlib
import html
import json
import logging
import os
from pathlib import Path
import random
import re
import tempfile
import threading
from typing import Any
from zoneinfo import ZoneInfo

logger = logging.getLogger("salticor.storage")

try:
    IST_TZ = ZoneInfo("Asia/Kolkata")
except Exception:
    IST_TZ = timezone(timedelta(hours=5, minutes=30), name="IST")

BASE_DIR = Path(__file__).resolve().parent
ODISHA_GEO_PATH = BASE_DIR / "odisha_geo.json"

_FALLBACK_ODISHA_GEO: dict[str, Any] = {
    "state": "Odisha",
    "center": [20.9517, 85.0985],
    "default_zoom": 7,
    "total_districts": 1,
    "total_blocks": 6,
    "districts": [
        {
            "name": "Cuttack",
            "headquarters": "Cuttack",
            "center": [20.4625, 85.883],
            "blocks": ["Athagarh", "Banki", "Salipur", "Niali", "Tangi-Choudwar", "Cuttack Sadar"],
            "towns": ["Cuttack Municipal Corp (CMC)", "Choudwar Municipality"],
        }
    ],
}


def _load_odisha_geo_dataset() -> dict[str, Any]:
    """Load the state-wide 30-district, 314-block Odisha geographic dataset cleanly."""
    if not ODISHA_GEO_PATH.exists():
        return _FALLBACK_ODISHA_GEO
    try:
        parsed = json.loads(ODISHA_GEO_PATH.read_text(encoding="utf-8"))
        if isinstance(parsed, dict) and isinstance(parsed.get("districts"), list):
            return parsed
    except Exception as exc:
        logger.warning("Failed to parse %s (%s); using built-in Odisha fallback.", ODISHA_GEO_PATH, exc)
    return _FALLBACK_ODISHA_GEO


_ODISHA_GEO_CACHE: dict[str, Any] = _load_odisha_geo_dataset()
ODISHA_DISTRICT_CENTERS: dict[str, tuple[float, float]] = {
    d["name"]: (float(d["center"][0]), float(d["center"][1]))
    for d in _ODISHA_GEO_CACHE.get("districts", [])
}
_DISTRICT_ALIASES: dict[str, str] = {
    **{d["name"].lower(): d["name"] for d in _ODISHA_GEO_CACHE.get("districts", [])},
    "anugul": "Angul",
    "bolangir": "Balangir",
    "baleswar": "Balasore",
    "baleshwar": "Balasore",
    "baudh": "Boudh",
    "debagarh": "Deogarh",
    "keonjhar": "Kendujhar",
    "khurda": "Khordha",
    "sonepur": "Subarnapur",
    "sonapur": "Subarnapur",
    "jajapur": "Jajpur",
    "berhampur": "Ganjam",
    "brahmapur": "Ganjam",
    "rourkela": "Sundargarh",
    "bhubaneswar": "Khordha",
    "paralakhemundi": "Gajapati",
    "phulbani": "Kandhamal",
    "bhawanipatna": "Kalahandi",
    "baripada": "Mayurbhanj",
    "chhatrapur": "Ganjam",
}
_BLOCK_TO_DISTRICT: dict[str, tuple[str, str]] = {}
for _dist_obj in _ODISHA_GEO_CACHE.get("districts", []):
    _dname = _dist_obj["name"]
    for _blk in _dist_obj.get("blocks", []):
        _BLOCK_TO_DISTRICT[_blk.lower()] = (_dname, _blk)
    for _twn in _dist_obj.get("towns", []):
        _BLOCK_TO_DISTRICT[_twn.lower()] = (_dname, _twn)
_BLOCK_TO_DISTRICT.update(
    {
        "athgarh": ("Cuttack", "Athagarh"),
        "athagad": ("Cuttack", "Athagarh"),
        "choudwar": ("Cuttack", "Tangi-Choudwar"),
        "chowdwar": ("Cuttack", "Tangi-Choudwar"),
        "cuttack city": ("Cuttack", "Cuttack Municipal Corp (CMC)"),
        "cuttack": ("Cuttack", "Cuttack Sadar"),
        "bhubaneswar": ("Khordha", "Bhubaneswar"),
        "rourkela": ("Sundargarh", "Rourkela Municipal Corp (RMC)"),
        "berhampur": ("Ganjam", "Brahmapur Municipal Corp (BeMC)"),
        "brahmapur": ("Ganjam", "Brahmapur Municipal Corp (BeMC)"),
    }
)

# Canonical fallback coordinates for local Odisha blocks and worldwide hubs
AREA_COORDINATES: dict[str, tuple[float, float]] = {
    "Athagarh": (20.5283, 85.6264),
    "Cuttack City": (20.4625, 85.8830),
    "Choudwar": (20.5367, 85.8953),
    "Banki": (20.3794, 85.5312),
    "Salipur": (20.4891, 86.0123),
    "Niali": (20.1428, 85.9867),
}

GLOBAL_COUNTRY_CENTERS: dict[str, tuple[float, float, int]] = {
    "Global": (20.0, 10.0, 2),
    "India": (20.5937, 78.9629, 5),
    "United States": (39.8283, -98.5795, 4),
    "United Kingdom": (54.5, -2.5, 6),
    "Germany": (51.1657, 10.4515, 6),
    "France": (46.2276, 2.2137, 6),
    "Spain": (40.4637, -3.7492, 6),
    "United Arab Emirates": (24.4539, 54.3773, 7),
    "Singapore": (1.3521, 103.8198, 11),
    "Canada": (56.1304, -106.3468, 4),
    "Australia": (-25.2744, 133.7751, 4),
    "Japan": (36.2048, 138.2529, 5),
    "Brazil": (-14.2350, -51.9253, 4),
    "Nigeria": (9.0820, 8.6753, 6),
    "Kenya": (-0.0236, 37.9062, 6),
    "Indonesia": (-0.7893, 113.9213, 5),
}

GLOBAL_CITY_COORDINATES: dict[str, tuple[str, str, float, float]] = {
    "new york": ("United States", "New York", 40.7128, -74.0060),
    "san francisco": ("United States", "California", 37.7749, -122.4194),
    "london": ("United Kingdom", "England", 51.5072, -0.1276),
    "berlin": ("Germany", "Berlin", 52.5200, 13.4050),
    "munich": ("Germany", "Bavaria", 48.1351, 11.5820),
    "paris": ("France", "Ile-de-France", 48.8566, 2.3522),
    "madrid": ("Spain", "Madrid", 40.4168, -3.7038),
    "barcelona": ("Spain", "Catalonia", 41.3874, 2.1686),
    "dubai": ("United Arab Emirates", "Dubai", 25.2048, 55.2708),
    "abu dhabi": ("United Arab Emirates", "Abu Dhabi", 24.4539, 54.3773),
    "singapore": ("Singapore", "Central", 1.3521, 103.8198),
    "toronto": ("Canada", "Ontario", 43.6532, -79.3832),
    "sydney": ("Australia", "New South Wales", -33.8688, 151.2093),
    "tokyo": ("Japan", "Tokyo", 35.6762, 139.6503),
    "mumbai": ("India", "Maharashtra", 19.0760, 72.8777),
    "delhi": ("India", "Delhi", 28.6139, 77.2090),
    "new delhi": ("India", "Delhi", 28.6139, 77.2090),
    "bengaluru": ("India", "Karnataka", 12.9716, 77.5946),
    "bangalore": ("India", "Karnataka", 12.9716, 77.5946),
    "hyderabad": ("India", "Telangana", 17.3850, 78.4867),
    "chennai": ("India", "Tamil Nadu", 13.0827, 80.2707),
    "kolkata": ("India", "West Bengal", 22.5726, 88.3639),
    "pune": ("India", "Maharashtra", 18.5204, 73.8567),
    "ahmedabad": ("India", "Gujarat", 23.0225, 72.5714),
    "kochi": ("India", "Kerala", 9.9312, 76.2673),
}

_SUB_CLUSTERS: dict[str, list[tuple[float, float]]] = {
    "Athagarh": [
        (20.5283, 85.6264),
        (20.5210, 85.6350),
        (20.5480, 85.7320),
        (20.5312, 85.6210),
        (20.5420, 85.7650),
    ],
    "Cuttack City": [
        (20.4503, 85.8752),
        (20.4665, 85.8920),
        (20.4721, 85.8345),
        (20.4608, 85.8812),
        (20.4715, 85.9189),
    ],
    "Choudwar": [(20.5367, 85.8953), (20.5320, 85.8910), (20.5480, 85.9120)],
    "Banki": [(20.3794, 85.5312), (20.3840, 85.5260), (20.4080, 85.6180)],
}

# ---------------------------------------------------------------------------
# Thread-Safe In-Memory Store + Optional Local JSON Persistence
# ---------------------------------------------------------------------------

_STORE_LOCK = threading.RLock()
_STORE_INITIALIZED: bool = False
_STORE_PATH: Path | None = None
_LAST_DISK_READ_OK: bool = True
_LAST_DISK_WRITE_OK: bool = True
_SCAM_REPORTS: list[dict[str, Any]] = []
_TRIAGE_CASES: list[dict[str, Any]] = []
_NEXT_REPORT_ID: int = 1
_NEXT_CASE_ID: int = 1


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _safe_float(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _get_store_path() -> Path:
    """Resolve optional local JSON file path without requiring external DB config."""
    raw = (os.getenv("SALTICOR_DATA_PATH") or "").strip()
    if raw:
        return Path(raw)
    return BASE_DIR / "salticor_data.json"


def _build_demo_triage_case() -> dict[str, Any]:
    """Return baseline Golden-Hour sample Case #1 so /verify/1 and PDF demos remain valid."""
    return {
        "id": 1,
        "victim_name": "Ramesh Chandra Behera",
        "victim_phone": "9437128490",
        "extracted_utr": "432819402815, 432819408841",
        "scammer_upi": "echallan.odisha@ybl, cbi.verify09@okaxis",
        "total_amount": 48500.0,
        "bank_name": "State Bank of India (Athagarh Main Branch)",
        "incident_summary": (
            "Golden-Hour UPI fraud complaint reported from Athagarh Division. "
            "Victim received a fraudulent OD-RTO e-Challan APK trap followed by an impersonation call, "
            "resulting in two rapid UPI transfers totaling Rs. 48,500.00 to suspect handles "
            "echallan.odisha@ybl and cbi.verify09@okaxis. Immediate Section 1930 NCRP freeze "
            "and downstream Layer-2 lien marking requested."
        ),
        "created_at": datetime.now(IST_TZ).strftime("%Y-%m-%d %H:%M:%S IST"),
        "country": "India",
        "language": "or",
        "currency": "INR",
        "transaction_timestamps": "",
        "incident_summary_native": "",
    }


def _normalize_loaded_report(item: dict[str, Any], fallback_id: int) -> dict[str, Any]:
    rid = _safe_int(item.get("id"), fallback_id)
    if rid <= 0:
        rid = fallback_id
    return {
        "id": rid,
        "input_text": str(item.get("input_text") or ""),
        "risk_score": _safe_int(item.get("risk_score"), 0),
        "risk_level": str(item.get("risk_level") or "SAFE"),
        "scam_type": str(item.get("scam_type") or "Suspicious Activity"),
        "ward_area": str(item.get("ward_area") or "Global"),
        "country": str(item.get("country") or "Global"),
        "region": str(item.get("region") or ""),
        "city": str(item.get("city") or ""),
        "language": str(item.get("language") or "en"),
        "district": str(item.get("district") or ""),
        "block": str(item.get("block") or ""),
        "village_ward": str(item.get("village_ward") or ""),
        "latitude": _safe_float(item.get("latitude"), 20.0),
        "longitude": _safe_float(item.get("longitude"), 10.0),
        "timestamp": str(item.get("timestamp") or ""),
        "source_type": str(item.get("source_type") or "LIVE_FIELD"),
        "resolved_ip": item.get("resolved_ip"),
    }


def _normalize_loaded_case(item: dict[str, Any], fallback_id: int) -> dict[str, Any]:
    cid = _safe_int(item.get("id"), fallback_id)
    if cid <= 0:
        cid = fallback_id
    return {
        "id": cid,
        "victim_name": str(item.get("victim_name") or ""),
        "victim_phone": str(item.get("victim_phone") or ""),
        "extracted_utr": str(item.get("extracted_utr") or ""),
        "scammer_upi": str(item.get("scammer_upi") or ""),
        "total_amount": _safe_float(item.get("total_amount"), 0.0),
        "bank_name": str(item.get("bank_name") or ""),
        "incident_summary": str(item.get("incident_summary") or ""),
        "created_at": str(item.get("created_at") or ""),
        "country": str(item.get("country") or "India"),
        "language": str(item.get("language") or "en"),
        "currency": str(item.get("currency") or "INR"),
        "transaction_timestamps": str(item.get("transaction_timestamps") or ""),
        "incident_summary_native": str(item.get("incident_summary_native") or ""),
    }


def _persist_store_locked() -> bool:
    """Persist active records atomically to local JSON; stay cleanly in-memory on any I/O failure."""
    global _LAST_DISK_WRITE_OK
    target_path = _STORE_PATH or _get_store_path()
    snapshot = {
        "version": 1,
        "scam_reports": _SCAM_REPORTS,
        "triage_cases": _TRIAGE_CASES,
    }
    tmp_path: Path | None = None
    try:
        target_path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{target_path.stem}_",
            suffix=".tmp",
            dir=str(target_path.parent),
        )
        tmp_path = Path(tmp_name)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(snapshot, fh, ensure_ascii=False, indent=2)
        os.replace(tmp_path, target_path)
        _LAST_DISK_WRITE_OK = True
        return True
    except Exception as exc:
        logger.warning("Optional local JSON write skipped (%s); retaining data safely in memory.", exc)
        _LAST_DISK_WRITE_OK = False
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except Exception:
                pass
        return False


def _ensure_store() -> None:
    """Initialize in-memory store (and read optional JSON file if present) idempotently."""
    global _STORE_INITIALIZED, _STORE_PATH, _LAST_DISK_READ_OK
    global _SCAM_REPORTS, _TRIAGE_CASES, _NEXT_REPORT_ID, _NEXT_CASE_ID

    with _STORE_LOCK:
        target_path = _get_store_path()
        if _STORE_INITIALIZED and _STORE_PATH == target_path:
            return

        loaded_reports: list[dict[str, Any]] = []
        loaded_cases: list[dict[str, Any]] = []
        _LAST_DISK_READ_OK = True

        if target_path.exists():
            try:
                raw_text = target_path.read_text(encoding="utf-8")
                payload = json.loads(raw_text) if raw_text.strip() else {}
                if isinstance(payload, dict):
                    raw_rep = payload.get("scam_reports")
                    if isinstance(raw_rep, list):
                        for idx, entry in enumerate(raw_rep, start=1):
                            if isinstance(entry, dict):
                                loaded_reports.append(_normalize_loaded_report(entry, idx))
                    raw_cases = payload.get("triage_cases")
                    if isinstance(raw_cases, list):
                        for idx, entry in enumerate(raw_cases, start=1):
                            if isinstance(entry, dict):
                                loaded_cases.append(_normalize_loaded_case(entry, idx))
            except Exception as exc:
                logger.warning("Could not parse local JSON store %s (%s); starting clean in memory.", target_path, exc)
                _LAST_DISK_READ_OK = False
                loaded_reports = []
                loaded_cases = []

        if not any(_safe_int(c.get("id")) == 1 for c in loaded_cases):
            loaded_cases.insert(0, _build_demo_triage_case())

        _SCAM_REPORTS = loaded_reports
        _TRIAGE_CASES = loaded_cases
        _STORE_PATH = target_path
        _NEXT_REPORT_ID = max((_safe_int(r.get("id")) for r in _SCAM_REPORTS), default=0) + 1
        _NEXT_CASE_ID = max((_safe_int(c.get("id")) for c in _TRIAGE_CASES), default=0) + 1
        _STORE_INITIALIZED = True
        _persist_store_locked()


def reset_store() -> None:
    """Clear cached in-memory store so path changes or tests reload cleanly."""
    global _STORE_INITIALIZED, _STORE_PATH, _LAST_DISK_READ_OK, _LAST_DISK_WRITE_OK
    global _SCAM_REPORTS, _TRIAGE_CASES, _NEXT_REPORT_ID, _NEXT_CASE_ID
    with _STORE_LOCK:
        _STORE_INITIALIZED = False
        _STORE_PATH = None
        _LAST_DISK_READ_OK = True
        _LAST_DISK_WRITE_OK = True
        _SCAM_REPORTS = []
        _TRIAGE_CASES = []
        _NEXT_REPORT_ID = 1
        _NEXT_CASE_ID = 1


def init_db() -> None:
    """Initialize local JSON + in-memory storage cleanly with 0 demo scam_reports rows."""
    with _STORE_LOCK:
        _ensure_store()
        if not any(_safe_int(c.get("id")) == 1 for c in _TRIAGE_CASES):
            _TRIAGE_CASES.insert(0, _build_demo_triage_case())
            _persist_store_locked()


def get_storage_backend_info() -> dict[str, Any]:
    """Report active lightweight storage mode cleanly without external database dependencies."""
    _ensure_store()
    return {
        "engine": "json_memory",
        "persistent_file": bool(_LAST_DISK_WRITE_OK),
        "requires_external_db": False,
    }


def _format_utc_timestamp(country: str | None = None) -> str:
    """Return timezone-explicit timestamp string (IST for India, UTC worldwide)."""
    if (country or "").strip().lower() == "india":
        return datetime.now(IST_TZ).strftime("%Y-%m-%d %H:%M:%S IST")
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


# ---------------------------------------------------------------------------
# Location Helpers (Global + India/Odisha Presets)
# ---------------------------------------------------------------------------

def get_odisha_geo() -> dict[str, Any]:
    """Return cached Odisha 30-district, 314-block dataset."""
    return _ODISHA_GEO_CACHE


def get_geo_presets() -> dict[str, Any]:
    """Return global region presets, country centers, and India/Odisha metadata."""
    from locales import COUNTRY_EMERGENCY_GUIDANCE

    return {
        "default_view": "GLOBAL",
        "global_center": [20.0, 10.0],
        "global_zoom": 2,
        "countries": [
            {
                "name": name,
                "center": [lat, lon],
                "zoom": zoom,
                "helpline": COUNTRY_EMERGENCY_GUIDANCE.get(name, COUNTRY_EMERGENCY_GUIDANCE["Global"]),
            }
            for name, (lat, lon, zoom) in GLOBAL_COUNTRY_CENTERS.items()
        ],
        "odisha_state": _ODISHA_GEO_CACHE,
    }


def normalize_country(country: str | None) -> str:
    """Normalize country name cleanly while preserving valid user-entered countries."""
    raw = str(country or "").strip()
    if not raw:
        return "Global"
    low = raw.lower()
    aliases = {
        "in": "India",
        "india": "India",
        "us": "United States",
        "usa": "United States",
        "united states of america": "United States",
        "uk": "United Kingdom",
        "gb": "United Kingdom",
        "great britain": "United Kingdom",
        "england": "United Kingdom",
        "de": "Germany",
        "deutschland": "Germany",
        "fr": "France",
        "es": "Spain",
        "espana": "Spain",
        "uae": "United Arab Emirates",
        "ae": "United Arab Emirates",
        "sg": "Singapore",
        "global": "Global",
        "worldwide": "Global",
        "international": "Global",
    }
    if low in aliases:
        return aliases[low]
    if "&" in raw or "<" in raw or ">" in raw:
        return raw
    return raw.title()


def normalize_district(district: str | None) -> str | None:
    """Resolve Odisha district alias if matched, otherwise preserve title-cased region/district."""
    if not district:
        return None
    cleaned = district.strip()
    if not cleaned:
        return None
    low = re.sub(r"\s+district$", "", cleaned.lower()).strip()
    if low in _DISTRICT_ALIASES:
        return _DISTRICT_ALIASES[low]
    for alias, canon in _DISTRICT_ALIASES.items():
        if alias in low:
            return canon
    if "&" in cleaned or "<" in cleaned or ">" in cleaned:
        return cleaned
    return cleaned.title()


def normalize_area(area: str | None) -> str:
    """Resolve user-supplied area strings cleanly without forcing foreign cities into Odisha."""
    if not area or not area.strip():
        return "Global"
    cleaned = area.strip().lower()
    mapping = {
        "athagarh": "Athagarh",
        "athgarh": "Athagarh",
        "cuttack": "Cuttack City",
        "cuttack city": "Cuttack City",
        "choudwar": "Choudwar",
        "chowdwar": "Choudwar",
        "banki": "Banki",
        "salipur": "Salipur",
        "niali": "Niali",
    }
    raw_clean = area.strip()
    if "&" in raw_clean or "<" in raw_clean or ">" in raw_clean:
        return mapping.get(cleaned, raw_clean)
    return mapping.get(cleaned, raw_clean.title())


def _is_odisha_match(district: str | None, block: str | None, fallback_area: str | None) -> bool:
    for probe in (district, block, fallback_area):
        low = str(probe or "").strip().lower()
        if not low:
            continue
        clean_dist = re.sub(r"\s+district$", "", low).strip()
        if clean_dist in _DISTRICT_ALIASES or low in _BLOCK_TO_DISTRICT:
            return True
    return False


def resolve_structured_location(
    district: str | None = None,
    block: str | None = None,
    village_ward: str | None = None,
    fallback_area: str | None = None,
    *,
    country: str | None = None,
    region: str | None = None,
    city: str | None = None,
) -> tuple[str, str, str, str, str, str, str]:
    """Resolve (country, region, city, district, block, village_ward, ward_area) globally."""
    raw_country = str(country or "").strip()
    raw_region = str(region or "").strip()
    raw_city = str(city or "").strip()
    raw_dist = str(district or "").strip()
    raw_blk = str(block or "").strip()
    raw_area = str(fallback_area or "").strip()
    raw_vill = str(village_ward or "").strip()

    city_probe = (raw_city or raw_blk or raw_area).lower()
    if city_probe in GLOBAL_CITY_COORDINATES and (not raw_country or raw_country.lower() == "global"):
        preset_country, preset_region, _, _ = GLOBAL_CITY_COORDINATES[city_probe]
        raw_country = preset_country
        if not raw_region:
            raw_region = preset_region

    if _is_odisha_match(raw_dist, raw_blk, raw_area) and (not raw_country or raw_country.lower() in {"india", "global"}):
        canon_country = "India"
        canon_region = raw_region or "Odisha"
        canon_dist = normalize_district(raw_dist)
        if not canon_dist:
            probe = (raw_blk or raw_area).lower()
            if probe in _BLOCK_TO_DISTRICT:
                canon_dist, matched_blk = _BLOCK_TO_DISTRICT[probe]
                if not raw_blk:
                    raw_blk = matched_blk
            else:
                canon_dist = normalize_district(raw_area) or "Cuttack"
        if not raw_blk:
            raw_blk = raw_area or canon_dist
        canon_city = raw_city or raw_blk or canon_dist
        ward_area = raw_area or canon_city
        if ward_area.lower() in {"athagarh", "athgarh", "athagad"} and canon_dist == "Cuttack":
            ward_area = "Athagarh"
        return canon_country, canon_region, canon_city, canon_dist, raw_blk, raw_vill, ward_area

    canon_country = normalize_country(raw_country) if raw_country else "Global"
    if canon_country == "Global" and (raw_region or raw_city or raw_dist or raw_area):
        area_as_country = normalize_country(raw_area)
        if area_as_country in GLOBAL_COUNTRY_CENTERS and area_as_country != "Global":
            canon_country = area_as_country

    canon_city = raw_city or raw_blk or raw_area or raw_dist or canon_country
    canon_region = raw_region or raw_dist or canon_city
    canon_dist = raw_dist or raw_region or canon_city
    canon_blk = raw_blk or canon_city or canon_region
    ward_area = raw_area or canon_city or canon_region or canon_country
    return canon_country, canon_region, canon_city, canon_dist, canon_blk, raw_vill, ward_area


def get_area_coordinates(
    area: str,
    jitter: bool = True,
    district: str | None = None,
    country: str | None = None,
    city: str | None = None,
) -> tuple[float, float]:
    """Return coordinates (lat, lon) using global hubs, Odisha grid, or fallback jitter."""
    rng = random.Random()
    city_probe = (city or area or "").strip().lower()
    if city_probe in GLOBAL_CITY_COORDINATES:
        _, _, base_lat, base_lon = GLOBAL_CITY_COORDINATES[city_probe]
    else:
        canonical = normalize_area(area)
        if canonical in _SUB_CLUSTERS and jitter:
            base_lat, base_lon = rng.choice(_SUB_CLUSTERS[canonical])
            return (
                round(base_lat + rng.uniform(-0.0045, 0.0045), 6),
                round(base_lon + rng.uniform(-0.0045, 0.0045), 6),
            )
        if canonical in AREA_COORDINATES:
            base_lat, base_lon = AREA_COORDINATES[canonical]
        elif (district or "").strip().title() in ODISHA_DISTRICT_CENTERS:
            base_lat, base_lon = ODISHA_DISTRICT_CENTERS[(district or "").strip().title()]
        elif canonical.lower() in _BLOCK_TO_DISTRICT:
            d_match = _BLOCK_TO_DISTRICT[canonical.lower()][0]
            base_lat, base_lon = ODISHA_DISTRICT_CENTERS.get(d_match, AREA_COORDINATES["Athagarh"])
        else:
            canon_country = normalize_country(country)
            c_lat, c_lon, _ = GLOBAL_COUNTRY_CENTERS.get(canon_country, (20.0, 10.0, 2))
            base_lat, base_lon = c_lat, c_lon

    if jitter:
        return (
            round(base_lat + rng.uniform(-0.02, 0.02), 6),
            round(base_lon + rng.uniform(-0.02, 0.02), 6),
        )
    return base_lat, base_lon


# ---------------------------------------------------------------------------
# CRUD Operations: Scam Reports, Heatmap, Cases & Graph
# ---------------------------------------------------------------------------

def load_demo_scam_reports() -> dict[str, Any]:
    """Disabled: SALTICOR runs cleanly with 0 seeded map pins and genuine live scans only."""
    return {
        "inserted_count": 0,
        "existing_demo_count": 0,
        "already_loaded": False,
        "disabled": True,
    }


def purge_demo_records(wipe_all: bool = False) -> dict[str, int]:
    """Delete dummy/non-live records (or wipe all scam_reports when wipe_all=True)."""
    global _SCAM_REPORTS
    _ensure_store()
    with _STORE_LOCK:
        before_count = len(_SCAM_REPORTS)
        if wipe_all:
            _SCAM_REPORTS = []
        else:
            _SCAM_REPORTS = [r for r in _SCAM_REPORTS if r.get("source_type") == "LIVE_FIELD"]
        purged_count = before_count - len(_SCAM_REPORTS)
        live_count = sum(1 for r in _SCAM_REPORTS if r.get("source_type") == "LIVE_FIELD")
        demo_count = sum(1 for r in _SCAM_REPORTS if r.get("source_type") != "LIVE_FIELD")
        _persist_store_locked()
        remaining = len(_SCAM_REPORTS)
    return {
        "purged_count": purged_count,
        "remaining_count": remaining,
        "live_count": live_count,
        "demo_remaining_count": demo_count,
    }


def insert_scam_report(
    input_text: str,
    risk_score: int,
    risk_level: str,
    scam_type: str,
    ward_area: str = "Global",
    latitude: float | None = None,
    longitude: float | None = None,
    source_type: str = "LIVE_FIELD",
    resolved_ip: str | None = None,
    district: str | None = None,
    block: str | None = None,
    village_ward: str | None = None,
    country: str | None = None,
    region: str | None = None,
    city: str | None = None,
    language: str = "en",
) -> dict[str, Any]:
    """Persist a global or local scam scan report in memory + optional local JSON."""
    global _NEXT_REPORT_ID
    _ensure_store()

    resolved_country, resolved_region, resolved_city, resolved_dist, resolved_blk, resolved_vill, compat_area = (
        resolve_structured_location(
            district=district,
            block=block,
            village_ward=village_ward,
            fallback_area=ward_area,
            country=country,
            region=region,
            city=city,
        )
    )
    canonical_area = compat_area or resolved_city or resolved_country
    if latitude is not None and longitude is not None:
        lat = round(float(latitude), 6)
        lon = round(float(longitude), 6)
    else:
        lat, lon = get_area_coordinates(
            canonical_area,
            jitter=True,
            district=resolved_dist,
            country=resolved_country,
            city=resolved_city,
        )
    ts = _format_utc_timestamp(resolved_country)
    allowed_sources = {"LIVE_FIELD", "BASELINE_ARCHIVE", "LIVE_THREAT_FEED"}
    resolved_source = source_type if source_type in allowed_sources else "LIVE_FIELD"
    resolved_lang = (language or "en").strip().lower()[:10] or "en"

    with _STORE_LOCK:
        new_id = _NEXT_REPORT_ID
        _NEXT_REPORT_ID += 1
        record: dict[str, Any] = {
            "id": new_id,
            "input_text": str(input_text),
            "risk_score": int(risk_score),
            "risk_level": str(risk_level),
            "scam_type": str(scam_type),
            "ward_area": canonical_area,
            "country": resolved_country,
            "region": resolved_region,
            "city": resolved_city,
            "language": resolved_lang,
            "district": resolved_dist,
            "block": resolved_blk,
            "village_ward": resolved_vill,
            "latitude": lat,
            "longitude": lon,
            "timestamp": ts,
            "source_type": resolved_source,
            "resolved_ip": resolved_ip,
        }
        _SCAM_REPORTS.append(record)
        _persist_store_locked()
        return dict(record)


def get_scam_report(report_id: int) -> dict[str, Any] | None:
    """Retrieve a single scan report by ID."""
    _ensure_store()
    target_id = _safe_int(report_id, -1)
    with _STORE_LOCK:
        for row in _SCAM_REPORTS:
            if _safe_int(row.get("id")) == target_id:
                return dict(row)
    return None


def purge_baseline_archive() -> int:
    """Delete all BASELINE_ARCHIVE seeded rows so only live field scans remain."""
    global _SCAM_REPORTS
    _ensure_store()
    with _STORE_LOCK:
        before = len(_SCAM_REPORTS)
        _SCAM_REPORTS = [r for r in _SCAM_REPORTS if r.get("source_type") != "BASELINE_ARCHIVE"]
        deleted = before - len(_SCAM_REPORTS)
        if deleted > 0:
            _persist_store_locked()
        return deleted


def insert_live_threat_feeds(entries: list[dict[str, Any]]) -> int:
    """Deduplicate and persist live threat feed URLs into local JSON/memory store."""
    global _NEXT_REPORT_ID
    if not entries:
        return 0
    _ensure_store()
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    with _STORE_LOCK:
        existing = {
            str(r.get("input_text") or "")
            for r in _SCAM_REPORTS
            if r.get("source_type") == "LIVE_THREAT_FEED"
        }
        inserted = 0
        for entry in entries:
            url_text = str(entry.get("input_text") or "").strip()
            if not url_text or url_text in existing:
                continue
            existing.add(url_text)
            c_name = normalize_country(entry.get("country") or "Global")
            area = normalize_area(entry.get("ward_area") or entry.get("city") or "Global Feed Node")
            rc, rr, rcity, rdist, rblk, rvill, _ = resolve_structured_location(
                district=entry.get("district"),
                block=entry.get("block"),
                village_ward=entry.get("village_ward"),
                fallback_area=area,
                country=c_name,
                region=entry.get("region"),
                city=entry.get("city") or area,
            )
            lat = entry.get("latitude")
            lon = entry.get("longitude")
            if lat is None or lon is None:
                lat, lon = get_area_coordinates(area, jitter=True, district=rdist, country=rc, city=rcity)
            new_id = _NEXT_REPORT_ID
            _NEXT_REPORT_ID += 1
            _SCAM_REPORTS.append(
                {
                    "id": new_id,
                    "input_text": url_text,
                    "risk_score": _safe_int(entry.get("risk_score"), 93),
                    "risk_level": "HIGH_RISK",
                    "scam_type": str(entry.get("scam_type", "Live Global Phishing Feed")),
                    "ward_area": area,
                    "country": rc,
                    "region": rr,
                    "city": rcity,
                    "language": "en",
                    "district": rdist,
                    "block": rblk,
                    "village_ward": rvill,
                    "latitude": _safe_float(lat, 20.0),
                    "longitude": _safe_float(lon, 10.0),
                    "timestamp": ts,
                    "source_type": "LIVE_THREAT_FEED",
                    "resolved_ip": entry.get("resolved_ip"),
                }
            )
            inserted += 1
        if inserted > 0:
            _persist_store_locked()
        return inserted


def get_heatmap_data(
    limit: int = 200,
    source_filter: str | None = None,
    district_filter: str | None = None,
    country_filter: str | None = None,
) -> dict[str, Any]:
    """Fetch scam reports and worldwide country/region/city/district aggregations."""
    _ensure_store()
    resolved_filter = (
        source_filter if source_filter in {"LIVE_FIELD", "BASELINE_ARCHIVE", "LIVE_THREAT_FEED"} else None
    )
    resolved_district = (
        normalize_district(district_filter)
        if district_filter and district_filter.strip().upper() not in {"ALL", "GLOBAL"}
        else None
    )
    resolved_country = (
        normalize_country(country_filter)
        if country_filter and country_filter.strip().upper() not in {"ALL", "GLOBAL"}
        else None
    )

    with _STORE_LOCK:
        all_rows = [dict(r) for r in _SCAM_REPORTS]

    live_count = sum(1 for r in all_rows if r.get("source_type") == "LIVE_FIELD")
    baseline_count = sum(1 for r in all_rows if r.get("source_type") == "BASELINE_ARCHIVE")
    live_feed_count = sum(1 for r in all_rows if r.get("source_type") == "LIVE_THREAT_FEED")

    filtered: list[dict[str, Any]] = []
    for r in all_rows:
        if resolved_filter and r.get("source_type") != resolved_filter:
            continue
        if resolved_district:
            d_low = str(r.get("district") or "").strip().lower()
            reg_low = str(r.get("region") or "").strip().lower()
            if resolved_district.lower() not in {d_low, reg_low}:
                continue
        if resolved_country:
            c_low = str(r.get("country") or "").strip().lower()
            if c_low != resolved_country.lower():
                continue
        filtered.append(r)

    filtered_desc = sorted(filtered, key=lambda item: _safe_int(item.get("id")), reverse=True)
    reports = [
        {
            "id": _safe_int(r.get("id")),
            "input_text": str(r.get("input_text") or ""),
            "risk_score": _safe_int(r.get("risk_score")),
            "risk_level": str(r.get("risk_level") or "SAFE"),
            "scam_type": str(r.get("scam_type") or "Suspicious Activity"),
            "ward_area": str(r.get("ward_area") or "Global"),
            "country": str(r.get("country") or "Global"),
            "region": str(r.get("region") or ""),
            "city": str(r.get("city") or ""),
            "language": str(r.get("language") or "en"),
            "district": str(r.get("district") or ""),
            "block": str(r.get("block") or ""),
            "village_ward": str(r.get("village_ward") or ""),
            "latitude": _safe_float(r.get("latitude"), 20.0),
            "longitude": _safe_float(r.get("longitude"), 10.0),
            "timestamp": str(r.get("timestamp") or ""),
            "source_type": str(r.get("source_type") or "LIVE_FIELD"),
        }
        for r in filtered_desc[:limit]
    ]

    area_buckets: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    country_buckets: dict[str, list[dict[str, Any]]] = defaultdict(list)
    district_buckets: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    block_buckets: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    village_buckets: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    scam_type_counter: Counter[str] = Counter()

    high_risk_total = 0
    suspicious_total = 0
    safe_total = 0

    for r in filtered:
        rlevel = str(r.get("risk_level") or "")
        if rlevel == "HIGH_RISK":
            high_risk_total += 1
        elif rlevel == "SUSPICIOUS":
            suspicious_total += 1
        elif rlevel == "SAFE":
            safe_total += 1

        if rlevel != "SAFE":
            stype = str(r.get("scam_type") or "Suspicious Activity")
            scam_type_counter[stype] += 1

        ward = str(r.get("ward_area") or "Global")
        cntry = str(r.get("country") or "Global")
        dist = str(r.get("district") or "").strip()
        blk = str(r.get("block") or "").strip()
        vill = str(r.get("village_ward") or "").strip()

        area_buckets[(ward, cntry, str(r.get("district") or ""))].append(r)
        country_buckets[cntry].append(r)
        if dist:
            district_buckets[(cntry, dist)].append(r)
        if blk:
            block_buckets[(cntry, dist, blk)].append(r)
        if vill:
            village_buckets[(dist, blk, vill)].append(r)

    area_rows_sorted = sorted(area_buckets.items(), key=lambda kv: len(kv[1]), reverse=True)
    area_counts: dict[str, dict[str, Any]] = {}
    for (area_name, cntry, dist), items in area_rows_sorted:
        total_cnt = len(items)
        avg_score = sum(_safe_float(x.get("risk_score")) for x in items) / total_cnt
        avg_lat = sum(_safe_float(x.get("latitude"), 20.0) for x in items) / total_cnt
        avg_lon = sum(_safe_float(x.get("longitude"), 10.0) for x in items) / total_cnt
        area_counts[area_name] = {
            "ward_area": area_name,
            "country": cntry,
            "district": dist,
            "total": total_cnt,
            "high_risk": sum(1 for x in items if x.get("risk_level") == "HIGH_RISK"),
            "suspicious": sum(1 for x in items if x.get("risk_level") == "SUSPICIOUS"),
            "safe": sum(1 for x in items if x.get("risk_level") == "SAFE"),
            "avg_risk_score": round(avg_score, 1),
            "center_lat": round(avg_lat, 6),
            "center_lon": round(avg_lon, 6),
        }

    country_counts: list[dict[str, Any]] = []
    for cname, items in sorted(country_buckets.items(), key=lambda kv: len(kv[1]), reverse=True):
        c_def = GLOBAL_COUNTRY_CENTERS.get(cname)
        total_cnt = len(items)
        avg_lat = sum(_safe_float(x.get("latitude"), c_def[0] if c_def else 20.0) for x in items) / total_cnt
        avg_lon = sum(_safe_float(x.get("longitude"), c_def[1] if c_def else 10.0) for x in items) / total_cnt
        country_counts.append(
            {
                "country": cname,
                "total": total_cnt,
                "high_risk": sum(1 for x in items if x.get("risk_level") == "HIGH_RISK"),
                "center_lat": round(avg_lat, 6),
                "center_lon": round(avg_lon, 6),
            }
        )

    district_counts: list[dict[str, Any]] = []
    for (cname, dname), items in sorted(district_buckets.items(), key=lambda kv: len(kv[1]), reverse=True):
        d_def = ODISHA_DISTRICT_CENTERS.get(dname)
        total_cnt = len(items)
        avg_lat = sum(_safe_float(x.get("latitude"), d_def[0] if d_def else 20.0) for x in items) / total_cnt
        avg_lon = sum(_safe_float(x.get("longitude"), d_def[1] if d_def else 10.0) for x in items) / total_cnt
        district_counts.append(
            {
                "country": cname or "Global",
                "district": dname,
                "total": total_cnt,
                "high_risk": sum(1 for x in items if x.get("risk_level") == "HIGH_RISK"),
                "center_lat": round(avg_lat, 6),
                "center_lon": round(avg_lon, 6),
            }
        )

    block_counts: list[dict[str, Any]] = []
    for (cname, dname, bname), items in sorted(block_buckets.items(), key=lambda kv: len(kv[1]), reverse=True)[:25]:
        total_cnt = len(items)
        block_counts.append(
            {
                "country": cname or "Global",
                "district": dname,
                "block": bname,
                "total": total_cnt,
                "high_risk": sum(1 for x in items if x.get("risk_level") == "HIGH_RISK"),
                "center_lat": round(sum(_safe_float(x.get("latitude"), 20.0) for x in items) / total_cnt, 6),
                "center_lon": round(sum(_safe_float(x.get("longitude"), 10.0) for x in items) / total_cnt, 6),
            }
        )

    village_counts: list[dict[str, Any]] = []
    for (dname, bname, vname), items in sorted(village_buckets.items(), key=lambda kv: len(kv[1]), reverse=True)[:20]:
        total_cnt = len(items)
        village_counts.append(
            {
                "district": dname,
                "block": bname,
                "village_ward": vname,
                "total": total_cnt,
                "high_risk": sum(1 for x in items if x.get("risk_level") == "HIGH_RISK"),
                "center_lat": round(sum(_safe_float(x.get("latitude"), 20.0) for x in items) / total_cnt, 6),
                "center_lon": round(sum(_safe_float(x.get("longitude"), 10.0) for x in items) / total_cnt, 6),
            }
        )

    top_scam_types = [
        {"scam_type": stype, "count": cnt}
        for stype, cnt in scam_type_counter.most_common(10)
    ]

    return {
        "summary": {
            "total_reports": len(filtered),
            "high_risk": high_risk_total,
            "suspicious": suspicious_total,
            "safe": safe_total,
            "live_count": live_count,
            "baseline_count": baseline_count,
            "live_feed_count": live_feed_count,
            "countries_count": len(country_counts),
        },
        "area_counts": area_counts,
        "country_counts": country_counts,
        "district_counts": district_counts,
        "block_counts": block_counts,
        "village_counts": village_counts,
        "top_scam_types": top_scam_types,
        "reports": reports,
    }


def insert_triage_case(
    victim_name: str,
    victim_phone: str,
    extracted_utr: str,
    scammer_upi: str,
    total_amount: float,
    bank_name: str,
    incident_summary: str,
    country: str = "India",
    language: str = "en",
    currency: str = "INR",
    transaction_timestamps: str = "",
    incident_summary_native: str = "",
) -> dict[str, Any]:
    """Persist a Golden-Hour cyber fraud triage case in memory + optional local JSON."""
    global _NEXT_CASE_ID
    _ensure_store()

    resolved_country = normalize_country(country) if country else "Global"
    created_at = _format_utc_timestamp(resolved_country)
    resolved_lang = (language or "en").strip().lower()[:10] or "en"
    resolved_curr = (currency or "INR").strip().upper()[:8] or "INR"

    with _STORE_LOCK:
        case_id = _NEXT_CASE_ID
        _NEXT_CASE_ID += 1
        case_record: dict[str, Any] = {
            "id": case_id,
            "victim_name": str(victim_name),
            "victim_phone": str(victim_phone),
            "extracted_utr": str(extracted_utr),
            "scammer_upi": str(scammer_upi),
            "total_amount": float(total_amount),
            "bank_name": str(bank_name),
            "incident_summary": str(incident_summary),
            "created_at": created_at,
            "country": resolved_country,
            "language": resolved_lang,
            "currency": resolved_curr,
            "transaction_timestamps": str(transaction_timestamps),
            "incident_summary_native": str(incident_summary_native),
        }
        _TRIAGE_CASES.append(case_record)
        _persist_store_locked()
        return dict(case_record)


def get_triage_case(case_id: int) -> dict[str, Any] | None:
    """Retrieve a single triage case by ID."""
    _ensure_store()
    target_id = _safe_int(case_id, -1)
    with _STORE_LOCK:
        for c in _TRIAGE_CASES:
            if _safe_int(c.get("id")) == target_id:
                return dict(c)
    return None


def list_triage_cases(limit: int = 25) -> list[dict[str, Any]]:
    """List recent triage cases for dashboard display."""
    _ensure_store()
    with _STORE_LOCK:
        ordered = sorted(_TRIAGE_CASES, key=lambda c: _safe_int(c.get("id")), reverse=True)[:limit]
        return [
            {
                "id": _safe_int(c.get("id")),
                "victim_name": str(c.get("victim_name") or ""),
                "victim_phone": str(c.get("victim_phone") or ""),
                "extracted_utr": str(c.get("extracted_utr") or ""),
                "scammer_upi": str(c.get("scammer_upi") or ""),
                "total_amount": _safe_float(c.get("total_amount"), 0.0),
                "bank_name": str(c.get("bank_name") or ""),
                "incident_summary": str(c.get("incident_summary") or ""),
                "created_at": str(c.get("created_at") or ""),
                "country": str(c.get("country") or "India"),
                "language": str(c.get("language") or "en"),
                "currency": str(c.get("currency") or "INR"),
            }
            for c in ordered
        ]


def compute_case_verification_hash(case: dict[str, Any]) -> str:
    """Compute a deterministic tamper-proof SHA-256 hash for a triage case record."""
    canonical = "|".join(
        [
            "SALTICOR-V1",
            str(case.get("id", "")),
            str(case.get("victim_name", "")).strip(),
            str(case.get("victim_phone", "")).strip(),
            str(case.get("extracted_utr", "")).strip(),
            str(case.get("scammer_upi", "")).strip(),
            f"{_safe_float(case.get('total_amount'), 0.0):.2f}",
            str(case.get("bank_name", "")).strip(),
            str(case.get("created_at", "")).strip(),
        ]
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_network_graph(limit: int = 120) -> dict[str, Any]:
    """Build a Scam-Ring & Mule Network graph linking Locations, Scam Types, Identifiers, IPs & Cases."""
    _ensure_store()
    source_rank = {"LIVE_FIELD": 0, "LIVE_THREAT_FEED": 1}

    with _STORE_LOCK:
        non_safe_reports = [dict(r) for r in _SCAM_REPORTS if r.get("risk_level") != "SAFE"]
        report_rows = sorted(
            non_safe_reports,
            key=lambda r: (source_rank.get(str(r.get("source_type") or ""), 2), -_safe_int(r.get("id"))),
        )[:limit]
        case_rows = sorted(
            [dict(c) for c in _TRIAGE_CASES],
            key=lambda c: _safe_int(c.get("id")),
            reverse=True,
        )[:25]

    nodes: dict[str, dict[str, Any]] = {}
    edge_counts: dict[tuple[str, str, str], int] = {}

    def _add_node(node_id: str, label: str, group: str, title: str, weight: int = 1) -> None:
        if node_id in nodes:
            nodes[node_id]["value"] += weight
        else:
            nodes[node_id] = {
                "id": node_id,
                "label": label,
                "group": group,
                "title": html.escape(title, quote=True),
                "value": weight,
            }

    def _add_edge(src: str, dst: str, kind: str) -> None:
        key = (src, dst, kind)
        edge_counts[key] = edge_counts.get(key, 0) + 1

    for r in report_rows:
        area = str(r.get("ward_area") or "Global")
        cntry = str(r.get("country") or "Global")
        area_label = f"{area} ({cntry})" if cntry not in {"Global", ""} and cntry.lower() not in area.lower() else area
        scam_type = str(r.get("scam_type") or "Suspicious Activity")
        area_id = f"area:{area_label}"
        scam_id = f"scam:{scam_type}"

        _add_node(area_id, area_label, "area", f"Jurisdiction / Location: {area_label}", weight=2)
        _add_node(scam_id, scam_type, "scam_type", f"Threat Vector: {scam_type} (Risk {_safe_int(r.get('risk_score'))}%)", weight=2)
        _add_edge(area_id, scam_id, "REPORTED_IN")

        ips_found: set[str] = set()
        if r.get("resolved_ip"):
            ips_found.add(str(r["resolved_ip"]).strip())
        for ip_match in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{2,5})?\b", str(r.get("input_text") or "")):
            if not ip_match.startswith(("0.", "127.", "255.")):
                ips_found.add(ip_match)

        for ip_val in ips_found:
            ip_id = f"ip:{ip_val}"
            _add_node(ip_id, ip_val, "ip", f"C2 / Phishing Server IP: {ip_val}", weight=2)
            _add_edge(scam_id, ip_id, "HOSTED_ON")

        for upi_match in re.findall(r"\b[a-zA-Z0-9.\-_]{2,40}@[a-zA-Z]{2,15}\b", str(r.get("input_text") or "")):
            if upi_match.startswith("@"):
                continue
            upi_clean = upi_match.lower()
            upi_id = f"upi:{upi_clean}"
            _add_node(upi_id, upi_clean, "upi", f"Suspect Handle / ID: {upi_clean}", weight=2)
            _add_edge(scam_id, upi_id, "ROUTES_TO")
            _add_edge(area_id, upi_id, "TARGETED_BY")

    for c in case_rows:
        cid = _safe_int(c.get("id"))
        case_id = f"case:{cid}"
        amt = _safe_float(c.get("total_amount"), 0.0)
        curr = str(c.get("currency") or "INR")
        _add_node(
            case_id,
            f"Case #{cid} ({curr} {amt:,.0f})",
            "case",
            f"Triage Case #{cid} | Bank: {c.get('bank_name', '')} | Ref: {c.get('extracted_utr', '')}",
            weight=3,
        )

        summary_lower = str(c.get("incident_summary") or "").lower()
        for node_key, node_data in list(nodes.items()):
            if node_data["group"] == "scam_type":
                tokens = [t.lower() for t in node_data["label"].split() if len(t) >= 3]
                if any(tok in summary_lower for tok in tokens[:2]):
                    _add_edge(case_id, node_key, "INVOLVES")

        for raw_upi in str(c.get("scammer_upi") or "").split(","):
            upi_clean = raw_upi.strip()
            if not upi_clean or "pending" in upi_clean.lower() or "not clearly" in upi_clean.lower():
                continue
            upi_id = f"upi:{upi_clean.lower()}"
            _add_node(upi_id, upi_clean, "upi", f"Beneficiary Mule Account: {upi_clean}", weight=3)
            _add_edge(case_id, upi_id, "FUNDS_SENT")

    edges: list[dict[str, Any]] = []
    for (src, dst, kind), count in edge_counts.items():
        edge_label = f"{count}x" if count > 1 else kind.replace("_", " ").lower()
        edges.append(
            {
                "from": src,
                "to": dst,
                "label": edge_label,
                "kind": kind,
                "value": count,
            }
        )

    return {
        "nodes": list(nodes.values()),
        "edges": edges,
        "stats": {
            "total_nodes": len(nodes),
            "total_edges": len(edges),
            "upi_nodes": sum(1 for n in nodes.values() if n["group"] == "upi"),
            "ip_nodes": sum(1 for n in nodes.values() if n["group"] == "ip"),
        },
    }
