"""Dual-mode persistence layer (PostgreSQL via DATABASE_URL + local SQLite fallback) for SALTICOR Command Center."""

from __future__ import annotations

import hashlib
import html
import json
import os
import random
import re
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Generator
from zoneinfo import ZoneInfo

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.pool import StaticPool

try:
    IST_TZ = ZoneInfo("Asia/Kolkata")
except Exception:
    IST_TZ = timezone(timedelta(hours=5, minutes=30), name="IST")

BASE_DIR = Path(__file__).resolve().parent
ODISHA_GEO_PATH = BASE_DIR / "odisha_geo.json"


def _load_odisha_geo_dataset() -> dict[str, Any]:
    """Load the state-wide 30-district, 314-block Odisha geographic dataset cleanly."""
    if not ODISHA_GEO_PATH.exists():
        return {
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
    return json.loads(ODISHA_GEO_PATH.read_text(encoding="utf-8"))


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
# Dual SQLAlchemy Engine (PostgreSQL via DATABASE_URL + SQLite Fallback)
# ---------------------------------------------------------------------------

_ENGINE_CACHE: Engine | None = None
_ENGINE_KEY: tuple[str, str] | None = None
_IS_POSTGRES_CACHE: bool = False


def _normalize_postgres_url(raw_url: str) -> str:
    url = raw_url.strip()
    if url.startswith("postgres://"):
        return "postgresql+psycopg2://" + url[len("postgres://") :]
    if url.startswith("postgresql://"):
        return "postgresql+psycopg2://" + url[len("postgresql://") :]
    return url


def reset_db_engine() -> None:
    """Dispose cached engine so tests/env changes take effect cleanly."""
    global _ENGINE_CACHE, _ENGINE_KEY, _IS_POSTGRES_CACHE
    if _ENGINE_CACHE is not None:
        _ENGINE_CACHE.dispose()
    _ENGINE_CACHE = None
    _ENGINE_KEY = None
    _IS_POSTGRES_CACHE = False


def _get_engine_and_dialect() -> tuple[Engine, bool]:
    """Return cached SQLAlchemy Engine and whether PostgreSQL is active."""
    global _ENGINE_CACHE, _ENGINE_KEY, _IS_POSTGRES_CACHE
    db_url = os.getenv("DATABASE_URL", "").strip()
    sqlite_path = os.getenv("SALTICOR_DB_PATH", str(BASE_DIR / "salticor.db")).strip()
    cache_key = (db_url, sqlite_path)

    if _ENGINE_CACHE is not None and _ENGINE_KEY == cache_key:
        return _ENGINE_CACHE, _IS_POSTGRES_CACHE

    if _ENGINE_CACHE is not None:
        _ENGINE_CACHE.dispose()

    if db_url:
        normalized = _normalize_postgres_url(db_url)
        is_pg = normalized.startswith("postgresql")
        kwargs: dict[str, Any] = {"pool_pre_ping": True, "pool_recycle": 300}
        if normalized.startswith("sqlite"):
            kwargs = {
                "connect_args": {"check_same_thread": False, "timeout": 15.0},
                "poolclass": StaticPool,
            }
        engine = create_engine(normalized, **kwargs)
    else:
        db_file = Path(sqlite_path)
        db_file.parent.mkdir(parents=True, exist_ok=True)
        is_pg = False
        engine = create_engine(
            f"sqlite:///{db_file.as_posix()}",
            connect_args={"check_same_thread": False, "timeout": 15.0},
            poolclass=StaticPool,
        )

    _ENGINE_CACHE = engine
    _ENGINE_KEY = cache_key
    _IS_POSTGRES_CACHE = is_pg
    return engine, is_pg


def get_storage_backend_info() -> dict[str, Any]:
    """Report active database driver cleanly for health checks and telemetry."""
    _, is_pg = _get_engine_and_dialect()
    return {
        "engine": "postgresql" if is_pg else "sqlite",
        "persistent_cloud_db": is_pg,
    }


@contextmanager
def get_db() -> Generator[Connection, None, None]:
    """Yield an active transactional SQLAlchemy Connection."""
    engine, _ = _get_engine_and_dialect()
    with engine.begin() as conn:
        yield conn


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

    # Check city preset first if country isn't explicitly fixed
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
        # Check if area/region directly names a known country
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
# Schema Initialization & Idempotent Migrations (PostgreSQL + SQLite)
# ---------------------------------------------------------------------------

def init_db() -> None:
    """Create tables cleanly if missing on Postgres or SQLite without wiping user data."""
    engine, is_pg = _get_engine_and_dialect()
    id_col = "SERIAL PRIMARY KEY" if is_pg else "INTEGER PRIMARY KEY AUTOINCREMENT"
    float_col = "DOUBLE PRECISION" if is_pg else "REAL"

    with engine.begin() as conn:
        conn.execute(
            text(
                f"""
                CREATE TABLE IF NOT EXISTS scam_reports (
                    id {id_col},
                    input_text TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    risk_level TEXT NOT NULL,
                    scam_type TEXT NOT NULL,
                    ward_area TEXT NOT NULL,
                    country TEXT NOT NULL DEFAULT 'Global',
                    region TEXT NOT NULL DEFAULT '',
                    city TEXT NOT NULL DEFAULT '',
                    language TEXT NOT NULL DEFAULT 'en',
                    district TEXT NOT NULL DEFAULT '',
                    block TEXT NOT NULL DEFAULT '',
                    village_ward TEXT NOT NULL DEFAULT '',
                    latitude {float_col} NOT NULL,
                    longitude {float_col} NOT NULL,
                    timestamp TEXT NOT NULL,
                    source_type TEXT NOT NULL DEFAULT 'BASELINE_ARCHIVE',
                    resolved_ip TEXT DEFAULT NULL
                )
                """
            )
        )

        conn.execute(
            text(
                f"""
                CREATE TABLE IF NOT EXISTS triage_cases (
                    id {id_col},
                    victim_name TEXT NOT NULL,
                    victim_phone TEXT NOT NULL,
                    extracted_utr TEXT NOT NULL,
                    scammer_upi TEXT NOT NULL,
                    total_amount {float_col} NOT NULL,
                    bank_name TEXT NOT NULL,
                    incident_summary TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    country TEXT NOT NULL DEFAULT 'India',
                    language TEXT NOT NULL DEFAULT 'en',
                    currency TEXT NOT NULL DEFAULT 'INR',
                    transaction_timestamps TEXT NOT NULL DEFAULT '',
                    incident_summary_native TEXT NOT NULL DEFAULT ''
                )
                """
            )
        )

        # Non-destructive schema evolution for pre-existing tables
        scam_new_cols = {
            "source_type": "TEXT NOT NULL DEFAULT 'BASELINE_ARCHIVE'",
            "resolved_ip": "TEXT DEFAULT NULL",
            "district": "TEXT NOT NULL DEFAULT ''",
            "block": "TEXT NOT NULL DEFAULT ''",
            "village_ward": "TEXT NOT NULL DEFAULT ''",
            "country": "TEXT NOT NULL DEFAULT 'Global'",
            "region": "TEXT NOT NULL DEFAULT ''",
            "city": "TEXT NOT NULL DEFAULT ''",
            "language": "TEXT NOT NULL DEFAULT 'en'",
        }
        triage_new_cols = {
            "country": "TEXT NOT NULL DEFAULT 'India'",
            "language": "TEXT NOT NULL DEFAULT 'en'",
            "currency": "TEXT NOT NULL DEFAULT 'INR'",
            "transaction_timestamps": "TEXT NOT NULL DEFAULT ''",
            "incident_summary_native": "TEXT NOT NULL DEFAULT ''",
        }

        if is_pg:
            for col_name, col_def in scam_new_cols.items():
                conn.execute(text(f"ALTER TABLE scam_reports ADD COLUMN IF NOT EXISTS {col_name} {col_def}"))
            for col_name, col_def in triage_new_cols.items():
                conn.execute(text(f"ALTER TABLE triage_cases ADD COLUMN IF NOT EXISTS {col_name} {col_def}"))
        else:
            existing_scam = {r._mapping["name"] for r in conn.execute(text("PRAGMA table_info(scam_reports)")).fetchall()}
            for col_name, col_def in scam_new_cols.items():
                if col_name not in existing_scam:
                    conn.execute(text(f"ALTER TABLE scam_reports ADD COLUMN {col_name} {col_def}"))

            existing_triage = {r._mapping["name"] for r in conn.execute(text("PRAGMA table_info(triage_cases)")).fetchall()}
            for col_name, col_def in triage_new_cols.items():
                if col_name not in existing_triage:
                    conn.execute(text(f"ALTER TABLE triage_cases ADD COLUMN {col_name} {col_def}"))

        _seed_demo_triage_case(conn, is_pg=is_pg)


def _seed_demo_triage_case(conn: Connection, is_pg: bool = False) -> None:
    """Seed Case #1 idempotently with ON CONFLICT DO NOTHING so restarts never duplicate or wipe user data."""
    created_at = datetime.now(IST_TZ).strftime("%Y-%m-%d %H:%M:%S IST")
    conn.execute(
        text(
            """
            INSERT INTO triage_cases
                (id, victim_name, victim_phone, extracted_utr, scammer_upi,
                 total_amount, bank_name, incident_summary, created_at,
                 country, language, currency, transaction_timestamps, incident_summary_native)
            VALUES
                (:id, :victim_name, :victim_phone, :extracted_utr, :scammer_upi,
                 :total_amount, :bank_name, :incident_summary, :created_at,
                 :country, :language, :currency, :transaction_timestamps, :incident_summary_native)
            ON CONFLICT (id) DO NOTHING
            """
        ),
        {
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
            "created_at": created_at,
            "country": "India",
            "language": "or",
            "currency": "INR",
            "transaction_timestamps": "",
            "incident_summary_native": "",
        },
    )
    if is_pg:
        conn.execute(
            text(
                "SELECT setval(pg_get_serial_sequence('triage_cases', 'id'), COALESCE((SELECT MAX(id) FROM triage_cases), 1), true)"
            )
        )


def _insert_and_get_id(conn: Connection, is_pg: bool, sql_base: str, params: dict[str, Any]) -> int:
    """Execute an INSERT statement and reliably return generated primary-key id on Postgres and SQLite."""
    if is_pg:
        row = conn.execute(text(f"{sql_base} RETURNING id"), params).fetchone()
        return int(row._mapping["id"]) if row else 0
    res = conn.execute(text(sql_base), params)
    return int(res.lastrowid or 0)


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
    with get_db() as conn:
        if wipe_all:
            cur = conn.execute(text("DELETE FROM scam_reports"))
        else:
            cur = conn.execute(text("DELETE FROM scam_reports WHERE source_type != 'LIVE_FIELD'"))
        purged_count = int(cur.rowcount or 0)
        counts = conn.execute(
            text(
                """
                SELECT
                    COUNT(*) AS total_reports,
                    SUM(CASE WHEN source_type = 'LIVE_FIELD' THEN 1 ELSE 0 END) AS live_count,
                    SUM(CASE WHEN source_type != 'LIVE_FIELD' THEN 1 ELSE 0 END) AS demo_count
                FROM scam_reports
                """
            )
        ).fetchone()
    m = counts._mapping if counts else {}
    return {
        "purged_count": purged_count,
        "remaining_count": int(m.get("total_reports") or 0),
        "live_count": int(m.get("live_count") or 0),
        "demo_remaining_count": int(m.get("demo_count") or 0),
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
    """Persist a global or local scam scan report with clean timezone clarity."""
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

    _, is_pg = _get_engine_and_dialect()
    sql = """
        INSERT INTO scam_reports
            (input_text, risk_score, risk_level, scam_type, ward_area,
             country, region, city, language,
             district, block, village_ward, latitude, longitude, timestamp, source_type, resolved_ip)
        VALUES
            (:input_text, :risk_score, :risk_level, :scam_type, :ward_area,
             :country, :region, :city, :language,
             :district, :block, :village_ward, :latitude, :longitude, :timestamp, :source_type, :resolved_ip)
    """
    params = {
        "input_text": input_text,
        "risk_score": int(risk_score),
        "risk_level": risk_level,
        "scam_type": scam_type,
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
    with get_db() as conn:
        new_id = _insert_and_get_id(conn, is_pg, sql, params)

    return {
        "id": new_id,
        **params,
    }


def get_scam_report(report_id: int) -> dict[str, Any] | None:
    """Retrieve a single scan report by ID."""
    with get_db() as conn:
        row = conn.execute(
            text(
                """
                SELECT id, input_text, risk_score, risk_level, scam_type, ward_area,
                       country, region, city, language, district, block, village_ward,
                       latitude, longitude, timestamp, source_type, resolved_ip
                FROM scam_reports
                WHERE id = :id
                """
            ),
            {"id": report_id},
        ).fetchone()
    return dict(row._mapping) if row else None


def purge_baseline_archive() -> int:
    """Delete all BASELINE_ARCHIVE seeded rows so only live field scans remain."""
    with get_db() as conn:
        cur = conn.execute(text("DELETE FROM scam_reports WHERE source_type = 'BASELINE_ARCHIVE'"))
        return int(cur.rowcount or 0)


def insert_live_threat_feeds(entries: list[dict[str, Any]]) -> int:
    """Deduplicate and persist live threat feed URLs cleanly across Postgres & SQLite."""
    if not entries:
        return 0
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    inserted = 0
    with get_db() as conn:
        existing_rows = conn.execute(
            text("SELECT input_text FROM scam_reports WHERE source_type = 'LIVE_THREAT_FEED'")
        ).fetchall()
        existing = {r._mapping["input_text"] for r in existing_rows}

        rows_to_add: list[dict[str, Any]] = []
        for entry in entries:
            url_text = str(entry["input_text"]).strip()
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
            rows_to_add.append(
                {
                    "input_text": url_text,
                    "risk_score": int(entry.get("risk_score", 93)),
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
                    "latitude": float(lat),
                    "longitude": float(lon),
                    "timestamp": ts,
                    "source_type": "LIVE_THREAT_FEED",
                    "resolved_ip": entry.get("resolved_ip"),
                }
            )
        if rows_to_add:
            conn.execute(
                text(
                    """
                    INSERT INTO scam_reports
                        (input_text, risk_score, risk_level, scam_type, ward_area,
                         country, region, city, language,
                         district, block, village_ward, latitude, longitude, timestamp, source_type, resolved_ip)
                    VALUES
                        (:input_text, :risk_score, :risk_level, :scam_type, :ward_area,
                         :country, :region, :city, :language,
                         :district, :block, :village_ward, :latitude, :longitude, :timestamp, :source_type, :resolved_ip)
                    """
                ),
                rows_to_add,
            )
            inserted = len(rows_to_add)
    return inserted


def get_heatmap_data(
    limit: int = 200,
    source_filter: str | None = None,
    district_filter: str | None = None,
    country_filter: str | None = None,
) -> dict[str, Any]:
    """Fetch scam reports and worldwide country/region/city/district aggregations."""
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

    params = {
        "src": resolved_filter,
        "dist": resolved_district,
        "cntry": resolved_country,
        "limit": limit,
    }
    where_clause = """
        WHERE (:src IS NULL OR source_type = :src)
          AND (:dist IS NULL OR LOWER(district) = LOWER(:dist) OR LOWER(region) = LOWER(:dist))
          AND (:cntry IS NULL OR LOWER(country) = LOWER(:cntry))
    """

    with get_db() as conn:
        reports_rows = conn.execute(
            text(
                f"""
                SELECT id, input_text, risk_score, risk_level, scam_type,
                       ward_area, country, region, city, language,
                       district, block, village_ward,
                       latitude, longitude, timestamp, source_type
                FROM scam_reports
                {where_clause}
                ORDER BY id DESC
                LIMIT :limit
                """
            ),
            params,
        ).fetchall()

        area_rows = conn.execute(
            text(
                f"""
                SELECT
                    ward_area,
                    country,
                    district,
                    COUNT(*) AS total_count,
                    SUM(CASE WHEN risk_level = 'HIGH_RISK' THEN 1 ELSE 0 END) AS high_risk_count,
                    SUM(CASE WHEN risk_level = 'SUSPICIOUS' THEN 1 ELSE 0 END) AS suspicious_count,
                    SUM(CASE WHEN risk_level = 'SAFE' THEN 1 ELSE 0 END) AS safe_count,
                    AVG(risk_score) AS avg_risk_score,
                    AVG(latitude) AS avg_lat,
                    AVG(longitude) AS avg_lon
                FROM scam_reports
                {where_clause}
                GROUP BY ward_area, country, district
                ORDER BY total_count DESC
                """
            ),
            params,
        ).fetchall()

        country_rows = conn.execute(
            text(
                f"""
                SELECT
                    country,
                    COUNT(*) AS total_count,
                    SUM(CASE WHEN risk_level = 'HIGH_RISK' THEN 1 ELSE 0 END) AS high_risk_count,
                    AVG(latitude) AS avg_lat,
                    AVG(longitude) AS avg_lon
                FROM scam_reports
                {where_clause}
                GROUP BY country
                ORDER BY total_count DESC
                """
            ),
            params,
        ).fetchall()

        district_rows = conn.execute(
            text(
                f"""
                SELECT
                    country,
                    district,
                    COUNT(*) AS total_count,
                    SUM(CASE WHEN risk_level = 'HIGH_RISK' THEN 1 ELSE 0 END) AS high_risk_count,
                    AVG(latitude) AS avg_lat,
                    AVG(longitude) AS avg_lon
                FROM scam_reports
                {where_clause}
                  AND district IS NOT NULL AND TRIM(district) != ''
                GROUP BY country, district
                ORDER BY total_count DESC
                """
            ),
            params,
        ).fetchall()

        block_rows = conn.execute(
            text(
                f"""
                SELECT
                    country,
                    district,
                    block,
                    COUNT(*) AS total_count,
                    SUM(CASE WHEN risk_level = 'HIGH_RISK' THEN 1 ELSE 0 END) AS high_risk_count,
                    AVG(latitude) AS avg_lat,
                    AVG(longitude) AS avg_lon
                FROM scam_reports
                {where_clause}
                  AND block IS NOT NULL AND TRIM(block) != ''
                GROUP BY country, district, block
                ORDER BY total_count DESC
                LIMIT 25
                """
            ),
            params,
        ).fetchall()

        village_rows = conn.execute(
            text(
                f"""
                SELECT
                    district,
                    block,
                    village_ward,
                    COUNT(*) AS total_count,
                    SUM(CASE WHEN risk_level = 'HIGH_RISK' THEN 1 ELSE 0 END) AS high_risk_count,
                    AVG(latitude) AS avg_lat,
                    AVG(longitude) AS avg_lon
                FROM scam_reports
                {where_clause}
                  AND village_ward IS NOT NULL AND TRIM(village_ward) != ''
                GROUP BY district, block, village_ward
                ORDER BY total_count DESC
                LIMIT 20
                """
            ),
            params,
        ).fetchall()

        scam_type_rows = conn.execute(
            text(
                f"""
                SELECT scam_type, COUNT(*) AS count
                FROM scam_reports
                {where_clause}
                  AND risk_level != 'SAFE'
                GROUP BY scam_type
                ORDER BY count DESC
                LIMIT 10
                """
            ),
            params,
        ).fetchall()

        totals = conn.execute(
            text(
                f"""
                SELECT
                    COUNT(*) AS total_reports,
                    SUM(CASE WHEN risk_level = 'HIGH_RISK' THEN 1 ELSE 0 END) AS high_risk_total,
                    SUM(CASE WHEN risk_level = 'SUSPICIOUS' THEN 1 ELSE 0 END) AS suspicious_total,
                    SUM(CASE WHEN risk_level = 'SAFE' THEN 1 ELSE 0 END) AS safe_total
                FROM scam_reports
                {where_clause}
                """
            ),
            params,
        ).fetchone()

        source_totals = conn.execute(
            text(
                """
                SELECT
                    SUM(CASE WHEN source_type = 'LIVE_FIELD' THEN 1 ELSE 0 END) AS live_count,
                    SUM(CASE WHEN source_type = 'BASELINE_ARCHIVE' THEN 1 ELSE 0 END) AS baseline_count,
                    SUM(CASE WHEN source_type = 'LIVE_THREAT_FEED' THEN 1 ELSE 0 END) AS live_feed_count
                FROM scam_reports
                """
            )
        ).fetchone()

    reports = [dict(r._mapping) for r in reports_rows]
    area_counts: dict[str, dict[str, Any]] = {}
    for row_obj in area_rows:
        row = row_obj._mapping
        area_name = row["ward_area"]
        center_lat = round(float(row["avg_lat"] or 20.0), 6)
        center_lon = round(float(row["avg_lon"] or 10.0), 6)
        area_counts[area_name] = {
            "ward_area": area_name,
            "country": row["country"],
            "district": row["district"],
            "total": int(row["total_count"] or 0),
            "high_risk": int(row["high_risk_count"] or 0),
            "suspicious": int(row["suspicious_count"] or 0),
            "safe": int(row["safe_count"] or 0),
            "avg_risk_score": round(float(row["avg_risk_score"] or 0.0), 1),
            "center_lat": center_lat,
            "center_lon": center_lon,
        }

    country_counts = []
    for r_obj in country_rows:
        r = r_obj._mapping
        cname = r["country"] or "Global"
        c_def = GLOBAL_COUNTRY_CENTERS.get(cname)
        country_counts.append(
            {
                "country": cname,
                "total": int(r["total_count"] or 0),
                "high_risk": int(r["high_risk_count"] or 0),
                "center_lat": round(float(r["avg_lat"] if r["avg_lat"] is not None else (c_def[0] if c_def else 20.0)), 6),
                "center_lon": round(float(r["avg_lon"] if r["avg_lon"] is not None else (c_def[1] if c_def else 10.0)), 6),
            }
        )

    district_counts = []
    for r_obj in district_rows:
        r = r_obj._mapping
        dname = r["district"]
        d_def = ODISHA_DISTRICT_CENTERS.get(dname)
        district_counts.append(
            {
                "country": r["country"] or "Global",
                "district": dname,
                "total": int(r["total_count"] or 0),
                "high_risk": int(r["high_risk_count"] or 0),
                "center_lat": round(float(r["avg_lat"] if r["avg_lat"] is not None else (d_def[0] if d_def else 20.0)), 6),
                "center_lon": round(float(r["avg_lon"] if r["avg_lon"] is not None else (d_def[1] if d_def else 10.0)), 6),
            }
        )

    block_counts = [
        {
            "country": r._mapping["country"] or "Global",
            "district": r._mapping["district"],
            "block": r._mapping["block"],
            "total": int(r._mapping["total_count"] or 0),
            "high_risk": int(r._mapping["high_risk_count"] or 0),
            "center_lat": round(float(r._mapping["avg_lat"] or 20.0), 6),
            "center_lon": round(float(r._mapping["avg_lon"] or 10.0), 6),
        }
        for r in block_rows
    ]

    village_counts = [
        {
            "district": r._mapping["district"],
            "block": r._mapping["block"],
            "village_ward": r._mapping["village_ward"],
            "total": int(r._mapping["total_count"] or 0),
            "high_risk": int(r._mapping["high_risk_count"] or 0),
            "center_lat": round(float(r._mapping["avg_lat"] or 20.0), 6),
            "center_lon": round(float(r._mapping["avg_lon"] or 10.0), 6),
        }
        for r in village_rows
    ]

    t_m = totals._mapping if totals else {}
    s_m = source_totals._mapping if source_totals else {}
    return {
        "summary": {
            "total_reports": int(t_m.get("total_reports") or 0),
            "high_risk": int(t_m.get("high_risk_total") or 0),
            "suspicious": int(t_m.get("suspicious_total") or 0),
            "safe": int(t_m.get("safe_total") or 0),
            "live_count": int(s_m.get("live_count") or 0),
            "baseline_count": int(s_m.get("baseline_count") or 0),
            "live_feed_count": int(s_m.get("live_feed_count") or 0),
            "countries_count": len(country_counts),
        },
        "area_counts": area_counts,
        "country_counts": country_counts,
        "district_counts": district_counts,
        "block_counts": block_counts,
        "village_counts": village_counts,
        "top_scam_types": [dict(r._mapping) for r in scam_type_rows],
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
    """Persist a Golden-Hour cyber fraud triage case with timezone clarity."""
    resolved_country = normalize_country(country) if country else "Global"
    created_at = _format_utc_timestamp(resolved_country)
    resolved_lang = (language or "en").strip().lower()[:10] or "en"
    resolved_curr = (currency or "INR").strip().upper()[:8] or "INR"
    _, is_pg = _get_engine_and_dialect()

    sql = """
        INSERT INTO triage_cases
            (victim_name, victim_phone, extracted_utr, scammer_upi,
             total_amount, bank_name, incident_summary, created_at,
             country, language, currency, transaction_timestamps, incident_summary_native)
        VALUES
            (:victim_name, :victim_phone, :extracted_utr, :scammer_upi,
             :total_amount, :bank_name, :incident_summary, :created_at,
             :country, :language, :currency, :transaction_timestamps, :incident_summary_native)
    """
    params = {
        "victim_name": victim_name,
        "victim_phone": victim_phone,
        "extracted_utr": extracted_utr,
        "scammer_upi": scammer_upi,
        "total_amount": float(total_amount),
        "bank_name": bank_name,
        "incident_summary": incident_summary,
        "created_at": created_at,
        "country": resolved_country,
        "language": resolved_lang,
        "currency": resolved_curr,
        "transaction_timestamps": transaction_timestamps,
        "incident_summary_native": incident_summary_native,
    }
    with get_db() as conn:
        case_id = _insert_and_get_id(conn, is_pg, sql, params)

    return {
        "id": case_id,
        **params,
    }


def get_triage_case(case_id: int) -> dict[str, Any] | None:
    """Retrieve a single triage case by ID."""
    with get_db() as conn:
        row = conn.execute(
            text(
                """
                SELECT id, victim_name, victim_phone, extracted_utr, scammer_upi,
                       total_amount, bank_name, incident_summary, created_at,
                       country, language, currency, transaction_timestamps, incident_summary_native
                FROM triage_cases
                WHERE id = :id
                """
            ),
            {"id": case_id},
        ).fetchone()
    return dict(row._mapping) if row else None


def list_triage_cases(limit: int = 25) -> list[dict[str, Any]]:
    """List recent triage cases for dashboard display."""
    with get_db() as conn:
        rows = conn.execute(
            text(
                """
                SELECT id, victim_name, victim_phone, extracted_utr, scammer_upi,
                       total_amount, bank_name, incident_summary, created_at,
                       country, language, currency
                FROM triage_cases
                ORDER BY id DESC
                LIMIT :limit
                """
            ),
            {"limit": limit},
        ).fetchall()
    return [dict(r._mapping) for r in rows]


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
            f"{float(case.get('total_amount') or 0.0):.2f}",
            str(case.get("bank_name", "")).strip(),
            str(case.get("created_at", "")).strip(),
        ]
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_network_graph(limit: int = 120) -> dict[str, Any]:
    """Build a Scam-Ring & Mule Network graph linking Locations, Scam Types, Identifiers, IPs & Cases."""
    with get_db() as conn:
        report_rows = conn.execute(
            text(
                """
                SELECT id, input_text, risk_score, risk_level, scam_type, ward_area, country, source_type, resolved_ip
                FROM scam_reports
                WHERE risk_level != 'SAFE'
                ORDER BY CASE
                    WHEN source_type = 'LIVE_FIELD' THEN 0
                    WHEN source_type = 'LIVE_THREAT_FEED' THEN 1
                    ELSE 2
                END, id DESC
                LIMIT :limit
                """
            ),
            {"limit": limit},
        ).fetchall()

        case_rows = conn.execute(
            text(
                """
                SELECT id, victim_name, extracted_utr, scammer_upi, total_amount, bank_name, incident_summary, country, currency
                FROM triage_cases
                ORDER BY id DESC
                LIMIT 25
                """
            )
        ).fetchall()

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

    for row_obj in report_rows:
        r = row_obj._mapping
        area = r["ward_area"]
        cntry = r["country"] or "Global"
        area_label = f"{area} ({cntry})" if cntry not in {"Global", ""} and cntry.lower() not in area.lower() else area
        scam_type = r["scam_type"]
        area_id = f"area:{area_label}"
        scam_id = f"scam:{scam_type}"

        _add_node(area_id, area_label, "area", f"Jurisdiction / Location: {area_label}", weight=2)
        _add_node(scam_id, scam_type, "scam_type", f"Threat Vector: {scam_type} (Risk {r['risk_score']}%)", weight=2)
        _add_edge(area_id, scam_id, "REPORTED_IN")

        ips_found: set[str] = set()
        if r["resolved_ip"]:
            ips_found.add(str(r["resolved_ip"]).strip())
        for ip_match in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{2,5})?\b", r["input_text"] or ""):
            if not ip_match.startswith(("0.", "127.", "255.")):
                ips_found.add(ip_match)

        for ip_val in ips_found:
            ip_id = f"ip:{ip_val}"
            _add_node(ip_id, ip_val, "ip", f"C2 / Phishing Server IP: {ip_val}", weight=2)
            _add_edge(scam_id, ip_id, "HOSTED_ON")

        for upi_match in re.findall(r"\b[a-zA-Z0-9.\-_]{2,40}@[a-zA-Z]{2,15}\b", r["input_text"] or ""):
            if upi_match.startswith("@"):
                continue
            upi_clean = upi_match.lower()
            upi_id = f"upi:{upi_clean}"
            _add_node(upi_id, upi_clean, "upi", f"Suspect Handle / ID: {upi_clean}", weight=2)
            _add_edge(scam_id, upi_id, "ROUTES_TO")
            _add_edge(area_id, upi_id, "TARGETED_BY")

    for c_obj in case_rows:
        c = c_obj._mapping
        case_id = f"case:{c['id']}"
        amt = float(c["total_amount"] or 0.0)
        curr = c["currency"] or "INR"
        _add_node(
            case_id,
            f"Case #{c['id']} ({curr} {amt:,.0f})",
            "case",
            f"Triage Case #{c['id']} | Bank: {c['bank_name']} | Ref: {c['extracted_utr']}",
            weight=3,
        )

        summary_lower = (c["incident_summary"] or "").lower()
        for node_key, node_data in list(nodes.items()):
            if node_data["group"] == "scam_type":
                tokens = [t.lower() for t in node_data["label"].split() if len(t) >= 3]
                if any(tok in summary_lower for tok in tokens[:2]):
                    _add_edge(case_id, node_key, "INVOLVES")

        for raw_upi in str(c["scammer_upi"] or "").split(","):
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
