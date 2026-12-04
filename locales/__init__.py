"""Modular i18n locale loader for SALTICOR Command Center.

Contributors can add a new language by adding a `<lang_code>.json` file inside `locales/`.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

LOCALES_DIR = Path(__file__).resolve().parent

SUPPORTED_LANGUAGE_ORDER = (
    "en",
    "or",
    "hi",
    "ta",
    "te",
    "mr",
    "bn",
    "gu",
    "kn",
    "ml",
    "es",
    "fr",
    "ar",
    "de",
)

COUNTRY_EMERGENCY_GUIDANCE: dict[str, dict[str, str]] = {
    "India": {
        "helpline": "1930",
        "portal": "cybercrime.gov.in",
        "authority": "I4C National Cyber Helpline 1930 / NCRP",
        "currency": "INR",
        "currency_symbol": "Rs.",
    },
    "United States": {
        "helpline": "877-382-4357 (FTC)",
        "portal": "ic3.gov",
        "authority": "FBI Internet Crime Complaint Center (IC3) & Issuing Bank Fraud Desk",
        "currency": "USD",
        "currency_symbol": "$",
    },
    "United Kingdom": {
        "helpline": "159",
        "portal": "actionfraud.police.uk",
        "authority": "UK Stop Scams 159 Bank Hotline & Action Fraud",
        "currency": "GBP",
        "currency_symbol": "£",
    },
    "Germany": {
        "helpline": "110",
        "portal": "polizei.de",
        "authority": "Bank Sperr-Notruf 116 116 & Local Polizei Cybercrime Desk",
        "currency": "EUR",
        "currency_symbol": "EUR",
    },
    "France": {
        "helpline": "17 / 0 805 805 817",
        "portal": "cybermalveillance.gouv.fr",
        "authority": "Info Escroqueries / Cybermalveillance & Bank Opposition Desk",
        "currency": "EUR",
        "currency_symbol": "EUR",
    },
    "Spain": {
        "helpline": "017",
        "portal": "incibe.es",
        "authority": "INCIBE 017 / Policia Nacional Cybercrime Unit & Bank Fraud Desk",
        "currency": "EUR",
        "currency_symbol": "EUR",
    },
    "United Arab Emirates": {
        "helpline": "999 / 800-2626",
        "portal": "ecrime.ae",
        "authority": "UAE eCrime / Local Police Cybercrime & Bank Fraud Team",
        "currency": "AED",
        "currency_symbol": "AED",
    },
    "Singapore": {
        "helpline": "1799",
        "portal": "scamshield.gov.sg",
        "authority": "ScamShield Helpline 1799 / SPF Anti-Scam Command",
        "currency": "SGD",
        "currency_symbol": "S$",
    },
    "Global": {
        "helpline": "Local Police / Bank 24x7 Fraud Desk",
        "portal": "National CERT / Local Law Enforcement Cyber Portal",
        "authority": "Originating Bank Fraud Operations & National Cybercrime Reporting Authority",
        "currency": "USD",
        "currency_symbol": "$",
    },
}

_LOCALE_CACHE: dict[str, dict[str, Any]] = {}


def _load_all_locales() -> dict[str, dict[str, Any]]:
    if _LOCALE_CACHE:
        return _LOCALE_CACHE
    for path in sorted(LOCALES_DIR.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            code = str(data.get("code") or path.stem).strip().lower()
            if code:
                _LOCALE_CACHE[code] = data
        except Exception:
            continue
    return _LOCALE_CACHE


def normalize_language_code(lang: str | None) -> str:
    """Normalize arbitrary language code/tag (e.g. 'en-IN', 'ta-IN') to a loaded locale."""
    locales = _load_all_locales()
    raw = str(lang or "en").strip().lower()
    if raw in locales:
        return raw
    base = raw.split("-")[0].split("_")[0]
    if base in locales:
        return base
    return "en"


def get_locale(lang: str | None = "en") -> dict[str, Any]:
    """Return locale dictionary for requested language, with English fallback."""
    locales = _load_all_locales()
    code = normalize_language_code(lang)
    return locales.get(code) or locales.get("en") or {}


def list_supported_languages() -> list[dict[str, str]]:
    """Return ordered metadata list of all supported languages for UI selectors & API."""
    locales = _load_all_locales()
    seen: set[str] = set()
    ordered: list[dict[str, str]] = []
    for code in list(SUPPORTED_LANGUAGE_ORDER) + sorted(locales.keys()):
        if code in seen or code not in locales:
            continue
        seen.add(code)
        loc = locales[code]
        ordered.append(
            {
                "code": code,
                "name": str(loc.get("name", code.upper())),
                "native_name": str(loc.get("native_name", loc.get("name", code.upper()))),
                "direction": str(loc.get("direction", "ltr")),
                "font_family": str(loc.get("font_family", "NotoSans")),
            }
        )
    return ordered


def get_country_guidance(country: str | None) -> dict[str, str]:
    """Return adapted emergency helpline and banking freeze guidance for any country."""
    raw = str(country or "").strip()
    if raw in COUNTRY_EMERGENCY_GUIDANCE:
        return COUNTRY_EMERGENCY_GUIDANCE[raw]
    low = raw.lower()
    aliases = {
        "in": "India",
        "india": "India",
        "odisha": "India",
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
        "uae": "United Arab Emirates",
        "ae": "United Arab Emirates",
        "sg": "Singapore",
    }
    matched = aliases.get(low)
    if matched and matched in COUNTRY_EMERGENCY_GUIDANCE:
        return COUNTRY_EMERGENCY_GUIDANCE[matched]
    for canon in COUNTRY_EMERGENCY_GUIDANCE:
        if canon != "Global" and canon.lower() in low:
            return COUNTRY_EMERGENCY_GUIDANCE[canon]
    return COUNTRY_EMERGENCY_GUIDANCE["Global"]
