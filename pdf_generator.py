"""Worldwide bilingual PDF generator for Golden-Hour Triage & Threat Radar reports using fpdf2."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import html
import importlib.util
import io
from pathlib import Path
import re
from typing import Any
from zoneinfo import ZoneInfo

import qrcode
from fpdf import FPDF
from fpdf.enums import XPos, YPos

from database import compute_case_verification_hash
from locales import get_country_guidance, get_locale, normalize_language_code

BASE_DIR = Path(__file__).resolve().parent
FONTS_DIR = BASE_DIR / "fonts"

try:
    IST_TZ = ZoneInfo("Asia/Kolkata")
except Exception:
    IST_TZ = timezone(timedelta(hours=5, minutes=30), name="IST")

_HAS_HARFBUZZ = importlib.util.find_spec("uharfbuzz") is not None

_LANG_FONT_FILES: dict[str, tuple[str, str]] = {
    "NotoSans": ("NotoSans-Regular.ttf", "NotoSans-Bold.ttf"),
    "NotoOriya": ("NotoSansOriya-Regular.ttf", "NotoSansOriya-Bold.ttf"),
    "NotoSansDevanagari": ("NotoSansDevanagari-Regular.ttf", "NotoSansDevanagari-Regular.ttf"),
    "NotoSansTamil": ("NotoSansTamil-Regular.ttf", "NotoSansTamil-Regular.ttf"),
    "NotoSansTelugu": ("NotoSansTelugu-Regular.ttf", "NotoSansTelugu-Regular.ttf"),
    "NotoSansBengali": ("NotoSansBengali-Regular.ttf", "NotoSansBengali-Regular.ttf"),
    "NotoSansGujarati": ("NotoSansGujarati-Regular.ttf", "NotoSansGujarati-Regular.ttf"),
    "NotoSansKannada": ("NotoSansKannada-Regular.ttf", "NotoSansKannada-Regular.ttf"),
    "NotoSansMalayalam": ("NotoSansMalayalam-Regular.ttf", "NotoSansMalayalam-Regular.ttf"),
    "NotoSansArabic": ("NotoSansArabic-Regular.ttf", "NotoSansArabic-Regular.ttf"),
}


def now_ist_timestamp() -> str:
    """Return current Indian Standard Time formatted as 'YYYY-MM-DD HH:MM:SS IST'."""
    return datetime.now(IST_TZ).strftime("%Y-%m-%d %H:%M:%S IST")


def now_tz_timestamp(country: str | None = None) -> str:
    """Return current timestamp formatted with explicit IST (India) or UTC timezone."""
    if str(country or "").strip().lower() == "india":
        return now_ist_timestamp()
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def to_ist_timestamp(raw_ts: Any) -> str:
    """Convert stored UTC/naive/ISO timestamp strings into 'YYYY-MM-DD HH:MM:SS IST'."""
    text = _unescape_text(raw_ts, "")
    if not text:
        return now_ist_timestamp()

    if text.upper().endswith(" IST"):
        core = text[:-4].strip()
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
            try:
                dt = datetime.strptime(core, fmt).replace(tzinfo=IST_TZ)
                return dt.strftime("%Y-%m-%d %H:%M:%S IST")
            except ValueError:
                pass
        return f"{core} IST"

    cleaned = re.sub(r"\s*UTC\s*$", "", text, flags=re.IGNORECASE).strip()
    iso_candidate = cleaned[:-1] + "+00:00" if cleaned.endswith("Z") else cleaned
    try:
        dt = datetime.fromisoformat(iso_candidate)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(IST_TZ).strftime("%Y-%m-%d %H:%M:%S IST")
    except ValueError:
        pass

    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
        try:
            dt = datetime.strptime(cleaned, fmt).replace(tzinfo=timezone.utc)
            return dt.astimezone(IST_TZ).strftime("%Y-%m-%d %H:%M:%S IST")
        except ValueError:
            continue

    return f"{cleaned} IST" if not cleaned.upper().endswith("IST") else cleaned


def format_timestamp_with_tz(raw_ts: Any, country: str | None = None) -> str:
    """Format timestamp cleanly with explicit IST or UTC timezone clarity."""
    text = _unescape_text(raw_ts, "")
    if not text:
        return now_tz_timestamp(country)
    if str(country or "").strip().lower() == "india" or text.upper().endswith(" IST"):
        return to_ist_timestamp(text)
    if text.upper().endswith(" UTC"):
        return text
    cleaned = re.sub(r"\s*UTC\s*$", "", text, flags=re.IGNORECASE).strip()
    iso_candidate = cleaned[:-1] + "+00:00" if cleaned.endswith("Z") else cleaned
    try:
        dt = datetime.fromisoformat(iso_candidate)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except ValueError:
        pass
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
        try:
            dt = datetime.strptime(cleaned, fmt).replace(tzinfo=timezone.utc)
            return dt.strftime("%Y-%m-%d %H:%M:%S UTC")
        except ValueError:
            continue
    return f"{cleaned} UTC"


def _unescape_text(value: Any, default: str = "N/A") -> str:
    """Decode any HTML entities cleanly before PDF rendering."""
    if value is None:
        return default
    text = str(value).strip()
    if not text:
        return default
    unescaped = html.unescape(html.unescape(text))
    return unescaped.strip() or default


def _safe_text(value: Any, default: str = "N/A") -> str:
    """Normalize unescaped text for core Latin fonts (Helvetica/Courier)."""
    text = _unescape_text(value, default=default)
    replacements = {
        "\u20b9": "Rs. ",
        "\u20ac": "EUR ",
        "\u2014": "-",
        "\u2013": "-",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2022": "*",
        "\u2026": "...",
        "\u00a0": " ",
    }
    for src, dst in replacements.items():
        text = text.replace(src, dst)
    while "  -  " in text:
        text = text.replace("  -  ", " - ")
    return text.encode("latin-1", errors="replace").decode("latin-1")


def _safe_unicode(value: Any, default: str = "N/A") -> str:
    """Normalize text cleanly for UTF-8 Noto TrueType rendering across scripts."""
    text = _unescape_text(value, default=default)
    return text.replace("\u20b9", "Rs. ").replace("\u00a0", " ")


def _parse_identifier_list(raw_val: Any, fallback_label: str) -> list[str]:
    """Split comma/newline/semicolon-separated IDs without blank placeholder rows."""
    text = _unescape_text(raw_val, "")
    if not text:
        return [fallback_label]
    tokens = [part.strip() for part in re.split(r"[,;\r\n]+", text)]
    cleaned: list[str] = []
    seen: set[str] = set()
    for tok in tokens:
        if not tok or tok in {"-", "--", "N/A", "none", "null"}:
            continue
        low = tok.lower()
        if low not in seen:
            seen.add(low)
            cleaned.append(tok)
    non_placeholder = [t for t in cleaned if "not clearly visible" not in t.lower()]
    if non_placeholder:
        return non_placeholder
    return cleaned or [fallback_label]


def _extract_timestamps_and_clean_summary(
    raw_summary: Any,
    extra_timestamps: list[str] | None = None,
) -> tuple[str, list[str]]:
    """Separate inline [Timestamps: ...] markers from summary prose into a dedicated list."""
    unescaped = _unescape_text(raw_summary, "No summary provided.")
    extracted: list[str] = []
    seen: set[str] = set()

    def _add_ts(item: str) -> None:
        tok = re.sub(r"\s+", " ", item).strip(" ,;")
        if not tok or tok.lower() in {"not clearly visible", "n/a", "none"}:
            return
        if tok.lower() not in seen:
            seen.add(tok.lower())
            extracted.append(tok)

    if extra_timestamps:
        for ts in extra_timestamps:
            _add_ts(_unescape_text(ts, ""))

    for match in re.finditer(r"\[Timestamps:\s*([^\]]+)\]", unescaped, flags=re.IGNORECASE):
        raw_group = match.group(1)
        parts = re.split(
            r"\s*[;|]\s*|\s*,\s*(?=(?:\d{1,4}[-/]|Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec|\d{1,2}:\d{2}))",
            raw_group,
            flags=re.IGNORECASE,
        )
        for part in parts:
            _add_ts(part)

    clean_summary = re.sub(r"\s*\[Timestamps:\s*[^\]]*\]", "", unescaped, flags=re.IGNORECASE).strip()
    clean_summary = re.sub(r"\s{2,}", " ", clean_summary).strip()
    if not clean_summary:
        clean_summary = "Golden-Hour cyber fraud evidence logged for immediate bank freeze & cybercrime escalation."

    return clean_summary, extracted


def _configure_unicode_fonts(pdf: FPDF) -> set[str]:
    """Register all available static Noto Sans fonts so any of the 14 locales renders cleanly."""
    loaded: set[str] = set()
    for fam, (reg_name, bold_name) in _LANG_FONT_FILES.items():
        reg_path = FONTS_DIR / reg_name
        bold_path = FONTS_DIR / bold_name
        if not reg_path.exists():
            continue
        pdf.add_font(fam, "", str(reg_path))
        pdf.add_font(fam, "B", str(bold_path if bold_path.exists() else reg_path))
        loaded.add(fam)
    return loaded


def _set_shaping_safe(pdf: FPDF, enabled: bool) -> None:
    """Toggle HarfBuzz Indic/Arabic shaping when uharfbuzz is installed."""
    if _HAS_HARFBUZZ:
        try:
            pdf.set_text_shaping(use_shaping_engine=enabled)
        except Exception:
            pass


def _select_locale_font(pdf: FPDF, loaded_fonts: set[str], lang: str, size: float, bold: bool = False) -> tuple[str, str]:
    """Activate appropriate font & fallback for a target locale; returns (font_family, align)."""
    loc = get_locale(lang)
    requested = str(loc.get("font_family", "NotoSans"))
    direction = str(loc.get("direction", "ltr")).lower()
    align = "R" if direction == "rtl" else "L"
    style = "B" if bold else ""

    if requested in loaded_fonts:
        # NotoSans & NotoOriya include ASCII natively; other regional scripts fall back to NotoSans for Latin/digits.
        if requested in {"NotoSans", "NotoOriya"}:
            pdf.set_fallback_fonts([])
            _set_shaping_safe(pdf, requested == "NotoOriya")
        else:
            _set_shaping_safe(pdf, True)
            pdf.set_fallback_fonts(["NotoSans"] if "NotoSans" in loaded_fonts else [])
        pdf.set_font(requested, style, size)
        return requested, align

    if "NotoSans" in loaded_fonts:
        _set_shaping_safe(pdf, False)
        pdf.set_fallback_fonts([])
        pdf.set_font("NotoSans", style, size)
        return "NotoSans", "L"

    _set_shaping_safe(pdf, False)
    pdf.set_fallback_fonts([])
    pdf.set_font("Helvetica", style, size)
    return "Helvetica", "L"


def _set_latin_font(pdf: FPDF, loaded_fonts: set[str], size: float, bold: bool = False) -> None:
    """Use NotoSans (or Helvetica fallback) so European accents, currencies, and unescaped quotes render cleanly."""
    _set_shaping_safe(pdf, False)
    pdf.set_fallback_fonts([])
    style = "B" if bold else ""
    if "NotoSans" in loaded_fonts:
        pdf.set_font("NotoSans", style, size)
    else:
        pdf.set_font("Helvetica", style, size)


class SalticorDossierPDF(FPDF):
    """Branded SALTICOR PDF layout supporting global jurisdictions and bilingual reports."""

    def __init__(
        self,
        ref_label: str,
        title_line: str,
        generated_at: str,
        helpline_tag: str,
        loaded_fonts: set[str] | None = None,
    ) -> None:
        super().__init__(orientation="P", unit="mm", format="A4")
        self.ref_label = _safe_text(ref_label)
        self.title_line = _safe_text(title_line)
        self.generated_at = _safe_text(generated_at)
        self.helpline_tag = _safe_text(helpline_tag)
        self._loaded_ref = loaded_fonts if loaded_fonts is not None else set()
        self.set_auto_page_break(auto=True, margin=22)
        self.alias_nb_pages()

    def header(self) -> None:
        _set_shaping_safe(self, False)
        self.set_fallback_fonts([])
        self.set_fill_color(15, 23, 42)
        self.rect(0, 0, 210, 30, style="F")
        self.set_fill_color(217, 119, 6)
        self.rect(0, 30, 210, 2.2, style="F")

        self.set_xy(12, 6)
        self.set_font("Helvetica", "B", 8.5)
        self.set_text_color(251, 191, 36)
        self.cell(
            0,
            4.5,
            "SALTICOR CYBER DEFENSE COMMAND CENTER  |  GLOBAL RAPID RESPONSE UNIT",
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )

        self.set_x(12)
        self.set_font("Helvetica", "B", 13)
        self.set_text_color(255, 255, 255)
        self.cell(0, 7, self.title_line, new_x=XPos.LMARGIN, new_y=YPos.NEXT)

        self.set_x(12)
        self.set_font("Helvetica", "", 8.2)
        self.set_text_color(203, 213, 225)
        self.cell(
            0,
            5,
            f"REF: {self.ref_label}   |   GENERATED: {self.generated_at}   |   {self.helpline_tag}",
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )
        self.set_y(37)

    def footer(self) -> None:
        _set_shaping_safe(self, False)
        self.set_fallback_fonts([])
        self.set_y(-16)
        self.set_draw_color(203, 213, 225)
        self.line(12, self.get_y(), 198, self.get_y())
        self.ln(2)
        self.set_font("Helvetica", "I", 7.8)
        self.set_text_color(71, 85, 105)
        self.cell(
            152,
            5,
            f"SALTICOR Command Center ({self.generated_at}) | Global Open-Source Cyber Triage",
            new_x=XPos.RIGHT,
            new_y=YPos.TOP,
        )
        self.set_font("Helvetica", "B", 8)
        self.cell(0, 5, f"Page {self.page_no()}/{{nb}}", align="R")


def _section_heading(pdf: FPDF, title: str, loaded_fonts: set[str], lang: str = "en") -> None:
    pdf.set_fill_color(241, 245, 249)
    pdf.set_draw_color(148, 163, 184)
    pdf.set_text_color(15, 23, 42)
    if lang != "en":
        _, align = _select_locale_font(pdf, loaded_fonts, lang, 10, bold=True)
        pdf.cell(0, 7.5, f"  {_safe_unicode(title)}", border="L", fill=True, align=align, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        _set_shaping_safe(pdf, False)
        pdf.set_fallback_fonts([])
    else:
        _set_latin_font(pdf, loaded_fonts, 10, bold=True)
        pdf.cell(0, 7.5, f"  {_safe_unicode(title)}", border="L", fill=True, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(2.5)


def _render_forensic_identifiers_table(
    pdf: FPDF,
    utr_items: list[str],
    upi_items: list[str],
    timestamps: list[str],
    loaded_fonts: set[str],
) -> None:
    """Render clean 2-column forensic identifier table plus dedicated timestamp row."""
    pdf.set_draw_color(203, 213, 225)
    _set_latin_font(pdf, loaded_fonts, 8.8, bold=True)
    pdf.set_text_color(15, 23, 42)
    pdf.set_fill_color(248, 250, 252)
    pdf.cell(93, 7, "  UTR / RRN / Wire / Transaction Reference(s)", border=1, fill=True)
    pdf.cell(93, 7, "  Suspect Beneficiary UPI / Account / Wallet(s)", border=1, fill=True, new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    left_text = "\n".join(
        f"{idx}. {_safe_unicode(val)}" if len(utr_items) > 1 else _safe_unicode(val)
        for idx, val in enumerate(utr_items, start=1)
    )
    right_text = "\n".join(
        f"{idx}. {_safe_unicode(val)}" if len(upi_items) > 1 else _safe_unicode(val)
        for idx, val in enumerate(upi_items, start=1)
    )

    body_y = pdf.get_y()
    pdf.set_font("Courier", "B", 8.8)

    pdf.set_xy(14, body_y + 2)
    pdf.set_text_color(30, 64, 175)
    pdf.multi_cell(89, 5.0, _safe_text(left_text), border=0, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    left_end_y = pdf.get_y()

    pdf.set_xy(107, body_y + 2)
    pdf.set_text_color(185, 28, 28)
    pdf.multi_cell(89, 5.0, _safe_text(right_text), border=0, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    right_end_y = pdf.get_y()

    box_h = max(left_end_y, right_end_y) - body_y + 2.0
    box_h = max(box_h, 8.0)

    pdf.set_draw_color(203, 213, 225)
    pdf.rect(12, body_y, 93, box_h)
    pdf.rect(105, body_y, 93, box_h)
    pdf.set_y(body_y + box_h)

    ts_display = ", ".join(_safe_unicode(t) for t in timestamps) if timestamps else "Pending Manual Verification (See Evidence)"
    ts_y = pdf.get_y()
    _set_latin_font(pdf, loaded_fonts, 8.4, bold=True)
    pdf.set_text_color(71, 85, 105)
    pdf.set_fill_color(248, 250, 252)
    pdf.set_xy(12, ts_y)
    pdf.cell(48, 7, "  Transaction Timestamp(s)", border=0, fill=True)

    pdf.set_xy(60, ts_y + 1.1)
    _set_latin_font(pdf, loaded_fonts, 8.4, bold=False)
    pdf.set_text_color(15, 23, 42)
    pdf.multi_cell(136, 4.8, ts_display, border=0, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    ts_end_y = pdf.get_y()
    ts_h = max(7.0, ts_end_y - ts_y + 1.2)

    pdf.rect(12, ts_y, 48, ts_h)
    pdf.rect(60, ts_y, 138, ts_h)
    pdf.set_y(ts_y + ts_h)


def _render_native_bilingual_summary_section(
    pdf: FPDF,
    *,
    loaded_fonts: set[str],
    lang: str,
    country: str,
    currency: str,
    case_id: int,
    total_amount: float,
    bank_unicode: str,
    utr_items: list[str],
    upi_items: list[str],
    created_at_str: str,
    native_summary_text: str,
) -> None:
    """Render Section 5 Bilingual Summary & Step-by-Step Checklist in the user's selected Native Language."""
    loc = get_locale(lang)
    pdf_pack = loc.get("pdf", {})
    guidance = get_country_guidance(country)

    if pdf.get_y() > 205:
        pdf.add_page()

    title = str(pdf_pack.get("native_section_title") or f"5. BILINGUAL ACTION SUMMARY ({loc.get('native_name', 'English')})")
    _section_heading(pdf, title, loaded_fonts, lang=lang)

    utr_summary = _safe_unicode(", ".join(utr_items[:4]))
    upi_summary = _safe_unicode(", ".join(upi_items[:4]))
    verdict_text = str(pdf_pack.get("verdict_text") or "URGENT FINANCIAL FREEZE & INVESTIGATION")
    about_text = _safe_unicode(native_summary_text or pdf_pack.get("about_text") or "")

    checklist_raw = pdf_pack.get("checklist") or []
    checklist_lines = []
    for idx, item in enumerate(checklist_raw, start=1):
        formatted = str(item).format(helpline=guidance["helpline"], portal=guidance["portal"])
        checklist_lines.append(f"{idx}. {formatted}")

    statutory_note = pdf_pack.get("india_note") if country.lower() == "india" else pdf_pack.get("global_note")

    body_lines = [
        f"{pdf_pack.get('verdict_label', 'Status')}: {verdict_text}",
        f"{pdf_pack.get('about_label', 'Summary')}: {about_text}",
        f"{pdf_pack.get('details_label', 'Details')}: Case SALTICOR-GH-{case_id:04d} | {currency} {total_amount:,.2f} | {bank_unicode} | {country} | {created_at_str}",
        f"{pdf_pack.get('identifiers_label', 'IDs')}: Ref={utr_summary} | Target={upi_summary}",
        f"{pdf_pack.get('checklist_heading', 'Action Checklist')}:",
        *checklist_lines,
    ]
    if statutory_note:
        body_lines.append(str(statutory_note))

    full_native_text = "\n".join(line for line in body_lines if line)
    _, align = _select_locale_font(pdf, loaded_fonts, lang, 8.6, bold=False)
    pdf.set_fill_color(255, 251, 235)
    pdf.set_draw_color(217, 119, 6)
    pdf.set_text_color(30, 41, 59)
    pdf.multi_cell(
        186,
        5.1,
        full_native_text,
        border=1,
        fill=True,
        align=align,
        padding=3,
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    _set_shaping_safe(pdf, False)
    pdf.set_fallback_fonts([])
    pdf.ln(4)


def generate_triage_pdf(
    case: dict[str, Any],
    verify_base_url: str = "",
    lang: str | None = None,
) -> bytes:
    """Build bilingual (English + selected Native Language) Golden-Hour Freeze Request PDF."""
    case_id = int(case["id"])
    country = _unescape_text(case.get("country"), "India")
    currency = _unescape_text(case.get("currency"), "INR").upper()
    target_lang = normalize_language_code(lang or case.get("language") or "en")
    guidance = get_country_guidance(country)

    generated_at_str = now_tz_timestamp(country)
    created_at_str = format_timestamp_with_tz(case.get("created_at", ""), country=country)

    victim_name = _safe_unicode(case.get("victim_name", "Unknown"))
    victim_phone = _safe_unicode(case.get("victim_phone", "Unknown"))
    bank_name = _safe_unicode(case.get("bank_name", "Unknown"))

    utr_items = _parse_identifier_list(case.get("extracted_utr"), "Pending Verification")
    upi_items = _parse_identifier_list(case.get("scammer_upi"), "Pending Verification")

    raw_extra_ts = case.get("transaction_timestamps")
    if isinstance(raw_extra_ts, str) and raw_extra_ts.strip():
        extra_ts_list = [p.strip() for p in re.split(r"[,;\n]+", raw_extra_ts) if p.strip()]
    elif isinstance(raw_extra_ts, list):
        extra_ts_list = raw_extra_ts
    else:
        extra_ts_list = None

    clean_summary_unicode, extracted_timestamps = _extract_timestamps_and_clean_summary(
        case.get("incident_summary", "No summary provided."),
        extra_timestamps=extra_ts_list,
    )
    stored_lang = normalize_language_code(case.get("language") or "en")
    raw_native = _unescape_text(case.get("incident_summary_native"), "")
    native_summary_text = raw_native if (raw_native and stored_lang == target_lang) else ""
    total_amount = float(case.get("total_amount") or 0.0)

    helpline_tag = f"HELPLINE: {guidance['helpline']}"
    pdf = SalticorDossierPDF(
        ref_label=f"SALTICOR-GH-{case_id:04d}",
        title_line="GOLDEN-HOUR CYBER FRAUD TRIAGE & BANK FREEZE DOSSIER",
        generated_at=generated_at_str,
        helpline_tag=helpline_tag,
    )
    loaded_fonts = _configure_unicode_fonts(pdf)
    pdf.set_margins(12, 37, 12)
    pdf.add_page()

    # 1. Jurisdiction-Adapted Priority Escalation Banner
    banner_title = f"PRIORITY ESCALATION ({country.upper()}): {guidance['authority']} | {guidance['portal']}"
    banner_body = (
        f"URGENT REQUEST TO BANK FRAUD OPERATIONS / CYBER CELL: This bilingual Golden-Hour dossier documents "
        f"unauthorized financial transfers ({currency} {total_amount:,.2f}). Immediate debit freeze / lien marking "
        f"on the listed beneficiary identifiers and downstream Layer-2/Layer-3 accounts is requested."
    )
    _set_latin_font(pdf, loaded_fonts, 8.8, bold=True)
    title_lines = pdf.multi_cell(180, 4.4, banner_title, dry_run=True, output="LINES")
    _set_latin_font(pdf, loaded_fonts, 8.2, bold=False)
    body_lines = pdf.multi_cell(180, 4.2, banner_body, dry_run=True, output="LINES")
    banner_h = max(23.0, 5.0 + len(title_lines) * 4.4 + len(body_lines) * 4.2 + 1.0)

    pdf.set_fill_color(254, 242, 242)
    pdf.set_draw_color(220, 38, 38)
    pdf.set_line_width(0.5)
    y_start = pdf.get_y()
    pdf.rect(12, y_start, 186, banner_h, style="DF")
    pdf.set_xy(15, y_start + 2.5)
    _set_latin_font(pdf, loaded_fonts, 8.8, bold=True)
    pdf.set_text_color(185, 28, 28)
    pdf.multi_cell(180, 4.4, banner_title, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_x(15)
    _set_latin_font(pdf, loaded_fonts, 8.2, bold=False)
    pdf.set_text_color(69, 10, 10)
    pdf.multi_cell(180, 4.2, banner_body, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_line_width(0.2)
    pdf.set_y(y_start + banner_h + 4.0)

    # 2. Victim, Bank & Jurisdiction Profile (Auto-Wrapping 2-Col Grid)
    _section_heading(pdf, "1. VICTIM, ORIGINATING BANK & JURISDICTION DETAILS", loaded_fonts)
    col_w = 93
    row_h = 7
    pdf.set_draw_color(203, 213, 225)

    def _kv_row(label1: str, val1: str, label2: str, val2: str, highlight_val2: bool = False) -> None:
        x0 = pdf.get_x()
        y0 = pdf.get_y()
        w_lbl1 = 34.0
        w_val1 = col_w - w_lbl1
        w_lbl2 = 36.0
        w_val2 = col_w - w_lbl2

        _set_latin_font(pdf, loaded_fonts, 8.6, bold=False)
        pdf.set_text_color(15, 23, 42)
        pdf.set_xy(x0 + w_lbl1 + 1.2, y0 + 1.3)
        pdf.multi_cell(w_val1 - 2.4, 4.2, val1 or "N/A", border=0, new_x=XPos.LEFT, new_y=YPos.NEXT)
        y_end1 = pdf.get_y()

        _set_latin_font(pdf, loaded_fonts, 8.6, bold=highlight_val2)
        if highlight_val2:
            pdf.set_text_color(185, 28, 28)
        else:
            pdf.set_text_color(15, 23, 42)
        pdf.set_xy(x0 + col_w + w_lbl2 + 1.2, y0 + 1.3)
        pdf.multi_cell(w_val2 - 2.4, 4.2, val2 or "N/A", border=0, new_x=XPos.LEFT, new_y=YPos.NEXT)
        y_end2 = pdf.get_y()

        actual_h = max(row_h, (y_end1 - y0) + 1.3, (y_end2 - y0) + 1.3)

        _set_latin_font(pdf, loaded_fonts, 8.3, bold=True)
        pdf.set_text_color(71, 85, 105)
        pdf.set_xy(x0, y0)
        pdf.cell(w_lbl1, row_h, f" {label1}", border=0)
        pdf.set_xy(x0 + col_w, y0)
        pdf.cell(w_lbl2, row_h, f" {label2}", border=0)

        pdf.set_draw_color(203, 213, 225)
        pdf.rect(x0, y0, w_lbl1, actual_h)
        pdf.rect(x0 + w_lbl1, y0, w_val1, actual_h)
        pdf.rect(x0 + col_w, y0, w_lbl2, actual_h)
        pdf.rect(x0 + col_w + w_lbl2, y0, w_val2, actual_h)

        pdf.set_xy(x0, y0 + actual_h)

    _kv_row("Victim Name", victim_name, "Contact Phone", victim_phone)
    _kv_row("Origin Bank", bank_name, "Amount Disputed", f"{currency} {total_amount:,.2f}", highlight_val2=True)
    _kv_row("Jurisdiction", country, "Logged Time", created_at_str)
    pdf.ln(5)

    # 3. Extracted Payment Identifiers + Dedicated Timestamp Row
    _section_heading(pdf, "2. EXTRACTED FORENSIC IDENTIFIERS & BENEFICIARY ACCOUNTS", loaded_fonts)
    _render_forensic_identifiers_table(pdf, utr_items, upi_items, extracted_timestamps, loaded_fonts)
    pdf.ln(5)

    # 4. English Incident Timeline & Forensic Summary
    _section_heading(pdf, "3. INCIDENT TIMELINE & FORENSIC TRIAGE SUMMARY (ENGLISH)", loaded_fonts)
    _set_latin_font(pdf, loaded_fonts, 8.8, bold=False)
    pdf.set_text_color(30, 41, 59)
    pdf.multi_cell(
        186,
        5.0,
        clean_summary_unicode,
        border=1,
        padding=3,
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    pdf.ln(3)

    _set_latin_font(pdf, loaded_fonts, 8.5, bold=True)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(0, 5.5, "Chronological Golden-Hour Response Timeline:", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    _set_latin_font(pdf, loaded_fonts, 8.3, bold=False)
    pdf.set_text_color(51, 65, 85)
    upi_preview = ", ".join(_safe_unicode(u) for u in upi_items[:2])
    utr_preview = ", ".join(_safe_unicode(u) for u in utr_items[:3])
    timeline_steps = [
        f"T0 (Transaction Event): Disputed outflow ({currency} {total_amount:,.2f}) routed via {bank_name} to {upi_preview}.",
        f"T1 (SALTICOR Triage - {created_at_str}): Payment identifiers {utr_preview} parsed & logged under Case #{case_id}.",
        f"T2 (Immediate Statutory Report): Report to {guidance['authority']} ({guidance['helpline']} / {guidance['portal']}) with this dossier.",
        "T3 (Bank Nodal Escalation): Beneficiary PSP/bank requested to place immediate hold/lien on disputed funds across downstream layers.",
    ]
    for step in timeline_steps:
        pdf.multi_cell(186, 4.7, f"  * {step}", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(4)

    # 5. English Action Checklist (Single Clean Vector Checkbox per Item)
    _section_heading(pdf, "4. BANK NODAL & LAW ENFORCEMENT ACTION CHECKLIST (ENGLISH)", loaded_fonts)
    _set_latin_font(pdf, loaded_fonts, 8.3, bold=False)
    en_pdf_checklist = get_locale("en").get("pdf", {}).get("checklist", [])
    for raw_item in en_pdf_checklist:
        if pdf.get_y() > 265:
            pdf.add_page()
        cleaned_item = str(raw_item).format(helpline=guidance["helpline"], portal=guidance["portal"]).strip()
        row_y = pdf.get_y()
        pdf.set_draw_color(51, 65, 85)
        pdf.rect(14.5, row_y + 1.0, 3.2, 3.2)
        pdf.set_xy(20.0, row_y)
        pdf.set_text_color(30, 41, 59)
        pdf.multi_cell(178.0, 5.0, _safe_unicode(cleaned_item), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.ln(4)

    # 6. Native Language Bilingual Action Summary (14 supported locales)
    _render_native_bilingual_summary_section(
        pdf,
        loaded_fonts=loaded_fonts,
        lang=target_lang,
        country=country,
        currency=currency,
        case_id=case_id,
        total_amount=total_amount,
        bank_unicode=bank_name,
        utr_items=utr_items,
        upi_items=upi_items,
        created_at_str=created_at_str,
        native_summary_text=native_summary_text,
    )

    # 7. Tamper-Proof QR & SHA-256 Verification Block
    if pdf.get_y() > 235:
        pdf.add_page()

    _section_heading(pdf, "6. DIGITAL EVIDENCE INTEGRITY & TAMPER-PROOF QR VERIFICATION", loaded_fonts)
    verification_hash = compute_case_verification_hash(case)
    base_clean = verify_base_url.rstrip("/") if verify_base_url else ""
    verify_url = f"{base_clean}/verify/{case_id}" if base_clean else f"/verify/{case_id}"

    qr = qrcode.QRCode(version=None, error_correction=qrcode.constants.ERROR_CORRECT_M, box_size=4, border=1)
    qr.add_data(verify_url)
    qr.make(fit=True)
    qr_img = qr.make_image(fill_color="#0f172a", back_color="white").convert("RGB")
    qr_buf = io.BytesIO()
    qr_img.save(qr_buf, format="PNG")
    qr_buf.seek(0)

    box_y = pdf.get_y()
    pdf.set_fill_color(248, 250, 252)
    pdf.set_draw_color(148, 163, 184)
    pdf.rect(12, box_y, 186, 29, style="DF")
    pdf.image(qr_buf, x=15, y=box_y + 2.5, w=24, h=24)

    pdf.set_xy(43, box_y + 3)
    _set_latin_font(pdf, loaded_fonts, 8.5, bold=True)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(150, 4.5, "VERIFIED BY SALTICOR DIGITAL FORENSICS (TAMPER-PROOF SEAL)", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.set_x(43)
    _set_latin_font(pdf, loaded_fonts, 8.0, bold=False)
    pdf.set_text_color(71, 85, 105)
    pdf.cell(150, 4.2, f"Verify Authenticity URL: {_safe_text(verify_url)}", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.set_x(43)
    _set_latin_font(pdf, loaded_fonts, 7.8, bold=True)
    pdf.set_text_color(30, 64, 175)
    pdf.cell(150, 4.2, "Case Evidence SHA-256 Digest:", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.set_x(43)
    pdf.set_font("Courier", "B", 7.6)
    pdf.set_text_color(15, 23, 42)
    pdf.multi_cell(150, 4.0, verification_hash, new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    return bytes(pdf.output())


def generate_scan_pdf(
    report: dict[str, Any],
    scan_analysis: dict[str, Any],
    lang: str | None = None,
) -> bytes:
    """Generate a bilingual Threat Radar Scan Report PDF (English + selected Native Language)."""
    report_id = int(report.get("id") or 0)
    country = _unescape_text(report.get("country"), "Global")
    region = _unescape_text(report.get("region") or report.get("district"), "")
    city = _unescape_text(report.get("city") or report.get("block") or report.get("ward_area"), "Global")
    target_lang = normalize_language_code(lang or report.get("language") or scan_analysis.get("selected_language") or "en")
    guidance = get_country_guidance(country)

    loc_en = get_locale("en")
    loc_native = get_locale(target_lang)
    risk_level = _unescape_text(report.get("risk_level"), "SUSPICIOUS")
    risk_score = int(report.get("risk_score") or 0)
    scam_type = _safe_unicode(report.get("scam_type"), "Threat Scan")
    created_str = format_timestamp_with_tz(report.get("timestamp"), country=country)
    generated_str = now_tz_timestamp(country)

    pdf = SalticorDossierPDF(
        ref_label=f"SALTICOR-SCAN-{report_id:05d}",
        title_line="BILINGUAL CYBER THREAT RADAR & FORENSIC SCAN REPORT",
        generated_at=generated_str,
        helpline_tag=f"REPORTING: {guidance['helpline']}",
    )
    loaded_fonts = _configure_unicode_fonts(pdf)
    pdf.set_margins(12, 37, 12)
    pdf.add_page()

    # 1. Verdict & Jurisdiction Summary
    _section_heading(pdf, "1. RISK VERDICT & LOCATION METADATA", loaded_fonts)
    verdict_en = str(loc_en.get("verdicts", {}).get(risk_level, risk_level))
    verdict_native = str(loc_native.get("verdicts", {}).get(risk_level, risk_level))
    loc_str = ", ".join(p for p in (city, region, country) if p and p != "Global") or country

    _set_latin_font(pdf, loaded_fonts, 9.0, bold=True)
    pdf.set_text_color(185, 28, 28) if risk_level == "HIGH_RISK" else pdf.set_text_color(15, 23, 42)
    pdf.cell(186, 6, f"Verdict (English): {verdict_en} ({risk_score}%) | Threat: {scam_type}", border=1, new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    _set_latin_font(pdf, loaded_fonts, 8.5, bold=False)
    pdf.set_text_color(30, 41, 59)
    pdf.multi_cell(
        186,
        5.0,
        f"Location: {loc_str}  |  Coordinates: {float(report.get('latitude') or 0.0):.5f}, {float(report.get('longitude') or 0.0):.5f}\n"
        f"Scan Timestamp: {created_str}  |  Input Checked: {_safe_unicode(report.get('input_text'), 'N/A')[:350]}",
        border=1,
        padding=2.5,
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    pdf.ln(4)

    # 2. English Warning & Checklist
    _section_heading(pdf, "2. ENGLISH ADVISORY & ACTION CHECKLIST", loaded_fonts)
    _set_latin_font(pdf, loaded_fonts, 8.8, bold=False)
    pdf.set_text_color(15, 23, 42)
    pdf.multi_cell(
        186,
        5.0,
        _safe_unicode(scan_analysis.get("warning_english"), "No advisory text."),
        border=1,
        padding=3,
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    pdf.ln(2.5)
    for item in scan_analysis.get("checklist_english", []):
        row_y = pdf.get_y()
        pdf.set_draw_color(51, 65, 85)
        pdf.rect(14.5, row_y + 1.0, 3.2, 3.2)
        pdf.set_xy(20.0, row_y)
        _set_latin_font(pdf, loaded_fonts, 8.3, bold=False)
        pdf.multi_cell(178.0, 5.0, _safe_unicode(item), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(4)

    # 3. Native Language Advisory & Checklist
    lang_label = str(loc_native.get("native_name") or loc_native.get("name") or target_lang.upper())
    _section_heading(pdf, f"3. NATIVE LANGUAGE ADVISORY ({lang_label})", loaded_fonts, lang=target_lang)
    _, align = _select_locale_font(pdf, loaded_fonts, target_lang, 8.8, bold=False)
    pdf.set_fill_color(240, 249, 255)
    pdf.set_draw_color(2, 132, 199)
    pdf.set_text_color(15, 23, 42)
    native_block_lines = [
        f"{loc_native.get('pdf', {}).get('verdict_label', 'Verdict')}: {verdict_native} ({risk_score}%)",
        _safe_unicode(scan_analysis.get("warning_native") or scan_analysis.get("warning_english")),
        "",
        *[
            f"{idx}. {_safe_unicode(step)}"
            for idx, step in enumerate(scan_analysis.get("checklist_native", []), start=1)
        ],
    ]
    pdf.multi_cell(
        186,
        5.2,
        "\n".join(native_block_lines),
        border=1,
        fill=True,
        align=align,
        padding=3,
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    _set_shaping_safe(pdf, False)
    pdf.set_fallback_fonts([])

    return bytes(pdf.output())
