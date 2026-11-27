"""Official Golden-Hour Cyber Fraud Triage & Bank Freeze Request Dossier generator using fpdf2."""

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

BASE_DIR = Path(__file__).resolve().parent
FONTS_DIR = BASE_DIR / "fonts"

try:
    IST_TZ = ZoneInfo("Asia/Kolkata")
except Exception:
    IST_TZ = timezone(timedelta(hours=5, minutes=30), name="IST")

_HAS_HARFBUZZ = importlib.util.find_spec("uharfbuzz") is not None


def now_ist_timestamp() -> str:
    """Return current Indian Standard Time formatted as 'YYYY-MM-DD HH:MM:SS IST'."""
    return datetime.now(IST_TZ).strftime("%Y-%m-%d %H:%M:%S IST")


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


def _unescape_text(value: Any, default: str = "N/A") -> str:
    """Decode any HTML entities cleanly before PDF rendering."""
    if value is None:
        return default
    text = str(value).strip()
    if not text:
        return default
    # Unescape twice to guard against double-escaped API/DB text
    unescaped = html.unescape(html.unescape(text))
    return unescaped.strip() or default


def _safe_text(value: Any, default: str = "N/A") -> str:
    """Normalize unescaped text for FPDF core Latin-1 fonts (Helvetica/Courier)."""
    text = _unescape_text(value, default=default)
    replacements = {
        "\u20b9": "Rs. ",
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
    """Normalize text for UTF-8 Unicode TrueType rendering (English + Odia)."""
    text = _unescape_text(value, default=default)
    return text.replace("\u20b9", "Rs. ").replace("\u00a0", " ")


def _parse_identifier_list(raw_val: Any, fallback_label: str) -> list[str]:
    """Split comma/newline/semicolon-separated UTRs or UPI handles without blank items."""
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
    """Separate inline [Timestamps: ...] markers from narrative summary into a dedicated list."""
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
        clean_summary = "Golden-Hour cyber fraud evidence logged for immediate bank nodal freeze & NCRP escalation."

    return clean_summary, extracted


def _configure_unicode_fonts(pdf: FPDF) -> bool:
    """Register Noto Sans Oriya (which covers both Odia and Latin/ASCII) for clean PDF text."""
    oriya_reg = FONTS_DIR / "NotoSansOriya-Regular.ttf"
    oriya_bold = FONTS_DIR / "NotoSansOriya-Bold.ttf"

    sys_oriya_candidates = [
        Path("/usr/share/fonts/truetype/noto/NotoSansOriya-Regular.ttf"),
        Path("C:/Windows/Fonts/Nirmala.ttc"),
    ]
    if not oriya_reg.exists():
        for cand in sys_oriya_candidates:
            if cand.exists():
                oriya_reg = cand
                break

    if not oriya_reg.exists():
        return False

    # NotoSansOriya natively includes full ASCII (A-Z, 0-9, @, punctuation) plus Odia script.
    # Avoid set_fallback_fonts() here because mid-paragraph fallback switching in fpdf2 + uharfbuzz
    # corrupts wrapped ASCII runs adjacent to Odia glyphs.
    pdf.add_font("NotoOriya", "", str(oriya_reg))
    pdf.add_font("NotoOriya", "B", str(oriya_bold if oriya_bold.exists() else oriya_reg))
    return True


def _set_shaping_safe(pdf: FPDF, enabled: bool) -> None:
    """Toggle HarfBuzz Indic shaping when uharfbuzz is available."""
    if _HAS_HARFBUZZ:
        try:
            pdf.set_text_shaping(use_shaping_engine=enabled)
        except Exception:
            pass


class SalticorDossierPDF(FPDF):
    """Custom PDF template with branded header bar, IST timestamps, and SALTICOR footer."""

    def __init__(self, case_id: int, generated_at_ist: str) -> None:
        super().__init__(orientation="P", unit="mm", format="A4")
        self.case_id = case_id
        self.generated_at_ist = _safe_text(generated_at_ist)
        self.set_auto_page_break(auto=True, margin=22)
        self.alias_nb_pages()

    def header(self) -> None:
        _set_shaping_safe(self, False)
        # Deep slate-navy banner
        self.set_fill_color(15, 23, 42)
        self.rect(0, 0, 210, 30, style="F")

        # Amber / Gold emergency stripe
        self.set_fill_color(217, 119, 6)
        self.rect(0, 30, 210, 2.2, style="F")

        self.set_xy(12, 6)
        self.set_font("Helvetica", "B", 8.5)
        self.set_text_color(251, 191, 36)
        self.cell(
            0,
            4.5,
            "SALTICOR CYBER DEFENSE COMMAND CENTER  |  GOLDEN-HOUR RAPID RESPONSE UNIT",
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )

        self.set_x(12)
        self.set_font("Helvetica", "B", 13.5)
        self.set_text_color(255, 255, 255)
        self.cell(
            0,
            7,
            "GOLDEN-HOUR CYBER FRAUD TRIAGE & BANK FREEZE REQUEST DOSSIER",
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )

        self.set_x(12)
        self.set_font("Helvetica", "", 8.5)
        self.set_text_color(203, 213, 225)
        self.cell(
            0,
            5,
            f"DOSSIER REF: SALTICOR-GH-{self.case_id:04d}   |   GENERATED: {self.generated_at_ist}   |   HELPLINE: 1930",
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )
        self.set_y(37)

    def footer(self) -> None:
        _set_shaping_safe(self, False)
        self.set_y(-16)
        self.set_draw_color(203, 213, 225)
        self.line(12, self.get_y(), 198, self.get_y())
        self.ln(2)
        self.set_font("Helvetica", "I", 7.8)
        self.set_text_color(71, 85, 105)
        self.cell(
            152,
            5,
            f"Generated via SALTICOR Command Center ({self.generated_at_ist}) | Conceptualized by Uttakaladeba Garnaik",
            new_x=XPos.RIGHT,
            new_y=YPos.TOP,
        )
        self.set_font("Helvetica", "B", 8)
        self.cell(
            0,
            5,
            f"Page {self.page_no()}/{{nb}}",
            align="R",
        )


def _section_heading(pdf: FPDF, title: str, use_unicode: bool = False) -> None:
    pdf.set_fill_color(241, 245, 249)
    pdf.set_draw_color(148, 163, 184)
    pdf.set_text_color(15, 23, 42)
    if use_unicode:
        _set_shaping_safe(pdf, True)
        pdf.set_font("NotoOriya", "B", 10)
        pdf.cell(0, 7.5, f"  {title}", border="L", fill=True, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        _set_shaping_safe(pdf, False)
    else:
        _set_shaping_safe(pdf, False)
        pdf.set_font("Helvetica", "B", 10)
        pdf.cell(0, 7.5, f"  {_safe_text(title)}", border="L", fill=True, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(2.5)


def _render_forensic_identifiers_table(
    pdf: FPDF,
    utr_items: list[str],
    upi_items: list[str],
    timestamps: list[str],
) -> None:
    """Render clean 2-column Section 2 table without blank suspect rows or misaligned columns."""
    pdf.set_draw_color(203, 213, 225)
    pdf.set_font("Helvetica", "B", 9)
    pdf.set_text_color(15, 23, 42)
    pdf.set_fill_color(248, 250, 252)
    pdf.cell(93, 7, "  UTR / RRN / Transaction Reference(s)", border=1, fill=True)
    pdf.cell(93, 7, "  Suspect / Beneficiary UPI ID(s)", border=1, fill=True, new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    left_text = "\n".join(
        f"{idx}. {_safe_text(val)}" if len(utr_items) > 1 else _safe_text(val)
        for idx, val in enumerate(utr_items, start=1)
    )
    right_text = "\n".join(
        f"{idx}. {_safe_text(val)}" if len(upi_items) > 1 else _safe_text(val)
        for idx, val in enumerate(upi_items, start=1)
    )

    body_y = pdf.get_y()
    pdf.set_font("Courier", "B", 8.8)

    # Measure height cleanly or draw both side-by-side columns before drawing borders
    pdf.set_xy(14, body_y + 2)
    pdf.set_text_color(30, 64, 175)
    pdf.multi_cell(89, 5.0, left_text, border=0, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    left_end_y = pdf.get_y()

    pdf.set_xy(107, body_y + 2)
    pdf.set_text_color(185, 28, 28)
    pdf.multi_cell(89, 5.0, right_text, border=0, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    right_end_y = pdf.get_y()

    box_h = max(left_end_y, right_end_y) - body_y + 2.0
    box_h = max(box_h, 8.0)

    pdf.set_draw_color(203, 213, 225)
    pdf.rect(12, body_y, 93, box_h)
    pdf.rect(105, body_y, 93, box_h)
    pdf.set_y(body_y + box_h)

    # Dedicated row for separated Transaction Timestamp(s)
    ts_display = ", ".join(_safe_text(t) for t in timestamps) if timestamps else "Pending Manual Verification (See Screenshot Evidence)"
    ts_y = pdf.get_y()
    pdf.set_font("Helvetica", "B", 8.5)
    pdf.set_text_color(71, 85, 105)
    pdf.set_fill_color(248, 250, 252)
    pdf.set_xy(12, ts_y)
    pdf.cell(48, 7, "  Transaction Timestamp(s)", border=0, fill=True)

    pdf.set_xy(60, ts_y + 1.1)
    pdf.set_font("Helvetica", "", 8.5)
    pdf.set_text_color(15, 23, 42)
    pdf.multi_cell(136, 4.8, ts_display, border=0, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    ts_end_y = pdf.get_y()
    ts_h = max(7.0, ts_end_y - ts_y + 1.2)

    pdf.rect(12, ts_y, 48, ts_h)
    pdf.rect(60, ts_y, 138, ts_h)
    pdf.set_y(ts_y + ts_h)


def _render_odia_summary_section(
    pdf: FPDF,
    *,
    has_unicode_fonts: bool,
    case_id: int,
    total_amount: float,
    bank_unicode: str,
    utr_items: list[str],
    upi_items: list[str],
    created_at_ist: str,
) -> None:
    """Render Section 5 Odia Summary block near the bottom above/paired with QR verification."""
    if not has_unicode_fonts:
        return

    if pdf.get_y() > 215:
        pdf.add_page()

    _section_heading(pdf, "5. ଓଡ଼ିଆ ସାରାଂଶ (ODIA SUMMARY & CITIZEN ACTION GUIDE)", use_unicode=True)

    utr_summary = _safe_unicode(", ".join(utr_items[:4]))
    upi_summary = _safe_unicode(", ".join(upi_items[:4]))

    odia_text = (
        f"ସାରାଂଶ (About Dossier): ଏହା ସାଇବର ଠକେଇର \"ସୁବର୍ଣ୍ଣ ଘଣ୍ଟା\" (Golden-Hour) ପ୍ରମାଣ ପତ୍ର ଏବଂ ବ୍ୟାଙ୍କ ଆକାଉଣ୍ଟ ଫ୍ରିଜ୍ / ଲିଏନ୍ (Bank Freeze / Lien) ଆବେଦନ ଅଟେ।\n"
        f"ମୁଖ୍ୟ ତଥ୍ୟ (Key Details): Case ID: SALTICOR-GH-{case_id:04d}  |  କ୍ଷତି ରାଶି (Amount Lost): Rs. {total_amount:,.2f}  |  ସମୟ (Time): {created_at_ist}\n"
        f"ବ୍ୟାଙ୍କ (Bank): {bank_unicode}  |  UTR: {utr_summary}  |  Scammer UPI: {upi_summary}\n"
        f"ତୁରନ୍ତ ପଦକ୍ଷେପ (Immediate Action Steps):\n"
        f"୧. ତୁରନ୍ତ ଜାତୀୟ ସାଇବର ହେଲ୍ପଲାଇନ୍ 1930 କୁ କଲ୍ କରନ୍ତୁ କିମ୍ବା cybercrime.gov.in ରେ ଅଭିଯୋଗ (NCRP Complaint) ପଞ୍ଜୀକରଣ କରନ୍ତୁ।\n"
        f"୨. ଏହି ଡୋସିଅର୍ (Dossier) ଏବଂ Acknowledgement ନମ୍ବର ସହ ନିଜ ବ୍ୟାଙ୍କ ଶାଖା / Bank Nodal Officer ଙ୍କୁ ଠକଙ୍କ ଆକାଉଣ୍ଟରେ ତୁରନ୍ତ Freeze / Lien ଲଗାଇବାକୁ ଅନୁରୋଧ କରନ୍ତୁ।\n"
        f"୩. କୌଣସି ଅଜଣା ଲିଙ୍କ୍, .apk ଫାଇଲ୍ କିମ୍ବା OTP / UPI PIN କାହାକୁ ସେୟାର କରନ୍ତୁ ନାହିଁ।"
    )

    _set_shaping_safe(pdf, True)
    pdf.set_fill_color(255, 251, 235)
    pdf.set_draw_color(217, 119, 6)
    pdf.set_text_color(30, 41, 59)
    pdf.set_font("NotoOriya", "", 8.6)
    pdf.multi_cell(
        186,
        5.1,
        odia_text,
        border=1,
        fill=True,
        padding=3,
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    _set_shaping_safe(pdf, False)
    pdf.ln(4)


def generate_triage_pdf(case: dict[str, Any], verify_base_url: str = "") -> bytes:
    """Build the official Golden-Hour Bank Freeze Dossier PDF with IST, Odia Summary, QR & SHA-256."""
    case_id = int(case["id"])
    generated_at_ist = now_ist_timestamp()
    created_at_ist = to_ist_timestamp(case.get("created_at", ""))

    victim_name = _safe_text(case.get("victim_name", "Unknown"))
    victim_phone = _safe_text(case.get("victim_phone", "Unknown"))
    bank_name = _safe_text(case.get("bank_name", "Unknown"))
    bank_unicode = _safe_unicode(case.get("bank_name", "Unknown"))

    utr_items = _parse_identifier_list(case.get("extracted_utr"), "Pending Verification")
    upi_items = _parse_identifier_list(case.get("scammer_upi"), "Pending Verification")

    raw_extra_ts = case.get("transaction_timestamps")
    extra_ts_list = raw_extra_ts if isinstance(raw_extra_ts, list) else None
    clean_summary_unicode, extracted_timestamps = _extract_timestamps_and_clean_summary(
        case.get("incident_summary", "No summary provided."),
        extra_timestamps=extra_ts_list,
    )
    incident_summary = _safe_text(clean_summary_unicode)
    total_amount = float(case.get("total_amount") or 0.0)

    pdf = SalticorDossierPDF(case_id=case_id, generated_at_ist=generated_at_ist)
    has_unicode_fonts = _configure_unicode_fonts(pdf)
    pdf.set_margins(12, 37, 12)
    pdf.add_page()

    # 1. Section 1930 Urgent Statutory & Freeze Callout
    pdf.set_fill_color(254, 242, 242)
    pdf.set_draw_color(220, 38, 38)
    pdf.set_line_width(0.5)
    y_start = pdf.get_y()
    pdf.rect(12, y_start, 186, 23, style="DF")
    pdf.set_xy(15, y_start + 2.5)
    pdf.set_font("Helvetica", "B", 9.5)
    pdf.set_text_color(185, 28, 28)
    pdf.cell(
        0,
        5,
        "PRIORITY ESCALATION: NATIONAL CYBER HELPLINE 1930 & NCRP (cybercrime.gov.in)",
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    pdf.set_x(15)
    pdf.set_font("Helvetica", "", 8.5)
    pdf.set_text_color(69, 10, 10)
    pdf.multi_cell(
        180,
        4.2,
        "URGENT REQUEST TO BANK NODAL OFFICER / CYBER CELL: This Golden-Hour dossier documents unauthorized/fraudulent "
        "UPI/bank transfers reported under the I4C Citizen Financial Cyber Fraud Reporting & Management System (Section 1930). "
        "Immediate lien marking / debit freeze on the listed beneficiary UPI handles & downstream trail accounts is requested.",
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    pdf.set_line_width(0.2)
    pdf.set_y(y_start + 27)

    # 2. Victim & Originating Account Profile
    _section_heading(pdf, "1. VICTIM & ORIGINATING ACCOUNT DETAILS")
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

        pdf.set_font("Helvetica", "", 8.8)
        pdf.set_text_color(15, 23, 42)
        pdf.set_xy(x0 + w_lbl1 + 1.2, y0 + 1.3)
        pdf.multi_cell(w_val1 - 2.4, 4.2, val1 or "N/A", border=0, new_x=XPos.LEFT, new_y=YPos.NEXT)
        y_end1 = pdf.get_y()

        pdf.set_font("Helvetica", "B" if highlight_val2 else "", 8.8)
        if highlight_val2:
            pdf.set_text_color(185, 28, 28)
        else:
            pdf.set_text_color(15, 23, 42)
        pdf.set_xy(x0 + col_w + w_lbl2 + 1.2, y0 + 1.3)
        pdf.multi_cell(w_val2 - 2.4, 4.2, val2 or "N/A", border=0, new_x=XPos.LEFT, new_y=YPos.NEXT)
        y_end2 = pdf.get_y()

        actual_h = max(row_h, (y_end1 - y0) + 1.3, (y_end2 - y0) + 1.3)

        pdf.set_font("Helvetica", "B", 8.5)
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
    _kv_row("Victim Bank", bank_name, "Total Amount Lost", f"Rs. {total_amount:,.2f}", highlight_val2=True)
    pdf.ln(5)

    # 3. Extracted Payment Identifiers (UTRs, Scammer UPI IDs & Separated Timestamps)
    _section_heading(pdf, "2. EXTRACTED FORENSIC IDENTIFIERS (UTR / RRN & SCAMMER UPI IDs)")
    _render_forensic_identifiers_table(pdf, utr_items, upi_items, extracted_timestamps)
    pdf.ln(5)

    # 4. Incident Timeline & Forensic Summary
    _section_heading(pdf, "3. INCIDENT TIMELINE & FORENSIC TRIAGE SUMMARY")
    pdf.set_font("Helvetica", "", 9)
    pdf.set_text_color(30, 41, 59)
    pdf.multi_cell(
        186,
        5.2,
        incident_summary,
        border=1,
        padding=3,
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    pdf.ln(3)

    pdf.set_font("Helvetica", "B", 8.5)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(0, 5.5, "Chronological Golden-Hour Response Timeline:", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Helvetica", "", 8.5)
    pdf.set_text_color(51, 65, 85)
    upi_preview = ", ".join(_safe_text(u) for u in upi_items[:2])
    utr_preview = ", ".join(_safe_text(u) for u in utr_items[:3])
    timeline_steps = [
        f"T0 (Transaction Event): Fraudulent debit(s) totaling Rs. {total_amount:,.2f} routed via {bank_name} to {upi_preview}.",
        f"T1 (SALTICOR Triage - {created_at_ist}): Payment evidence parsed; UTR(s) {utr_preview} logged under Case #{case_id}.",
        "T2 (Immediate Statutory Action): Victim directed to dial 1930 / file NCRP acknowledgement at cybercrime.gov.in with this dossier.",
        "T3 (Bank Nodal Escalation): Beneficiary PSP & bank requested to place immediate hold/lien on disputed funds across Layer-1/Layer-2.",
    ]
    for step in timeline_steps:
        pdf.multi_cell(186, 4.8, f"  * {step}", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(4)

    # 5. Official Action Checklist (Single Clean Vector Checkbox per Item)
    _section_heading(pdf, "4. BANK NODAL & LAW ENFORCEMENT ACTION CHECKLIST")
    pdf.set_font("Helvetica", "", 8.5)
    checklist = [
        "Log National Cyber Crime Helpline 1930 / cybercrime.gov.in Acknowledgement Number.",
        "Freeze / Mark Lien on disputed UTR amount in Beneficiary Bank & PSP via CFCFRMS portal.",
        "Trace Layer-2 / Layer-3 onward IMPS/NEFT/UPI mule transfers and freeze residual balance.",
        "Preserve Beneficiary KYC, registered mobile number, device fingerprint, and IP logs for Cyber Police.",
    ]
    for raw_item in checklist:
        if pdf.get_y() > 265:
            pdf.add_page()
        cleaned_item = re.sub(r"^(?:\[[ xX]?\]|\u2610)\s*", "", raw_item).strip()
        row_y = pdf.get_y()
        pdf.set_draw_color(51, 65, 85)
        pdf.rect(14.5, row_y + 1.0, 3.2, 3.2)
        pdf.set_xy(20.0, row_y)
        pdf.set_text_color(30, 41, 59)
        pdf.multi_cell(178.0, 5.2, _safe_text(cleaned_item), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.ln(4)

    # 6. Odia Summary Section near bottom above/paired with SHA-256 QR verification
    _render_odia_summary_section(
        pdf,
        has_unicode_fonts=has_unicode_fonts,
        case_id=case_id,
        total_amount=total_amount,
        bank_unicode=bank_unicode,
        utr_items=utr_items,
        upi_items=upi_items,
        created_at_ist=created_at_ist,
    )

    # 7. Tamper-Proof QR & SHA-256 Digital Evidence Integrity Block
    if pdf.get_y() > 235:
        pdf.add_page()

    _section_heading(pdf, "6. DIGITAL EVIDENCE INTEGRITY & TAMPER-PROOF QR VERIFICATION")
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
    pdf.set_font("Helvetica", "B", 8.5)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(150, 4.5, "VERIFIED BY SALTICOR DIGITAL FORENSICS (TAMPER-PROOF SEAL)", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.set_x(43)
    pdf.set_font("Helvetica", "", 8)
    pdf.set_text_color(71, 85, 105)
    pdf.cell(150, 4.2, f"Verify Authenticity URL: {_safe_text(verify_url)}", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.set_x(43)
    pdf.set_font("Helvetica", "B", 7.8)
    pdf.set_text_color(30, 64, 175)
    pdf.cell(150, 4.2, "Case Evidence SHA-256 Digest:", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.set_x(43)
    pdf.set_font("Courier", "B", 7.6)
    pdf.set_text_color(15, 23, 42)
    pdf.multi_cell(150, 4.0, verification_hash, new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    return bytes(pdf.output())
