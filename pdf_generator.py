"""Official Golden-Hour Cyber Fraud Triage & Bank Freeze Request Dossier generator using fpdf2."""

from __future__ import annotations

import io
from typing import Any

import qrcode
from fpdf import FPDF
from fpdf.enums import XPos, YPos

from database import compute_case_verification_hash


def _safe_text(value: Any) -> str:
    """Normalize text for FPDF core fonts (Latin-1 safe without losing key symbols)."""
    if value is None:
        return "N/A"
    text = str(value)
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


class SalticorDossierPDF(FPDF):
    """Custom PDF template with branded header bar and mandatory SALTICOR footer."""

    def __init__(self, case_id: int, created_at: str) -> None:
        super().__init__(orientation="P", unit="mm", format="A4")
        self.case_id = case_id
        self.created_at = _safe_text(created_at)
        self.set_auto_page_break(auto=True, margin=22)
        self.alias_nb_pages()

    def header(self) -> None:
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
            f"DOSSIER REF: SALTICOR-GH-{self.case_id:04d}   |   GENERATED (UTC): {self.created_at}   |   HELPLINE: 1930",
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )
        self.set_y(37)

    def footer(self) -> None:
        self.set_y(-16)
        self.set_draw_color(203, 213, 225)
        self.line(12, self.get_y(), 198, self.get_y())
        self.ln(2)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(71, 85, 105)
        self.cell(
            150,
            5,
            "Generated via SALTICOR Command Center | Conceptualized by Uttakaladeba Garnaik",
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


def _section_heading(pdf: FPDF, title: str) -> None:
    pdf.set_fill_color(241, 245, 249)
    pdf.set_draw_color(148, 163, 184)
    pdf.set_text_color(15, 23, 42)
    pdf.set_font("Helvetica", "B", 10)
    pdf.cell(0, 7.5, f"  {title}", border="L", fill=True, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(2.5)


def generate_triage_pdf(case: dict[str, Any], verify_base_url: str = "") -> bytes:
    """Build the official Golden-Hour Bank Freeze Dossier PDF with embedded QR & SHA-256 integrity."""
    case_id = int(case["id"])
    created_at = _safe_text(case.get("created_at", ""))
    victim_name = _safe_text(case.get("victim_name", "Unknown"))
    victim_phone = _safe_text(case.get("victim_phone", "Unknown"))
    bank_name = _safe_text(case.get("bank_name", "Unknown"))
    extracted_utr = _safe_text(case.get("extracted_utr", "Not Available"))
    scammer_upi = _safe_text(case.get("scammer_upi", "Not Available"))
    incident_summary = _safe_text(case.get("incident_summary", "No summary provided."))
    total_amount = float(case.get("total_amount") or 0.0)

    pdf = SalticorDossierPDF(case_id=case_id, created_at=created_at)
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
        pdf.set_font("Helvetica", "B", 8.5)
        pdf.set_text_color(71, 85, 105)
        pdf.cell(34, row_h, f" {label1}", border=1)
        pdf.set_font("Helvetica", "", 9)
        pdf.set_text_color(15, 23, 42)
        pdf.cell(col_w - 34, row_h, f" {val1[:28]}", border=1)

        pdf.set_font("Helvetica", "B", 8.5)
        pdf.set_text_color(71, 85, 105)
        pdf.cell(36, row_h, f" {label2}", border=1)
        pdf.set_font("Helvetica", "B" if highlight_val2 else "", 9)
        if highlight_val2:
            pdf.set_text_color(185, 28, 28)
        else:
            pdf.set_text_color(15, 23, 42)
        pdf.cell(col_w - 36, row_h, f" {val2[:26]}", border=1, new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    _kv_row("Victim Name", victim_name, "Contact Phone", victim_phone)
    _kv_row("Victim Bank", bank_name, "Total Amount Lost", f"Rs. {total_amount:,.2f}", highlight_val2=True)
    pdf.ln(5)

    # 3. Extracted Payment Identifiers (UTRs & Scammer UPI IDs)
    _section_heading(pdf, "2. EXTRACTED FORENSIC IDENTIFIERS (UTR / RRN & SCAMMER UPI IDs)")

    utr_items = [u.strip() for u in extracted_utr.split(",") if u.strip()] or ["None extracted"]
    upi_items = [u.strip() for u in scammer_upi.split(",") if u.strip()] or ["None extracted"]

    pdf.set_font("Helvetica", "B", 9)
    pdf.set_text_color(15, 23, 42)
    pdf.set_fill_color(248, 250, 252)
    pdf.cell(93, 7, "  UTR / RRN / Transaction Reference(s)", border=1, fill=True)
    pdf.cell(93, 7, "  Suspect / Beneficiary UPI ID(s)", border=1, fill=True, new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    max_rows = max(len(utr_items), len(upi_items))
    pdf.set_font("Courier", "B", 9)
    for i in range(max_rows):
        utr_val = utr_items[i] if i < len(utr_items) else "-"
        upi_val = upi_items[i] if i < len(upi_items) else "-"
        pdf.set_text_color(30, 64, 175)
        pdf.cell(93, 7, f"  {utr_val[:42]}", border=1)
        pdf.set_text_color(185, 28, 28)
        pdf.cell(93, 7, f"  {upi_val[:42]}", border=1, new_x=XPos.LMARGIN, new_y=YPos.NEXT)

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
    timeline_steps = [
        f"T0 (Transaction Event): Fraudulent debit(s) totaling Rs. {total_amount:,.2f} routed via {bank_name} to {', '.join(upi_items[:2])}.",
        f"T1 (SALTICOR Triage - {created_at} UTC): Payment screenshots parsed; UTR(s) {', '.join(utr_items[:3])} logged under Case #{case_id}.",
        "T2 (Immediate Statutory Action): Victim directed to dial 1930 / file NCRP acknowledgement at cybercrime.gov.in with this dossier.",
        "T3 (Bank Nodal Escalation): Beneficiary PSP & bank requested to place immediate hold/lien on disputed funds across Layer-1/Layer-2.",
    ]
    for step in timeline_steps:
        pdf.multi_cell(186, 4.8, f"  * {step}", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(4)

    # 5. Official Action Checklist
    _section_heading(pdf, "4. BANK NODAL & LAW ENFORCEMENT ACTION CHECKLIST")
    pdf.set_font("Helvetica", "", 8.5)
    pdf.set_text_color(30, 41, 59)
    checklist = [
        "[ ] Log National Cyber Crime Helpline 1930 / cybercrime.gov.in Acknowledgement Number.",
        "[ ] Freeze / Mark Lien on disputed UTR amount in Beneficiary Bank & PSP via CFCFRMS portal.",
        "[ ] Trace Layer-2 / Layer-3 onward IMPS/NEFT/UPI mule transfers and freeze residual balance.",
        "[ ] Preserve Beneficiary KYC, registered mobile number, device fingerprint, and IP logs for Cyber Police.",
    ]
    for item in checklist:
        pdf.cell(0, 5.5, f"  {item}", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.ln(4)

    # 6. Tamper-Proof QR & SHA-256 Digital Evidence Integrity Block
    if pdf.get_y() > 235:
        pdf.add_page()

    _section_heading(pdf, "5. DIGITAL EVIDENCE INTEGRITY & TAMPER-PROOF QR VERIFICATION")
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
