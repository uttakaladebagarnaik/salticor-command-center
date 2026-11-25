"""SQLite persistence layer and realistic district threat seed data for SALTICOR Command Center."""

from __future__ import annotations

import hashlib
import os
import random
import re
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Generator

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.getenv("SALTICOR_DB_PATH", str(BASE_DIR / "salticor.db")))

# Canonical Cuttack district ward/block coordinates
AREA_COORDINATES: dict[str, tuple[float, float]] = {
    "Athagarh": (20.5283, 85.6264),
    "Cuttack City": (20.4625, 85.8830),
    "Choudwar": (20.5367, 85.8953),
    "Banki": (20.3794, 85.5312),
    "Salipur": (20.4891, 86.0123),
    "Niali": (20.1428, 85.9867),
}

# Local sub-cluster GPS anchors for realistic spatial distribution on heatmaps
_SUB_CLUSTERS: dict[str, list[tuple[float, float]]] = {
    "Athagarh": [
        (20.5283, 85.6264),  # Athagarh Town
        (20.5210, 85.6350),  # Radhanagar
        (20.5480, 85.7320),  # Khuntuni
        (20.5312, 85.6210),  # Rajabati Square
        (20.5420, 85.7650),  # Ghantikhal
        (20.5150, 85.6120),  # Dorada
        (20.5355, 85.6185),  # College Chhak
    ],
    "Cuttack City": [
        (20.4503, 85.8752),  # Badambadi
        (20.4665, 85.8920),  # Ranihat
        (20.4721, 85.8345),  # CDA Sector 6-9
        (20.4608, 85.8812),  # Buxi Bazar
        (20.4715, 85.9189),  # Chauliaganj
        (20.4431, 85.8923),  # Madhupatna
        (20.4691, 85.8911),  # Mangalabag
        (20.4770, 85.9080),  # Jobra
        (20.4789, 85.8521),  # Tulasipur
        (20.4485, 85.8850),  # Link Road
    ],
    "Choudwar": [
        (20.5367, 85.8953),  # Gandhi Chhak
        (20.5320, 85.8910),  # OTM Colony
        (20.5480, 85.9120),  # Charbatia
        (20.5510, 85.8680),  # Nuapatna
        (20.5280, 85.8890),  # Daulatabad
    ],
    "Banki": [
        (20.3794, 85.5312),  # Banki Bazar
        (20.3840, 85.5260),  # Charchika
        (20.4080, 85.6180),  # Dampada
        (20.3620, 85.5100),  # Kalapathar
        (20.3910, 85.5520),  # Subarnapur Banki
    ],
}


@contextmanager
def get_db() -> Generator[sqlite3.Connection, None, None]:
    """Yield an initialized SQLite connection with Row factory enabled."""
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), timeout=15.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def normalize_area(area: str | None) -> str:
    """Resolve user-supplied area strings to a canonical district ward_area."""
    if not area:
        return "Athagarh"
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
    return mapping.get(cleaned, area.strip().title() if area.strip() else "Athagarh")


def get_area_coordinates(area: str, jitter: bool = True) -> tuple[float, float]:
    """Return accurate GPS coordinates (lat, lon) for a district ward_area."""
    canonical = normalize_area(area)
    rng = random.Random()
    if canonical in _SUB_CLUSTERS and jitter:
        base_lat, base_lon = rng.choice(_SUB_CLUSTERS[canonical])
        return (
            round(base_lat + rng.uniform(-0.0045, 0.0045), 6),
            round(base_lon + rng.uniform(-0.0045, 0.0045), 6),
        )
    base_lat, base_lon = AREA_COORDINATES.get(canonical, AREA_COORDINATES["Athagarh"])
    if jitter:
        return (
            round(base_lat + rng.uniform(-0.005, 0.005), 6),
            round(base_lon + rng.uniform(-0.005, 0.005), 6),
        )
    return base_lat, base_lon


def init_db() -> None:
    """Create database tables if missing and seed 65 realistic reports on first run."""
    with get_db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scam_reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                input_text TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                scam_type TEXT NOT NULL,
                ward_area TEXT NOT NULL,
                latitude REAL NOT NULL,
                longitude REAL NOT NULL,
                timestamp TEXT NOT NULL,
                source_type TEXT NOT NULL DEFAULT 'BASELINE_ARCHIVE',
                resolved_ip TEXT DEFAULT NULL
            )
            """
        )

        # Safe migration for existing databases created prior to source_type / resolved_ip
        cols = {row["name"] for row in conn.execute("PRAGMA table_info(scam_reports)").fetchall()}
        if "source_type" not in cols:
            conn.execute(
                "ALTER TABLE scam_reports ADD COLUMN source_type TEXT NOT NULL DEFAULT 'BASELINE_ARCHIVE'"
            )
        if "resolved_ip" not in cols:
            conn.execute(
                "ALTER TABLE scam_reports ADD COLUMN resolved_ip TEXT DEFAULT NULL"
            )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS triage_cases (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                victim_name TEXT NOT NULL,
                victim_phone TEXT NOT NULL,
                extracted_utr TEXT NOT NULL,
                scammer_upi TEXT NOT NULL,
                total_amount REAL NOT NULL,
                bank_name TEXT NOT NULL,
                incident_summary TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )

        row = conn.execute("SELECT COUNT(*) AS cnt FROM scam_reports").fetchone()
        if row["cnt"] == 0:
            _seed_scam_reports(conn)

        triage_row = conn.execute("SELECT COUNT(*) AS cnt FROM triage_cases").fetchone()
        if triage_row["cnt"] == 0:
            _seed_demo_triage_case(conn)


def _seed_demo_triage_case(conn: sqlite3.Connection) -> None:
    """Seed 1 realistic Golden-Hour triage case so /api/generate-pdf/1 works immediately."""
    created_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    conn.execute(
        """
        INSERT INTO triage_cases
            (victim_name, victim_phone, extracted_utr, scammer_upi,
             total_amount, bank_name, incident_summary, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            "Ramesh Chandra Behera",
            "9437128490",
            "432819402815, 432819408841",
            "echallan.odisha@ybl, cbi.verify09@okaxis",
            48500.0,
            "State Bank of India (Athagarh Main Branch)",
            (
                "Golden-Hour UPI fraud complaint reported from Athagarh Division. "
                "Victim received a fraudulent OD-RTO e-Challan APK trap followed by an impersonation call, "
                "resulting in two rapid UPI transfers totaling Rs. 48,500.00 to suspect handles "
                "echallan.odisha@ybl and cbi.verify09@okaxis. Immediate Section 1930 NCRP freeze "
                "and downstream Layer-2 lien marking requested."
            ),
            created_at,
        ),
    )


def _seed_scam_reports(conn: sqlite3.Connection) -> None:
    """Seed exactly 65 realistic Cuttack-district cyber fraud entries."""
    # Exact 65 entries: Athagarh (19), Cuttack City (24), Choudwar (12), Banki (10)
    seed_templates: list[tuple[str, str, int, str, str]] = [
        # --- Athagarh (19) ---
        ("Athagarh", "OD-RTO Notice: Pending Traffic Challan Rs 1500 for OD-05-BL-4921. Pay via mParivahan_Challan.apk within 12 hrs.", 94, "HIGH_RISK", "Fake RTO Challan APK"),
        ("Athagarh", "TPCODL Alert: Athagarh division power connection will be disconnected tonight 9:30 PM. Call Officer 8249102211 immediately.", 91, "HIGH_RISK", "Electricity Bill Scam"),
        ("Athagarh", "Subhadra_Yojana_Verify_v4.apk - Install to receive pending Rs 5000 DBT installment.", 96, "HIGH_RISK", "Govt Scheme APK Fraud"),
        ("Athagarh", "SBI YONO: Your account blocked due to missing PAN KYC. Update within 2 hrs at http://sbi-yono-kyc-odisha.xyz", 92, "HIGH_RISK", "KYC Fraud"),
        ("Athagarh", "CBI Cyber Wing: Illegal FedEx parcel to Iran found on your Aadhaar. Join Skype digital interrogation immediately.", 97, "HIGH_RISK", "Digital Arrest"),
        ("Athagarh", "Work from home part-time job: Like YouTube videos & earn Rs 3500 daily. Join Telegram @cuttack_task_earn", 85, "HIGH_RISK", "Job Scam"),
        ("Athagarh", "HDFC Bank: 9,200 reward points worth Rs 4,600 expiring today. Click bit.ly/hdfc-redeem-cash to claim.", 82, "HIGH_RISK", "Reward Points Phishing"),
        ("Athagarh", "Instant Personal Loan Rs 2,00,000 zero CIBIL check. Download FastRupeeCash_2026.apk", 95, "HIGH_RISK", "Fake Loan APK"),
        ("Athagarh", "PM Kisan Samman Nidhi 18th Installment KYC update: Enter Aadhaar & OTP at pm-kisan-verify.in.net", 89, "HIGH_RISK", "KYC Fraud"),
        ("Athagarh", "Traffic_eChallan_OD05.apk downloaded from WhatsApp group Athagarh Local News.", 93, "HIGH_RISK", "Fake RTO Challan APK"),
        ("Athagarh", "Dear customer, Rs 19,500 credited wrongly to your PhonePe. Please refund to 7735091122@ybl urgently.", 76, "HIGH_RISK", "Wrong Transfer UPI Scam"),
        ("Athagarh", "Free 5G 84 Days Recharge Offer from Jio Anniversary! Click jio-odisha-free.top/claim", 68, "SUSPICIOUS", "Free Recharge Phishing"),
        ("Athagarh", "Unknown WhatsApp video call recording threat demanding Rs 20,000 via UPI.", 90, "HIGH_RISK", "Sextortion / Blackmail"),
        ("Athagarh", "OLX Buyer sent QR code saying scan and enter UPI PIN to receive Rs 12,000 for second-hand bike.", 88, "HIGH_RISK", "QR Code Payment Scam"),
        ("Athagarh", "Amazon Lucky Draw winner! Pay Rs 1,999 processing fee to receive iPhone 16 Pro.", 72, "SUSPICIOUS", "Lottery / Prize Scam"),
        ("Athagarh", "Urgent: Your Airtel SIM eSIM upgrade pending. Forward 121 SMS or dial *401*8895123456#", 84, "HIGH_RISK", "SIM Swap / Call Forwarding Scam"),
        ("Athagarh", "Your SBI ATM card is expiring soon. Visit your nearest Athagarh branch for renewal.", 8, "SAFE", "Legitimate Banking Notice"),
        ("Athagarh", "OTP 629104 for Aadhaar PVC order on uidai.gov.in. Do not share with anyone.", 5, "SAFE", "Legitimate OTP"),
        ("Athagarh", "India Post Speed Post OD891204128IN delivered at Athagarh SO.", 4, "SAFE", "Legitimate Delivery Update"),

        # --- Cuttack City (24) ---
        ("Cuttack City", "Mumbai Crime Branch Digital Arrest Warrant #CR-9921: Stay on WhatsApp video until RBI verification transfer completes.", 98, "HIGH_RISK", "Digital Arrest"),
        ("Cuttack City", "Cuttack RTO e-Challan Fine Rs 2000 pending. Download Challan_Payment_OD05.apk to check photo proof.", 95, "HIGH_RISK", "Fake RTO Challan APK"),
        ("Cuttack City", "ICICI NetBanking suspended! Complete Aadhaar-PAN re-KYC now: http://icici-kyc-portal.live", 93, "HIGH_RISK", "KYC Fraud"),
        ("Cuttack City", "Hotel Rating Task Scam: Rate 5 stars on Google Maps and get Rs 150 per task. Contact Telegram @hr_riya_tasks", 87, "HIGH_RISK", "Job Scam"),
        ("Cuttack City", "TRAI Notice: Your mobile number will be disconnected in 2 hours due to illegal usage. Press 9 to speak to CBI.", 96, "HIGH_RISK", "Digital Arrest"),
        ("Cuttack City", "CESU/TPCODL Cuttack City bill unpaid for Oct. Download QuickSupport_TeamViewer.apk for bill waiver.", 92, "HIGH_RISK", "Remote Access / Bill Scam"),
        ("Cuttack City", "Stock Market VIP Group Badambadi: Guaranteed 400% monthly returns in IPO block trading via institutional app.", 89, "HIGH_RISK", "Investment / Stock Scam"),
        ("Cuttack City", "Your Axis Bank Credit Card limit increased to Rs 3,50,000. Install Axis_Reward_Update.apk to activate.", 94, "HIGH_RISK", "Fake Banking APK"),
        ("Cuttack City", "KBC Jio Lottery Rs 25 Lakh won! Contact Rana Pratap Singh on WhatsApp +92-301-XXXXXXX.", 91, "HIGH_RISK", "Lottery / Prize Scam"),
        ("Cuttack City", "Canara Bank KYC expired. Update immediately at tinyurl.com/canara-ctc-kyc to avoid account freeze.", 86, "HIGH_RISK", "KYC Fraud"),
        ("Cuttack City", "Customs Dept Delhi Airport: Your parcel contains 5 passports and MDMA drugs. Pay clearance deposit Rs 45,000.", 97, "HIGH_RISK", "Digital Arrest"),
        ("Cuttack City", "Part-time Flipkart product review job: Earn Rs 5,000/day from home. Registration Rs 999.", 81, "HIGH_RISK", "Job Scam"),
        ("Cuttack City", "Paytm Wallet KYC update required within 24 hrs or Rs 8,400 balance will expire. Call 9123400988.", 79, "HIGH_RISK", "KYC Fraud"),
        ("Cuttack City", "RTO_Vahan_Challan_2026.apk shared via SMS from unknown 10-digit number.", 94, "HIGH_RISK", "Fake RTO Challan APK"),
        ("Cuttack City", "Free Laptop Yojana 2026 for Odisha College Students: Apply with Rs 500 registration at student-odisha-gift.in", 64, "SUSPICIOUS", "Govt Scheme Phishing"),
        ("Cuttack City", "Congratulations! Selected for Tata Motors Data Entry Job in Cuttack. Pay Rs 1,450 security deposit.", 77, "HIGH_RISK", "Job Scam"),
        ("Cuttack City", "BlueDart Delivery failed due to incomplete address in CDA Sector 9. Update address & pay Rs 15 at bluedart-repost.info", 74, "SUSPICIOUS", "Courier Phishing"),
        ("Cuttack City", "Share market intraday tips guaranteed profit! Join WhatsApp channel VIP Bulls Cuttack.", 58, "SUSPICIOUS", "Investment Scam"),
        ("Cuttack City", "PhonePe Cashback Won Rs 4,999! Tap Claim and enter UPI PIN in PhonePe app.", 88, "HIGH_RISK", "UPI Cashback Fraud"),
        ("Cuttack City", "Urgent Blood / Medical help needed by friend (hacked Facebook account) send Rs 8,000 to 8895112233@okicici.", 83, "HIGH_RISK", "Impersonation Fraud"),
        ("Cuttack City", "PNB Bank: Dear customer, your account XXXXX4812 has been debited Rs 500.00 via UPI.", 10, "SAFE", "Legitimate Transaction Alert"),
        ("Cuttack City", "CMC Cuttack Property Tax receipt generated. View official receipt at cuttack.odisha.gov.in.", 6, "SAFE", "Legitimate Civic Notice"),
        ("Cuttack City", "SCB Medical OPD Appointment confirmed for Token #42 at 10:30 AM.", 3, "SAFE", "Legitimate Healthcare SMS"),
        ("Cuttack City", "IRCTC Ticket PNR 6421983102 confirmed from Cuttack (CTC) to Bhubaneswar.", 4, "SAFE", "Legitimate Travel Alert"),

        # --- Choudwar (12) ---
        ("Choudwar", "Parivahan_E_Challan_Cuttack.apk - Heavy penalty notice for helmet violation near Choudwar Gandhi Chhak.", 95, "HIGH_RISK", "Fake RTO Challan APK"),
        ("Choudwar", "Narcotics Control Bureau Digital Arrest: Aadhaar linked to money laundering case. Do not disconnect video call.", 97, "HIGH_RISK", "Digital Arrest"),
        ("Choudwar", "EPFO / PF Withdrawal Agent: Instant PF claim settlement in 2 hrs, share UAN password & OTP.", 82, "HIGH_RISK", "KYC / Credential Fraud"),
        ("Choudwar", "Work from Home Packaging Job: Earn Rs 25,000/month packing pencils. Pay Rs 750 ID card fee.", 80, "HIGH_RISK", "Job Scam"),
        ("Choudwar", "Bank of Baroda YONO/bob World KYC suspended. Click http://bob-kyc-verify-od.shop", 90, "HIGH_RISK", "KYC Fraud"),
        ("Choudwar", "Electricity meter smart update required today at OTM Colony Choudwar. Call 9861001199.", 84, "HIGH_RISK", "Electricity Bill Scam"),
        ("Choudwar", "Crypto doubling bot on Telegram: Deposit Rs 5,000 USDT and receive Rs 15,000 in 3 hours.", 91, "HIGH_RISK", "Crypto Investment Scam"),
        ("Choudwar", "Meesho Customer Care Helpline fake Google listing asking to install AnyDesk for Rs 899 refund.", 89, "HIGH_RISK", "Customer Care / Remote Access Scam"),
        ("Choudwar", "Win Royal Enfield Bullet in Festive Spin Wheel! Click festival-spin-india.click", 66, "SUSPICIOUS", "Lottery / Prize Scam"),
        ("Choudwar", "Indian Oil Petrol Pump Dealership allotment notice - deposit Rs 25,000 application fee.", 78, "HIGH_RISK", "Fake Franchise Scam"),
        ("Choudwar", "RBI Reminder: Never share OTP, PIN, or CVV with any caller claiming to be a bank official.", 5, "SAFE", "Legitimate Awareness SMS"),
        ("Choudwar", "Charbatia Post Office: Registered letter RL9921841IN out for delivery today.", 4, "SAFE", "Legitimate Delivery Update"),

        # --- Banki (10) ---
        ("Banki", "RTO_Challan_Check_2026.apk sent on WhatsApp claiming vehicle seized notice near Banki bridge.", 94, "HIGH_RISK", "Fake RTO Challan APK"),
        ("Banki", "KALIA / PM-KISAN Bonus Rs 6,000 verification: Download Kisan_Benefit_KYC.apk and grant SMS permission.", 95, "HIGH_RISK", "Govt Scheme APK Fraud"),
        ("Banki", "Union Bank KYC frozen! Submit PAN & Debit Card PIN at unionbank-odisha-kyc.com", 92, "HIGH_RISK", "KYC Fraud"),
        ("Banki", "Army / BSF Recruitment Agent promising direct selection in Banki camp for Rs 50,000.", 86, "HIGH_RISK", "Job Scam"),
        ("Banki", "ED / Delhi Police Digital Arrest call alleging hawala transaction on your PAN card.", 96, "HIGH_RISK", "Digital Arrest"),
        ("Banki", "Fake SBI Customer Care number from Google Search telling victim to install RustDesk app.", 90, "HIGH_RISK", "Customer Care / Remote Access Scam"),
        ("Banki", "Low-interest Mudra Loan Rs 3,00,000 sanctioned! Pay Rs 3,200 stamp duty via UPI to mudraloan@ybl.", 85, "HIGH_RISK", "Fake Loan Scam"),
        ("Banki", "Unverified APK link: Wedding_Card_Invitation.apk received from unknown contact.", 88, "HIGH_RISK", "Malicious Wedding APK"),
        ("Banki", "Congratulations! Selected in Jio Tower Installation on your land in Banki. Monthly rent Rs 35,000.", 69, "SUSPICIOUS", "Tower Installation Scam"),
        ("Banki", "Odisha Gramya Bank: Your passbook update is available at Banki Main Branch.", 6, "SAFE", "Legitimate Banking Notice"),
    ]

    assert len(seed_templates) == 65, f"Expected 65 seed entries, got {len(seed_templates)}"

    rng = random.Random(20261125)
    now = datetime.now(timezone.utc)

    rows_to_insert: list[tuple[Any, ...]] = []
    for idx, (area, text, score, level, scam_type) in enumerate(seed_templates):
        anchors = _SUB_CLUSTERS[area]
        base_lat, base_lon = anchors[idx % len(anchors)]
        lat = round(base_lat + rng.uniform(-0.0042, 0.0042), 6)
        lon = round(base_lon + rng.uniform(-0.0042, 0.0042), 6)
        # Distribute timestamps naturally across the last 10 days
        hours_ago = rng.randint(1, 240)
        mins_ago = rng.randint(0, 59)
        ts = (now - timedelta(hours=hours_ago, minutes=mins_ago)).strftime("%Y-%m-%d %H:%M:%S")
        rows_to_insert.append((text, score, level, scam_type, area, lat, lon, ts, "BASELINE_ARCHIVE"))

    conn.executemany(
        """
        INSERT INTO scam_reports
            (input_text, risk_score, risk_level, scam_type, ward_area, latitude, longitude, timestamp, source_type)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        rows_to_insert,
    )


def insert_scam_report(
    input_text: str,
    risk_score: int,
    risk_level: str,
    scam_type: str,
    ward_area: str,
    latitude: float | None = None,
    longitude: float | None = None,
    source_type: str = "LIVE_FIELD",
    resolved_ip: str | None = None,
) -> dict[str, Any]:
    """Save a new scam scan report using live device coordinates when provided."""
    canonical_area = normalize_area(ward_area)
    if latitude is not None and longitude is not None:
        lat = round(float(latitude), 6)
        lon = round(float(longitude), 6)
    else:
        lat, lon = get_area_coordinates(canonical_area, jitter=True)
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    allowed_sources = {"LIVE_FIELD", "BASELINE_ARCHIVE", "LIVE_THREAT_FEED"}
    resolved_source = source_type if source_type in allowed_sources else "LIVE_FIELD"

    with get_db() as conn:
        cur = conn.execute(
            """
            INSERT INTO scam_reports
                (input_text, risk_score, risk_level, scam_type, ward_area, latitude, longitude, timestamp, source_type, resolved_ip)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (input_text, risk_score, risk_level, scam_type, canonical_area, lat, lon, ts, resolved_source, resolved_ip),
        )
        new_id = cur.lastrowid

    return {
        "id": new_id,
        "input_text": input_text,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "scam_type": scam_type,
        "ward_area": canonical_area,
        "latitude": lat,
        "longitude": lon,
        "timestamp": ts,
        "source_type": resolved_source,
        "resolved_ip": resolved_ip,
    }


def purge_baseline_archive() -> int:
    """Delete all BASELINE_ARCHIVE seeded rows so only 100% live field scans remain."""
    with get_db() as conn:
        cur = conn.execute("DELETE FROM scam_reports WHERE source_type = 'BASELINE_ARCHIVE'")
        return int(cur.rowcount or 0)


def insert_live_threat_feeds(entries: list[dict[str, Any]]) -> int:
    """Deduplicate and persist live threat feed URLs as HIGH_RISK LIVE_THREAT_FEED reports."""
    if not entries:
        return 0
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    inserted = 0
    with get_db() as conn:
        existing = {
            row["input_text"]
            for row in conn.execute(
                "SELECT input_text FROM scam_reports WHERE source_type = 'LIVE_THREAT_FEED'"
            ).fetchall()
        }
        rows_to_add: list[tuple[Any, ...]] = []
        for entry in entries:
            url_text = str(entry["input_text"]).strip()
            if not url_text or url_text in existing:
                continue
            existing.add(url_text)
            area = normalize_area(entry.get("ward_area", "Cuttack City"))
            lat, lon = get_area_coordinates(area, jitter=True)
            rows_to_add.append(
                (
                    url_text,
                    int(entry.get("risk_score", 93)),
                    "HIGH_RISK",
                    str(entry.get("scam_type", "Live Global Phishing Feed")),
                    area,
                    lat,
                    lon,
                    ts,
                    "LIVE_THREAT_FEED",
                    entry.get("resolved_ip"),
                )
            )
        if rows_to_add:
            conn.executemany(
                """
                INSERT INTO scam_reports
                    (input_text, risk_score, risk_level, scam_type, ward_area, latitude, longitude, timestamp, source_type, resolved_ip)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows_to_add,
            )
            inserted = len(rows_to_add)
    return inserted


def get_heatmap_data(limit: int = 200, source_filter: str | None = None) -> dict[str, Any]:
    """Fetch recent scam reports and area-wise statistics for the district dashboard."""
    where_clause = ""
    params: tuple[Any, ...] = ()
    if source_filter in {"LIVE_FIELD", "BASELINE_ARCHIVE", "LIVE_THREAT_FEED"}:
        where_clause = "WHERE source_type = ?"
        params = (source_filter,)

    with get_db() as conn:
        reports_rows = conn.execute(
            f"""
            SELECT id, input_text, risk_score, risk_level, scam_type,
                   ward_area, latitude, longitude, timestamp, source_type
            FROM scam_reports
            {where_clause}
            ORDER BY timestamp DESC, id DESC
            LIMIT ?
            """,
            (*params, limit),
        ).fetchall()

        area_rows = conn.execute(
            f"""
            SELECT
                ward_area,
                COUNT(*) AS total_count,
                SUM(CASE WHEN risk_level = 'HIGH_RISK' THEN 1 ELSE 0 END) AS high_risk_count,
                SUM(CASE WHEN risk_level = 'SUSPICIOUS' THEN 1 ELSE 0 END) AS suspicious_count,
                SUM(CASE WHEN risk_level = 'SAFE' THEN 1 ELSE 0 END) AS safe_count,
                ROUND(AVG(risk_score), 1) AS avg_risk_score,
                AVG(latitude) AS avg_lat,
                AVG(longitude) AS avg_lon
            FROM scam_reports
            {where_clause}
            GROUP BY ward_area
            ORDER BY total_count DESC
            """,
            params,
        ).fetchall()

        scam_type_rows = conn.execute(
            f"""
            SELECT scam_type, COUNT(*) AS count
            FROM scam_reports
            {where_clause + ' AND' if where_clause else 'WHERE'} risk_level != 'SAFE'
            GROUP BY scam_type
            ORDER BY count DESC
            LIMIT 10
            """,
            params,
        ).fetchall()

        totals = conn.execute(
            f"""
            SELECT
                COUNT(*) AS total_reports,
                SUM(CASE WHEN risk_level = 'HIGH_RISK' THEN 1 ELSE 0 END) AS high_risk_total,
                SUM(CASE WHEN risk_level = 'SUSPICIOUS' THEN 1 ELSE 0 END) AS suspicious_total,
                SUM(CASE WHEN risk_level = 'SAFE' THEN 1 ELSE 0 END) AS safe_total
            FROM scam_reports
            {where_clause}
            """,
            params,
        ).fetchone()

        source_totals = conn.execute(
            """
            SELECT
                SUM(CASE WHEN source_type = 'LIVE_FIELD' THEN 1 ELSE 0 END) AS live_count,
                SUM(CASE WHEN source_type = 'BASELINE_ARCHIVE' THEN 1 ELSE 0 END) AS baseline_count,
                SUM(CASE WHEN source_type = 'LIVE_THREAT_FEED' THEN 1 ELSE 0 END) AS live_feed_count
            FROM scam_reports
            """
        ).fetchone()

    reports = [dict(r) for r in reports_rows]
    area_counts: dict[str, dict[str, Any]] = {}
    for row in area_rows:
        area_name = row["ward_area"]
        if area_name in AREA_COORDINATES:
            center_lat, center_lon = get_area_coordinates(area_name, jitter=False)
        else:
            center_lat = round(float(row["avg_lat"] or 20.5283), 6)
            center_lon = round(float(row["avg_lon"] or 85.6264), 6)
        area_counts[area_name] = {
            "ward_area": area_name,
            "total": row["total_count"],
            "high_risk": row["high_risk_count"],
            "suspicious": row["suspicious_count"],
            "safe": row["safe_count"],
            "avg_risk_score": row["avg_risk_score"],
            "center_lat": center_lat,
            "center_lon": center_lon,
        }

    return {
        "summary": {
            "total_reports": totals["total_reports"] or 0,
            "high_risk": totals["high_risk_total"] or 0,
            "suspicious": totals["suspicious_total"] or 0,
            "safe": totals["safe_total"] or 0,
            "live_count": source_totals["live_count"] or 0,
            "baseline_count": source_totals["baseline_count"] or 0,
            "live_feed_count": source_totals["live_feed_count"] or 0,
        },
        "area_counts": area_counts,
        "top_scam_types": [dict(r) for r in scam_type_rows],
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
) -> dict[str, Any]:
    """Persist a Golden-Hour cyber fraud triage case and return its record."""
    created_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    with get_db() as conn:
        cur = conn.execute(
            """
            INSERT INTO triage_cases
                (victim_name, victim_phone, extracted_utr, scammer_upi,
                 total_amount, bank_name, incident_summary, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                victim_name,
                victim_phone,
                extracted_utr,
                scammer_upi,
                float(total_amount),
                bank_name,
                incident_summary,
                created_at,
            ),
        )
        case_id = cur.lastrowid

    return {
        "id": case_id,
        "victim_name": victim_name,
        "victim_phone": victim_phone,
        "extracted_utr": extracted_utr,
        "scammer_upi": scammer_upi,
        "total_amount": float(total_amount),
        "bank_name": bank_name,
        "incident_summary": incident_summary,
        "created_at": created_at,
    }


def get_triage_case(case_id: int) -> dict[str, Any] | None:
    """Retrieve a single triage case by ID."""
    with get_db() as conn:
        row = conn.execute(
            """
            SELECT id, victim_name, victim_phone, extracted_utr, scammer_upi,
                   total_amount, bank_name, incident_summary, created_at
            FROM triage_cases
            WHERE id = ?
            """,
            (case_id,),
        ).fetchone()
    return dict(row) if row else None


def list_triage_cases(limit: int = 25) -> list[dict[str, Any]]:
    """List recent triage cases for dashboard display."""
    with get_db() as conn:
        rows = conn.execute(
            """
            SELECT id, victim_name, victim_phone, extracted_utr, scammer_upi,
                   total_amount, bank_name, incident_summary, created_at
            FROM triage_cases
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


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
    """Build a lightweight Scam-Ring & Mule Network graph linking Areas, Scam Types, UPIs, IPs & Cases."""
    with get_db() as conn:
        report_rows = conn.execute(
            """
            SELECT id, input_text, risk_score, risk_level, scam_type, ward_area, source_type, resolved_ip
            FROM scam_reports
            WHERE risk_level != 'SAFE'
            ORDER BY CASE
                WHEN source_type = 'LIVE_FIELD' THEN 0
                WHEN source_type = 'LIVE_THREAT_FEED' THEN 1
                ELSE 2
            END, id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()

        case_rows = conn.execute(
            """
            SELECT id, victim_name, extracted_utr, scammer_upi, total_amount, bank_name, incident_summary
            FROM triage_cases
            ORDER BY id DESC
            LIMIT 25
            """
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
                "title": title,
                "value": weight,
            }

    def _add_edge(src: str, dst: str, kind: str) -> None:
        key = (src, dst, kind)
        edge_counts[key] = edge_counts.get(key, 0) + 1

    for r in report_rows:
        area = r["ward_area"]
        scam_type = r["scam_type"]
        area_id = f"area:{area}"
        scam_id = f"scam:{scam_type}"

        _add_node(area_id, area, "area", f"Jurisdiction / Block: {area}", weight=2)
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
            _add_node(upi_id, upi_clean, "upi", f"Suspect UPI / Handle: {upi_clean}", weight=2)
            _add_edge(scam_id, upi_id, "ROUTES_TO")
            _add_edge(area_id, upi_id, "TARGETED_BY")

    for c in case_rows:
        case_id = f"case:{c['id']}"
        amt = float(c["total_amount"] or 0.0)
        _add_node(
            case_id,
            f"Case #{c['id']} (Rs.{amt:,.0f})",
            "case",
            f"Triage Case #{c['id']} | Bank: {c['bank_name']} | UTR: {c['extracted_utr']}",
            weight=3,
        )

        summary_lower = (c["incident_summary"] or "").lower()
        for area in AREA_COORDINATES:
            if area.lower() in summary_lower:
                area_id = f"area:{area}"
                _add_node(area_id, area, "area", f"Jurisdiction / Block: {area}", weight=1)
                _add_edge(case_id, area_id, "FILED_IN")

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
            _add_node(upi_id, upi_clean, "upi", f"Beneficiary Mule UPI: {upi_clean}", weight=3)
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
