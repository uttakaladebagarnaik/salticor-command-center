<div align="center">

<h1>SALTICOR COMMAND CENTER</h1>

<p><strong>Citizen-First Cyber Scam Radar &amp; Golden-Hour Triage Platform for Odisha</strong></p>

<p>
  <a href="https://www.python.org/downloads/"><img src="https://img.shields.io/badge/Python-3.11+-00D2FF?style=for-the-badge&logo=python&logoColor=00D2FF&labelColor=0B0E14" alt="Python 3.11+" /></a>
  <a href="https://salticor-command-center.onrender.com/"><img src="https://img.shields.io/badge/Live_Demo-Online-00E676?style=for-the-badge&logo=render&logoColor=00E676&labelColor=0B0E14" alt="Live Demo" /></a>
  <a href="https://github.com/uttakaladebagarnaik/SALTICOR"><img src="https://img.shields.io/badge/Open_Source-SALTICOR-00D2FF?style=for-the-badge&logo=github&logoColor=00D2FF&labelColor=0B0E14" alt="Open Source" /></a>
  <a href="CONTRIBUTING.md"><img src="https://img.shields.io/badge/Contributions-Welcome-00E676?style=for-the-badge&logo=git&logoColor=00E676&labelColor=0B0E14" alt="Contributions Welcome" /></a>
</p>

<p>
  <a href="https://salticor-command-center.onrender.com/"><img src="https://img.shields.io/badge/LIVE_APP-LAUNCH_CONSOLE-00D2FF?style=flat-square&labelColor=0B0E14" alt="Live App" /></a>
  <a href="https://github.com/uttakaladebagarnaik/SALTICOR/issues/new?labels=bug"><img src="https://img.shields.io/badge/REPORT_BUG-OPEN_ISSUE-FF2A55?style=flat-square&labelColor=0B0E14" alt="Report Bug" /></a>
  <a href="https://github.com/uttakaladebagarnaik/SALTICOR/issues/new?labels=enhancement"><img src="https://img.shields.io/badge/REQUEST_FEATURE-ROADMAP-FFB020?style=flat-square&labelColor=0B0E14" alt="Request Feature" /></a>
  <a href="CONTRIBUTING.md"><img src="https://img.shields.io/badge/CONTRIBUTE-DEV_GUIDE-00E676?style=flat-square&labelColor=0B0E14" alt="Contribute" /></a>
</p>

</div>

```text
+----------------------------------------------------------------------------------+
| SYSTEM   : SALTICOR CYBER DEFENSE & RAPID RESPONSE GRID                          |
| TARGET   : LIVE -> https://salticor-command-center.onrender.com/                 |
| COVERAGE : 30 DISTRICTS  //  314 BLOCKS & ULBs  //  IST GOLDEN-HOUR TRIAGE       |
| STATUTORY: NATIONAL CYBER HELPLINE 1930  //  NCRP (cybercrime.gov.in)            |
+----------------------------------------------------------------------------------+
```

---

## Real-World Origin

SALTICOR was engineered by **Uttakaladeba Garnaik**, a 1st-year B.Tech CSE student in Odisha, to close the **Golden-Hour response gap** in financial cybercrime — turning frantic victim inputs into actionable bank freeze evidence ready for **1930** National Cyber Helpline reporting and bank nodal escalation.

Following field-oriented development tailored to Odisha's district threat patterns, SALTICOR Command Center was recently demonstrated to senior police officers in **Cuttack**, showcasing real-time pre-fraud screening, bilingual forensic PDF dossier generation, and statewide threat telemetry.

---

## Core Modules

| Module | Operational Scope | Key Forensic & Citizen Capabilities |
| :--- | :--- | :--- |
| **Public Scam-Radar** | Pre-fraud threat screening for suspicious `.apk` files, phishing URLs, call recordings, and scam messages (`/api/scan`, `/api/scan-file`) | Static `.apk` manifest & permission inspection with zip-bomb/size guards, WHOIS & TLS/domain network telemetry, AI call/image coercion analysis, and instant risk verdicts (`SAFE`, `SUSPICIOUS`, `HIGH_RISK`) in English, Hindi, and Odia |
| **Golden-Hour Triage** | Post-incident payment screenshot OCR/parsing and statutory freeze packet generation (`/api/triage`, `/api/generate-pdf/{case_id}`, `/verify/{case_id}`) | Extracts multi-transaction `UTR / RRN` references, suspect `UPI ID` handles, financial loss, and `IST` timestamps (`Asia/Kolkata`); compiles a tamper-evident **English + Odia** freeze dossier PDF embedded with `NotoSansOriya`, single-check bank/LE action items, SHA-256 digest, and authenticity QR code |
| **Odisha Scam Heatmap** | District-to-block threat visualization and organized scam-ring correlation (`/api/heatmap`, `/api/odisha-geo`, `/api/network-graph`, `/api/sync-live-feeds`) | Interactive geospatial clustering across all **30 districts** and **314 blocks/ULBs** via real browser GPS / OpenStreetMap Nominatim + IP fallback, external phishing feed ingestion, and a `vis-network` link graph connecting shared scammer UPIs, IPs, and hotspot clusters |

---

## Architecture & Tech Stack

```text
[Citizen Browser / Android Companion]
        |
        +--> HTTPS / REST (FastAPI + slowapi Rate Limits + html.escape XSS Guard)
                |
                +--> AI & Deterministic Engine (analyzer.py)
                |      |-- Gemini 2.5 Flash (+ fallback candidates) Vision / Audio / Text
                |      |-- Offline Regex & APK ZIP Safety Analyzer (Zip-Bomb & Size Checks)
                |      |-- WHOIS / DNS / TLS Socket Telemetry
                |
                +--> Persistence Layer (database.py -> SQLite salticor.db)
                |      |-- Parameterized '?' Queries Only (0 Demo Auto-Seeding)
                |      |-- Odisha 30x314 Geo Index (odisha_geo.json)
                |
                +--> Forensic Output Layer (pdf_generator.py + verify route)
                       |-- fpdf2 + uharfbuzz (Embedded NotoSansOriya Regular & Bold)
                       |-- Asia/Kolkata (IST) Timestamps + SHA-256 Tamper-Proof QR
```

| Layer | Technologies & Implementation |
| :--- | :--- |
| **Backend & Security** | Python 3.11+, **FastAPI**, **Uvicorn**, **Pydantic**, **slowapi** per-IP rate limiting, strict **`html.escape`** payload sanitization, parameterized **SQLite** queries (`salticor.db`), **`python-whois`** + socket TLS telemetry, **`tzdata`** (`Asia/Kolkata` IST) |
| **Frontend Console** | Vanilla HTML5/JS single-page interface ([`static/index.html`](static/index.html)), **Tailwind CSS** (obsidian `#0B0E14` / electric cyan `#00D2FF` dark UI), **Leaflet** + `leaflet.markercluster` geospatial map, **`vis-network`** threat link graph, OpenStreetMap Nominatim + IP geolocation fallback |
| **OCR, AI & PDF Engine** | Google GenAI SDK (`google-genai`, `gemini-2.5-flash` with model failover + deterministic regex fallback), **`fpdf2`** + **`uharfbuzz`** OpenType Odia shaping with local `NotoSansOriya` fonts ([`fonts/`](fonts/)), **`qrcode[pil]`** & SHA-256 verification (`/verify/{case_id}`) |
| **Cloud Deployment** | **Render.com** Free Web Service tier configured via [`render.yaml`](render.yaml) (`uvicorn main:app --host 0.0.0.0 --port $PORT`, health probe at `/api/health`, auto-initialized SQLite schema) |

---

## Local Setup & Installation

### Prerequisites

- Python `3.11+`
- `git`
- Optional: A Google Gemini API key (`GEMINI_API_KEY`) for multimodal OCR, audio coercion analysis, and AI explanations (deterministic rule-based scanning and regex triage continue operating without a key).

### Installation Steps

1. **Clone the repository**

   ```bash
   git clone https://github.com/uttakaladebagarnaik/SALTICOR.git
   cd SALTICOR
   ```

2. **Create and activate a virtual environment**

   ```bash
   python -m venv .venv
   ```

   - **Linux / macOS:**
     ```bash
     source .venv/bin/activate
     ```
   - **Windows (PowerShell):**
     ```powershell
     .\.venv\Scripts\Activate.ps1
     ```

3. **Install dependencies**

   ```bash
   pip install -r requirements.txt
   ```

4. **Configure environment variables**

   Copy [`.env.example`](.env.example) to `.env` and populate your keys (never commit `.env` or `salticor.db`):

   ```bash
   cp .env.example .env
   ```

   ```env
   GEMINI_API_KEY=your_api_key_here
   ADMIN_PIN=2026
   ```

5. **Launch the local Command Center**

   ```bash
   uvicorn main:app --reload --host 127.0.0.1 --port 8000
   ```

   Once running:
   - **Command Console:** `http://127.0.0.1:8000`
   - **OpenAPI Docs:** `http://127.0.0.1:8000/docs`
   - **Health Check:** `http://127.0.0.1:8000/api/health`

---

## Open-Source Roadmap & How to Commit

Students, security researchers, civic hackers, and UI engineers are invited to strengthen SALTICOR. High-impact areas open for Pull Requests include:

- **UI/UX Polish:** Responsive mobile ergonomics, accessibility contrast/keyboard navigation, live cluster filtering, and `vis-network` graph controls inside [`static/index.html`](static/index.html).
- **OCR Accuracy:** Improved `UTR / RRN`, UPI handle, masked bank account, and transaction timestamp extraction across Indian banking & UPI apps (PhonePe, Google Pay, Paytm, BHIM, YONO) in [`analyzer.py`](analyzer.py).
- **Odia Localization:** Natural Odia translations, cyber-hygiene advisories, spoken TTS phrasing, and crystal-clear Odia PDF action steps across [`analyzer.py`](analyzer.py), [`pdf_generator.py`](pdf_generator.py), and [`static/index.html`](static/index.html).
- **Security Hardening:** Expanded APK permission/signature heuristics, strict input & header verification tests, rate-limit resilience, and static/unit test coverage across [`main.py`](main.py) and [`database.py`](database.py).

### 4-Step Contribution Workflow

1. **Fork** the repository on GitHub (`https://github.com/uttakaladebagarnaik/SALTICOR`).
2. **Branch** from `main` using a descriptive name (`git checkout -b feat/upi-ocr-accuracy`).
3. **Commit** focused, tested changes using clear commit messages (`git commit -m "feat(ocr): improve PhonePe UTR pattern extraction"`).
4. **Pull Request** back to `main` with a brief summary, verification notes, and screenshots/PDF captures if UI or PDF layout changed.

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for coding standards, security rules, and PR review guidelines.
