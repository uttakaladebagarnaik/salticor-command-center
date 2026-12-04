# Contributing to SALTICOR Command Center

<p>
  <a href="https://salticor-command-center.onrender.com/"><img src="https://img.shields.io/badge/LIVE-SALTICOR_COMMAND_CENTER-00D2FF?style=flat-square&labelColor=0B0E14" alt="Live Console" /></a>
  <a href="https://github.com/uttakaladebagarnaik/SALTICOR/pulls"><img src="https://img.shields.io/badge/PRs-WELCOME-00E676?style=flat-square&labelColor=0B0E14" alt="PRs Welcome" /></a>
</p>

Thank you for helping strengthen **SALTICOR Command Center** — an open-source cyber scam radar and Golden-Hour triage platform built to assist citizens and cyber defense workflows across Odisha.

---

## Priority Contribution Areas

- **UI/UX Polish (`static/index.html`):** Accessibility improvements, mobile layout refinements, clean visual hierarchy, and heatmap / `vis-network` graph usability.
- **OCR & Fraud Detection (`analyzer.py`):** Higher precision extracting `UTR / RRN` numbers, scammer `UPI IDs`, transaction timestamps, and malicious `.apk` / phishing indicators.
- **Odia Localization (`analyzer.py`, `pdf_generator.py`, `static/index.html`):** Accurate, citizen-friendly Odia cybercrime warnings, voice alert phrasing, and readable Odia summary sections in generated bank freeze PDFs.
- **Security Hardening (`main.py`, `database.py`):** Stronger input bounds, upload validation, rate-limit coverage, and automated API/regression tests.

---

## Development Rules & Guardrails

To keep the platform production-safe on low-memory cloud tiers (Render Free Web Service) and hardened against abuse:

1. **Preserve Core Contracts:** Keep existing endpoints intact without breaking schemas: `/api/scan`, `/api/scan-file`, `/api/triage`, `/api/generate-pdf/{case_id}`, and `/verify/{case_id}`.
2. **Strict Input & Serialization Discipline:**
   - Keep structured queries clean and type-safe in `database.py` with graceful error handling around file I/O.
   - Escape user-controlled text (`html.escape`) and enforce payload size limits before persistence or HTML rendering.
3. **Never Commit Secrets or Local State:** Verify `.env` and `salticor_data.json` remain excluded via `.gitignore` before pushing.
4. **Stay Free-Tier Lean:** Avoid heavy dependencies, unbounded background loops, or seeding synthetic demo rows at server startup (`scam_reports` must boot empty).
5. **Preserve Offline Fallback:** Any AI/OCR enhancement must continue falling back cleanly to deterministic parsing when `GEMINI_API_KEY` is absent or rate-limited.

---

## 4-Step Pull Request Workflow

1. **Fork** [`uttakaladebagarnaik/SALTICOR`](https://github.com/uttakaladebagarnaik/SALTICOR) on GitHub and clone your fork locally.
2. **Branch** off the latest `main`:
   ```bash
   git checkout -b feat/short-descriptive-name
   ```
3. **Commit** clean, atomic edits with concise Conventional Commit style messages:
   - `feat(ocr): extract BHIM 12-digit UTR formats cleanly`
   - `fix(ui): improve block selector wrapping on small screens`
   - `sec(upload): tighten APK entry inspection limits`
   - `docs(odia): refine 1930 citizen guidance wording`
4. **Pull Request:** Push your branch and open a PR against `main`. Include:
   - What changed and why.
   - How you tested locally (e.g., `uvicorn main:app --reload`, endpoint responses, or rendered PDF screenshots for PDF changes).
   - Links to any related issue (`Fixes #<issue-number>`).

---

## Bug Reports & Security Disclosures

- **General Bugs & Features:** Open an issue in [GitHub Issues](https://github.com/uttakaladebagarnaik/SALTICOR/issues) with reproduction steps, environment details, and screenshots where applicable.
- **Sensitive Vulnerabilities:** If you discover an exploitable security flaw (e.g., XSS, SQLi, upload bypass, credential leak), avoid posting exploit payloads publicly in open issues — flag a minimal report requesting private maintainer contact first.
