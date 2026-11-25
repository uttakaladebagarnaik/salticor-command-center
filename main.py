"""SALTICOR Command Center - Production FastAPI Backend.

Founded by Uttakaladeba Garnaik.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
import html
from pathlib import Path
import tempfile
from typing import Any

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(dotenv_path=BASE_DIR / ".env", override=True)

from fastapi import FastAPI, File, Form, HTTPException, Query, Request, UploadFile  # noqa: E402
from fastapi.middleware.cors import CORSMiddleware  # noqa: E402
from fastapi.responses import FileResponse, HTMLResponse, Response  # noqa: E402
from fastapi.staticfiles import StaticFiles  # noqa: E402
from pydantic import BaseModel, Field  # noqa: E402
from starlette.concurrency import run_in_threadpool  # noqa: E402

from analyzer import (  # noqa: E402
    analyze_apk_file,
    analyze_scam,
    analyze_scam_audio,
    analyze_scam_image,
    fetch_live_threat_entries,
    inspect_network_telemetry,
    quick_rule_scan,
    triage_screenshots,
)
from database import (  # noqa: E402
    build_network_graph,
    compute_case_verification_hash,
    get_heatmap_data,
    get_triage_case,
    init_db,
    insert_live_threat_feeds,
    insert_scam_report,
    insert_triage_case,
    list_triage_cases,
    purge_baseline_archive,
)
from pdf_generator import generate_triage_pdf  # noqa: E402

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
    """Initialize SQLite schema, seed district baseline, and sync live threat feeds safely."""
    STATIC_DIR.mkdir(parents=True, exist_ok=True)
    init_db()
    try:
        await run_in_threadpool(_run_live_feed_sync, 5.0)
    except Exception as exc:
        print(f"[SALTICOR-FEED] Startup live feed sync skipped: {exc}", flush=True)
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

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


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
    extracted_utr: list[str]
    scammer_upi: list[str]
    transaction_timestamps: list[str]
    total_amount: float
    incident_summary: str
    created_at: str
    pdf_url: str
    analysis_source: str


@app.get("/api/health")
def health_check() -> dict[str, str]:
    """Liveness probe for SALTICOR Command Center."""
    return {"status": "online", "service": "SALTICOR Command Center"}


@app.post("/api/scan", response_model=ScanResponse)
def scan_message(payload: ScanRequest) -> dict[str, Any]:
    """Analyze a URL, SMS, or APK string with live network telemetry and device GPS."""
    cleaned_text = payload.text.strip()
    if not cleaned_text:
        raise HTTPException(status_code=400, detail="Input text cannot be empty.")

    effective_area = (payload.detected_area or payload.area or "Athagarh").strip()

    if payload.quick_siren:
        analysis = quick_rule_scan(cleaned_text, effective_area)
        network_intel = None
    else:
        with ThreadPoolExecutor(max_workers=2) as pool:
            ai_future = pool.submit(analyze_scam, cleaned_text, effective_area)
            net_future = pool.submit(inspect_network_telemetry, cleaned_text, 3.0)
            analysis = ai_future.result()
            network_intel = net_future.result()

    saved = insert_scam_report(
        input_text=cleaned_text,
        risk_score=analysis["risk_score"],
        risk_level=analysis["risk_level"],
        scam_type=analysis["scam_type"],
        ward_area=effective_area,
        latitude=payload.latitude,
        longitude=payload.longitude,
        source_type="LIVE_FIELD",
        resolved_ip=(network_intel or {}).get("resolved_ip"),
    )

    return {
        "id": saved["id"],
        "ward_area": saved["ward_area"],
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
async def scan_uploaded_file(
    file: UploadFile = File(..., description="Suspicious image, audio recording (.mp3/.wav/.m4a/.ogg), or Android .apk file"),
    area: str = Form("Athagarh"),
    latitude: float | None = Form(default=None),
    longitude: float | None = Form(default=None),
    detected_area: str | None = Form(default=None),
) -> dict[str, Any]:
    """Perform zero-execution static APK inspection, Gemini Vision scan, or Digital Arrest audio analysis."""
    orig_name = Path(file.filename or "upload.bin").name
    ext = Path(orig_name).suffix.lower()

    if ext != ".apk" and ext not in ALLOWED_IMAGE_EXTENSIONS and ext not in ALLOWED_AUDIO_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail="Unsupported file type. Upload .apk, .png, .jpg, .jpeg, .webp, .mp3, .wav, .m4a, or .ogg.",
        )

    effective_area = (detected_area or area or "Athagarh").strip()
    valid_lat = latitude if (latitude is not None and -90.0 <= latitude <= 90.0) else None
    valid_lon = longitude if (longitude is not None and -180.0 <= longitude <= 180.0) else None

    tmp_path: Path | None = None
    try:
        total_read = 0
        with tempfile.NamedTemporaryFile(delete=False, suffix=ext) as tmp_file:
            tmp_path = Path(tmp_file.name)
            while chunk := await file.read(1024 * 512):
                total_read += len(chunk)
                if total_read > MAX_SCAN_FILE_BYTES:
                    raise HTTPException(
                        status_code=413,
                        detail="Uploaded file exceeds the maximum allowed size of 25 MB.",
                    )
                tmp_file.write(chunk)

        if total_read == 0:
            raise HTTPException(status_code=400, detail="Uploaded file is empty.")

        if ext == ".apk":
            analysis = await run_in_threadpool(analyze_apk_file, tmp_path, orig_name, effective_area)
            report_label = f"[APK SCAN] {orig_name} (SHA256: {analysis['forensics']['sha256'][:12]})"
        elif ext in ALLOWED_AUDIO_EXTENSIONS:
            mime_type = file.content_type if (file.content_type and file.content_type.startswith("audio/")) else EXT_TO_MIME.get(ext, "audio/mpeg")
            analysis = await run_in_threadpool(
                analyze_scam_audio,
                tmp_path,
                mime_type,
                orig_name,
                effective_area,
            )
            report_label = f"[AUDIO SCAN] {orig_name} - {analysis['scam_type']}"
        else:
            mime_type = file.content_type or EXT_TO_MIME.get(ext, "image/png")
            analysis = await run_in_threadpool(
                analyze_scam_image,
                tmp_path,
                mime_type,
                orig_name,
                effective_area,
            )
            report_label = f"[IMAGE SCAN] {orig_name} - {analysis['scam_type']}"

        saved = insert_scam_report(
            input_text=report_label,
            risk_score=analysis["risk_score"],
            risk_level=analysis["risk_level"],
            scam_type=analysis["scam_type"],
            ward_area=effective_area,
            latitude=valid_lat,
            longitude=valid_lon,
            source_type="LIVE_FIELD",
        )

        return {
            "id": saved["id"],
            "ward_area": saved["ward_area"],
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
            "analysis_source": analysis["analysis_source"],
            "network_intel": None,
        }
    finally:
        await file.close()
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


@app.post("/api/triage", response_model=TriageResponse)
async def golden_hour_triage(
    files: list[UploadFile] = File(..., description="One or more payment screenshot images"),
    victim_name: str = Form(..., min_length=1),
    victim_phone: str | None = Form(default=None),
    phone: str | None = Form(default=None),
    bank_name: str = Form(..., min_length=1),
) -> dict[str, Any]:
    """Extract UTRs, scammer UPIs, timestamps, and loss amount from payment screenshots."""
    resolved_phone = (victim_phone or phone or "").strip()
    if not resolved_phone:
        raise HTTPException(status_code=422, detail="victim_phone is required.")
    if not files:
        raise HTTPException(status_code=400, detail="At least one payment screenshot file is required.")

    image_payloads: list[tuple[bytes, str, str]] = []
    for upload in files:
        content = await upload.read()
        if not content:
            continue
        image_payloads.append(
            (
                content,
                upload.content_type or "image/png",
                upload.filename or "screenshot.png",
            )
        )

    if not image_payloads:
        raise HTTPException(status_code=400, detail="Uploaded files were empty.")

    extracted = triage_screenshots(
        images=image_payloads,
        victim_name=victim_name.strip(),
        victim_phone=resolved_phone,
        bank_name=bank_name.strip(),
    )

    utr_str = ", ".join(extracted["extracted_utr"])
    upi_str = ", ".join(extracted["scammer_upi"])
    timestamps = extracted["transaction_timestamps"]
    summary_with_ts = extracted["incident_summary"]
    if timestamps and "timestamp" not in summary_with_ts.lower():
        summary_with_ts = f"{summary_with_ts} [Timestamps: {', '.join(timestamps)}]"

    saved_case = insert_triage_case(
        victim_name=victim_name.strip(),
        victim_phone=resolved_phone,
        extracted_utr=utr_str,
        scammer_upi=upi_str,
        total_amount=extracted["total_amount"],
        bank_name=bank_name.strip(),
        incident_summary=summary_with_ts,
    )

    case_id = saved_case["id"]
    return {
        "case_id": case_id,
        "victim_name": saved_case["victim_name"],
        "victim_phone": saved_case["victim_phone"],
        "bank_name": saved_case["bank_name"],
        "extracted_utr": extracted["extracted_utr"],
        "scammer_upi": extracted["scammer_upi"],
        "transaction_timestamps": timestamps,
        "total_amount": saved_case["total_amount"],
        "incident_summary": saved_case["incident_summary"],
        "created_at": saved_case["created_at"],
        "pdf_url": f"/api/generate-pdf/{case_id}",
        "analysis_source": extracted["analysis_source"],
    }


def _resolve_public_base_url(request: Request) -> str:
    """Resolve public base URL for QR verification links, honoring reverse-proxy headers."""
    proto = request.headers.get("x-forwarded-proto") or request.url.scheme
    host = request.headers.get("x-forwarded-host") or request.headers.get("host") or request.url.netloc
    if host:
        return f"{proto}://{host}".rstrip("/")
    return str(request.base_url).rstrip("/")


@app.get("/api/generate-pdf/{case_id}")
def generate_pdf_endpoint(case_id: int, request: Request) -> Response:
    """Generate and stream the Golden-Hour Cyber Fraud Triage & Bank Freeze Request Dossier PDF."""
    case = get_triage_case(case_id)
    if case is None:
        raise HTTPException(status_code=404, detail=f"Triage case #{case_id} not found.")

    verify_base = _resolve_public_base_url(request)
    pdf_bytes = generate_triage_pdf(case, verify_base_url=verify_base)
    headers = {
        "Content-Disposition": f'attachment; filename="SALTICOR_Triage_Dossier_{case_id}.pdf"'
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
    masked_victim = html.escape(_mask_name(case["victim_name"]))
    masked_phone = html.escape(_mask_phone(case["victim_phone"]))
    bank_esc = html.escape(str(case["bank_name"]))
    utr_esc = html.escape(str(case["extracted_utr"]))
    upi_esc = html.escape(str(case["scammer_upi"]))
    created_esc = html.escape(str(case["created_at"]))
    amt_str = f"Rs. {float(case['total_amount'] or 0.0):,.2f}"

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
      <div class="cell"><div class="lbl">Logged Timestamp (UTC)</div><div class="val mono">{created_esc}</div></div>
      <div class="cell"><div class="lbl">Victim Name (Masked)</div><div class="val">{masked_victim}</div></div>
      <div class="cell"><div class="lbl">Contact / Bank</div><div class="val">{masked_phone} &bull; {bank_esc}</div></div>
      <div class="cell"><div class="lbl">Verified UTR / RRN(s)</div><div class="val mono" style="color:#00D2FF;">{utr_esc}</div></div>
      <div class="cell"><div class="lbl">Suspect Beneficiary UPI(s)</div><div class="val mono" style="color:#FF2A55;">{upi_esc}</div></div>
      <div class="cell"><div class="lbl">Disputed Fraud Amount</div><div class="val mono" style="color:#FFB020;">{amt_str}</div></div>
      <div class="cell"><div class="lbl">Statutory Reference</div><div class="val">Helpline 1930 / NCRP</div></div>
    </div>
    <div class="hashbox">
      <div class="lbl" style="color:#00D2FF;">SHA-256 Evidence Integrity Hash</div>
      <div class="val mono" style="font-size:12px;color:#00E676;">{sha256_hash}</div>
    </div>
    <div class="actions">
      <a href="/api/generate-pdf/{case_id}" class="btn btn-red">Download Official Freeze Dossier (PDF)</a>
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
    return build_network_graph(limit=limit)


@app.post("/api/sync-live-feeds")
async def sync_live_feeds_endpoint() -> dict[str, Any]:
    """Fetch top newly discovered phishing/malware URLs from public threat feeds."""
    try:
        return await run_in_threadpool(_run_live_feed_sync, 5.0)
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Live threat feed sync failed: {exc}") from exc


@app.get("/api/heatmap")
def heatmap_endpoint(
    limit: int = Query(default=200, ge=1, le=500),
    source: str | None = Query(default=None, description="Optional filter: LIVE_FIELD, BASELINE_ARCHIVE, LIVE_THREAT_FEED, or ALL"),
) -> dict[str, Any]:
    """Return recent district scam reports and ward/area aggregations."""
    normalized_source = source.strip().upper() if source else None
    if normalized_source in {None, "", "ALL"}:
        normalized_source = None
    elif normalized_source not in {"LIVE_FIELD", "BASELINE_ARCHIVE", "LIVE_THREAT_FEED"}:
        raise HTTPException(
            status_code=400,
            detail="Invalid source filter. Use ALL, LIVE_FIELD, LIVE_THREAT_FEED, or BASELINE_ARCHIVE.",
        )
    return get_heatmap_data(limit=limit, source_filter=normalized_source)


@app.post("/api/heatmap/purge")
def purge_archive_endpoint(payload: PurgeRequest) -> dict[str, Any]:
    """Purge seeded BASELINE_ARCHIVE data (PIN-protected) to leave 100% live field scans."""
    if payload.pin.strip() != "2026":
        raise HTTPException(status_code=403, detail="Invalid officer authorization PIN.")
    deleted = purge_baseline_archive()
    return {
        "purged_count": deleted,
        "message": f"Purged {deleted} baseline archive records. Command view now reflects 100% live field scans.",
    }


@app.get("/api/cases")
def recent_cases(limit: int = Query(default=25, ge=1, le=100)) -> dict[str, Any]:
    """Return recent Golden-Hour triage cases."""
    return {"cases": list_triage_cases(limit=limit)}


# Serve static frontend files
STATIC_DIR.mkdir(parents=True, exist_ok=True)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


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
