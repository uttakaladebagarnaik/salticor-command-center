"""SALTICOR Command Center - Production FastAPI Backend.

Founded by Uttakaladeba Garnaik.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
import tempfile
from typing import Any

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(dotenv_path=BASE_DIR / ".env", override=True)

from fastapi import FastAPI, File, Form, HTTPException, Query, UploadFile  # noqa: E402
from fastapi.middleware.cors import CORSMiddleware  # noqa: E402
from fastapi.responses import FileResponse, Response  # noqa: E402
from fastapi.staticfiles import StaticFiles  # noqa: E402
from pydantic import BaseModel, Field  # noqa: E402
from starlette.concurrency import run_in_threadpool  # noqa: E402

from analyzer import (  # noqa: E402
    analyze_apk_file,
    analyze_scam,
    analyze_scam_image,
    triage_screenshots,
)
from database import (  # noqa: E402
    get_heatmap_data,
    get_triage_case,
    init_db,
    insert_scam_report,
    insert_triage_case,
    list_triage_cases,
)
from pdf_generator import generate_triage_pdf  # noqa: E402

STATIC_DIR = BASE_DIR / "static"


@asynccontextmanager
async def lifespan(_: FastAPI):
    """Initialize SQLite schema and seed district threat data on startup."""
    STATIC_DIR.mkdir(parents=True, exist_ok=True)
    init_db()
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
    area: str = Field(default="Athagarh", description="Cuttack district ward/block area")


class ScanResponse(BaseModel):
    id: int
    ward_area: str
    latitude: float
    longitude: float
    timestamp: str
    risk_score: int
    risk_level: str
    scam_type: str
    warning_english: str
    warning_hindi: str
    warning_odia: str
    analysis_source: str


class ScanForensics(BaseModel):
    file_type: str
    filename: str
    sha256: str
    detected_permissions: list[str] = Field(default_factory=list)
    leaked_urls: list[str] = Field(default_factory=list)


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
    """Analyze a URL, SMS, or APK string for cyber fraud and log it to the district heatmap."""
    cleaned_text = payload.text.strip()
    if not cleaned_text:
        raise HTTPException(status_code=400, detail="Input text cannot be empty.")

    analysis = analyze_scam(text=cleaned_text, area=payload.area)
    saved = insert_scam_report(
        input_text=cleaned_text,
        risk_score=analysis["risk_score"],
        risk_level=analysis["risk_level"],
        scam_type=analysis["scam_type"],
        ward_area=payload.area,
    )

    return {
        "id": saved["id"],
        "ward_area": saved["ward_area"],
        "latitude": saved["latitude"],
        "longitude": saved["longitude"],
        "timestamp": saved["timestamp"],
        "risk_score": analysis["risk_score"],
        "risk_level": analysis["risk_level"],
        "scam_type": analysis["scam_type"],
        "warning_english": analysis["warning_english"],
        "warning_hindi": analysis["warning_hindi"],
        "warning_odia": analysis["warning_odia"],
        "analysis_source": analysis["analysis_source"],
    }


MAX_SCAN_FILE_BYTES = 25 * 1024 * 1024
ALLOWED_IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp"}
EXT_TO_MIME = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
}


@app.post("/api/scan-file", response_model=ScanFileResponse)
async def scan_uploaded_file(
    file: UploadFile = File(..., description="Suspicious image (.png/.jpg/.jpeg/.webp) or Android .apk file"),
    area: str = Form("Athagarh"),
) -> dict[str, Any]:
    """Perform zero-execution static inspection on an .apk or Gemini Vision inspection on a screenshot."""
    orig_name = Path(file.filename or "upload.bin").name
    ext = Path(orig_name).suffix.lower()

    if ext != ".apk" and ext not in ALLOWED_IMAGE_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail="Unsupported file type. Upload a .apk, .png, .jpg, .jpeg, or .webp file.",
        )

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
            analysis = await run_in_threadpool(analyze_apk_file, tmp_path, orig_name, area)
            report_label = f"[APK SCAN] {orig_name} (SHA256: {analysis['forensics']['sha256'][:12]})"
        else:
            mime_type = file.content_type or EXT_TO_MIME.get(ext, "image/png")
            analysis = await run_in_threadpool(
                analyze_scam_image,
                tmp_path,
                mime_type,
                orig_name,
                area,
            )
            report_label = f"[IMAGE SCAN] {orig_name} - {analysis['scam_type']}"

        saved = insert_scam_report(
            input_text=report_label,
            risk_score=analysis["risk_score"],
            risk_level=analysis["risk_level"],
            scam_type=analysis["scam_type"],
            ward_area=area,
        )

        return {
            "id": saved["id"],
            "ward_area": saved["ward_area"],
            "latitude": saved["latitude"],
            "longitude": saved["longitude"],
            "timestamp": saved["timestamp"],
            "risk_score": analysis["risk_score"],
            "risk_level": analysis["risk_level"],
            "scam_type": analysis["scam_type"],
            "forensics": analysis["forensics"],
            "warning_english": analysis["warning_english"],
            "warning_hindi": analysis["warning_hindi"],
            "warning_odia": analysis["warning_odia"],
            "analysis_source": analysis["analysis_source"],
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


@app.get("/api/generate-pdf/{case_id}")
def generate_pdf_endpoint(case_id: int) -> Response:
    """Generate and stream the Golden-Hour Cyber Fraud Triage & Bank Freeze Request Dossier PDF."""
    case = get_triage_case(case_id)
    if case is None:
        raise HTTPException(status_code=404, detail=f"Triage case #{case_id} not found.")

    pdf_bytes = generate_triage_pdf(case)
    headers = {
        "Content-Disposition": f'attachment; filename="SALTICOR_Triage_Dossier_{case_id}.pdf"'
    }
    return Response(content=pdf_bytes, media_type="application/pdf", headers=headers)


@app.get("/api/heatmap")
def heatmap_endpoint(limit: int = Query(default=200, ge=1, le=500)) -> dict[str, Any]:
    """Return recent district scam reports and ward/area aggregations."""
    return get_heatmap_data(limit=limit)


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
