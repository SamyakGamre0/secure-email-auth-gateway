"""FastAPI web application for the Secure Email Authentication Gateway."""

from email import message_from_string
from email.policy import default as email_default_policy
from pathlib import Path
import sys
from typing import Literal

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.analyzer import analyze_email  # noqa: E402

APP_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = APP_DIR / "templates"
STATIC_DIR = APP_DIR / "static"
SAMPLES_DIR = PROJECT_ROOT / "samples"

SAMPLE_ALIASES = {
    "1": "1_valid_authenticated.eml",
    "valid": "1_valid_authenticated.eml",
    "1_valid_authenticated": "1_valid_authenticated.eml",
    "1_valid_authenticated.eml": "1_valid_authenticated.eml",
    "2": "2_spf_spoofed.eml",
    "spf_spoofed": "2_spf_spoofed.eml",
    "2_spf_spoofed": "2_spf_spoofed.eml",
    "2_spf_spoofed.eml": "2_spf_spoofed.eml",
    "3": "3_dkim_tampered.eml",
    "dkim_tampered": "3_dkim_tampered.eml",
    "3_dkim_tampered": "3_dkim_tampered.eml",
    "3_dkim_tampered.eml": "3_dkim_tampered.eml",
    "4": "4_dmarc_reject.eml",
    "dmarc_reject": "4_dmarc_reject.eml",
    "4_dmarc_reject": "4_dmarc_reject.eml",
    "4_dmarc_reject.eml": "4_dmarc_reject.eml",
}

AUTH_HEADER_NAMES = (
    "Return-Path",
    "Received",
    "Received-SPF",
    "DKIM-Signature",
    "Authentication-Results",
    "ARC-Authentication-Results",
    "From",
    "To",
    "Subject",
    "Date",
    "Message-ID",
)

app = FastAPI(
    title="Secure Email Authentication Gateway",
    description="Interactive SPF, DKIM, and DMARC email authentication analyzer.",
    version="1.0.0",
)

if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

templates = Jinja2Templates(directory=str(TEMPLATES_DIR))


class AnalyzeRequest(BaseModel):
    raw_email: str = Field(..., min_length=1, description="Raw RFC 5322 email or headers")
    dmarc_mode: Literal["strict_enforcement", "monitoring"] = "strict_enforcement"


def _extract_raw_auth_headers(raw_email: str) -> list[dict[str, str]]:
    """Extract authentication and trace headers for UI inspection."""
    msg = message_from_string(raw_email, policy=email_default_policy)
    extracted: list[dict[str, str]] = []
    wanted = {name.lower() for name in AUTH_HEADER_NAMES}
    for name, value in msg.items():
        if name.lower() in wanted:
            extracted.append({"name": name, "value": str(value)})
    return extracted


@app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request) -> HTMLResponse:
    """Render the interactive email authentication gateway dashboard."""
    return templates.TemplateResponse(request, "index.html")


@app.post("/api/analyze")
async def api_analyze(payload: AnalyzeRequest) -> dict:
    """Analyze raw email headers and return SPF, DKIM, and DMARC verdict JSON."""
    if not payload.raw_email.strip():
        raise HTTPException(status_code=400, detail="Raw email content cannot be empty.")

    result = analyze_email(payload.raw_email, dmarc_mode=payload.dmarc_mode)
    result["raw_auth_headers"] = _extract_raw_auth_headers(payload.raw_email)
    return result


@app.get("/api/samples/{sample_id}", response_class=PlainTextResponse)
async def api_get_sample(sample_id: str) -> PlainTextResponse:
    """Return raw text of a pre-built email test vector."""
    filename = SAMPLE_ALIASES.get(sample_id.strip().lower())
    if not filename:
        raise HTTPException(status_code=404, detail=f"Unknown sample ID: {sample_id}")

    sample_path = SAMPLES_DIR / filename
    if not sample_path.exists():
        raise HTTPException(status_code=404, detail=f"Sample file missing: {filename}")

    raw_text = sample_path.read_bytes().decode("utf-8", errors="replace")
    return PlainTextResponse(content=raw_text, media_type="text/plain; charset=utf-8")

