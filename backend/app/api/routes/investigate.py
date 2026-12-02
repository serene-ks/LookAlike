from __future__ import annotations

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.dependencies import get_db_session
from app.core.security import SecurityPolicyError
from app.schemas.investigation import InvestigationJsonRequest, InvestigationReport
from app.services.pipeline import run_investigation_pipeline

router = APIRouter(prefix="/api/v1", tags=["Phishing Investigation"])


@router.post("/analyze", response_model=InvestigationReport)
async def analyze_json(
    payload: InvestigationJsonRequest,
    db: AsyncSession = Depends(get_db_session),
) -> InvestigationReport:
    """Analyze suspicious email text, URL, HTML DOM, and/or base64 screenshot via JSON."""
    try:
        return await run_investigation_pipeline(
            db=db,
            raw_eml_bytes=payload.raw_eml.encode("utf-8") if payload.raw_eml else None,
            target_url=payload.target_url,
            html_content=payload.html_content,
            screenshot_base64=payload.screenshot_base64,
            analyst_notes=payload.analyst_notes,
            enable_live_dns=payload.enable_live_dns,
            enable_web_sandbox=payload.enable_web_sandbox,
            enable_slm=payload.enable_slm,
        )
    except (ValueError, SecurityPolicyError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/analyze/multipart", response_model=InvestigationReport)
async def analyze_multipart(
    eml_file: UploadFile | None = File(default=None, description="Raw .eml file upload"),
    screenshot_file: UploadFile | None = File(default=None, description="Webpage screenshot (PNG/JPEG/WebP)"),
    target_url: str | None = Form(default=None),
    html_content: str | None = Form(default=None),
    analyst_notes: str | None = Form(default=None),
    enable_live_dns: bool = Form(default=True),
    enable_web_sandbox: bool = Form(default=True),
    enable_slm: bool = Form(default=True),
    db: AsyncSession = Depends(get_db_session),
) -> InvestigationReport:
    """Multipart endpoint for Streamlit file uploads (.eml + screenshot + optional URL/HTML)."""
    try:
        eml_bytes = await eml_file.read() if eml_file else None
        shot_bytes = await screenshot_file.read() if screenshot_file else None
        return await run_investigation_pipeline(
            db=db,
            raw_eml_bytes=eml_bytes,
            target_url=target_url,
            html_content=html_content,
            screenshot_bytes=shot_bytes,
            analyst_notes=analyst_notes,
            enable_live_dns=enable_live_dns,
            enable_web_sandbox=enable_web_sandbox,
            enable_slm=enable_slm,
        )
    except (ValueError, SecurityPolicyError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
