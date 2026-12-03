from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import FileResponse, JSONResponse
from sqlalchemy import delete, desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.dependencies import get_db_session
from app.core.config import get_settings
from app.db.models import AnalystFeedbackLog, InvestigationRecord
from app.schemas.common import AnalystVerdict, JourneyType
from app.schemas.investigation import (
    InvestigationReport,
    InvestigationSummary,
    VerdictUpdateRequest,
    VerdictUpdateResponse,
)
from app.services.stix_exporter import export_stix_bundle

router = APIRouter(prefix="/api/v1/investigations", tags=["SOC Triage & Audit"])


@router.get("", response_model=list[InvestigationSummary])
async def list_investigations(
    severity: str | None = Query(default=None),
    verdict: AnalystVerdict | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db_session),
) -> list[InvestigationSummary]:
    """List investigations for the Streamlit SOC triage queue."""
    stmt = select(InvestigationRecord).order_by(desc(InvestigationRecord.created_at)).offset(offset).limit(limit)
    if severity:
        stmt = stmt.where(InvestigationRecord.severity == severity.upper())
    if verdict:
        stmt = stmt.where(InvestigationRecord.verdict == verdict.value)

    rows = (await db.execute(stmt)).scalars().all()
    return [
        InvestigationSummary(
            investigation_id=r.id,
            created_at=r.created_at,
            journey_type=JourneyType(r.journey_type),
            threat_score=r.threat_score,
            severity=r.severity,
            primary_classification=r.primary_classification,
            subject_or_target=r.subject_or_target,
            verdict=AnalystVerdict(r.verdict),
            total_latency_ms=r.total_latency_ms,
        )
        for r in rows
    ]


@router.get("/stats")
async def triage_statistics(db: AsyncSession = Depends(get_db_session)) -> dict[str, Any]:
    """Aggregate SOC triage metrics for dashboard KPIs."""
    total = (await db.execute(select(func.count(InvestigationRecord.id)))).scalar_one()
    avg_lat = (await db.execute(select(func.avg(InvestigationRecord.total_latency_ms)))).scalar_one()
    sev_rows = (
        await db.execute(
            select(InvestigationRecord.severity, func.count(InvestigationRecord.id)).group_by(
                InvestigationRecord.severity
            )
        )
    ).all()
    verdict_rows = (
        await db.execute(
            select(InvestigationRecord.verdict, func.count(InvestigationRecord.id)).group_by(
                InvestigationRecord.verdict
            )
        )
    ).all()
    return {
        "total_investigations": total,
        "average_latency_ms": round(float(avg_lat or 0.0), 2),
        "by_severity": {k: v for k, v in sev_rows},
        "by_verdict": {k: v for k, v in verdict_rows},
    }


@router.get("/{investigation_id}", response_model=InvestigationReport)
async def get_investigation(
    investigation_id: str,
    db: AsyncSession = Depends(get_db_session),
) -> InvestigationReport:
    record = await db.get(InvestigationRecord, investigation_id)
    if not record:
        raise HTTPException(status_code=404, detail=f"Investigation {investigation_id!r} not found.")
    report = InvestigationReport.model_validate_json(record.report_json)
    report.verdict = AnalystVerdict(record.verdict)
    report.analyst_notes = record.analyst_notes
    return report


@router.patch("/{investigation_id}/verdict", response_model=VerdictUpdateResponse)
async def update_analyst_verdict(
    investigation_id: str,
    payload: VerdictUpdateRequest,
    db: AsyncSession = Depends(get_db_session),
) -> VerdictUpdateResponse:
    """Record analyst ground-truth verdict (Confirmed Phishing / Benign FP) in audit log."""
    record = await db.get(InvestigationRecord, investigation_id)
    if not record:
        raise HTTPException(status_code=404, detail=f"Investigation {investigation_id!r} not found.")

    prev_verdict = record.verdict
    now = datetime.now(timezone.utc)
    record.verdict = payload.verdict.value
    if payload.analyst_notes is not None:
        record.analyst_notes = payload.analyst_notes
    record.updated_at = now

    feedback = AnalystFeedbackLog(
        investigation_id=investigation_id,
        previous_verdict=prev_verdict,
        new_verdict=payload.verdict.value,
        analyst_id=payload.analyst_id or "soc-analyst",
        notes=payload.analyst_notes,
        recorded_at=now,
    )
    db.add(feedback)
    await db.commit()

    return VerdictUpdateResponse(
        investigation_id=investigation_id,
        verdict=payload.verdict,
        analyst_notes=record.analyst_notes,
        updated_at=now,
    )


@router.get("/{investigation_id}/export")
async def export_investigation(
    investigation_id: str,
    format: Literal["json", "stix"] = Query(default="stix"),
    db: AsyncSession = Depends(get_db_session),
) -> JSONResponse:
    """Export incident report as STIX 2.1 bundle or full LookAlike forensic JSON."""
    record = await db.get(InvestigationRecord, investigation_id)
    if not record:
        raise HTTPException(status_code=404, detail=f"Investigation {investigation_id!r} not found.")

    report = InvestigationReport.model_validate_json(record.report_json)
    report.verdict = AnalystVerdict(record.verdict)
    report.analyst_notes = record.analyst_notes

    if format == "stix":
        return JSONResponse(content=export_stix_bundle(report))
    return JSONResponse(content=json.loads(report.model_dump_json()))


@router.get("/{investigation_id}/screenshot")
async def get_investigation_screenshot(
    investigation_id: str,
    annotated: bool = Query(default=True, description="Return bounding-box annotated overlay if available"),
    db: AsyncSession = Depends(get_db_session),
) -> FileResponse:
    """Serve raw or bounding-box annotated webpage screenshot from sandboxed cache."""
    record = await db.get(InvestigationRecord, investigation_id)
    if not record:
        raise HTTPException(status_code=404, detail=f"Investigation {investigation_id!r} not found.")

    target_id = record.annotated_screenshot_id if annotated and record.annotated_screenshot_id else record.screenshot_id
    if not target_id:
        raise HTTPException(status_code=404, detail="No screenshot captured for this investigation.")

    settings = get_settings()
    safe_name = Path(target_id).name
    path = settings.resolved_screenshot_dir() / f"{safe_name}.png"
    if not path.exists():
        raise HTTPException(status_code=404, detail="Screenshot file missing from cache.")
    return FileResponse(path, media_type="image/png", filename=f"{investigation_id}_{'annotated' if annotated else 'raw'}.png")


@router.delete("")
async def clear_investigations(db: AsyncSession = Depends(get_db_session)) -> dict[str, int]:
    """Archive/clear all investigation records from the active SOC triage queue."""
    count = (await db.execute(select(func.count(InvestigationRecord.id)))).scalar_one()
    await db.execute(delete(AnalystFeedbackLog))
    await db.execute(delete(InvestigationRecord))
    await db.commit()
    return {"archived_count": int(count)}
