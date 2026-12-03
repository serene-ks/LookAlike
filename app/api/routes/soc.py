from __future__ import annotations

import base64
import io
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
import numpy as np
from fastapi import APIRouter, Depends, HTTPException, Query, Response
from fastapi.responses import FileResponse
from PIL import Image
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.dependencies import get_db_session
from app.core.config import get_settings
from app.core.security import SecurityPolicyError, validate_target_url
from app.db.models import DomainPolicyRecord, InvestigationRecord, SystemConfigRecord
from app.schemas.domain import DomainRecordDetail
from app.schemas.nlp import NLPIntentResult
from app.schemas.soc import (
    DomainCheckRequest,
    NLPAnalyzeRequest,
    PolicyRecordResponse,
    PolicyUpsertRequest,
    SettingUpdateRequest,
    VisionAnalyzeRequest,
)
from app.services.domain_analyzer import analyze_single_domain, extract_registered_domain
from app.services.nlp_engine import get_nlp_engine
from app.services.vision_engine import get_vision_engine

router = APIRouter(tags=["SOC Workbench & Live Tools"])


def _decode_b64_image(data_url_or_b64: str) -> bytes:
    raw = data_url_or_b64.strip()
    if "," in raw and raw.startswith("data:"):
        raw = raw.split(",", 1)[1]
    try:
        return base64.b64decode(raw, validate=True)
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid base64 image payload.") from exc


def _compute_image_similarity(bytes_a: bytes, bytes_b: bytes) -> float:
    img_a = Image.open(io.BytesIO(bytes_a)).convert("RGB")
    img_b = Image.open(io.BytesIO(bytes_b)).convert("RGB")

    def _dhash(im: Image.Image) -> np.ndarray:
        g = np.asarray(im.resize((9, 8)).convert("L"), dtype=np.float32)
        return (g[:, :-1] > g[:, 1:]).flatten()

    def _color_hist(im: Image.Image) -> np.ndarray:
        arr = np.asarray(im.resize((64, 64)), dtype=np.uint8)
        bins = (arr[:, :, 0] >> 6) * 16 + (arr[:, :, 1] >> 6) * 4 + (arr[:, :, 2] >> 6)
        hist = np.bincount(bins.flatten(), minlength=64).astype(np.float32)
        return hist / max(hist.sum(), 1.0)

    dh = 1.0 - float(np.mean(_dhash(img_a) != _dhash(img_b)))
    ch = float(np.minimum(_color_hist(img_a), _color_hist(img_b)).sum())
    return round(0.5 * dh + 0.5 * ch, 4)


@router.post("/api/v1/nlp/analyze", response_model=NLPIntentResult)
async def analyze_nlp_only(payload: NLPAnalyzeRequest) -> NLPIntentResult:
    """Run DistilBERT phishing classifier + EvidenceDetector + multi-vector scoring."""
    return get_nlp_engine().analyze(subject=payload.subject, body_text=payload.text)


@router.post("/api/v1/vision/analyze")
async def analyze_vision_only(payload: VisionAnalyzeRequest) -> dict[str, Any]:
    """Run YOLO11n form detection + RTMDet-M / palette logo detection + optional reference similarity."""
    img_bytes = _decode_b64_image(payload.image_base64)
    res = get_vision_engine().analyze(
        image_bytes=img_bytes,
        landing_url=payload.landing_url,
        page_title=payload.page_title,
    )
    ref_similarity: float | None = None
    if payload.reference_image_base64:
        ref_bytes = _decode_b64_image(payload.reference_image_base64)
        ref_similarity = _compute_image_similarity(img_bytes, ref_bytes)

    out = res.model_dump()
    out["reference_similarity"] = ref_similarity
    if res.annotated_screenshot_id:
        out["annotated_image_url"] = f"/api/v1/screenshots/{res.annotated_screenshot_id}"
    return out


@router.get("/api/v1/screenshots/{screenshot_id}")
async def get_screenshot_by_id(screenshot_id: str) -> FileResponse:
    settings = get_settings()
    safe_name = Path(screenshot_id).name
    if safe_name.endswith(".png"):
        safe_name = safe_name[:-4]
    path = settings.resolved_screenshot_dir() / f"{safe_name}.png"
    if not path.is_file():
        raise HTTPException(status_code=404, detail="Screenshot not found.")
    return FileResponse(path, media_type="image/png")


@router.post("/api/v1/domain/check", response_model=DomainRecordDetail)
async def check_domain_lookalike(payload: DomainCheckRequest) -> DomainRecordDetail:
    """Run offline-safe typosquatting, combosquatting, Punycode, and homoglyph check."""
    return analyze_single_domain(payload.domain_or_url)


@router.get("/api/v1/brands")
async def list_monitored_brands(db: AsyncSession = Depends(get_db_session)) -> dict[str, Any]:
    """Return monitored brand registry alongside live impersonation hit counts from SQLite."""
    settings = get_settings()
    path = settings.resolved_brands_path()
    brands_raw: list[dict[str, Any]] = []
    if path.is_file():
        brands_raw = json.loads(path.read_text(encoding="utf-8")).get("brands", [])

    rows = (
        await db.execute(
            select(InvestigationRecord.subject_or_target, InvestigationRecord.report_json)
            .where(InvestigationRecord.threat_score >= 45)
        )
    ).all()

    hit_counts: dict[str, int] = {b["name"]: 0 for b in brands_raw}
    for subject, report_json in rows:
        haystack = f"{subject} {report_json[:2000]}".lower()
        for b in brands_raw:
            if any(alias.lower() in haystack for alias in b.get("aliases", [])):
                hit_counts[b["name"]] += 1

    return {
        "brands": [
            {
                "name": b["name"],
                "aliases": b.get("aliases", []),
                "official_domains": b.get("official_domains", []),
                "impersonation_hits": hit_counts.get(b["name"], 0),
            }
            for b in brands_raw
        ]
    }


@router.get("/api/v1/policies", response_model=list[PolicyRecordResponse])
async def list_domain_policies(
    policy_type: str | None = Query(default=None),
    db: AsyncSession = Depends(get_db_session),
) -> list[PolicyRecordResponse]:
    stmt = select(DomainPolicyRecord).order_by(desc(DomainPolicyRecord.updated_at))
    if policy_type:
        stmt = stmt.where(DomainPolicyRecord.policy_type == policy_type.upper())
    rows = (await db.execute(stmt)).scalars().all()
    return [
        PolicyRecordResponse(
            domain=r.domain,
            policy_type=r.policy_type,
            investigation_id=r.investigation_id,
            reason=r.reason,
            created_by=r.created_by,
            created_at=r.created_at,
            updated_at=r.updated_at,
        )
        for r in rows
    ]


@router.post("/api/v1/policies", response_model=PolicyRecordResponse)
async def upsert_domain_policy(
    payload: PolicyUpsertRequest,
    db: AsyncSession = Depends(get_db_session),
) -> PolicyRecordResponse:
    domain = extract_registered_domain(payload.domain) or payload.domain.strip().lower()
    now = datetime.now(timezone.utc)
    existing = await db.get(DomainPolicyRecord, domain)
    if existing:
        existing.policy_type = payload.policy_type
        existing.investigation_id = payload.investigation_id or existing.investigation_id
        existing.reason = payload.reason or existing.reason
        existing.created_by = payload.created_by
        existing.updated_at = now
        rec = existing
    else:
        rec = DomainPolicyRecord(
            domain=domain,
            policy_type=payload.policy_type,
            investigation_id=payload.investigation_id,
            reason=payload.reason,
            created_by=payload.created_by,
            created_at=now,
            updated_at=now,
        )
        db.add(rec)
    await db.commit()
    return PolicyRecordResponse(
        domain=rec.domain,
        policy_type=rec.policy_type,
        investigation_id=rec.investigation_id,
        reason=rec.reason,
        created_by=rec.created_by,
        created_at=rec.created_at,
        updated_at=rec.updated_at,
    )


@router.delete("/api/v1/policies/{domain}")
async def delete_domain_policy(domain: str, db: AsyncSession = Depends(get_db_session)) -> dict[str, str]:
    rec = await db.get(DomainPolicyRecord, domain.strip().lower())
    if not rec:
        raise HTTPException(status_code=404, detail=f"Policy for {domain!r} not found.")
    await db.delete(rec)
    await db.commit()
    return {"status": "deleted", "domain": domain}


@router.get("/api/v1/settings")
async def get_runtime_settings(db: AsyncSession = Depends(get_db_session)) -> dict[str, Any]:
    row = await db.get(SystemConfigRecord, "sensitivity_offset")
    offset = int(row.value) if row else 0
    return {"sensitivity_offset": offset}


@router.patch("/api/v1/settings")
async def update_runtime_settings(
    payload: SettingUpdateRequest,
    db: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    row = await db.get(SystemConfigRecord, "sensitivity_offset")
    if row:
        row.value = str(payload.sensitivity_offset)
        row.updated_at = now
    else:
        db.add(
            SystemConfigRecord(
                key="sensitivity_offset",
                value=str(payload.sensitivity_offset),
                updated_at=now,
            )
        )
    await db.commit()
    return {"sensitivity_offset": payload.sensitivity_offset}


@router.get("/api/v1/models/metrics")
async def get_model_metrics() -> dict[str, Any]:
    nlp = get_nlp_engine()
    vision = get_vision_engine()
    return {
        "active_backends": {
            "nlp": nlp._backend_name,
            "vision": vision._backend_name,
        },
        "models": [
            {
                "name": "DistilBERT Phishing Classifier (wizm0hit/lookalike-distilbert-phishing)",
                "role": "Email & Lure NLP Intent Classification",
                "active": nlp._backend_name == "distilbert_phishing",
                "accuracy": 0.9848,
                "precision": 0.9758,
                "recall": 0.9837,
                "f1_score": 0.9797,
                "dataset": "zefang-liu/phishing-email-dataset (17,533 emails)",
            },
            {
                "name": "YOLO11n Webpage Form Detector (best.pt)",
                "role": "UI Element & Credential Form Localization",
                "active": vision._yolo_model is not None,
                "precision": 0.819,
                "recall": 0.793,
                "map50": 0.845,
                "map50_95": 0.563,
                "dataset": "PhishIntention (8,109 train / 901 val)",
            },
            {
                "name": "RTMDet-M 609-Class Brand Logo Detector (wizm0hit/lookalike-vision-models)",
                "role": "Brand Logo Localization & Classification",
                "active": vision._rtmdet_detector is not None,
                "classes": 609,
                "input_size": "640x640",
                "dataset": "LogoDet-3K + Custom Brand Dataset",
            },
            {
                "name": "LookAlike Multimodal Threat Fusion Engine",
                "role": "Cross-Modal Corroboration & Evidence Confidence Boundary",
                "active": True,
                "modalities": ["email_forensics", "domain_consistency", "nlp_intent", "web_behavior", "computer_vision"],
            },
        ],
    }


@router.get("/api/source")
async def proxy_fetch_source(url: str = Query(..., min_length=1)) -> dict[str, Any]:
    """SSRF-protected HTML source fetcher (replaces Node server.js /api/source)."""
    settings = get_settings()
    try:
        safe_url = validate_target_url(url, allow_private=settings.allow_private_network_targets)
    except SecurityPolicyError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    max_bytes = 2 * 1024 * 1024
    try:
        async with httpx.AsyncClient(
            follow_redirects=True,
            max_redirects=3,
            timeout=8.0,
        ) as client:
            resp = await client.get(
                safe_url,
                headers={"User-Agent": "Mozilla/5.0 (compatible; LookAlikeInspector/2.4)", "Accept": "text/html,*/*;q=0.5"},
            )
            final_url = str(resp.url)
            validate_target_url(final_url, allow_private=settings.allow_private_network_targets)
            ct = resp.headers.get("content-type", "")
            if not any(tok in ct.lower() for tok in ("text/html", "xml", "text/plain")):
                raise HTTPException(status_code=400, detail=f"Unexpected content type ({ct or 'unknown'})")
            raw = resp.content
            truncated = len(raw) > max_bytes
            body = raw[:max_bytes].decode("utf-8", errors="replace")
            return {
                "url": final_url,
                "status": resp.status_code,
                "contentType": ct,
                "bytes": min(len(raw), max_bytes),
                "truncated": truncated,
                "html": body,
            }
    except SecurityPolicyError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/api/image")
async def proxy_fetch_image(url: str = Query(..., min_length=1)) -> Response:
    """SSRF-protected image fetcher (replaces Node server.js /api/image)."""
    settings = get_settings()
    try:
        safe_url = validate_target_url(url, allow_private=settings.allow_private_network_targets)
    except SecurityPolicyError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    max_bytes = 1024 * 1024
    try:
        async with httpx.AsyncClient(follow_redirects=True, max_redirects=3, timeout=8.0) as client:
            resp = await client.get(safe_url, headers={"User-Agent": "LookAlikeInspector/2.4"})
            validate_target_url(str(resp.url), allow_private=settings.allow_private_network_targets)
            ct = (resp.headers.get("content-type") or "").split(";")[0].strip().lower()
            if not ct.startswith("image/"):
                raise HTTPException(status_code=400, detail=f"Unexpected content type ({ct or 'unknown'})")
            if len(resp.content) > max_bytes:
                raise HTTPException(status_code=400, detail="Image too large (1 MB max)")
            return Response(
                content=resp.content,
                media_type=ct,
                headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"},
            )
    except SecurityPolicyError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
