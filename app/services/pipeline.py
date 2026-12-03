from __future__ import annotations

import asyncio
import base64
import uuid
from datetime import datetime, timezone

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.logging import measure_latency_ms
from app.db.models import InvestigationRecord, SystemConfigRecord
from app.schemas.common import AnalystVerdict, JourneyType, SeverityLevel
from app.schemas.domain import DomainAnalysisResult
from app.schemas.email import EmailForensicsResult
from app.schemas.investigation import InvestigationReport
from app.schemas.nlp import NLPIntentResult
from app.schemas.vision import VisionAnalysisResult
from app.schemas.web import WebSandboxResult
from app.services.domain_analyzer import analyze_domains_and_consistency, detect_brand_in_text
from app.services.email_forensics import parse_eml_bytes
from app.services.nlp_engine import get_nlp_engine
from app.services.slm_story import generate_attack_story
from app.services.threat_fusion import fuse_multimodal_evidence
from app.services.vision_engine import get_vision_engine
from app.services.web_sandbox import run_web_sandbox


def _decode_screenshot_base64(data: str | None) -> bytes | None:
    if not data:
        return None
    raw = data.strip()
    if "," in raw and raw.startswith("data:"):
        raw = raw.split(",", 1)[1]
    try:
        return base64.b64decode(raw, validate=True)
    except Exception as exc:
        raise ValueError("Invalid base64 screenshot payload.") from exc


async def run_investigation_pipeline(
    db: AsyncSession,
    raw_eml_bytes: bytes | None = None,
    target_url: str | None = None,
    html_content: str | None = None,
    screenshot_bytes: bytes | None = None,
    screenshot_base64: str | None = None,
    analyst_notes: str | None = None,
    enable_live_dns: bool = True,
    enable_web_sandbox: bool = True,
    enable_slm: bool = True,
) -> InvestigationReport:
    """Execute LookAlike's multimodal phishing investigation pipeline (Journeys 1, 2, 3)."""
    settings = get_settings()
    if screenshot_bytes is None and screenshot_base64:
        screenshot_bytes = _decode_screenshot_base64(screenshot_base64)

    if not any([raw_eml_bytes, target_url, html_content, screenshot_bytes]):
        raise ValueError("At least one artifact (.eml, target_url, html_content, or screenshot) must be supplied.")

    with measure_latency_ms() as total_timer:
        # Determine Journey type
        has_email = bool(raw_eml_bytes)
        has_web = bool(target_url or html_content or screenshot_bytes)
        if has_email and has_web:
            journey = JourneyType.MULTIMODAL
        elif has_email:
            journey = JourneyType.EMAIL
        else:
            journey = JourneyType.WEBPAGE

        # Step 1: Email Forensics (if .eml provided)
        email_res = EmailForensicsResult(present=False)
        if raw_eml_bytes:
            if len(raw_eml_bytes) > settings.max_eml_bytes:
                raise ValueError(f".eml exceeds maximum allowed size ({settings.max_eml_bytes} bytes).")
            email_res = await parse_eml_bytes(raw_eml_bytes, enable_live_dns=enable_live_dns)
            # If user didn't supply explicit target_url, inspect first suspicious/extracted link
            if not target_url and email_res.extracted_links:
                target_url = email_res.extracted_links[0].url
                journey = JourneyType.MULTIMODAL if has_email else JourneyType.WEBPAGE

        claimed_brand_hint = email_res.spoofed_brand_in_display_name or detect_brand_in_text(
            f"{email_res.from_info.display_name or ''} {email_res.subject or ''}"
        )

        # Step 2: Parallel Feature Extraction (NLP Intent + Sandboxed Web Rendering)
        nlp_engine = get_nlp_engine()

        async def _run_nlp() -> NLPIntentResult:
            if email_res.present:
                return nlp_engine.analyze(subject=email_res.subject, body_text=email_res.text_body)
            return NLPIntentResult(present=False)

        nlp_task = asyncio.create_task(_run_nlp())
        web_task = asyncio.create_task(
            run_web_sandbox(
                target_url=target_url,
                html_content=html_content,
                claimed_brand=claimed_brand_hint,
                enable_live_capture=enable_web_sandbox,
            )
        )
        nlp_res, (web_res, captured_shot) = await asyncio.gather(nlp_task, web_task)

        # If webpage text was captured and no email NLP ran, analyze landing page copy too
        if not nlp_res.present and web_res.page_text_snippet:
            nlp_res = nlp_engine.analyze(subject=web_res.page_title, body_text=web_res.page_text_snippet)

        # Step 3: Domain & Email-to-URL Consistency + Computer Vision (on screenshot)
        effective_screenshot = screenshot_bytes or captured_shot
        if effective_screenshot and len(effective_screenshot) > settings.max_image_bytes:
            raise ValueError(f"Screenshot exceeds maximum allowed size ({settings.max_image_bytes} bytes).")

        domain_res: DomainAnalysisResult = analyze_domains_and_consistency(
            email_result=email_res if email_res.present else None,
            target_url=target_url,
            final_landing_url=web_res.final_url,
        )

        vision_engine = get_vision_engine()
        vision_res: VisionAnalysisResult = vision_engine.analyze(
            image_bytes=effective_screenshot,
            landing_url=web_res.final_url or target_url,
            page_title=web_res.page_title,
            page_text=web_res.page_text_snippet,
            dom_has_crp=web_res.is_credential_requiring_page,
            expected_brand_hint=claimed_brand_hint,
        )

        # Step 4: Cross-Modal Threat Fusion & Scoring
        fusion_res = fuse_multimodal_evidence(
            email_res=email_res,
            domain_res=domain_res,
            nlp_res=nlp_res,
            web_res=web_res,
            vision_res=vision_res,
        )

        # Apply persisted analyst sensitivity offset (-5..+5 -> -25..+25 pts) if configured
        cfg_row = await db.get(SystemConfigRecord, "sensitivity_offset")
        if cfg_row and cfg_row.value:
            try:
                offset = int(cfg_row.value)
            except ValueError:
                offset = 0
            if offset != 0:
                adj = max(0, min(100, fusion_res.threat_score + offset * 5))
                fusion_res.threat_score = adj
                if adj >= 85:
                    fusion_res.severity = SeverityLevel.CRITICAL
                elif adj >= 70:
                    fusion_res.severity = SeverityLevel.HIGH
                elif adj >= 45:
                    fusion_res.severity = SeverityLevel.MEDIUM
                elif adj >= 25:
                    fusion_res.severity = SeverityLevel.LOW
                else:
                    fusion_res.severity = SeverityLevel.BENIGN

        # Step 5: Local SLM Attack Story & Evidence Graph
        story_res = await generate_attack_story(
            email_res=email_res,
            domain_res=domain_res,
            nlp_res=nlp_res,
            web_res=web_res,
            vision_res=vision_res,
            fusion=fusion_res,
            enable_slm=enable_slm,
        )

    inv_id = f"INV-{uuid.uuid4().hex[:12].upper()}"
    created_at = datetime.now(timezone.utc)

    sla_ms = (
        settings.email_latency_budget_ms
        if journey == JourneyType.EMAIL
        else (
            settings.vision_latency_budget_ms
            if journey == JourneyType.WEBPAGE
            else settings.total_latency_budget_ms
        )
    )

    report = InvestigationReport(
        investigation_id=inv_id,
        created_at=created_at,
        journey_type=journey,
        verdict=AnalystVerdict.PENDING_TRIAGE,
        analyst_notes=analyst_notes,
        email_forensics=email_res,
        domain_analysis=domain_res,
        nlp_intent=nlp_res,
        web_sandbox=web_res,
        vision_analysis=vision_res,
        threat_fusion=fusion_res,
        attack_story=story_res,
        total_latency_ms=total_timer["ms"],
        within_latency_sla=total_timer["ms"] <= sla_ms,
        latency_breakdown_ms={
            "email_forensics_ms": email_res.latency_ms,
            "domain_analysis_ms": domain_res.latency_ms,
            "nlp_intent_ms": nlp_res.latency_ms,
            "web_sandbox_ms": web_res.latency_ms,
            "vision_analysis_ms": vision_res.latency_ms,
            "attack_story_ms": story_res.latency_ms,
            "total_ms": total_timer["ms"],
        },
    )

    subject_or_target = (
        email_res.subject
        or web_res.final_url
        or target_url
        or "Uploaded Screenshot Artifact"
    )[:500]

    record = InvestigationRecord(
        id=inv_id,
        created_at=created_at,
        updated_at=created_at,
        journey_type=journey.value,
        threat_score=fusion_res.threat_score,
        severity=fusion_res.severity.value,
        primary_classification=fusion_res.primary_classification,
        subject_or_target=subject_or_target,
        verdict=AnalystVerdict.PENDING_TRIAGE.value,
        analyst_notes=analyst_notes,
        total_latency_ms=total_timer["ms"],
        screenshot_id=web_res.screenshot_id,
        annotated_screenshot_id=vision_res.annotated_screenshot_id,
        report_json=report.model_dump_json(),
    )
    db.add(record)
    await db.commit()

    return report
