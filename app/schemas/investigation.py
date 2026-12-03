from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from app.schemas.common import AnalystVerdict, JourneyType
from app.schemas.domain import DomainAnalysisResult
from app.schemas.email import EmailForensicsResult
from app.schemas.fusion import ThreatFusionResult
from app.schemas.nlp import NLPIntentResult
from app.schemas.story import AttackStoryResult
from app.schemas.vision import VisionAnalysisResult
from app.schemas.web import WebSandboxResult


class InvestigationJsonRequest(BaseModel):
    """JSON payload for URL, raw EML text, HTML snapshot, or multimodal analysis."""

    raw_eml: str | None = Field(default=None, description="Raw RFC 5322 .eml email content")
    target_url: str | None = Field(default=None, description="Suspicious URL to inspect")
    html_content: str | None = Field(default=None, description="Optional captured HTML DOM for static/offline inspection")
    screenshot_base64: str | None = Field(default=None, description="Optional base64-encoded PNG/JPEG webpage screenshot")
    analyst_notes: str | None = Field(default=None, description="Optional context submitted by analyst")
    enable_live_dns: bool = True
    enable_web_sandbox: bool = True
    enable_slm: bool = True


class InvestigationSummary(BaseModel):
    investigation_id: str
    created_at: datetime
    journey_type: JourneyType
    threat_score: int
    severity: str
    primary_classification: str
    subject_or_target: str
    verdict: AnalystVerdict
    total_latency_ms: float


class InvestigationReport(BaseModel):
    investigation_id: str
    created_at: datetime
    journey_type: JourneyType
    verdict: AnalystVerdict = AnalystVerdict.PENDING_TRIAGE
    analyst_notes: str | None = None

    email_forensics: EmailForensicsResult = Field(default_factory=EmailForensicsResult)
    domain_analysis: DomainAnalysisResult = Field(default_factory=DomainAnalysisResult)
    nlp_intent: NLPIntentResult = Field(default_factory=NLPIntentResult)
    web_sandbox: WebSandboxResult = Field(default_factory=WebSandboxResult)
    vision_analysis: VisionAnalysisResult = Field(default_factory=VisionAnalysisResult)
    threat_fusion: ThreatFusionResult
    attack_story: AttackStoryResult

    total_latency_ms: float
    within_latency_sla: bool
    latency_breakdown_ms: dict[str, float] = Field(default_factory=dict)


class VerdictUpdateRequest(BaseModel):
    verdict: AnalystVerdict
    analyst_notes: str | None = None
    analyst_id: str | None = "soc-analyst"


class VerdictUpdateResponse(BaseModel):
    investigation_id: str
    verdict: AnalystVerdict
    analyst_notes: str | None = None
    updated_at: datetime


class EvaluationResponse(BaseModel):
    status: str
    dataset_size: int
    metrics: dict[str, Any]
