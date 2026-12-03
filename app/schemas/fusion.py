from __future__ import annotations

from pydantic import BaseModel, Field

from app.schemas.common import SeverityLevel, SignalStatus


class RadarMetrics(BaseModel):
    email_forensics: float = Field(default=0.0, ge=0.0, le=100.0)
    domain_consistency: float = Field(default=0.0, ge=0.0, le=100.0)
    nlp_coercion: float = Field(default=0.0, ge=0.0, le=100.0)
    visual_spoofing: float = Field(default=0.0, ge=0.0, le=100.0)
    credential_harvesting: float = Field(default=0.0, ge=0.0, le=100.0)


class EvidenceSignalItem(BaseModel):
    signal_id: str
    modality: str  # email | dns_auth | domain | nlp | web_behavior | vision | cross_modal
    status: SignalStatus
    weight: float
    contribution: float
    summary: str


class EvidenceConfidenceBoundary(BaseModel):
    """Differentiates detected malicious evidence from missing/undefined evidence (Synopsis 6.2)."""

    detected_malicious_count: int = 0
    clean_signal_count: int = 0
    missing_or_undefined_count: int = 0
    out_of_scope_count: int = 0
    modalities_evaluated: list[str] = Field(default_factory=list)
    modalities_missing: list[str] = Field(default_factory=list)
    evidence_completeness: float = Field(ge=0.0, le=1.0)
    calibrated_confidence: float = Field(ge=0.0, le=1.0)
    boundary_note: str = (
        "Missing or Undefined signals (e.g. absent SPF/DKIM or offline DNS/screenshot) "
        "are never treated as affirmative proof of legitimacy."
    )


class ThreatFusionResult(BaseModel):
    threat_score: int = Field(ge=0, le=100)
    severity: SeverityLevel
    primary_classification: str  # e.g. "Credential Harvesting Phishing" | "Brand Spoofing Attempt" | "Suspicious" | "Benign"
    corroboration_bonus: float = 0.0
    corroborated_factors: list[str] = Field(default_factory=list)
    radar_metrics: RadarMetrics = Field(default_factory=RadarMetrics)
    signals: list[EvidenceSignalItem] = Field(default_factory=list)
    confidence_boundary: EvidenceConfidenceBoundary
    threat_class_boundary_warnings: list[str] = Field(default_factory=list)
