from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class LinguisticSpan(BaseModel):
    category: str  # urgency | coercion | credential_prompt | financial_prompt
    phrase: str
    weight: float


class NLPIntentResult(BaseModel):
    present: bool = False
    model_backend: str = "calibrated_local_classifier"  # distilbert_phishing | onnx_deberta | calibrated_local_classifier
    urgency_score: float = Field(default=0.0, ge=0.0, le=1.0)
    coercion_score: float = Field(default=0.0, ge=0.0, le=1.0)
    credential_prompt_score: float = Field(default=0.0, ge=0.0, le=1.0)
    financial_prompt_score: float = Field(default=0.0, ge=0.0, le=1.0)
    overall_nlp_risk: float = Field(default=0.0, ge=0.0, le=1.0)
    intent_label: str = "BENIGN_INFORMATIONAL"
    evidence_spans: list[LinguisticSpan] = Field(default_factory=list)
    distilbert_prediction: str | None = None
    distilbert_confidence: float | None = None
    evidence_phrases: list[dict[str, Any]] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    latency_ms: float = 0.0
