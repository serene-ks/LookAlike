from __future__ import annotations

from pydantic import BaseModel, Field


class AttackStoryStage(BaseModel):
    stage_number: int
    stage_name: str
    concrete_evidence: str
    forensic_interpretation: str
    severity: str = "INFO"  # INFO | LOW | MEDIUM | HIGH | CRITICAL | UNDEFINED
    observed: bool = True


class EvidenceGraphNode(BaseModel):
    id: str
    label: str
    node_type: str  # sender | auth | message | link | domain | brand | form | action | objective
    risk_level: str = "INFO"
    metadata: dict[str, str | float | bool | None] = Field(default_factory=dict)


class EvidenceGraphEdge(BaseModel):
    source: str
    target: str
    relation: str
    suspicious: bool = False


class EvidenceGraph(BaseModel):
    nodes: list[EvidenceGraphNode] = Field(default_factory=list)
    edges: list[EvidenceGraphEdge] = Field(default_factory=list)


class AttackStoryResult(BaseModel):
    generator_backend: str = "deterministic_grounded"  # ollama_slm | deterministic_grounded
    model_name: str | None = None
    privacy_guaranteed_local: bool = True
    headline: str
    narrative_summary: str
    stages: list[AttackStoryStage] = Field(default_factory=list)
    evidence_graph: EvidenceGraph = Field(default_factory=EvidenceGraph)
    recommended_actions: list[str] = Field(default_factory=list)
    latency_ms: float = 0.0
