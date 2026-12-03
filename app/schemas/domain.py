from __future__ import annotations

from pydantic import BaseModel, Field


class TyposquatMatch(BaseModel):
    inspected_domain: str
    target_brand: str
    official_domain: str
    technique: str  # levenshtein | homoglyph | punycode | combosquat | exact_official
    edit_distance: int
    similarity_score: float = Field(ge=0.0, le=1.0)
    is_lookalike: bool


class DomainRecordDetail(BaseModel):
    url_or_domain: str
    host: str
    subdomain: str | None = None
    registered_domain: str
    tld: str | None = None
    subdomain_entropy: float = 0.0
    high_entropy_subdomain: bool = False
    is_ip_literal: bool = False
    has_punycode: bool = False
    has_homoglyph: bool = False
    has_at_obfuscation: bool = False
    risky_tld: bool = False
    dns_resolves: bool | None = None
    typosquat_match: TyposquatMatch | None = None
    domain_risk_score: float = Field(default=0.0, ge=0.0, le=1.0)
    flags: list[str] = Field(default_factory=list)


class EmailUrlConsistencyResult(BaseModel):
    evaluated: bool = False
    sender_domain: str | None = None
    sender_claimed_brand: str | None = None
    destination_domain: str | None = None
    anchor_text_mismatch_count: int = 0
    sender_to_url_domain_mismatch: bool = False
    brand_to_destination_mismatch: bool = False
    consistency_status: str = "UNDEFINED"  # CONSISTENT | MISMATCH_DETECTED | UNDEFINED
    findings: list[str] = Field(default_factory=list)


class DomainAnalysisResult(BaseModel):
    present: bool = False
    sender_domain_detail: DomainRecordDetail | None = None
    url_domains: list[DomainRecordDetail] = Field(default_factory=list)
    primary_target_domain: DomainRecordDetail | None = None
    email_url_consistency: EmailUrlConsistencyResult = Field(default_factory=EmailUrlConsistencyResult)
    max_domain_risk_score: float = Field(default=0.0, ge=0.0, le=1.0)
    flags: list[str] = Field(default_factory=list)
    latency_ms: float = 0.0
