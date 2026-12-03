from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class NLPAnalyzeRequest(BaseModel):
    subject: str | None = None
    text: str = Field(min_length=1)


class DomainCheckRequest(BaseModel):
    domain_or_url: str = Field(min_length=1)


class PolicyUpsertRequest(BaseModel):
    domain: str = Field(min_length=1)
    policy_type: Literal["QUARANTINED", "WHITELISTED", "FALSE_POSITIVE"]
    investigation_id: str | None = None
    reason: str | None = None
    created_by: str = "soc-analyst"


class PolicyRecordResponse(BaseModel):
    domain: str
    policy_type: str
    investigation_id: str | None = None
    reason: str | None = None
    created_by: str
    created_at: datetime
    updated_at: datetime


class SettingUpdateRequest(BaseModel):
    sensitivity_offset: int = Field(default=0, ge=-5, le=5)


class VisionAnalyzeRequest(BaseModel):
    image_base64: str = Field(min_length=1)
    reference_image_base64: str | None = None
    landing_url: str | None = None
    page_title: str | None = None
