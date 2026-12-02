from __future__ import annotations

from pydantic import BaseModel, Field


class RedirectHop(BaseModel):
    step: int
    url: str
    status_code: int | None = None
    host: str | None = None
    registered_domain: str | None = None


class FormActionInfo(BaseModel):
    form_index: int
    raw_action: str
    resolved_action_url: str | None = None
    action_host: str | None = None
    action_registered_domain: str | None = None
    method: str = "GET"
    has_password_input: bool = False
    has_username_or_email_input: bool = False
    has_otp_or_pin_input: bool = False
    input_names: list[str] = Field(default_factory=list)
    submit_button_labels: list[str] = Field(default_factory=list)
    is_cross_domain_submission: bool = False
    diverges_from_brand_domain: bool = False


class WebSandboxResult(BaseModel):
    present: bool = False
    capture_status: str = "UNDEFINED"  # CAPTURED | STATIC_HTML | OFFLINE_SKIPPED | BLOCKED_POLICY | ERROR | UNDEFINED
    capture_error: str | None = None
    initial_url: str | None = None
    final_url: str | None = None
    final_host: str | None = None
    final_registered_domain: str | None = None
    page_title: str | None = None
    redirect_chain: list[RedirectHop] = Field(default_factory=list)
    cross_domain_redirect: bool = False
    is_credential_requiring_page: bool = False
    forms: list[FormActionInfo] = Field(default_factory=list)
    external_credential_submission: bool = False
    external_submission_targets: list[str] = Field(default_factory=list)
    screenshot_id: str | None = None
    screenshot_path: str | None = None
    page_text_snippet: str | None = None
    flags: list[str] = Field(default_factory=list)
    latency_ms: float = 0.0
