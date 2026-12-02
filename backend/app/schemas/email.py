from __future__ import annotations

from pydantic import BaseModel, Field

from app.schemas.common import AuthStatus


class EmailAddressInfo(BaseModel):
    display_name: str | None = None
    address: str | None = None
    local_part: str | None = None
    domain: str | None = None
    registered_domain: str | None = None


class ReceivedHop(BaseModel):
    hop_index: int
    raw: str
    from_host: str | None = None
    by_host: str | None = None
    timestamp: str | None = None


class ExtractedLink(BaseModel):
    url: str
    anchor_text: str | None = None
    anchor_claimed_host: str | None = None
    url_host: str | None = None
    url_registered_domain: str | None = None
    anchor_href_mismatch: bool = False
    source: str = "body"  # html_anchor | plaintext | header


class AttachmentInfo(BaseModel):
    filename: str
    content_type: str
    size_bytes: int
    sha256: str
    is_executable_out_of_scope: bool = False


class AuthEvaluation(BaseModel):
    spf: AuthStatus = AuthStatus.UNDEFINED
    dkim: AuthStatus = AuthStatus.UNDEFINED
    dmarc: AuthStatus = AuthStatus.UNDEFINED
    spf_dns_record: str | None = None
    dmarc_dns_record: str | None = None
    dns_lookup_performed: bool = False
    dns_lookup_error: str | None = None
    header_auth_results_raw: list[str] = Field(default_factory=list)
    anomalies: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class EmailForensicsResult(BaseModel):
    present: bool = False
    message_id: str | None = None
    subject: str | None = None
    date: str | None = None
    from_info: EmailAddressInfo = Field(default_factory=EmailAddressInfo)
    reply_to: EmailAddressInfo = Field(default_factory=EmailAddressInfo)
    return_path: EmailAddressInfo = Field(default_factory=EmailAddressInfo)
    reply_to_mismatch: bool = False
    return_path_mismatch: bool = False
    display_name_spoofing: bool = False
    spoofed_brand_in_display_name: str | None = None
    received_hops: list[ReceivedHop] = Field(default_factory=list)
    auth: AuthEvaluation = Field(default_factory=AuthEvaluation)
    extracted_links: list[ExtractedLink] = Field(default_factory=list)
    attachments: list[AttachmentInfo] = Field(default_factory=list)
    out_of_scope_executable_attachments: list[str] = Field(default_factory=list)
    text_body: str = ""
    html_body: str = ""
    forensic_flags: list[str] = Field(default_factory=list)
    latency_ms: float = 0.0
