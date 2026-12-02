from __future__ import annotations

import asyncio

import pytest

from app.schemas.common import AuthStatus
from app.services.email_forensics import parse_eml_bytes


def test_parse_phishing_eml_forensics(test_env):
    raw_eml = (
        b'From: "Microsoft Billing" <billing@secure-update365.net>\r\n'
        b"Reply-To: collector@evil-harvest.ru\r\n"
        b"Return-Path: <bounce@mailer-xyz.top>\r\n"
        b"Received: from relay1.bad.net by mx.corp.local; Tue, 07 Oct 2026 10:00:00 +0000\r\n"
        b"Authentication-Results: mx.corp.local; spf=fail; dkim=fail; dmarc=fail\r\n"
        b"Subject: Immediate account suspension within 24h\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n\r\n"
        b'<p>Verify now: <a href="http://login-microsoft-portal.xyz/auth.php">https://office.com/login</a></p>'
    )
    res = asyncio.run(parse_eml_bytes(raw_eml, enable_live_dns=False))

    assert res.present is True
    assert res.from_info.display_name == "Microsoft Billing"
    assert res.from_info.local_part == "billing"
    assert res.from_info.domain == "secure-update365.net"
    assert res.display_name_spoofing is True
    assert res.spoofed_brand_in_display_name == "Microsoft"
    assert res.reply_to_mismatch is True
    assert res.return_path_mismatch is True
    assert res.auth.spf == AuthStatus.FAIL
    assert res.auth.dkim == AuthStatus.FAIL
    assert res.auth.dmarc == AuthStatus.FAIL
    assert len(res.received_hops) == 1
    assert len(res.extracted_links) == 1
    assert res.extracted_links[0].anchor_href_mismatch is True
    assert res.latency_ms <= 50.0


def test_missing_auth_headers_marked_undefined(test_env):
    raw_eml = (
        b"From: user@legacy-domain.org\r\n"
        b"Subject: Legacy notice\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
        b"Hello, please review the attached memo."
    )
    res = asyncio.run(parse_eml_bytes(raw_eml, enable_live_dns=False))
    assert res.auth.spf == AuthStatus.UNDEFINED
    assert res.auth.dkim == AuthStatus.UNDEFINED
    assert res.auth.dmarc == AuthStatus.UNDEFINED


def test_executable_attachment_flagged_out_of_scope(test_env):
    raw_eml = (
        b"From: sender@example.com\r\n"
        b"Subject: Invoice\r\n"
        b"MIME-Version: 1.0\r\n"
        b'Content-Type: multipart/mixed; boundary="BOUNDARY"\r\n\r\n'
        b"--BOUNDARY\r\n"
        b"Content-Type: text/plain\r\n\r\nSee attachment.\r\n"
        b"--BOUNDARY\r\n"
        b'Content-Type: application/octet-stream; name="invoice_scan.exe"\r\n'
        b'Content-Disposition: attachment; filename="invoice_scan.exe"\r\n\r\n'
        b"MZ_FAKE_BINARY_PAYLOAD\r\n"
        b"--BOUNDARY--\r\n"
    )
    res = asyncio.run(parse_eml_bytes(raw_eml, enable_live_dns=False))
    assert res.out_of_scope_executable_attachments == ["invoice_scan.exe"]
    assert res.attachments[0].is_executable_out_of_scope is True


def test_malformed_eml_rejected(test_env):
    with pytest.raises(ValueError):
        asyncio.run(parse_eml_bytes(b"   ", enable_live_dns=False))
