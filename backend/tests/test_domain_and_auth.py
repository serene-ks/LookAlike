from __future__ import annotations

import asyncio

import pytest

from app.core.security import SecurityPolicyError, validate_local_slm_url, validate_target_url
from app.services.domain_analyzer import analyze_domains_and_consistency, analyze_single_domain
from app.services.email_forensics import parse_eml_bytes


def test_typosquatting_and_homoglyph_detection(test_env):
    typo = analyze_single_domain("https://paypa1.com/signin")
    assert typo.typosquat_match is not None
    assert typo.typosquat_match.target_brand == "PayPal"
    assert typo.typosquat_match.is_lookalike is True

    combo = analyze_single_domain("http://login-microsoft-portal.xyz/auth.php")
    assert combo.typosquat_match is not None
    assert combo.typosquat_match.target_brand == "Microsoft"
    assert combo.typosquat_match.is_lookalike is True
    assert combo.risky_tld is True

    # Cyrillic 'а' (\u0430) homoglyph in paypal.com
    homoglyph = analyze_single_domain("https://p\u0430ypal.com/login")
    assert homoglyph.has_homoglyph is True
    assert homoglyph.typosquat_match is not None
    assert homoglyph.typosquat_match.is_lookalike is True
    assert homoglyph.typosquat_match.technique == "homoglyph"


def test_high_entropy_subdomain_flagged(test_env):
    res = analyze_single_domain("https://x9k2m8q4v7z1p5w3.auth-login-check.xyz/verify")
    assert res.high_entropy_subdomain is True
    assert any("high_entropy_or_deep_subdomain" in f for f in res.flags)


def test_email_to_url_consistency_mismatch_and_consistent(test_env):
    phish_eml = (
        b'From: "Microsoft Billing" <billing@secure-update365.net>\r\n'
        b"Subject: Action Required\r\n"
        b"Content-Type: text/html\r\n\r\n"
        b'<a href="http://login-microsoft-portal.xyz/auth.php">https://office.com/login</a>'
    )
    email_res = asyncio.run(parse_eml_bytes(phish_eml, enable_live_dns=False))
    dom_res = analyze_domains_and_consistency(email_result=email_res)
    assert dom_res.email_url_consistency.consistency_status == "MISMATCH_DETECTED"
    assert dom_res.email_url_consistency.anchor_text_mismatch_count == 1
    assert dom_res.email_url_consistency.brand_to_destination_mismatch is True

    legit_eml = (
        b'From: "Microsoft" <no-reply@microsoft.com>\r\n'
        b"Subject: Security summary\r\n"
        b"Content-Type: text/html\r\n\r\n"
        b'<a href="https://office.com/login">https://office.com/login</a>'
    )
    legit_parsed = asyncio.run(parse_eml_bytes(legit_eml, enable_live_dns=False))
    legit_dom = analyze_domains_and_consistency(email_result=legit_parsed)
    assert legit_dom.email_url_consistency.consistency_status == "CONSISTENT"


def test_ssrf_and_local_slm_privacy_guards():
    with pytest.raises(SecurityPolicyError):
        validate_target_url("http://127.0.0.1:8080/admin")
    with pytest.raises(SecurityPolicyError):
        validate_target_url("http://169.254.169.254/latest/meta-data/")
    with pytest.raises(SecurityPolicyError):
        validate_target_url("file:///etc/passwd")

    assert validate_local_slm_url("http://localhost:11434")
    with pytest.raises(SecurityPolicyError):
        validate_local_slm_url("https://api.openai.com/v1")
