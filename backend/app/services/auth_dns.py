from __future__ import annotations

import asyncio
import re

import dns.asyncresolver
import dns.exception

from app.core.config import get_settings
from app.schemas.common import AuthStatus
from app.schemas.email import AuthEvaluation

_STATUS_MAP = {
    "pass": AuthStatus.PASS,
    "fail": AuthStatus.FAIL,
    "hardfail": AuthStatus.FAIL,
    "softfail": AuthStatus.SOFTFAIL,
    "neutral": AuthStatus.NEUTRAL,
    "none": AuthStatus.NONE,
    "temperror": AuthStatus.TEMPERROR,
    "permerror": AuthStatus.PERMERROR,
}


def _parse_verdict(token: str | None) -> AuthStatus:
    if not token:
        return AuthStatus.UNDEFINED
    return _STATUS_MAP.get(token.strip().lower(), AuthStatus.UNDEFINED)


def parse_auth_headers(
    auth_results_headers: list[str],
    received_spf_headers: list[str],
    has_dkim_signature: bool,
) -> AuthEvaluation:
    """Parse RFC 8601 Authentication-Results & Received-SPF headers; missing -> Undefined."""
    evaluation = AuthEvaluation(header_auth_results_raw=auth_results_headers)

    for header in auth_results_headers:
        lowered = header.lower()
        spf_m = re.search(r"\bspf\s*=\s*(pass|fail|hardfail|softfail|neutral|none|temperror|permerror)", lowered)
        if spf_m and evaluation.spf == AuthStatus.UNDEFINED:
            evaluation.spf = _parse_verdict(spf_m.group(1))

        dkim_m = re.search(r"\bdkim\s*=\s*(pass|fail|neutral|none|temperror|permerror)", lowered)
        if dkim_m and evaluation.dkim == AuthStatus.UNDEFINED:
            evaluation.dkim = _parse_verdict(dkim_m.group(1))

        dmarc_m = re.search(r"\bdmarc\s*=\s*(pass|fail|bestguesspass|none|temperror|permerror)", lowered)
        if dmarc_m and evaluation.dmarc == AuthStatus.UNDEFINED:
            val = dmarc_m.group(1)
            evaluation.dmarc = AuthStatus.PASS if val == "bestguesspass" else _parse_verdict(val)

    # Fallback to Received-SPF if Authentication-Results lacked SPF
    if evaluation.spf == AuthStatus.UNDEFINED:
        for spf_hdr in received_spf_headers:
            m = re.match(r"^\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b", spf_hdr.lower())
            if m:
                evaluation.spf = _parse_verdict(m.group(1))
                break

    if evaluation.dkim == AuthStatus.UNDEFINED and not has_dkim_signature:
        evaluation.notes.append("No DKIM-Signature or Authentication-Results DKIM verdict present (Undefined).")

    for proto, status in (("SPF", evaluation.spf), ("DKIM", evaluation.dkim), ("DMARC", evaluation.dmarc)):
        if status in {AuthStatus.FAIL, AuthStatus.SOFTFAIL}:
            evaluation.anomalies.append(f"{proto} authentication {status.value}")
        elif status == AuthStatus.UNDEFINED:
            evaluation.notes.append(f"{proto} verdict absent in headers; represented as Undefined.")

    return evaluation


async def enrich_with_dns_records(
    evaluation: AuthEvaluation,
    sender_domain: str | None,
    enable_live_dns: bool = True,
) -> AuthEvaluation:
    """Perform bounded-timeout async DNS TXT lookups for SPF and DMARC with graceful offline fallback."""
    settings = get_settings()
    if not sender_domain or not enable_live_dns or not settings.dns_lookup_enabled:
        return evaluation

    resolver = dns.asyncresolver.Resolver(configure=True)
    resolver.lifetime = settings.dns_timeout_seconds
    resolver.timeout = settings.dns_timeout_seconds

    async def _query_txt(qname: str) -> list[str]:
        answers = await asyncio.wait_for(
            resolver.resolve(qname, "TXT"),
            timeout=settings.dns_timeout_seconds,
        )
        return [b"".join(rdata.strings).decode("utf-8", errors="ignore") for rdata in answers]

    try:
        evaluation.dns_lookup_performed = True
        spf_txts, dmarc_txts = await asyncio.gather(
            _query_txt(sender_domain),
            _query_txt(f"_dmarc.{sender_domain}"),
            return_exceptions=True,
        )

        if isinstance(spf_txts, list):
            for txt in spf_txts:
                if txt.lower().startswith("v=spf1"):
                    evaluation.spf_dns_record = txt
                    break
            if not evaluation.spf_dns_record:
                evaluation.anomalies.append(f"Domain {sender_domain} publishes no SPF DNS TXT record.")
        elif isinstance(spf_txts, Exception):
            evaluation.notes.append(f"SPF DNS lookup unavailable ({type(spf_txts).__name__}).")

        if isinstance(dmarc_txts, list):
            for txt in dmarc_txts:
                if txt.lower().startswith("v=dmarc1"):
                    evaluation.dmarc_dns_record = txt
                    break
            if not evaluation.dmarc_dns_record:
                evaluation.anomalies.append(f"Domain {sender_domain} publishes no DMARC policy (_dmarc).")
        elif isinstance(dmarc_txts, Exception):
            evaluation.notes.append(f"DMARC DNS lookup unavailable ({type(dmarc_txts).__name__}).")

    except (dns.exception.DNSException, asyncio.TimeoutError, OSError) as exc:
        evaluation.dns_lookup_error = str(exc) or type(exc).__name__
        evaluation.notes.append("Live DNS lookup timed out or offline; relying on header evidence.")

    return evaluation
