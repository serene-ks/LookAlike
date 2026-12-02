from __future__ import annotations

import hashlib
import re
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from pathlib import Path
from urllib.parse import urlparse

from bs4 import BeautifulSoup

from app.core.logging import measure_latency_ms
from app.core.security import DANGEROUS_EXECUTABLE_EXTENSIONS
from app.schemas.email import (
    AttachmentInfo,
    EmailAddressInfo,
    EmailForensicsResult,
    ExtractedLink,
    ReceivedHop,
)
from app.services.auth_dns import enrich_with_dns_records, parse_auth_headers
from app.services.domain_analyzer import (
    detect_brand_in_text,
    extract_host,
    extract_registered_domain,
    load_brand_registry,
)

URL_REGEX = re.compile(r"https?://[^\s<>'\"()\[\]]+", re.IGNORECASE)
EMAIL_IN_TEXT_REGEX = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")


def _parse_address_field(raw_value: str | None) -> EmailAddressInfo:
    if not raw_value:
        return EmailAddressInfo()
    display_name, addr = parseaddr(raw_value)
    display_name = display_name.strip() or None
    addr = addr.strip().lower() or None
    if not addr or "@" not in addr:
        return EmailAddressInfo(display_name=display_name, address=addr)
    local_part, domain = addr.rsplit("@", 1)
    return EmailAddressInfo(
        display_name=display_name,
        address=addr,
        local_part=local_part,
        domain=domain,
        registered_domain=extract_registered_domain(domain) or None,
    )


def _parse_received_hops(headers: list[str]) -> list[ReceivedHop]:
    hops: list[ReceivedHop] = []
    for idx, raw in enumerate(reversed(headers), start=1):
        from_m = re.search(r"\bfrom\s+([^\s(;]+)", raw, re.IGNORECASE)
        by_m = re.search(r"\bby\s+([^\s(;]+)", raw, re.IGNORECASE)
        ts = raw.rsplit(";", 1)[-1].strip() if ";" in raw else None
        hops.append(
            ReceivedHop(
                hop_index=idx,
                raw=" ".join(raw.split()),
                from_host=from_m.group(1) if from_m else None,
                by_host=by_m.group(1) if by_m else None,
                timestamp=ts,
            )
        )
    return hops


def _extract_links_from_bodies(text_body: str, html_body: str) -> list[ExtractedLink]:
    links: list[ExtractedLink] = []
    seen_pairs: set[tuple[str, str | None]] = set()

    if html_body:
        soup = BeautifulSoup(html_body, "html.parser")
        for tag in soup.find_all("a", href=True):
            href = (tag.get("href") or "").strip()
            if not href.lower().startswith(("http://", "https://")):
                continue
            anchor_text = " ".join(tag.get_text(" ", strip=True).split()) or None
            url_host = extract_host(href) or None
            url_reg = extract_registered_domain(href) or None

            claimed_host: str | None = None
            mismatch = False
            if anchor_text:
                anchor_url_m = URL_REGEX.search(anchor_text)
                if anchor_url_m:
                    claimed_host = extract_host(anchor_url_m.group(0)) or None
                elif re.fullmatch(r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?:/\S*)?", anchor_text):
                    claimed_host = extract_host(anchor_text) or None

                if claimed_host and url_reg:
                    claimed_reg = extract_registered_domain(claimed_host)
                    if claimed_reg and claimed_reg != url_reg:
                        mismatch = True

            pair = (href, anchor_text)
            if pair not in seen_pairs:
                seen_pairs.add(pair)
                links.append(
                    ExtractedLink(
                        url=href,
                        anchor_text=anchor_text,
                        anchor_claimed_host=claimed_host,
                        url_host=url_host,
                        url_registered_domain=url_reg,
                        anchor_href_mismatch=mismatch,
                        source="html_anchor",
                    )
                )

    anchor_display_urls = {
        link.anchor_text.strip().rstrip(".,;:")
        for link in links
        if link.anchor_text and URL_REGEX.fullmatch(link.anchor_text.strip())
    }
    # Scan plaintext body (or HTML text outside <a> tags) for bare URLs
    html_without_anchors = ""
    if html_body:
        soup_bare = BeautifulSoup(html_body, "html.parser")
        for a_tag in soup_bare.find_all("a"):
            a_tag.decompose()
        html_without_anchors = soup_bare.get_text(" ", strip=True)

    combined_text = f"{text_body}\n{html_without_anchors}"
    for m in URL_REGEX.finditer(combined_text):
        url = m.group(0).rstrip(".,;:")
        if url in anchor_display_urls or any(link.url == url for link in links):
            continue
        parsed = urlparse(url)
        if not parsed.hostname:
            continue
        links.append(
            ExtractedLink(
                url=url,
                url_host=parsed.hostname.lower(),
                url_registered_domain=extract_registered_domain(parsed.hostname) or None,
                source="plaintext",
            )
        )

    return links


async def parse_eml_bytes(raw_bytes: bytes, enable_live_dns: bool = True) -> EmailForensicsResult:
    """Parse raw .eml bytes into RFC 5322 forensics, auth state, links, and attachments."""
    with measure_latency_ms() as timer:
        if not raw_bytes or not raw_bytes.strip():
            raise ValueError("Empty .eml payload.")

        msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)
        if not (msg.keys()):
            raise ValueError("Malformed email: no RFC 5322 headers found.")

        from_info = _parse_address_field(msg.get("From"))
        reply_to_info = _parse_address_field(msg.get("Reply-To"))
        return_path_info = _parse_address_field(msg.get("Return-Path"))

        if not from_info.address and not msg.get("Subject") and not msg.get("Received"):
            raise ValueError("Malformed email: missing core RFC 5322 headers (From/Subject/Received).")

        reply_to_mismatch = bool(
            reply_to_info.domain
            and from_info.registered_domain
            and reply_to_info.registered_domain != from_info.registered_domain
        )
        return_path_mismatch = bool(
            return_path_info.domain
            and from_info.registered_domain
            and return_path_info.registered_domain != from_info.registered_domain
        )

        # Display-name spoofing detection:
        # Case 1: Display name embeds a different email domain (e.g. "support@paypal.com" <x@evil.xyz>)
        # Case 2: Display name mentions a known brand whose official domains do not match sender domain
        brands = load_brand_registry()
        display_spoof = False
        spoofed_brand: str | None = None
        if from_info.display_name:
            embedded_email_m = EMAIL_IN_TEXT_REGEX.search(from_info.display_name)
            if embedded_email_m and from_info.registered_domain:
                embedded_reg = extract_registered_domain(embedded_email_m.group(1))
                if embedded_reg and embedded_reg != from_info.registered_domain:
                    display_spoof = True

            detected_brand = detect_brand_in_text(from_info.display_name, brands)
            if detected_brand and from_info.registered_domain:
                brand_entry = next((b for b in brands if b.name == detected_brand), None)
                if brand_entry and from_info.registered_domain not in brand_entry.official_registered_domains:
                    display_spoof = True
                    spoofed_brand = detected_brand

        # Body & Attachments extraction
        text_parts: list[str] = []
        html_parts: list[str] = []
        attachments: list[AttachmentInfo] = []
        out_of_scope_execs: list[str] = []

        if msg.is_multipart():
            for part in msg.walk():
                content_disp = str(part.get_content_disposition() or "").lower()
                filename = part.get_filename()
                ctype = part.get_content_type()
                if filename or content_disp == "attachment":
                    payload = part.get_payload(decode=True) or b""
                    fname = filename or "unnamed_attachment"
                    ext = Path(fname).suffix.lower()
                    is_exec = ext in DANGEROUS_EXECUTABLE_EXTENSIONS
                    if is_exec:
                        out_of_scope_execs.append(fname)
                    attachments.append(
                        AttachmentInfo(
                            filename=fname,
                            content_type=ctype,
                            size_bytes=len(payload),
                            sha256=hashlib.sha256(payload).hexdigest(),
                            is_executable_out_of_scope=is_exec,
                        )
                    )
                elif ctype == "text/plain":
                    try:
                        text_parts.append(part.get_content())
                    except Exception:
                        payload = part.get_payload(decode=True) or b""
                        text_parts.append(payload.decode("utf-8", errors="ignore"))
                elif ctype == "text/html":
                    try:
                        html_parts.append(part.get_content())
                    except Exception:
                        payload = part.get_payload(decode=True) or b""
                        html_parts.append(payload.decode("utf-8", errors="ignore"))
        else:
            ctype = msg.get_content_type()
            try:
                content = msg.get_content()
                body_str = content if isinstance(content, str) else str(content)
            except Exception:
                payload = msg.get_payload(decode=True) or b""
                body_str = payload.decode("utf-8", errors="ignore")
            if ctype == "text/html":
                html_parts.append(body_str)
            else:
                text_parts.append(body_str)

        text_body = "\n".join(text_parts).strip()
        html_body = "\n".join(html_parts).strip()
        if not text_body and html_body:
            text_body = " ".join(BeautifulSoup(html_body, "html.parser").get_text(" ", strip=True).split())

        links = _extract_links_from_bodies(text_body, html_body)

        auth_results_hdrs = [str(v) for v in (msg.get_all("Authentication-Results") or [])]
        received_spf_hdrs = [str(v) for v in (msg.get_all("Received-SPF") or [])]
        has_dkim_sig = bool(msg.get_all("DKIM-Signature"))
        auth_eval = parse_auth_headers(auth_results_hdrs, received_spf_hdrs, has_dkim_sig)
        auth_eval = await enrich_with_dns_records(
            auth_eval,
            sender_domain=from_info.domain,
            enable_live_dns=enable_live_dns,
        )

        forensic_flags: list[str] = []
        if display_spoof:
            forensic_flags.append(
                f"display_name_spoofing({spoofed_brand or 'embedded_domain_mismatch'})"
            )
        if reply_to_mismatch:
            forensic_flags.append(
                f"reply_to_mismatch({from_info.registered_domain} -> {reply_to_info.registered_domain})"
            )
        if return_path_mismatch:
            forensic_flags.append(
                f"return_path_mismatch({from_info.registered_domain} -> {return_path_info.registered_domain})"
            )
        if any(l.anchor_href_mismatch for l in links):
            forensic_flags.append("anchor_text_href_mismatch")
        for anomaly in auth_eval.anomalies:
            forensic_flags.append(anomaly)
        if out_of_scope_execs:
            forensic_flags.append(
                f"out_of_scope_executable_attachment({', '.join(out_of_scope_execs)})"
            )

        hops = _parse_received_hops([str(v) for v in (msg.get_all("Received") or [])])

        return EmailForensicsResult(
            present=True,
            message_id=str(msg.get("Message-ID")) if msg.get("Message-ID") else None,
            subject=str(msg.get("Subject")) if msg.get("Subject") else None,
            date=str(msg.get("Date")) if msg.get("Date") else None,
            from_info=from_info,
            reply_to=reply_to_info,
            return_path=return_path_info,
            reply_to_mismatch=reply_to_mismatch,
            return_path_mismatch=return_path_mismatch,
            display_name_spoofing=display_spoof,
            spoofed_brand_in_display_name=spoofed_brand,
            received_hops=hops,
            auth=auth_eval,
            extracted_links=links,
            attachments=attachments,
            out_of_scope_executable_attachments=out_of_scope_execs,
            text_body=text_body,
            html_body=html_body,
            forensic_flags=forensic_flags,
            latency_ms=timer["ms"],
        )
