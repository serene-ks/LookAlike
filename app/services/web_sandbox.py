from __future__ import annotations

import uuid
from pathlib import Path
from urllib.parse import urljoin

import httpx
from bs4 import BeautifulSoup

from app.core.config import get_settings
from app.core.logging import get_logger, measure_latency_ms
from app.core.security import SecurityPolicyError, validate_target_url
from app.schemas.web import FormActionInfo, RedirectHop, WebSandboxResult
from app.services.domain_analyzer import (
    BrandEntry,
    extract_host,
    extract_registered_domain,
    load_brand_registry,
)

logger = get_logger(__name__)


def inspect_dom_forms(
    html_content: str,
    base_url: str | None = None,
    claimed_brand: str | None = None,
) -> tuple[bool, list[FormActionInfo], bool, list[str], str | None, str | None]:
    """Parse HTML DOM for Credential-Requiring Page (CRP) traits and cross-domain <form action>."""
    if not html_content:
        return False, [], False, [], None, None

    soup = BeautifulSoup(html_content, "html.parser")
    page_title = soup.title.get_text(" ", strip=True) if soup.title else None
    text_snippet = " ".join(soup.get_text(" ", strip=True).split())[:500] or None

    base_reg = extract_registered_domain(base_url) if base_url else ""
    brands: list[BrandEntry] = load_brand_registry()
    claimed_official_regs: set[str] = set()
    if claimed_brand:
        entry = next((b for b in brands if b.name.lower() == claimed_brand.lower()), None)
        if entry:
            claimed_official_regs = entry.official_registered_domains

    forms_info: list[FormActionInfo] = []
    any_crp = False
    external_submission = False
    external_targets: list[str] = []

    for idx, form in enumerate(soup.find_all("form")):
        raw_action = (form.get("action") or "").strip()
        method = (form.get("method") or "GET").strip().upper()
        resolved_action = urljoin(base_url, raw_action) if (base_url and raw_action) else (raw_action or base_url)
        action_host = extract_host(resolved_action) if resolved_action else None
        action_reg = extract_registered_domain(resolved_action) if resolved_action else None

        inputs = form.find_all(["input", "button"])
        input_names: list[str] = []
        submit_labels: list[str] = []
        has_password = False
        has_user = False
        has_otp = False

        for el in inputs:
            tag_name = el.name.lower()
            itype = (el.get("type") or "").lower()
            iname = (el.get("name") or el.get("id") or "").lower()
            placeholder = (el.get("placeholder") or "").lower()
            aria = (el.get("aria-label") or "").lower()
            combined = f"{itype} {iname} {placeholder} {aria}"

            if iname:
                input_names.append(iname)

            if itype == "password" or any(k in combined for k in ("password", "passwd", "passcode")):
                has_password = True
            if itype == "email" or any(k in combined for k in ("email", "user", "login", "account", "uname")):
                has_user = True
            if any(k in combined for k in ("otp", "mfa", "2fa", "token", "pin", "verification code")):
                has_otp = True

            if tag_name == "button" or itype in {"submit", "button"}:
                lbl = el.get_text(" ", strip=True) or (el.get("value") or "")
                if lbl:
                    submit_labels.append(lbl.strip())

        is_cred_form = has_password or (has_user and has_otp) or (
            has_user and any(k in " ".join(submit_labels).lower() for k in ("sign in", "log in", "login", "verify", "continue"))
        )
        if is_cred_form:
            any_crp = True

        cross_domain = bool(
            is_cred_form
            and action_reg
            and base_reg
            and action_reg != base_reg
        )
        diverges_brand = bool(
            is_cred_form
            and action_reg
            and claimed_official_regs
            and action_reg not in claimed_official_regs
        )

        if cross_domain or diverges_brand:
            external_submission = True
            if resolved_action and resolved_action not in external_targets:
                external_targets.append(resolved_action)

        forms_info.append(
            FormActionInfo(
                form_index=idx,
                raw_action=raw_action,
                resolved_action_url=resolved_action,
                action_host=action_host,
                action_registered_domain=action_reg,
                method=method,
                has_password_input=has_password,
                has_username_or_email_input=has_user,
                has_otp_or_pin_input=has_otp,
                input_names=input_names[:20],
                submit_button_labels=submit_labels[:10],
                is_cross_domain_submission=cross_domain,
                diverges_from_brand_domain=diverges_brand,
            )
        )

    # Also detect orphan password inputs outside <form> (JS-handled credential harvesting)
    if not any_crp:
        for inp in soup.find_all("input"):
            itype = (inp.get("type") or "").lower()
            iname = (inp.get("name") or inp.get("id") or "").lower()
            if itype == "password" or "password" in iname:
                any_crp = True
                break

    return any_crp, forms_info, external_submission, external_targets, page_title, text_snippet


async def run_web_sandbox(
    target_url: str | None = None,
    html_content: str | None = None,
    claimed_brand: str | None = None,
    enable_live_capture: bool = True,
) -> tuple[WebSandboxResult, bytes | None]:
    """Safely inspect webpage behavior via Playwright sandbox, httpx fallback, or supplied HTML."""
    settings = get_settings()
    with measure_latency_ms() as timer:
        if not target_url and not html_content:
            return WebSandboxResult(present=False, capture_status="UNDEFINED", latency_ms=timer["ms"]), None

        # Static / provided HTML inspection path (zero network risk, ideal for offline/unit or pre-captured DOM)
        if html_content and not (target_url and enable_live_capture and settings.playwright_enabled):
            base = target_url
            is_crp, forms, ext_sub, ext_targets, title, snippet = inspect_dom_forms(
                html_content, base_url=base, claimed_brand=claimed_brand
            )
            flags: list[str] = []
            if is_crp:
                flags.append("credential_requiring_page_detected")
            if ext_sub:
                flags.append(f"external_credential_form_action({', '.join(ext_targets)})")
            return (
                WebSandboxResult(
                    present=True,
                    capture_status="STATIC_HTML",
                    initial_url=target_url,
                    final_url=target_url,
                    final_host=extract_host(target_url) if target_url else None,
                    final_registered_domain=extract_registered_domain(target_url) if target_url else None,
                    page_title=title,
                    is_credential_requiring_page=is_crp,
                    forms=forms,
                    external_credential_submission=ext_sub,
                    external_submission_targets=ext_targets,
                    page_text_snippet=snippet,
                    flags=flags,
                    latency_ms=timer["ms"],
                ),
                None,
            )

        assert target_url is not None
        try:
            validated_url = validate_target_url(target_url, allow_private=settings.allow_private_network_targets)
        except SecurityPolicyError as exc:
            return (
                WebSandboxResult(
                    present=True,
                    capture_status="BLOCKED_POLICY",
                    capture_error=str(exc),
                    initial_url=target_url,
                    flags=["blocked_ssrf_or_unsafe_scheme"],
                    latency_ms=timer["ms"],
                ),
                None,
            )

        if not enable_live_capture or not settings.playwright_enabled:
            if html_content:
                is_crp, forms, ext_sub, ext_targets, title, snippet = inspect_dom_forms(
                    html_content, base_url=validated_url, claimed_brand=claimed_brand
                )
                return (
                    WebSandboxResult(
                        present=True,
                        capture_status="STATIC_HTML",
                        initial_url=validated_url,
                        final_url=validated_url,
                        final_host=extract_host(validated_url),
                        final_registered_domain=extract_registered_domain(validated_url),
                        page_title=title,
                        is_credential_requiring_page=is_crp,
                        forms=forms,
                        external_credential_submission=ext_sub,
                        external_submission_targets=ext_targets,
                        page_text_snippet=snippet,
                        flags=(["credential_requiring_page_detected"] if is_crp else []),
                        latency_ms=timer["ms"],
                    ),
                    None,
                )
            return (
                WebSandboxResult(
                    present=True,
                    capture_status="OFFLINE_SKIPPED",
                    initial_url=validated_url,
                    final_url=validated_url,
                    final_host=extract_host(validated_url),
                    final_registered_domain=extract_registered_domain(validated_url),
                    latency_ms=timer["ms"],
                ),
                None,
            )

        # Try Playwright headless Chromium sandbox first
        screenshot_bytes: bytes | None = None
        captured_html: str = html_content or ""
        final_url = validated_url
        redirect_hops: list[RedirectHop] = []
        capture_status = "OFFLINE_SKIPPED"
        capture_error: str | None = None

        try:
            from playwright.async_api import async_playwright  # type: ignore

            async with async_playwright() as pw:
                browser = await pw.chromium.launch(
                    headless=True,
                    args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"],
                )
                context = await browser.new_context(
                    accept_downloads=False,
                    viewport={"width": 1280, "height": 800},
                    ignore_https_errors=True,
                )
                page = await context.new_page()

                async def _route_guard(route):
                    req_url = route.request.url
                    try:
                        validate_target_url(req_url, allow_private=settings.allow_private_network_targets)
                        await route.continue_()
                    except SecurityPolicyError:
                        await route.abort()

                await page.route("**/*", _route_guard)

                def _on_response(resp):
                    if resp.request.is_navigation_request():
                        redirect_hops.append(
                            RedirectHop(
                                step=len(redirect_hops) + 1,
                                url=resp.url,
                                status_code=resp.status,
                                host=extract_host(resp.url),
                                registered_domain=extract_registered_domain(resp.url),
                            )
                        )

                page.on("response", _on_response)
                await page.goto(
                    validated_url,
                    wait_until="domcontentloaded",
                    timeout=settings.web_capture_timeout_ms,
                )
                final_url = page.url
                captured_html = await page.content()
                screenshot_bytes = await page.screenshot(type="png", full_page=False)
                await context.close()
                await browser.close()
                capture_status = "CAPTURED"
        except ImportError:
            # Playwright not installed: try lightweight bounded httpx HTML fetch (no JS execution)
            try:
                async with httpx.AsyncClient(
                    follow_redirects=True,
                    max_redirects=settings.max_redirect_hops,
                    timeout=settings.web_capture_timeout_ms / 1000.0,
                ) as client:
                    resp = await client.get(validated_url, headers={"User-Agent": "LookAlike-Sandbox/1.1"})
                    for idx, hist in enumerate(resp.history, start=1):
                        redirect_hops.append(
                            RedirectHop(
                                step=idx,
                                url=str(hist.url),
                                status_code=hist.status_code,
                                host=extract_host(str(hist.url)),
                                registered_domain=extract_registered_domain(str(hist.url)),
                            )
                        )
                    final_url = str(resp.url)
                    redirect_hops.append(
                        RedirectHop(
                            step=len(redirect_hops) + 1,
                            url=final_url,
                            status_code=resp.status_code,
                            host=extract_host(final_url),
                            registered_domain=extract_registered_domain(final_url),
                        )
                    )
                    captured_html = resp.text
                    capture_status = "CAPTURED_HTTP_STATIC"
            except Exception as exc:
                capture_error = f"{type(exc).__name__}: {exc}"
                capture_status = "STATIC_HTML" if html_content else "OFFLINE_SKIPPED"
                if html_content:
                    captured_html = html_content
        except Exception as exc:
            capture_error = f"{type(exc).__name__}: {exc}"
            capture_status = "STATIC_HTML" if html_content else "OFFLINE_SKIPPED"
            if html_content:
                captured_html = html_content

        screenshot_id: str | None = None
        screenshot_path: str | None = None
        if screenshot_bytes:
            screenshot_id = uuid.uuid4().hex
            out_file: Path = settings.resolved_screenshot_dir() / f"{screenshot_id}.png"
            out_file.write_bytes(screenshot_bytes)
            screenshot_path = str(out_file)

        init_reg = extract_registered_domain(validated_url)
        final_reg = extract_registered_domain(final_url)
        cross_domain_redir = bool(init_reg and final_reg and init_reg != final_reg)

        is_crp, forms, ext_sub, ext_targets, title, snippet = inspect_dom_forms(
            captured_html, base_url=final_url, claimed_brand=claimed_brand
        )

        flags: list[str] = []
        if cross_domain_redir:
            flags.append(f"cross_domain_redirect({init_reg} -> {final_reg})")
        if is_crp:
            flags.append("credential_requiring_page_detected")
        if ext_sub:
            flags.append(f"external_credential_form_action({', '.join(ext_targets)})")

        return (
            WebSandboxResult(
                present=True,
                capture_status=capture_status,
                capture_error=capture_error,
                initial_url=validated_url,
                final_url=final_url,
                final_host=extract_host(final_url),
                final_registered_domain=final_reg,
                page_title=title,
                redirect_chain=redirect_hops,
                cross_domain_redirect=cross_domain_redir,
                is_credential_requiring_page=is_crp,
                forms=forms,
                external_credential_submission=ext_sub,
                external_submission_targets=ext_targets,
                screenshot_id=screenshot_id,
                screenshot_path=screenshot_path,
                page_text_snippet=snippet,
                flags=flags,
                latency_ms=timer["ms"],
            ),
            screenshot_bytes,
        )
