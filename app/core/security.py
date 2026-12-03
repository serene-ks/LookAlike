from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse


class SecurityPolicyError(ValueError):
    """Raised when an input or configuration violates sandbox/privacy policy."""


LOCAL_SLM_HOSTS = {"localhost", "127.0.0.1", "::1", "slm-runtime", "ollama"}


def validate_local_slm_url(url: str, enforce_local: bool = True) -> str:
    """Enforce strict enterprise privacy: SLM endpoint must never be a public cloud LLM."""
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise SecurityPolicyError(f"Invalid SLM URL: {url!r}")
    host = parsed.hostname.lower()
    if enforce_local:
        if host in LOCAL_SLM_HOSTS:
            return url
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_loopback or ip.is_private:
                return url
        except ValueError:
            pass
        raise SecurityPolicyError(
            f"Privacy violation blocked: SLM host {host!r} is not a local/private runtime."
        )
    return url


def is_private_or_reserved_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_target_url(url: str, allow_private: bool = False) -> str:
    """Validate URL scheme and guard against SSRF into internal/loopback networks."""
    if not url or not isinstance(url, str):
        raise SecurityPolicyError("URL must be a non-empty string.")
    cleaned = url.strip()
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise SecurityPolicyError(f"Unsupported URL scheme: {parsed.scheme!r}. Only http/https allowed.")
    if not parsed.hostname:
        raise SecurityPolicyError("URL is missing a hostname.")

    host = parsed.hostname.lower()
    if not allow_private:
        if host in {"localhost", "localhost.localdomain"} or host.endswith(".local"):
            raise SecurityPolicyError(f"Blocked SSRF target hostname: {host!r}")
        try:
            ip = ipaddress.ip_address(host)
            if is_private_or_reserved_ip(str(ip)):
                raise SecurityPolicyError(f"Blocked private/reserved IP target: {host!r}")
        except ValueError:
            # Hostname rather than literal IP; resolve defensively if possible without failing offline
            try:
                infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
                for info in infos:
                    resolved_ip = info[4][0]
                    if is_private_or_reserved_ip(resolved_ip):
                        raise SecurityPolicyError(
                            f"Blocked SSRF target {host!r} resolving to private IP {resolved_ip}"
                        )
            except socket.gaierror:
                # Offline or non-existent domain: allow downstream static/lexical analysis
                pass

    return cleaned


DANGEROUS_EXECUTABLE_EXTENSIONS = {
    ".exe", ".scr", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
    ".bat", ".cmd", ".ps1", ".psm1", ".msi", ".msp", ".hta", ".cpl",
    ".dll", ".sys", ".jar", ".lnk", ".iso", ".img",
}
