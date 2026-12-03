from __future__ import annotations

import ipaddress
import json
import math
import re
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import tldextract

from app.core.config import get_settings
from app.core.logging import measure_latency_ms
from app.schemas.domain import (
    DomainAnalysisResult,
    DomainRecordDetail,
    EmailUrlConsistencyResult,
    TyposquatMatch,
)
from app.schemas.email import EmailForensicsResult

# Offline-safe TLD extractor (never attempts live PSL HTTP fetch on startup)
_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

# Confusable Unicode characters frequently used in IDN homoglyph attacks
HOMOGLYPH_MAP: dict[str, str] = {
    "\u0430": "a",  # Cyrillic a
    "\u0435": "e",  # Cyrillic e
    "\u043e": "o",  # Cyrillic o
    "\u0440": "p",  # Cyrillic r -> p
    "\u0441": "c",  # Cyrillic s -> c
    "\u0443": "y",  # Cyrillic u -> y
    "\u0445": "x",  # Cyrillic h -> x
    "\u0456": "i",  # Cyrillic i
    "\u0458": "j",  # Cyrillic j
    "\u04bb": "h",  # Cyrillic shha
    "\u03b1": "a",  # Greek alpha
    "\u03bf": "o",  # Greek omicron
    "\u03c1": "p",  # Greek rho
    "\u03b5": "e",  # Greek epsilon
    "\u03b9": "i",  # Greek iota
    "\u0131": "i",  # Turkish dotless i
    "\u0261": "g",  # Latin script g
}

LEET_MAP = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b"})

RISKY_TLDS = {
    "xyz", "top", "club", "online", "site", "info", "icu", "vip", "work",
    "click", "link", "live", "rest", "tk", "ml", "ga", "cf", "gq", "ru",
    "su", "buzz", "fit", "loan", "win", "bid", "support", "security",
}

AUTH_KEYWORDS = {
    "login", "signin", "sign-in", "auth", "verify", "verification", "secure",
    "security", "account", "update", "billing", "portal", "support", "confirm",
    "webmail", "sso", "recovery", "unlock", "password", "mfa", "alert",
}


class BrandEntry:
    def __init__(self, name: str, aliases: list[str], official_domains: list[str]) -> None:
        self.name = name
        self.aliases = [a.lower() for a in aliases]
        self.official_domains = [d.lower() for d in official_domains]
        self.official_registered_domains = {extract_registered_domain(d) for d in self.official_domains}


@lru_cache(maxsize=1)
def load_brand_registry(path_str: str | None = None) -> list[BrandEntry]:
    settings = get_settings()
    path = Path(path_str) if path_str else settings.resolved_brands_path()
    if not path.exists():
        return []
    raw: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    entries = []
    for item in raw.get("brands", []):
        entries.append(
            BrandEntry(
                name=item["name"],
                aliases=item.get("aliases", []),
                official_domains=item.get("official_domains", []),
            )
        )
    return entries


def extract_host(url_or_domain: str) -> str:
    value = url_or_domain.strip()
    if "://" in value:
        parsed = urlparse(value)
        return (parsed.hostname or "").lower().strip(".")
    if "@" in value and "/" not in value:
        return value.rsplit("@", 1)[-1].lower().strip(".")
    host_part = value.split("/")[0].split(":")[0]
    return host_part.lower().strip(".")


def extract_domain_parts(host_or_url: str) -> tuple[str, str, str, str]:
    """Return (host, subdomain, registered_domain, tld)."""
    host = extract_host(host_or_url)
    if not host:
        return "", "", "", ""
    try:
        ipaddress.ip_address(host)
        return host, "", host, ""
    except ValueError:
        pass
    ext = _TLD_EXTRACTOR(host)
    registered = f"{ext.domain}.{ext.suffix}".strip(".") if ext.suffix else ext.domain
    return host, ext.subdomain, registered.lower(), ext.suffix.lower()


def extract_registered_domain(host_or_url: str) -> str:
    _, _, reg, _ = extract_domain_parts(host_or_url)
    return reg


def damerau_levenshtein(a: str, b: str) -> int:
    la, lb = len(a), len(b)
    if la == 0:
        return lb
    if lb == 0:
        return la
    dp = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        dp[i][0] = i
    for j in range(lb + 1):
        dp[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(
                dp[i - 1][j] + 1,
                dp[i][j - 1] + 1,
                dp[i - 1][j - 1] + cost,
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                dp[i][j] = min(dp[i][j], dp[i - 2][j - 2] + cost)
    return dp[la][lb]


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return round(-sum((c / length) * math.log2(c / length) for c in freq.values()), 3)


def normalize_homoglyphs(text: str) -> tuple[str, bool]:
    changed = False
    out = []
    for ch in text:
        if ch in HOMOGLYPH_MAP:
            out.append(HOMOGLYPH_MAP[ch])
            changed = True
        else:
            out.append(ch)
    normalized = "".join(out)
    # Also check punycode decoding if xn-- label exists
    if "xn--" in normalized:
        try:
            decoded = normalized.encode("ascii").decode("idna")
            if decoded != normalized:
                return normalize_homoglyphs(decoded)[0], True
        except Exception:
            pass
    return normalized, changed


def detect_brand_in_text(text: str, brands: list[BrandEntry] | None = None) -> str | None:
    if not text:
        return None
    brands = brands or load_brand_registry()
    lowered = text.lower()
    for brand in brands:
        for alias in sorted(brand.aliases, key=len, reverse=True):
            if re.search(rf"\b{re.escape(alias)}\b", lowered):
                return brand.name
    return None


def match_typosquat_or_lookalike(
    host: str, registered_domain: str, brands: list[BrandEntry] | None = None
) -> TyposquatMatch | None:
    if not registered_domain:
        return None
    brands = brands or load_brand_registry()

    # Check exact official domain first
    for brand in brands:
        if host in brand.official_domains or registered_domain in brand.official_registered_domains:
            return TyposquatMatch(
                inspected_domain=registered_domain,
                target_brand=brand.name,
                official_domain=brand.official_domains[0],
                technique="exact_official",
                edit_distance=0,
                similarity_score=1.0,
                is_lookalike=False,
            )

    norm_host, has_homoglyph = normalize_homoglyphs(host)
    norm_reg = extract_registered_domain(norm_host) if has_homoglyph else registered_domain
    norm_label = norm_reg.split(".")[0] if "." in norm_reg else norm_reg
    leet_label = norm_label.translate(LEET_MAP).replace("rn", "m").replace("vv", "w")
    full_host_clean = norm_host.translate(LEET_MAP)

    best_match: TyposquatMatch | None = None
    best_sim = 0.0

    for brand in brands:
        for official in brand.official_domains:
            official_reg = extract_registered_domain(official)
            official_label = official_reg.split(".")[0]
            if len(official_label) < 3:
                continue

            # 1. Homoglyph / Punycode exact spoof
            if has_homoglyph and (norm_reg == official_reg or norm_label == official_label):
                return TyposquatMatch(
                    inspected_domain=registered_domain,
                    target_brand=brand.name,
                    official_domain=official_reg,
                    technique="punycode" if "xn--" in host else "homoglyph",
                    edit_distance=0,
                    similarity_score=0.98,
                    is_lookalike=True,
                )

            # 2. Combosquatting: brand keyword/alias + auth keyword or extra suffix in host/domain
            # e.g. secure-update365.net, login-microsoft-portal.xyz, portal-verification365.net
            for alias in brand.aliases:
                compact_alias = alias.replace(" ", "")
                if len(compact_alias) >= 4 and (
                    compact_alias in full_host_clean or compact_alias in leet_label
                ):
                    sim = 0.90 if any(k in full_host_clean for k in AUTH_KEYWORDS) else 0.82
                    if sim > best_sim:
                        best_sim = sim
                        best_match = TyposquatMatch(
                            inspected_domain=registered_domain,
                            target_brand=brand.name,
                            official_domain=official_reg,
                            technique="combosquat",
                            edit_distance=damerau_levenshtein(norm_label, official_label),
                            similarity_score=sim,
                            is_lookalike=True,
                        )

            # 3. Levenshtein / Leet typosquatting against official label
            for candidate_label in {norm_label, leet_label}:
                dist = damerau_levenshtein(candidate_label, official_label)
                max_len = max(len(candidate_label), len(official_label), 1)
                sim = round(1.0 - (dist / max_len), 3)
                threshold = 1 if len(official_label) <= 5 else 2
                if 0 < dist <= threshold and sim >= 0.65:
                    if sim > best_sim:
                        best_sim = sim
                        best_match = TyposquatMatch(
                            inspected_domain=registered_domain,
                            target_brand=brand.name,
                            official_domain=official_reg,
                            technique="levenshtein",
                            edit_distance=dist,
                            similarity_score=sim,
                            is_lookalike=True,
                        )

    return best_match


def analyze_single_domain(url_or_domain: str, brands: list[BrandEntry] | None = None) -> DomainRecordDetail:
    brands = brands or load_brand_registry()
    raw = url_or_domain.strip()
    parsed = urlparse(raw) if "://" in raw else None
    has_at_obfuscation = bool(parsed and "@" in (parsed.netloc or ""))

    host, subdomain, registered, tld = extract_domain_parts(raw)
    is_ip = False
    try:
        if host:
            ipaddress.ip_address(host)
            is_ip = True
    except ValueError:
        pass

    _, has_homoglyph = normalize_homoglyphs(host)
    has_punycode = "xn--" in host
    sub_clean = subdomain.replace(".", "")
    sub_entropy = shannon_entropy(sub_clean)
    high_entropy_sub = (len(sub_clean) >= 12 and sub_entropy >= 3.4) or subdomain.count(".") >= 3
    risky_tld = tld in RISKY_TLDS

    typo = None if is_ip else match_typosquat_or_lookalike(host, registered, brands)

    risk = 0.0
    flags: list[str] = []

    if is_ip:
        risk += 0.55
        flags.append("ip_literal_host")
    if has_at_obfuscation:
        risk += 0.45
        flags.append("url_at_symbol_obfuscation")
    if has_punycode:
        risk += 0.35
        flags.append("idn_punycode_domain")
    if has_homoglyph:
        risk += 0.45
        flags.append("unicode_homoglyph_detected")
    if high_entropy_sub:
        risk += 0.25
        flags.append(f"high_entropy_or_deep_subdomain(H={sub_entropy})")
    if risky_tld:
        risk += 0.20
        flags.append(f"elevated_risk_tld(.{tld})")
    if typo and typo.is_lookalike:
        risk += 0.55 if typo.technique in {"homoglyph", "punycode", "levenshtein"} else 0.45
        flags.append(
            f"lookalike_brand({typo.target_brand}, technique={typo.technique}, dist={typo.edit_distance})"
        )
    elif not typo and any(k in host for k in ("365", "verification", "secure-update", "auth-portal")):
        risk += 0.25
        flags.append("suspicious_credential_lure_hostname")

    return DomainRecordDetail(
        url_or_domain=raw,
        host=host,
        subdomain=subdomain or None,
        registered_domain=registered,
        tld=tld or None,
        subdomain_entropy=sub_entropy,
        high_entropy_subdomain=high_entropy_sub,
        is_ip_literal=is_ip,
        has_punycode=has_punycode,
        has_homoglyph=has_homoglyph,
        has_at_obfuscation=has_at_obfuscation,
        risky_tld=risky_tld,
        typosquat_match=typo,
        domain_risk_score=round(min(risk, 1.0), 3),
        flags=flags,
    )


def analyze_domains_and_consistency(
    email_result: EmailForensicsResult | None = None,
    target_url: str | None = None,
    final_landing_url: str | None = None,
) -> DomainAnalysisResult:
    """Analyze sender domain, extracted email URLs, target URL, and Email-to-URL consistency."""
    with measure_latency_ms() as timer:
        brands = load_brand_registry()
        sender_detail: DomainRecordDetail | None = None
        url_details: list[DomainRecordDetail] = []
        seen_urls: set[str] = set()
        flags: list[str] = []

        if email_result and email_result.present and email_result.from_info.domain:
            sender_detail = analyze_single_domain(email_result.from_info.domain, brands)
            flags.extend(f"sender:{f}" for f in sender_detail.flags)

        candidates: list[str] = []
        if target_url:
            candidates.append(target_url)
        if final_landing_url and final_landing_url != target_url:
            candidates.append(final_landing_url)
        if email_result and email_result.present:
            for link in email_result.extracted_links[:25]:
                candidates.append(link.url)

        for url in candidates:
            if url not in seen_urls:
                seen_urls.add(url)
                detail = analyze_single_domain(url, brands)
                url_details.append(detail)
                for f in detail.flags:
                    if f not in flags:
                        flags.append(f)

        primary_target = url_details[0] if url_details else None
        if final_landing_url:
            for d in url_details:
                if d.url_or_domain == final_landing_url:
                    primary_target = d
                    break

        # Email-to-URL Consistency Check (Synopsis Section 2.1 & 6.2)
        consistency = EmailUrlConsistencyResult()
        if email_result and email_result.present:
            consistency.evaluated = True
            sender_reg = email_result.from_info.registered_domain
            consistency.sender_domain = sender_reg
            claimed_brand = email_result.spoofed_brand_in_display_name or detect_brand_in_text(
                f"{email_result.from_info.display_name or ''} {email_result.subject or ''}",
                brands,
            )
            consistency.sender_claimed_brand = claimed_brand

            dest_reg = primary_target.registered_domain if primary_target else None
            consistency.destination_domain = dest_reg

            anchor_mismatches = sum(1 for link in email_result.extracted_links if link.anchor_href_mismatch)
            consistency.anchor_text_mismatch_count = anchor_mismatches
            if anchor_mismatches > 0:
                consistency.findings.append(
                    f"{anchor_mismatches} link(s) display a misleading anchor host different from their href target."
                )

            if sender_reg and dest_reg and sender_reg != dest_reg:
                # Check if both belong to the same official brand before flagging
                same_brand = False
                for brand in brands:
                    if (
                        sender_reg in brand.official_registered_domains
                        and dest_reg in brand.official_registered_domains
                    ):
                        same_brand = True
                        break
                if not same_brand:
                    consistency.sender_to_url_domain_mismatch = True
                    consistency.findings.append(
                        f"Sender domain ({sender_reg}) diverges from destination URL domain ({dest_reg})."
                    )

            if claimed_brand and dest_reg:
                brand_entry = next((b for b in brands if b.name == claimed_brand), None)
                if brand_entry and dest_reg not in brand_entry.official_registered_domains:
                    consistency.brand_to_destination_mismatch = True
                    consistency.findings.append(
                        f"Claimed/displayed brand '{claimed_brand}' does not match destination domain ({dest_reg})."
                    )

            if (
                consistency.anchor_text_mismatch_count > 0
                or consistency.sender_to_url_domain_mismatch
                or consistency.brand_to_destination_mismatch
            ):
                consistency.consistency_status = "MISMATCH_DETECTED"
                flags.append("email_to_url_consistency_mismatch")
            elif dest_reg:
                consistency.consistency_status = "CONSISTENT"
            else:
                consistency.consistency_status = "UNDEFINED"

        all_scores = [d.domain_risk_score for d in url_details]
        if sender_detail:
            all_scores.append(sender_detail.domain_risk_score)
        max_risk = max(all_scores) if all_scores else 0.0
        if consistency.consistency_status == "MISMATCH_DETECTED":
            max_risk = max(max_risk, 0.65)

        return DomainAnalysisResult(
            present=bool(sender_detail or url_details),
            sender_domain_detail=sender_detail,
            url_domains=url_details,
            primary_target_domain=primary_target,
            email_url_consistency=consistency,
            max_domain_risk_score=round(min(max_risk, 1.0), 3),
            flags=flags,
            latency_ms=timer["ms"],
        )
