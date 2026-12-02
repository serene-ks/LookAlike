from __future__ import annotations

from app.schemas.common import AuthStatus, SeverityLevel, SignalStatus
from app.schemas.domain import DomainAnalysisResult
from app.schemas.email import EmailForensicsResult
from app.schemas.fusion import (
    EvidenceConfidenceBoundary,
    EvidenceSignalItem,
    RadarMetrics,
    ThreatFusionResult,
)
from app.schemas.nlp import NLPIntentResult
from app.schemas.vision import VisionAnalysisResult
from app.schemas.web import WebSandboxResult


def fuse_multimodal_evidence(
    email_res: EmailForensicsResult,
    domain_res: DomainAnalysisResult,
    nlp_res: NLPIntentResult,
    web_res: WebSandboxResult,
    vision_res: VisionAnalysisResult,
) -> ThreatFusionResult:
    """Aggregate cross-modal indicators into a normalized 0-100 threat score & confidence boundary."""
    signals: list[EvidenceSignalItem] = []
    boundary_warnings: list[str] = []

    # Modality bucket scores (0..100) for Streamlit Radar Chart
    email_score = 0.0
    domain_score = 0.0
    nlp_score = 0.0
    vision_score = 0.0
    cred_score = 0.0

    modalities_evaluated: list[str] = []
    modalities_missing: list[str] = []

    # --- 1. Email Forensics & Auth ---
    if email_res.present:
        modalities_evaluated.append("email_forensics")
        if email_res.display_name_spoofing:
            email_score += 38.0
            signals.append(
                EvidenceSignalItem(
                    signal_id="email_display_spoof",
                    modality="email",
                    status=SignalStatus.DETECTED,
                    weight=18.0,
                    contribution=18.0,
                    summary=f"Display-name spoofing detected ({email_res.spoofed_brand_in_display_name or 'brand/domain mismatch'}).",
                )
            )
        else:
            signals.append(
                EvidenceSignalItem(
                    signal_id="email_display_spoof",
                    modality="email",
                    status=SignalStatus.CLEAN,
                    weight=18.0,
                    contribution=0.0,
                    summary="No display-name brand spoofing detected.",
                )
            )

        if email_res.reply_to_mismatch or email_res.return_path_mismatch:
            email_score += 24.0
            signals.append(
                EvidenceSignalItem(
                    signal_id="email_header_mismatch",
                    modality="email",
                    status=SignalStatus.DETECTED,
                    weight=12.0,
                    contribution=12.0,
                    summary="Reply-To or Return-Path domain diverges from From domain.",
                )
            )

        # Auth SPF / DKIM / DMARC (Never treat Undefined as proof of legitimacy)
        auth_fails = [
            p
            for p, st in (
                ("SPF", email_res.auth.spf),
                ("DKIM", email_res.auth.dkim),
                ("DMARC", email_res.auth.dmarc),
            )
            if st in {AuthStatus.FAIL, AuthStatus.SOFTFAIL}
        ]
        auth_undefined = [
            p
            for p, st in (
                ("SPF", email_res.auth.spf),
                ("DKIM", email_res.auth.dkim),
                ("DMARC", email_res.auth.dmarc),
            )
            if st == AuthStatus.UNDEFINED
        ]
        if auth_fails:
            pts = min(38.0, len(auth_fails) * 14.0)
            email_score += pts
            signals.append(
                EvidenceSignalItem(
                    signal_id="email_auth_failure",
                    modality="dns_auth",
                    status=SignalStatus.DETECTED,
                    weight=16.0,
                    contribution=round(min(16.0, len(auth_fails) * 6.0), 2),
                    summary=f"Email cryptographic authentication failed for: {', '.join(auth_fails)}.",
                )
            )
        elif len(auth_undefined) == 3:
            signals.append(
                EvidenceSignalItem(
                    signal_id="email_auth_missing",
                    modality="dns_auth",
                    status=SignalStatus.UNDEFINED,
                    weight=16.0,
                    contribution=0.0,
                    summary="SPF/DKIM/DMARC headers are Undefined (not treated as proof of legitimacy).",
                )
            )
        else:
            signals.append(
                EvidenceSignalItem(
                    signal_id="email_auth_pass",
                    modality="dns_auth",
                    status=SignalStatus.CLEAN,
                    weight=16.0,
                    contribution=0.0,
                    summary="Observed SPF/DKIM/DMARC records passed without explicit failure.",
                )
            )

        if email_res.out_of_scope_executable_attachments:
            boundary_warnings.append(
                "Out-of-scope executable attachment(s) detected: "
                + ", ".join(email_res.out_of_scope_executable_attachments)
                + ". Dynamic malware detonation is outside LookAlike v1 threat boundary; quarantined without execution."
            )
            signals.append(
                EvidenceSignalItem(
                    signal_id="executable_attachment_boundary",
                    modality="email",
                    status=SignalStatus.OUT_OF_SCOPE,
                    weight=0.0,
                    contribution=0.0,
                    summary="Executable attachment flagged as out-of-scope (not executed).",
                )
            )
    else:
        modalities_missing.append("email_forensics")

    # --- 2. Domain & Email-to-URL Consistency ---
    if domain_res.present:
        modalities_evaluated.append("domain_consistency")
        domain_score = round(domain_res.max_domain_risk_score * 100.0, 1)

        lookalike_hits = [
            d
            for d in ([domain_res.sender_domain_detail] if domain_res.sender_domain_detail else [])
            + domain_res.url_domains
            if d.typosquat_match and d.typosquat_match.is_lookalike
        ]
        if lookalike_hits:
            hit = lookalike_hits[0]
            assert hit.typosquat_match is not None
            signals.append(
                EvidenceSignalItem(
                    signal_id="domain_lookalike",
                    modality="domain",
                    status=SignalStatus.DETECTED,
                    weight=22.0,
                    contribution=22.0,
                    summary=(
                        f"Lookalike domain '{hit.registered_domain}' impersonates "
                        f"'{hit.typosquat_match.target_brand}' via {hit.typosquat_match.technique}."
                    ),
                )
            )
        elif domain_res.max_domain_risk_score >= 0.35:
            signals.append(
                EvidenceSignalItem(
                    signal_id="domain_lexical_anomaly",
                    modality="domain",
                    status=SignalStatus.DETECTED,
                    weight=14.0,
                    contribution=round(domain_res.max_domain_risk_score * 18.0, 2),
                    summary="Suspicious domain characteristics detected: " + ", ".join(domain_res.flags[:3]),
                )
            )
        else:
            signals.append(
                EvidenceSignalItem(
                    signal_id="domain_lexical_clean",
                    modality="domain",
                    status=SignalStatus.CLEAN,
                    weight=14.0,
                    contribution=0.0,
                    summary="No typosquatting, homoglyph, or high-entropy subdomain anomalies detected.",
                )
            )

        cons = domain_res.email_url_consistency
        if cons.evaluated:
            if cons.consistency_status == "MISMATCH_DETECTED":
                domain_score = max(domain_score, 72.0)
                signals.append(
                    EvidenceSignalItem(
                        signal_id="email_url_consistency",
                        modality="cross_modal",
                        status=SignalStatus.DETECTED,
                        weight=16.0,
                        contribution=16.0,
                        summary="; ".join(cons.findings) or "Email identity mismatches destination URL.",
                    )
                )
            elif cons.consistency_status == "CONSISTENT":
                signals.append(
                    EvidenceSignalItem(
                        signal_id="email_url_consistency",
                        modality="cross_modal",
                        status=SignalStatus.CLEAN,
                        weight=16.0,
                        contribution=0.0,
                        summary="Sender domain and destination URL domain are consistent.",
                    )
                )
    else:
        modalities_missing.append("domain_consistency")

    # --- 3. NLP Social Engineering Intent ---
    if nlp_res.present:
        modalities_evaluated.append("nlp_intent")
        nlp_score = round(nlp_res.overall_nlp_risk * 100.0, 1)
        if nlp_res.overall_nlp_risk >= 0.45:
            signals.append(
                EvidenceSignalItem(
                    signal_id="nlp_coercion_intent",
                    modality="nlp",
                    status=SignalStatus.DETECTED,
                    weight=18.0,
                    contribution=round(nlp_res.overall_nlp_risk * 18.0, 2),
                    summary=(
                        f"NLP intent '{nlp_res.intent_label}' (urgency={nlp_res.urgency_score:.2f}, "
                        f"coercion={nlp_res.coercion_score:.2f}, cred_prompt={nlp_res.credential_prompt_score:.2f})."
                    ),
                )
            )
        else:
            signals.append(
                EvidenceSignalItem(
                    signal_id="nlp_coercion_intent",
                    modality="nlp",
                    status=SignalStatus.CLEAN,
                    weight=18.0,
                    contribution=0.0,
                    summary="No significant urgency, coercion, or credential solicitation detected in text.",
                )
            )
    else:
        modalities_missing.append("nlp_intent")

    # --- 4. Web Sandbox & Credential-Flow Inspector ---
    if web_res.present and web_res.capture_status not in {"OFFLINE_SKIPPED", "UNDEFINED", "BLOCKED_POLICY"}:
        modalities_evaluated.append("web_behavior")
        if web_res.external_credential_submission:
            cred_score = 95.0
            signals.append(
                EvidenceSignalItem(
                    signal_id="credential_form_external_exfil",
                    modality="web_behavior",
                    status=SignalStatus.DETECTED,
                    weight=26.0,
                    contribution=26.0,
                    summary=(
                        "Credential form submits to unrelated external target(s): "
                        + ", ".join(web_res.external_submission_targets)
                    ),
                )
            )
        elif web_res.is_credential_requiring_page:
            cred_score = 55.0
            signals.append(
                EvidenceSignalItem(
                    signal_id="credential_requiring_page",
                    modality="web_behavior",
                    status=SignalStatus.DETECTED,
                    weight=12.0,
                    contribution=12.0,
                    summary="Webpage is a Credential-Requiring Page (CRP) with password/login inputs.",
                )
            )
        else:
            signals.append(
                EvidenceSignalItem(
                    signal_id="credential_requiring_page",
                    modality="web_behavior",
                    status=SignalStatus.CLEAN,
                    weight=12.0,
                    contribution=0.0,
                    summary="No credential-harvesting forms detected in inspected DOM.",
                )
            )

        if web_res.cross_domain_redirect:
            domain_score = max(domain_score, 70.0)
            signals.append(
                EvidenceSignalItem(
                    signal_id="cross_domain_redirect",
                    modality="web_behavior",
                    status=SignalStatus.DETECTED,
                    weight=12.0,
                    contribution=12.0,
                    summary=f"Cross-domain redirect chain terminated at '{web_res.final_registered_domain}'.",
                )
            )
    else:
        modalities_missing.append("web_behavior")
        if web_res.present and web_res.capture_status in {"OFFLINE_SKIPPED", "BLOCKED_POLICY"}:
            signals.append(
                EvidenceSignalItem(
                    signal_id="web_sandbox_unavailable",
                    modality="web_behavior",
                    status=SignalStatus.UNDEFINED,
                    weight=12.0,
                    contribution=0.0,
                    summary=f"Web rendering status is {web_res.capture_status}; missing capture is not treated as benign.",
                )
            )

    # --- 5. Computer Vision Brand Spoofing ---
    if vision_res.present and vision_res.vision_backend != "skipped":
        modalities_evaluated.append("computer_vision")
        if vision_res.brand_domain_mismatch:
            vision_score = round(max(80.0, vision_res.detected_brand_confidence * 100.0), 1)
            signals.append(
                EvidenceSignalItem(
                    signal_id="visual_brand_domain_mismatch",
                    modality="vision",
                    status=SignalStatus.DETECTED,
                    weight=24.0,
                    contribution=24.0,
                    summary=vision_res.brand_domain_mismatch_reason
                    or f"Visual brand '{vision_res.detected_primary_brand}' mismatches landing domain.",
                )
            )
        elif vision_res.detected_primary_brand:
            vision_score = 15.0
            signals.append(
                EvidenceSignalItem(
                    signal_id="visual_brand_match",
                    modality="vision",
                    status=SignalStatus.CLEAN,
                    weight=14.0,
                    contribution=0.0,
                    summary=f"Detected brand '{vision_res.detected_primary_brand}' aligns with domain or no mismatch observed.",
                )
            )

        if vision_res.visual_crp_detected:
            cred_score = max(cred_score, 60.0)
            if not web_res.is_credential_requiring_page:
                signals.append(
                    EvidenceSignalItem(
                        signal_id="visual_login_form",
                        modality="vision",
                        status=SignalStatus.DETECTED,
                        weight=12.0,
                        contribution=12.0,
                        summary="Visual detector identified login form / password field UI components.",
                    )
                )
    else:
        modalities_missing.append("computer_vision")

    # --- Cross-Modal Corroboration Matrix (Synopsis Section 9.5) ---
    brand_spoof_true = (
        email_res.display_name_spoofing
        or vision_res.brand_domain_mismatch
        or any(
            d.typosquat_match and d.typosquat_match.is_lookalike
            for d in ([domain_res.sender_domain_detail] if domain_res.sender_domain_detail else [])
            + domain_res.url_domains
        )
    )
    cred_form_true = (
        web_res.is_credential_requiring_page
        or web_res.external_credential_submission
        or vision_res.visual_crp_detected
    )
    domain_mismatch_true = (
        domain_res.email_url_consistency.consistency_status == "MISMATCH_DETECTED"
        or vision_res.brand_domain_mismatch
        or web_res.cross_domain_redirect
        or web_res.external_credential_submission
    )
    urgency_high_true = nlp_res.overall_nlp_risk >= 0.55

    corroborated_factors: list[str] = []
    if brand_spoof_true:
        corroborated_factors.append("Brand Impersonation = TRUE")
    if cred_form_true:
        corroborated_factors.append("Credential Form Present = TRUE")
    if domain_mismatch_true:
        corroborated_factors.append("Domain Mismatch = TRUE")
    if urgency_high_true:
        corroborated_factors.append("Urgency / Coercion High = TRUE")

    corroboration_bonus = 0.0
    if len(corroborated_factors) >= 4:
        corroboration_bonus = 24.0
    elif len(corroborated_factors) == 3:
        corroboration_bonus = 16.0
    elif len(corroborated_factors) == 2:
        corroboration_bonus = 8.0

    raw_total = sum(s.contribution for s in signals) + corroboration_bonus
    threat_score = int(round(max(0.0, min(100.0, raw_total))))

    if threat_score >= 85:
        severity = SeverityLevel.CRITICAL
    elif threat_score >= 70:
        severity = SeverityLevel.HIGH
    elif threat_score >= 45:
        severity = SeverityLevel.MEDIUM
    elif threat_score >= 25:
        severity = SeverityLevel.LOW
    else:
        severity = SeverityLevel.BENIGN

    if threat_score >= 70 and cred_form_true:
        primary_classification = "Credential Harvesting Phishing"
    elif threat_score >= 60 and brand_spoof_true:
        primary_classification = "Brand Spoofing & Deceptive Lure"
    elif threat_score >= 45:
        primary_classification = "Suspicious Social Engineering / Lookalike Artifact"
    elif threat_score >= 25:
        primary_classification = "Low-Confidence Anomaly (Review Recommended)"
    else:
        primary_classification = "No Verified Brand Spoofing or Credential Harvesting Indicators"

    # Evidence Confidence Boundary calculation
    det_count = sum(1 for s in signals if s.status == SignalStatus.DETECTED)
    clean_count = sum(1 for s in signals if s.status == SignalStatus.CLEAN)
    undef_count = sum(1 for s in signals if s.status in {SignalStatus.UNDEFINED, SignalStatus.SKIPPED})
    oos_count = sum(1 for s in signals if s.status == SignalStatus.OUT_OF_SCOPE)

    total_possible = max(len(modalities_evaluated) + len(modalities_missing), 1)
    completeness = round(len(modalities_evaluated) / total_possible, 3)

    # Calibrated confidence reflects both evidence completeness and signal agreement
    if det_count > 0:
        calibrated_conf = round(min(0.99, 0.45 + 0.35 * completeness + 0.05 * min(det_count, 4)), 3)
    else:
        calibrated_conf = round(min(0.95, 0.25 + 0.65 * completeness), 3)

    boundary = EvidenceConfidenceBoundary(
        detected_malicious_count=det_count,
        clean_signal_count=clean_count,
        missing_or_undefined_count=undef_count,
        out_of_scope_count=oos_count,
        modalities_evaluated=modalities_evaluated,
        modalities_missing=modalities_missing,
        evidence_completeness=completeness,
        calibrated_confidence=calibrated_conf,
    )

    return ThreatFusionResult(
        threat_score=threat_score,
        severity=severity,
        primary_classification=primary_classification,
        corroboration_bonus=corroboration_bonus,
        corroborated_factors=corroborated_factors,
        radar_metrics=RadarMetrics(
            email_forensics=round(min(100.0, email_score), 1),
            domain_consistency=round(min(100.0, domain_score), 1),
            nlp_coercion=round(min(100.0, nlp_score), 1),
            visual_spoofing=round(min(100.0, vision_score), 1),
            credential_harvesting=round(min(100.0, cred_score), 1),
        ),
        signals=signals,
        confidence_boundary=boundary,
        threat_class_boundary_warnings=boundary_warnings,
    )
