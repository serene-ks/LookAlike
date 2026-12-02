from __future__ import annotations

import json

import httpx

from app.core.config import get_settings
from app.core.logging import get_logger, measure_latency_ms
from app.core.security import SecurityPolicyError, validate_local_slm_url
from app.schemas.domain import DomainAnalysisResult
from app.schemas.email import EmailForensicsResult
from app.schemas.fusion import ThreatFusionResult
from app.schemas.nlp import NLPIntentResult
from app.schemas.story import (
    AttackStoryResult,
    AttackStoryStage,
    EvidenceGraph,
    EvidenceGraphEdge,
    EvidenceGraphNode,
)
from app.schemas.vision import VisionAnalysisResult
from app.schemas.web import WebSandboxResult

logger = get_logger(__name__)


def _build_deterministic_stages_and_graph(
    email_res: EmailForensicsResult,
    domain_res: DomainAnalysisResult,
    nlp_res: NLPIntentResult,
    web_res: WebSandboxResult,
    vision_res: VisionAnalysisResult,
    fusion: ThreatFusionResult,
) -> tuple[list[AttackStoryStage], EvidenceGraph, str, str, list[str]]:
    """Build the 7-stage Attack Story (Appendix A) and Evidence Graph strictly from observed evidence."""
    stages: list[AttackStoryStage] = []
    nodes: list[EvidenceGraphNode] = []
    edges: list[EvidenceGraphEdge] = []

    # Stage 1: Sender Impersonation
    if email_res.present:
        sender_disp = email_res.from_info.display_name or "(No Display Name)"
        sender_addr = email_res.from_info.address or "Unknown"
        s1_sev = "HIGH" if email_res.display_name_spoofing else ("MEDIUM" if email_res.reply_to_mismatch else "CLEAN")
        s1_interp = (
            f"Display-name spoofing targeting '{email_res.spoofed_brand_in_display_name or 'external brand'}' detected."
            if email_res.display_name_spoofing
            else (
                "Reply-To/Return-Path domain mismatch observed."
                if email_res.reply_to_mismatch
                else "Sender header extracted without display-name spoofing indicators."
            )
        )
        stages.append(
            AttackStoryStage(
                stage_number=1,
                stage_name="Sender Impersonation",
                concrete_evidence=f"Display Name: {sender_disp} | Sender: {sender_addr}",
                forensic_interpretation=s1_interp,
                severity=s1_sev,
                observed=True,
            )
        )
        nodes.append(
            EvidenceGraphNode(
                id="sender",
                label=f"{sender_disp} <{sender_addr}>",
                node_type="sender",
                risk_level=s1_sev,
            )
        )
    else:
        stages.append(
            AttackStoryStage(
                stage_number=1,
                stage_name="Sender Impersonation",
                concrete_evidence="No .eml email artifact supplied.",
                forensic_interpretation="Sender identity stage is Undefined for URL/screenshot-only investigation.",
                severity="UNDEFINED",
                observed=False,
            )
        )

    # Stage 2: Header Authentication
    if email_res.present:
        auth = email_res.auth
        auth_ev = f"SPF: {auth.spf.value} | DKIM: {auth.dkim.value} | DMARC: {auth.dmarc.value}"
        any_fail = any(v.value in {"FAIL", "SOFTFAIL"} for v in (auth.spf, auth.dkim, auth.dmarc))
        all_undef = all(v.value == "Undefined" for v in (auth.spf, auth.dkim, auth.dmarc))
        s2_sev = "HIGH" if any_fail else ("UNDEFINED" if all_undef else "CLEAN")
        s2_interp = (
            "Email failed cryptographic sender identity verification."
            if any_fail
            else (
                "Authentication headers absent (Undefined); never treated as affirmative proof of legitimacy."
                if all_undef
                else "Observed authentication checks passed."
            )
        )
        stages.append(
            AttackStoryStage(
                stage_number=2,
                stage_name="Header Authentication",
                concrete_evidence=auth_ev,
                forensic_interpretation=s2_interp,
                severity=s2_sev,
                observed=not all_undef,
            )
        )
        nodes.append(EvidenceGraphNode(id="auth", label=auth_ev, node_type="auth", risk_level=s2_sev))
        if any(n.id == "sender" for n in nodes):
            edges.append(EvidenceGraphEdge(source="sender", target="auth", relation="authenticated_via", suspicious=any_fail))

    # Stage 3: Psychological Coercion
    if nlp_res.present:
        top_phrases = ", ".join(f'"{s.phrase}"' for s in nlp_res.evidence_spans[:3]) or "None"
        s3_sev = "HIGH" if nlp_res.overall_nlp_risk >= 0.65 else ("MEDIUM" if nlp_res.overall_nlp_risk >= 0.40 else "CLEAN")
        stages.append(
            AttackStoryStage(
                stage_number=3,
                stage_name="Psychological Coercion",
                concrete_evidence=(
                    f"NLP Urgency: {nlp_res.urgency_score:.2f} | Coercion: {nlp_res.coercion_score:.2f} | "
                    f"Credential Prompt: {nlp_res.credential_prompt_score:.2f} (Cues: {top_phrases})"
                ),
                forensic_interpretation=(
                    "Artificial urgency and/or coercive threats used to compel immediate credential action."
                    if nlp_res.overall_nlp_risk >= 0.45
                    else "Linguistic content shows low social-engineering coercion."
                ),
                severity=s3_sev,
                observed=True,
            )
        )
        nodes.append(
            EvidenceGraphNode(
                id="message",
                label=f"{nlp_res.intent_label} ({nlp_res.overall_nlp_risk:.2f})",
                node_type="message",
                risk_level=s3_sev,
            )
        )
        if any(n.id == "sender" for n in nodes):
            edges.append(
                EvidenceGraphEdge(
                    source="sender",
                    target="message",
                    relation="delivers_lure",
                    suspicious=nlp_res.overall_nlp_risk >= 0.45,
                )
            )

    # Stage 4: Deceptive Navigation
    primary_link = email_res.extracted_links[0] if email_res.extracted_links else None
    target_url = web_res.initial_url or (primary_link.url if primary_link else None)
    final_url = web_res.final_url or target_url
    if target_url or domain_res.email_url_consistency.evaluated:
        cons = domain_res.email_url_consistency
        if primary_link and primary_link.anchor_href_mismatch:
            nav_ev = f"Display Link: {primary_link.anchor_text} -> Target: {primary_link.url}"
        elif web_res.cross_domain_redirect:
            nav_ev = f"Initial URL: {target_url} -> Final Landing: {final_url}"
        elif target_url:
            nav_ev = f"Target URL: {target_url} (Consistency: {cons.consistency_status})"
        else:
            nav_ev = "No URL extracted."

        nav_bad = (
            cons.consistency_status == "MISMATCH_DETECTED"
            or web_res.cross_domain_redirect
            or domain_res.max_domain_risk_score >= 0.45
        )
        s4_sev = "HIGH" if nav_bad else "CLEAN"
        stages.append(
            AttackStoryStage(
                stage_number=4,
                stage_name="Deceptive Navigation",
                concrete_evidence=nav_ev,
                forensic_interpretation=(
                    "Deceptive link/redirect or lookalike domain divergence detected between claimed identity and target host."
                    if nav_bad
                    else "Navigation path shows no cross-domain redirect or anchor mismatch."
                ),
                severity=s4_sev,
                observed=bool(target_url),
            )
        )
        nodes.append(
            EvidenceGraphNode(
                id="destination",
                label=domain_res.primary_target_domain.registered_domain if domain_res.primary_target_domain else (final_url or "URL"),
                node_type="link",
                risk_level=s4_sev,
            )
        )
        prev_id = "message" if any(n.id == "message" for n in nodes) else ("sender" if any(n.id == "sender" for n in nodes) else None)
        if prev_id:
            edges.append(EvidenceGraphEdge(source=prev_id, target="destination", relation="redirects_to", suspicious=nav_bad))

    # Stage 5: Visual Brand Spoofing
    if vision_res.present and vision_res.vision_backend != "skipped":
        brand_name = vision_res.detected_primary_brand or "None detected"
        landing_reg = web_res.final_registered_domain or (
            domain_res.primary_target_domain.registered_domain if domain_res.primary_target_domain else "Unknown"
        )
        s5_sev = "CRITICAL" if vision_res.brand_domain_mismatch else ("CLEAN" if vision_res.detected_primary_brand else "INFO")
        stages.append(
            AttackStoryStage(
                stage_number=5,
                stage_name="Visual Brand Spoofing",
                concrete_evidence=(
                    f"Vision detected '{brand_name}' logo (Confidence: {vision_res.detected_brand_confidence:.2f}) "
                    f"on domain '{landing_reg}'"
                ),
                forensic_interpretation=(
                    vision_res.brand_domain_mismatch_reason
                    or "Visual brand identity matches domain or no impersonation detected."
                ),
                severity=s5_sev,
                observed=True,
            )
        )
        nodes.append(EvidenceGraphNode(id="brand", label=f"Visual Brand: {brand_name}", node_type="brand", risk_level=s5_sev))
        if any(n.id == "destination" for n in nodes):
            edges.append(
                EvidenceGraphEdge(
                    source="destination",
                    target="brand",
                    relation="renders_brand",
                    suspicious=vision_res.brand_domain_mismatch,
                )
            )
    else:
        stages.append(
            AttackStoryStage(
                stage_number=5,
                stage_name="Visual Brand Spoofing",
                concrete_evidence="Webpage screenshot not captured or supplied.",
                forensic_interpretation="Visual brand inspection is Undefined; absence of screenshot does not imply legitimacy.",
                severity="UNDEFINED",
                observed=False,
            )
        )

    # Stage 6: Credential Harvesting
    if web_res.present and (web_res.forms or web_res.is_credential_requiring_page):
        action_summary = (
            ", ".join(web_res.external_submission_targets)
            if web_res.external_submission_targets
            else (web_res.forms[0].resolved_action_url if web_res.forms else "DOM password input")
        )
        s6_sev = "CRITICAL" if web_res.external_credential_submission else ("MEDIUM" if web_res.is_credential_requiring_page else "CLEAN")
        stages.append(
            AttackStoryStage(
                stage_number=6,
                stage_name="Credential Harvesting",
                concrete_evidence=f"Credential form detected (CRP={web_res.is_credential_requiring_page}); <form action='{action_summary}'>",
                forensic_interpretation=(
                    "Form configured to harvest and exfiltrate credentials to an external/unauthorized endpoint."
                    if web_res.external_credential_submission
                    else "Credential input interface present; verify authorization of submission domain."
                ),
                severity=s6_sev,
                observed=True,
            )
        )
        nodes.append(EvidenceGraphNode(id="form", label=f"Credential Form -> {action_summary}", node_type="form", risk_level=s6_sev))
        src_id = "brand" if any(n.id == "brand" for n in nodes) else ("destination" if any(n.id == "destination" for n in nodes) else None)
        if src_id:
            edges.append(
                EvidenceGraphEdge(
                    source=src_id,
                    target="form",
                    relation="collects_credentials_to",
                    suspicious=web_res.external_credential_submission or web_res.is_credential_requiring_page,
                )
            )
    else:
        stages.append(
            AttackStoryStage(
                stage_number=6,
                stage_name="Credential Harvesting",
                concrete_evidence=f"DOM capture status: {web_res.capture_status}",
                forensic_interpretation="No observable credential-harvesting form captured in DOM.",
                severity="UNDEFINED" if web_res.capture_status in {"OFFLINE_SKIPPED", "UNDEFINED"} else "CLEAN",
                observed=web_res.capture_status in {"CAPTURED", "CAPTURED_HTTP_STATIC", "STATIC_HTML"},
            )
        )

    # Stage 7: Attack Objective
    stages.append(
        AttackStoryStage(
            stage_number=7,
            stage_name="Attack Objective",
            concrete_evidence=(
                f"Composite Assessment: {fusion.primary_classification} | "
                f"Threat Score: {fusion.threat_score}/100 ({fusion.severity.value})"
            ),
            forensic_interpretation=(
                "Corroborated indicators: " + ", ".join(fusion.corroborated_factors)
                if fusion.corroborated_factors
                else "Insufficient corroborated indicators for active brand-spoofing credential theft."
            ),
            severity=fusion.severity.value,
            observed=True,
        )
    )
    nodes.append(
        EvidenceGraphNode(
            id="objective",
            label=f"{fusion.primary_classification} ({fusion.threat_score}/100)",
            node_type="objective",
            risk_level=fusion.severity.value,
        )
    )
    tail_id = next(
        (nid for nid in ("form", "brand", "destination", "message", "sender") if any(n.id == nid for n in nodes)),
        None,
    )
    if tail_id:
        edges.append(
            EvidenceGraphEdge(
                source=tail_id,
                target="objective",
                relation="assesses_as",
                suspicious=fusion.threat_score >= 45,
            )
        )

    headline = f"[{fusion.severity.value}] {fusion.primary_classification} (Score: {fusion.threat_score}/100)"
    detected_summaries = [s.summary for s in fusion.signals if s.status.value == "DETECTED"]
    if detected_summaries:
        narrative = (
            f"LookAlike evaluated {', '.join(fusion.confidence_boundary.modalities_evaluated)} "
            f"and scored this artifact {fusion.threat_score}/100 ({fusion.severity.value}). "
            f"Observed evidence: {' '.join(detected_summaries[:4])}"
        )
    else:
        narrative = (
            f"LookAlike evaluated {', '.join(fusion.confidence_boundary.modalities_evaluated) or 'available signals'} "
            f"and assigned a threat score of {fusion.threat_score}/100 ({fusion.severity.value}). "
            "No confirmed brand spoofing or credential harvesting was detected in the observed evidence."
        )

    actions: list[str] = []
    if fusion.threat_score >= 70:
        actions = [
            "Quarantine message and block sender/lookalike destination domains in SEG/DNS.",
            "Reset credentials and revoke active sessions if any user interacted with the landing form.",
            "Export STIX 2.1 bundle for SOC threat intelligence sharing.",
        ]
    elif fusion.threat_score >= 45:
        actions = [
            "Escalate to Tier-2 SOC analyst for manual verification of missing/Undefined modalities.",
            "Avoid treating missing SPF/DKIM or skipped web capture as proof of legitimacy.",
        ]
    else:
        actions = [
            "Log investigation telemetry and monitor if additional user reports arrive.",
        ]

    return stages, EvidenceGraph(nodes=nodes, edges=edges), headline, narrative, actions


async def generate_attack_story(
    email_res: EmailForensicsResult,
    domain_res: DomainAnalysisResult,
    nlp_res: NLPIntentResult,
    web_res: WebSandboxResult,
    vision_res: VisionAnalysisResult,
    fusion: ThreatFusionResult,
    enable_slm: bool = True,
) -> AttackStoryResult:
    """Synthesize Attack Story via local private Ollama SLM (Qwen2.5-3B) with deterministic grounded fallback."""
    settings = get_settings()
    with measure_latency_ms() as timer:
        stages, graph, headline, narrative, actions = _build_deterministic_stages_and_graph(
            email_res, domain_res, nlp_res, web_res, vision_res, fusion
        )

        backend_used = "deterministic_grounded"
        model_used: str | None = None

        if enable_slm and settings.slm_enabled:
            try:
                safe_url = validate_local_slm_url(
                    settings.ollama_base_url,
                    enforce_local=settings.enforce_local_slm_only,
                )
                grounded_payload = {
                    "threat_score": fusion.threat_score,
                    "severity": fusion.severity.value,
                    "classification": fusion.primary_classification,
                    "corroborated_factors": fusion.corroborated_factors,
                    "stages": [
                        {
                            "stage": s.stage_name,
                            "evidence": s.concrete_evidence,
                            "severity": s.severity,
                        }
                        for s in stages
                    ],
                }
                prompt = (
                    "You are LookAlike, a private on-premise SOC phishing analyst assistant. "
                    "Write a concise 2-3 sentence executive Attack Story grounded ONLY in the JSON evidence below. "
                    "Never invent domains, brands, or indicators not present in the JSON. "
                    "JSON:\n"
                    + json.dumps(grounded_payload, ensure_ascii=False)
                )
                async with httpx.AsyncClient(timeout=settings.slm_timeout_seconds) as client:
                    resp = await client.post(
                        f"{safe_url.rstrip('/')}/api/generate",
                        json={
                            "model": settings.ollama_model,
                            "prompt": prompt,
                            "stream": False,
                            "options": {"temperature": 0.1, "num_predict": 180},
                        },
                    )
                    if resp.status_code == 200:
                        text = (resp.json().get("response") or "").strip()
                        if text:
                            narrative = text
                            backend_used = "ollama_slm"
                            model_used = settings.ollama_model
            except SecurityPolicyError as exc:
                logger.error("SLM security policy blocked request: %s", exc)
            except Exception as exc:
                logger.debug("Local Ollama SLM unavailable (%s); using deterministic grounded story.", exc)

        return AttackStoryResult(
            generator_backend=backend_used,
            model_name=model_used,
            privacy_guaranteed_local=True,
            headline=headline,
            narrative_summary=narrative,
            stages=stages,
            evidence_graph=graph,
            recommended_actions=actions,
            latency_ms=timer["ms"],
        )
