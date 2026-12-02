from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from app.schemas.investigation import InvestigationReport


def export_stix_bundle(report: InvestigationReport) -> dict[str, Any]:
    """Generate a STIX 2.1 compliant JSON forensic bundle from an InvestigationReport."""
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    identity_id = "identity--41a10000-0000-4000-8000-000000000021"
    objects: list[dict[str, Any]] = [
        {
            "type": "identity",
            "spec_version": "2.1",
            "id": identity_id,
            "created": now_iso,
            "modified": now_iso,
            "name": "LookAlike Multimodal Phishing Detection Engine (Project 21)",
            "identity_class": "system",
        }
    ]
    object_refs: list[str] = [identity_id]

    # URL / Domain indicators
    observed_urls: list[str] = []
    if report.web_sandbox.initial_url:
        observed_urls.append(report.web_sandbox.initial_url)
    if report.web_sandbox.final_url and report.web_sandbox.final_url not in observed_urls:
        observed_urls.append(report.web_sandbox.final_url)
    for link in report.email_forensics.extracted_links[:10]:
        if link.url not in observed_urls:
            observed_urls.append(link.url)

    for url in observed_urls:
        ind_id = f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, url)}"
        escaped = url.replace("'", "\\'")
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": ind_id,
                "created": now_iso,
                "modified": now_iso,
                "created_by_ref": identity_id,
                "name": f"Suspect Phishing URL ({report.threat_fusion.severity.value})",
                "description": report.attack_story.headline,
                "indicator_types": ["malicious-activity"] if report.threat_fusion.threat_score >= 45 else ["anomalous-activity"],
                "pattern": f"[url:value = '{escaped}']",
                "pattern_type": "stix",
                "valid_from": now_iso,
                "confidence": int(round(report.threat_fusion.confidence_boundary.calibrated_confidence * 100)),
            }
        )
        object_refs.append(ind_id)

    # Sender email indicator if present
    if report.email_forensics.present and report.email_forensics.from_info.address:
        addr = report.email_forensics.from_info.address
        ind_id = f"indicator--{uuid.uuid5(uuid.NAMESPACE_DNS, addr)}"
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": ind_id,
                "created": now_iso,
                "modified": now_iso,
                "created_by_ref": identity_id,
                "name": "Suspect Phishing Sender Address",
                "pattern": f"[email-addr:value = '{addr}']",
                "pattern_type": "stix",
                "valid_from": now_iso,
            }
        )
        object_refs.append(ind_id)

    report_id = f"report--{uuid.uuid5(uuid.NAMESPACE_OID, report.investigation_id)}"
    objects.append(
        {
            "type": "report",
            "spec_version": "2.1",
            "id": report_id,
            "created": now_iso,
            "modified": now_iso,
            "created_by_ref": identity_id,
            "name": f"LookAlike Incident Report {report.investigation_id}: {report.attack_story.headline}",
            "description": report.attack_story.narrative_summary,
            "published": now_iso,
            "report_types": ["threat-report"],
            "object_refs": object_refs,
            "x_lookalike_threat_score": report.threat_fusion.threat_score,
            "x_lookalike_severity": report.threat_fusion.severity.value,
            "x_lookalike_verdict": report.verdict.value,
        }
    )

    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": objects,
    }
