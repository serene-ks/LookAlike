from __future__ import annotations

from app.services.nlp_engine import get_nlp_engine


def test_nlp_coercion_and_urgency_detection(test_env):
    engine = get_nlp_engine()
    res = engine.analyze(
        subject="URGENT: Immediate account suspension within 24 hours",
        body_text=(
            "Unauthorized login detected. Failure to verify your password within 24h will result "
            "in permanent account suspension. Click here to verify your credentials."
        ),
    )
    assert res.present is True
    assert res.urgency_score >= 0.70
    assert res.coercion_score >= 0.70
    assert res.credential_prompt_score >= 0.70
    assert res.overall_nlp_risk >= 0.70
    assert res.intent_label == "COERCIVE_CREDENTIAL_HARVESTING"
    assert len(res.evidence_spans) >= 3
    assert res.latency_ms <= 30.0


def test_nlp_benign_text_low_risk(test_env):
    engine = get_nlp_engine()
    res = engine.analyze(
        subject="Department Seminar Notes",
        body_text="Thank you for attending yesterday's lecture. Slides are uploaded to the portal.",
    )
    assert res.overall_nlp_risk < 0.25
    assert res.intent_label == "BENIGN_INFORMATIONAL"
