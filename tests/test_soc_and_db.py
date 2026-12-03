from __future__ import annotations

import base64

from tests.test_web_and_vision import _make_synthetic_login_png


def test_soc_dashboard_serving_and_apis(client):
    home = client.get("/")
    assert home.status_code == 200
    assert "Lookalike" in home.text

    nlp_res = client.post(
        "/api/v1/nlp/analyze",
        json={"text": "Urgent: verify your password immediately or your account will be suspended."},
    )
    assert nlp_res.status_code == 200
    assert nlp_res.json()["overall_nlp_risk"] >= 0.6
    assert len(nlp_res.json()["evidence_phrases"]) >= 1

    dom_res = client.post("/api/v1/domain/check", json={"domain_or_url": "paypa1-secure.xyz"})
    assert dom_res.status_code == 200
    assert dom_res.json()["typosquat_match"]["target_brand"] == "PayPal"

    brands_res = client.get("/api/v1/brands")
    assert brands_res.status_code == 200
    assert len(brands_res.json()["brands"]) >= 10

    metrics_res = client.get("/api/v1/models/metrics")
    assert metrics_res.status_code == 200
    assert len(metrics_res.json()["models"]) >= 4


def test_policies_settings_and_vision_endpoint(client):
    # Policy CRUD
    post_pol = client.post(
        "/api/v1/policies",
        json={"domain": "https://evil-login.xyz/auth", "policy_type": "QUARANTINED", "reason": "Confirmed phish"},
    )
    assert post_pol.status_code == 200
    assert post_pol.json()["domain"] == "evil-login.xyz"

    list_pol = client.get("/api/v1/policies")
    assert list_pol.status_code == 200
    assert any(p["domain"] == "evil-login.xyz" for p in list_pol.json())

    del_pol = client.delete("/api/v1/policies/evil-login.xyz")
    assert del_pol.status_code == 200

    # Settings persistence & impact on pipeline
    upd = client.patch("/api/v1/settings", json={"sensitivity_offset": 3})
    assert upd.status_code == 200
    assert upd.json()["sensitivity_offset"] == 3

    got = client.get("/api/v1/settings")
    assert got.status_code == 200
    assert got.json()["sensitivity_offset"] == 3

    # Vision endpoint
    b64 = base64.b64encode(_make_synthetic_login_png()).decode("ascii")
    vis = client.post(
        "/api/v1/vision/analyze",
        json={
            "image_base64": f"data:image/png;base64,{b64}",
            "reference_image_base64": b64,
            "landing_url": "http://login-microsoft-portal.xyz/auth.php",
            "page_title": "Microsoft 365 Sign in",
        },
    )
    assert vis.status_code == 200
    vdata = vis.json()
    assert vdata["detected_primary_brand"] == "Microsoft"
    assert vdata["brand_domain_mismatch"] is True
    assert vdata["reference_similarity"] == 1.0
    assert vdata["annotated_image_url"]

    shot = client.get(vdata["annotated_image_url"])
    assert shot.status_code == 200
    assert shot.headers["content-type"] == "image/png"

    # SSRF guard on /api/source
    ssrf = client.get("/api/source?url=http://127.0.0.1:8000/health")
    assert ssrf.status_code == 400
