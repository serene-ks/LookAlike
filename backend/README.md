# LookAlike Backend (Project 21)

Privacy-preserving multimodal AI brand spoofing & credential-harvesting phishing detection engine built with **FastAPI**, **Async SQLAlchemy**, **Playwright Sandbox**, **ONNX/Local NLP & Vision**, and **Local Ollama SLM (`Qwen2.5-3B-Instruct`)**.

## Implemented Modules (Synopsis v1.1)

1. **Email Forensics (`app/services/email_forensics.py`)**: RFC 5322 `.eml` parsing, display-name spoofing, `Reply-To` / `Return-Path` mismatch, `Received` routing hops, anchor-text-to-`href` mismatch detection, and out-of-scope executable attachment flagging (`.exe`, `.scr`, `.vbs`, etc.) without detonation.
2. **SPF / DKIM / DMARC & DNS Verifier (`app/services/auth_dns.py`)**: Evaluates `Authentication-Results` and `Received-SPF`, performs bounded async DNS TXT lookups, and explicitly assigns `Undefined` when headers/DNS are absent.
3. **Sender, Domain & Email-to-URL Analyzer (`app/services/domain_analyzer.py`)**: Offline-safe `tldextract`, Damerau-Levenshtein & combosquatting brand detection, Unicode homoglyph & Punycode (`xn--`) detection, subdomain entropy analysis, and Email-to-URL consistency checks.
4. **NLP Social Engineering Classifier (`app/services/nlp_engine.py`)**: Supports local ONNX `DeBERTa-v3-small`/`DistilBERT` weights with a sub-10ms calibrated multi-vector classifier (`urgency`, `coercion`, `credential_prompt`, `financial_prompt`).
5. **Safe Observable Web Sandbox & Credential-Flow Inspector (`app/services/web_sandbox.py`)**: SSRF-protected Playwright headless Chromium capture + BeautifulSoup DOM `<form action>` cross-domain credential exfiltration inspector.
6. **Computer Vision Engine (`app/services/vision_engine.py`)**: Supports local `YOLOv8-Nano` ONNX weights with a Pillow/NumPy visual brand & login-UI detector fallback, plus bounding-box overlay rendering.
7. **Multimodal Threat Fusion (`app/services/threat_fusion.py`)**: Normalized `0–100` scoring with cross-modal corroboration bonus, radar metrics, and an **Evidence Confidence Boundary** that never treats missing/`Undefined` signals as proof of legitimacy.
8. **Local SLM Attack Story & Evidence Graph (`app/services/slm_story.py`)**: Enforces local-only Ollama endpoints (`localhost`/`slm-runtime`), generating a 7-stage Attack Story and Evidence Graph with deterministic grounded fallback.
9. **SOC Triage API & STIX 2.1 Export (`app/api/routes/`)**: FastAPI REST endpoints for investigation, queue management, ground-truth verdict logging, bounding-box screenshot serving, and STIX 2.1 / JSON export.

## Quickstart

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Run tests:
```bash
pytest -v
```
