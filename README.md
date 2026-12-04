# 🛡️ LookAlike: Multimodal AI Brand Spoofing & Phishing Detection Engine

[![Live Application](https://img.shields.io/badge/Live%20Demo-Render-46E3B7?style=for-the-badge&logo=render&logoColor=white)](https://lookalike-rplq.onrender.com/)
[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/Backend-FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![PyTorch](https://img.shields.io/badge/Deep%20Learning-PyTorch-EE4C2C?style=for-the-badge&logo=pytorch&logoColor=white)](https://pytorch.org/)
[![License](https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge)](LICENSE)



**Live Deployment:** https://lookalike-rplq.onrender.com/  
**Package:** `lookalike-soc-engine` (`v2.4.0`)  
**Runtime:** Node.js 22 (ESM) + Express + Dark-Slate Security Operations Center (SOC) Dashboard + Optional Ollama SLM  

---

## Overview

**LookAlike** is an enterprise-grade, privacy-preserving multimodal phishing detection, brand spoofing analysis, and SOC triage platform. It unifies email forensics, DNS authentication verification, lookalike domain detection, NLP social-engineering intent analysis, SSRF-guarded web sandbox & DOM inspection, computer-vision layout/brand palette analysis, and explainable AI narrative generation into a single real-time workbench.

All signals are aggregated by the **Multimodal Threat Fusion Engine** into an explainable `0–100` threat score with cross-modal corroboration bonuses, an **Evidence Confidence Boundary** (ensuring missing telemetry is never treated as proof of legitimacy), a **7-Stage Kill-Chain Attack Story**, and **STIX 2.1** threat intelligence export.

---

## Key Features & Detection Engines

### 1. Multimodal Threat Scanner (`frontend/index.html`)
- **Suspicious URL Scanner:** Evaluates typosquatting, homoglyphs, Punycode (`xn--`), risky TLDs, high-entropy subdomains, and live webpage DOM credential forms.
- **Phishing Email (`.eml`) Forensics (`src/services/emailForensics.js`):** Parses RFC 5322 `.eml` messages via `mailparser` to detect display-name spoofing, `Reply-To` / `Return-Path` domain mismatches, anchor-to-`href` link spoofing, and dangerous executable attachments (22 extensions flagged without execution).
- **Email Authentication & DNS (`src/services/authDns.js`):** Evaluates `Authentication-Results` and `Received-SPF` headers plus bounded DNS TXT lookups (`SPF` / `DMARC`) with explicit `Undefined` tracking.
- **Domain & Lookalike Analyzer (`src/services/domainAnalyzer.js`):** Detects Damerau-Levenshtein typosquatting, Unicode/Punycode homoglyphs, leet/digraph spoofing (`rn -> m`, `vv -> w`), combosquatting with 21 auth keywords, and email-to-URL consistency mismatches.
- **NLP Intent Engine (`src/services/nlpEngine.js`):** Scores 4 social-engineering vectors (`urgency`, `coercion`, `credential_prompt`, `financial_prompt`) with sigmoid risk calibration and highlighted evidence spans.
- **Web Sandbox & DOM Inspector (`src/services/webSandbox.js`):** SSRF-guarded HTTP redirect follower (up to 10 hops, `3500 ms` timeout, `2 MB` HTML cap) and `cheerio` DOM inspection for password/OTP harvesting forms and external exfiltration sinks.
- **Computer Vision Engine (`src/services/visionEngine.js`):** Powered by `sharp` for brand RGB palette matching against 15 monitored brands, login form layout heuristics, SVG bounding-box PNG overlays, and dHash + color histogram baseline comparison.
- **Multimodal Threat Fusion (`src/services/threatFusion.js`):** Combines weighted modality signals and cross-modal corroboration bonuses (`+8` / `+16` / `+24`) into a `0–100` threat score (`CRITICAL >= 85`, `HIGH >= 70`, `MEDIUM >= 45`, `LOW >= 25`, `BENIGN < 25`).
- **Explainable AI & 7-Stage Attack Story (`src/services/slmStory.js`):** Streams concise threat narratives from Ollama (`qwen2.5:3b` default) with automatic model fallback and a grounded deterministic fallback when Ollama is offline.
- **STIX 2.1 Exporter (`src/services/stixExporter.js`):** Exports investigation IOCs, URLs, sender indicators, and threat reports as STIX 2.1 JSON bundles.

### 2. Six-View SOC Dashboard (`frontend/`)
1. **Threat Scanner:** Multi-mode artifact submission (URL, `.eml`, Screenshot, or presets), `0–100` risk gauge, 5-axis modality breakdown, Explainable AI analysis with **Re-run with Ollama**, and STIX/JSON export.
2. **Overview:** Live KPI counters, severity/verdict breakdown, text/severity filters, and clickable investigation history.
3. **Brand Intelligence:** Single-domain lookalike checker, 15-brand monitored registry (`data/brands_registry.json`), and screenshot impersonation verification.
4. **Credential Detection:** SSRF-protected live HTML source inspector (`GET /api/source`) and login screenshot form detector.
5. **Threat Intelligence:** High-risk IOC feed (`threat_score >= 45`), domain quarantine/whitelist/false-positive policies, and STIX 2.1 bundle preview.
6. **Models & Ollama AI:** Runtime configuration for Ollama URL, model tag, timeout (`5–300s`), risk sensitivity offset (`-5` to `+5`), and live connectivity testing.

---

## Security Controls (`src/security.js`)

- **SSRF Protection (`validateTargetUrl`):** Enforces `http:`/`https:` schemes only; blocks `localhost`, `*.local`, private/reserved IPv4 and IPv6 ranges, and DNS resolutions pointing to private IPs on initial URLs and every redirect hop.
- **Executable Attachment Boundary:** Flags 22 dangerous extensions (`.exe`, `.scr`, `.vbs`, `.ps1`, `.bat`, `.jar`, `.iso`, etc.) without execution.
- **Proxy Hardening:** `/api/image` enforces `image/*` MIME type, `1 MB` cap, `X-Content-Type-Options: nosniff`, and `Cache-Control: no-store`.

---

## Quickstart (Local)

Requires **Node.js 22+**.

```bash
npm install
npm run dev
```

Open **http://localhost:3000** in your browser.

For production mode:

```bash
npm start
```

### Docker

```bash
docker build -t lookalike-soc .
docker run -p 3000:3000 -e OLLAMA_BASE_URL=http://host.docker.internal:11434 lookalike-soc
```

### Connecting Ollama (Local or Cloudflare Tunnel for Render)

1. Start Ollama locally with a pulled model (`ollama pull qwen2.5:3b`).
2. Expose port `11434` if connecting from Render:
   ```bash
   cloudflared tunnel --url http://localhost:11434
   ```
3. Open **Models & Ollama AI** in the dashboard, enter the Ollama Base URL, set timeout (`60–120s`), and click **Save & Test Ollama**.

---

## Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `PORT` | `3000` | HTTP server port |
| `HOST` | `0.0.0.0` | Bind address |
| `APP_NAME` | `LookAlike Phishing Detection Engine` | Service name reported by `/health` |
| `APP_ENV` | `development` | Runtime environment (`development` / `production`) |
| `SLM_ENABLED` | `true` | Enable Ollama explanation AI |
| `OLLAMA_BASE_URL` | `http://localhost:11434` | Ollama server base URL |
| `OLLAMA_MODEL` | `qwen2.5:3b` | Default Ollama model tag |
| `SLM_TIMEOUT_SECONDS` | `60.0` | Ollama `/api/generate` timeout in seconds |
| `ENFORCE_LOCAL_SLM_ONLY` | `false` | Restrict Ollama URLs to localhost/private hosts |
| `DNS_LOOKUP_ENABLED` | `true` | Enable live DNS SPF/DMARC TXT checks |
| `DNS_TIMEOUT_SECONDS` | `1.0` | DNS lookup timeout |
| `WEB_CAPTURE_TIMEOUT_MS` | `3500` | Web sandbox HTTP fetch timeout (`ms`) |
| `ALLOW_PRIVATE_NETWORK_TARGETS` | `false` | Allow scanning private/loopback URLs (keep `false` in production) |

---

## Key REST API Endpoints

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/health` | Service health check |
| `GET` | `/api/v1/capabilities` | Active backends, live Ollama status, and SLA budgets |
| `POST` | `/api/v1/analyze` | Run multimodal phishing scan (JSON) |
| `POST` | `/api/v1/analyze/multipart` | Upload `.eml` and/or screenshot files for analysis |
| `POST` | `/api/v1/investigations/:id/explain` | Re-run Ollama explanation on a stored investigation |
| `GET` | `/api/v1/investigations` | List stored investigations (filterable by severity/verdict) |
| `PATCH` | `/api/v1/investigations/:id/verdict` | Record analyst verdict (`CONFIRMED_PHISHING`, `BENIGN_FP`, `ESCALATED`) |
| `GET` | `/api/v1/investigations/:id/export?format=stix\|json` | Export STIX 2.1 bundle or raw JSON report |
| `POST` | `/api/v1/domain/check` | Check a single domain for typosquatting/homoglyphs |
| `GET` | `/api/v1/brands` | List all 15 monitored brands with live hit counts |
| `POST` | `/api/v1/vision/analyze` | Analyze login screenshot layout and brand palette |
| `GET/POST/DELETE` | `/api/v1/policies` | Manage domain quarantine/whitelist/false-positive rules |
| `GET/PATCH` | `/api/v1/settings` | Read or update runtime sensitivity and Ollama settings |
| `POST` | `/api/v1/ollama/test` | Test Ollama server connectivity and model readiness |
| `GET` | `/api/source?url=...` | SSRF-protected live webpage HTML source inspector |
