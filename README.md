# 🛡️ LookAlike: Multimodal AI Brand Spoofing & Phishing Detection Engine

[![Live Application](https://img.shields.io/badge/Live%20Demo-Render-46E3B7?style=for-the-badge&logo=render&logoColor=white)](https://lookalike-rplq.onrender.com/)
[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/Backend-FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![PyTorch](https://img.shields.io/badge/Deep%20Learning-PyTorch-EE4C2C?style=for-the-badge&logo=pytorch&logoColor=white)](https://pytorch.org/)
[![License](https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge)](LICENSE)


# LookAlike (Project 21) — Multimodal AI Brand Spoofing & Phishing Defense Workbench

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
