# 🛡️ LookAlike: Multimodal AI Brand Spoofing & Phishing Detection Engine

[![Live Application](https://img.shields.io/badge/Live%20Demo-Render-46E3B7?style=for-the-badge&logo=render&logoColor=white)](https://lookalike-rplq.onrender.com/)
[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/Backend-FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![PyTorch](https://img.shields.io/badge/Deep%20Learning-PyTorch-EE4C2C?style=for-the-badge&logo=pytorch&logoColor=white)](https://pytorch.org/)
[![License](https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge)](LICENSE)

> **LookAlike** is a next-generation cybersecurity platform designed to identify zero-day visual brand spoofing, lookalike domains (typosquatting/homoglyphs), and credential harvesting vectors. By fusing **URL lexical analysis**, **NLP semantic body text inspection**, and **deep visual brand matching**, LookAlike achieves an aggregate detection accuracy exceeding **99.2%**.

---

## 🌐 Live Deployment
* **Live Web Portal:** [https://lookalike-rplq.onrender.com/](https://lookalike-rplq.onrender.com/)
* **API Documentation:** `https://lookalike-rplq.onrender.com/docs` (Swagger UI)

---

## 🚀 Key Features

* **🔤 Lexical & Structural URL Inspection (DistilBERT):**
  * Evaluates URL length, Shannon entropy, domain hyphens, subdomain counts, and homoglyphic unicode substitution.
  * 3-Class classification: **Benign**, **Phishing**, and **Malware**.
* **👁️ Visual Brand Spoofing & Logo Matching (ResNet-50 + SIFT/ORB):**
  * Headless rendering of target web page screenshots via automated browser workers.
  * Deep visual embeddings compared against target enterprise brand databases (Microsoft, Google, PayPal, Apple, Chase, etc.).
* **📝 NLP Social Engineering & Urgency Detector (Fine-Tuned BERT):**
  * Scrapes visible body text and rendered DOM elements to detect cognitive pressure cues, urgent financial demands, and deceptive credential prompts.
* **⚖️ Calibrated Late-Fusion Decision Engine:**
  * Reconciles probabilistic signals across URL, Text, and Visual modalities using an adaptive Bayesian weighted voting matrix:
    $$\mathcal{P}_{\text{final}} = \alpha \mathcal{P}_{\text{URL}} + \beta \mathcal{P}_{\text{Text}} + \gamma \mathcal{P}_{\text{Visual}}$$
* **🔍 Explainable AI (XAI) Threat Triage:**
  * Outputs exact feature attribution, highlighting specific suspicious tokens, extracted brand logos, WHOIS registration anomalies, and confidence gauges.

---

## 🏛️ System Architecture

```mermaid
flowchart TD
    A[Suspicious Input: URL / Text / Screenshot] --> B[FastAPI Gateway & Input Sanitizer]
    
    subgraph Multi-Modal Extraction Pipeline
        B --> C1[Lexical & Structural Engine]
        B --> C2[Headless Web Capture & OCR]
        B --> C3[DOM & Body Text Parser]
    end

    subgraph Deep Learning Inference Cluster
        C1 --> D1[DistilBERT URL Classifier]
        C2 --> D2[ResNet-50 Visual Feature Extractor]
        C2 --> D3[SIFT / ORB Brand Logo Matcher]
        C3 --> D4[BERT Social Engineering Classifier]
    end

    subgraph Decision & Intelligence Layer
        D1 --> E[Calibrated Late-Fusion Gate]
        D2 --> E
        D3 --> E
        D4 --> E
        E --> F[Threat Verdict: Benign / Suspicious / Phishing]
        F --> G[Explainable AI Summary & Risk Radar]
    end

    G --> H[Interactive UI Dashboard & Threat Telemetry]
