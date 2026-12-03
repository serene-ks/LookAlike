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
        "distilbert_loaded": nlp._hf_model is not None,
        "yolo_form_loaded": vision._yolo_model is not None,
        "rtmdet_logo_loaded": vision._rtmdet_detector is not None,
        "dns_lookup_enabled": settings.dns_lookup_enabled,
        "latency_budgets_ms": {
            "email": settings.email_latency_budget_ms,
            "webpage_vision": settings.vision_latency_budget_ms,
            "total_multimodal": settings.total_latency_budget_ms,
        },
    }
