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

    # Optional ONNX / Transformer / YOLO / RTMDet weights
    nlp_onnx_model_path: str | None = None
    nlp_tokenizer_path: str | None = None
    vision_onnx_model_path: str | None = None
    distilbert_model_id: str = "wizm0hit/lookalike-distilbert-phishing"
    distilbert_local_dir: Path = Path("./models/distilbert_phishing")
    enable_distilbert_nlp: bool = True
    yolo_form_model_path: Path = Path("./vision/form_detection_model/best.pt")
    rtmdet_config_path: Path = Path("./vision/brand-logo-detection/configs/rtmdet/rtmdet_m_609cls.py")
    rtmdet_checkpoint_path: Path = Path("./models/vision/RTMDet_best.pth")
    rtmdet_repo_id: str = "wizm0hit/lookalike-vision-models"
    rtmdet_filename: str = "RTMDet_best.pth"
    enable_yolo_vision: bool = True
    enable_rtmdet_vision: bool = True
    frontend_dir: Path = Path("./frontend")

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

    def resolved_path(self, path: Path) -> Path:
        if not path.is_absolute():
            return self.base_dir / path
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
