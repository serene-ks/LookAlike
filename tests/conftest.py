from __future__ import annotations

import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import get_settings
from app.db.database import reset_db_engine
from app.main import app
from app.services.nlp_engine import reset_nlp_engine
from app.services.vision_engine import reset_vision_engine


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
    monkeypatch.setenv("ENABLE_DISTILBERT_NLP", "false")
    monkeypatch.setenv("ENABLE_YOLO_VISION", "false")
    monkeypatch.setenv("ENABLE_RTDET_VISION", "false")

    get_settings.cache_clear()
    reset_db_engine()
    reset_nlp_engine()
    reset_vision_engine()
    yield tmp_path
    get_settings.cache_clear()
    reset_db_engine()
    reset_nlp_engine()
    reset_vision_engine()


@pytest.fixture()
def client(test_env):
    with TestClient(app) as c:
        yield c
