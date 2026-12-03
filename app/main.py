from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.api.routes.health import router as health_router
from app.api.routes.investigate import router as investigate_router
from app.api.routes.soc import router as soc_router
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
            "credential-harvesting phishing detection backend & SOC Workbench."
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
    app.include_router(soc_router)

    frontend_dir = settings.resolved_path(settings.frontend_dir)
    if frontend_dir.is_dir():
        for sub in ("css", "js", "assets"):
            sub_dir = frontend_dir / sub
            if sub_dir.is_dir():
                app.mount(f"/{sub}", StaticFiles(directory=str(sub_dir)), name=f"frontend-{sub}")

        @app.get("/", include_in_schema=False)
        async def serve_dashboard() -> FileResponse:
            return FileResponse(frontend_dir / "index.html")

    return app


app = create_app()
