"""FastAPI application entrypoint for TrustMesh."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.routes import router as api_router
from app.config import settings
from app.database.session import SessionLocal, init_db
from app.logging_config import configure_logging, get_logger
from app.security.auth import enforce_rate_limit
from app.seed.bootstrap import seed_demo_network

configure_logging()
logger = get_logger("trustmesh")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    db = SessionLocal()
    try:
        result = seed_demo_network(db, create_sample_completed_task=False)
        logger.info("TrustMesh startup complete", extra={"extra_fields": {"seed": result, "env": settings.environment}})
    finally:
        db.close()
    yield
    logger.info("TrustMesh shutting down")


app = FastAPI(
    title="TrustMesh API",
    description="Trust & coordination infrastructure for autonomous AI agents.",
    version=settings.app_version,
    lifespan=lifespan,
    dependencies=[Depends(enforce_rate_limit)],
)

from fastapi.middleware.cors import CORSMiddleware
import os

frontend_url = os.getenv(
    "FRONTEND_URL",
    "http://localhost:5173"
).rstrip("/")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        frontend_url,
        "http://localhost:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "X-Operator-Token"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.error(
        "Unhandled server error",
        exc_info=exc,
        extra={"extra_fields": {"path": request.url.path, "method": request.method}},
    )
    return JSONResponse(status_code=500, content={"detail": "Internal server error."})


app.include_router(api_router)


@app.get("/")
def root():
    return {
        "name": "TrustMesh",
        "tagline": "Trust, earned through verifiable work.",
        "docs": "/docs",
        "health": "/api/health",
    }

