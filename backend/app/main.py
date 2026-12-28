
"""FastAPI application entrypoint for TrustMesh."""

from __future__ import annotations

import os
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
        result = seed_demo_network(
            db,
            create_sample_completed_task=False,
        )
        logger.info(
            "TrustMesh startup complete",
            extra={
                "extra_fields": {
                    "seed": result,
                    "env": settings.environment,
                }
            },
        )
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


# --------------------------------------------------
# CORS CONFIGURATION
# --------------------------------------------------

frontend_url = os.getenv(
    "FRONTEND_URL",
    "http://localhost:5173",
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


# --------------------------------------------------
# SECURITY HEADERS
# --------------------------------------------------

@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = (
        "strict-origin-when-cross-origin"
    )

    return response


# --------------------------------------------------
# GLOBAL EXCEPTION HANDLER
# --------------------------------------------------

@app.exception_handler(Exception)
async def global_exception_handler(
    request: Request,
    exc: Exception,
):
    logger.error(
        "Unhandled server error",
        exc_info=exc,
        extra={
            "extra_fields": {
                "path": request.url.path,
                "method": request.method,
            }
        },
    )

    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error."},
    )


# --------------------------------------------------
# API ROUTES
# --------------------------------------------------

app.include_router(api_router)


# --------------------------------------------------
# ROOT ENDPOINT
# --------------------------------------------------

@app.get("/")
def root():
    return {
        "name": "TrustMesh",
        "tagline": "Trust, earned through verifiable work.",
        "docs": "/docs",
        "health": "/api/health",
    }
