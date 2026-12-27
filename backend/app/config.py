"""Environment-driven application configuration for TrustMesh."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def _parse_origins(raw: str) -> list[str]:
    if not raw.strip():
        return ["http://localhost:5173", "http://127.0.0.1:5173"]
    return [item.strip() for item in raw.split(",") if item.strip()]


@dataclass(frozen=True)
class Settings:
    app_name: str = "TrustMesh"
    app_version: str = "1.0.0"
    environment: str = field(default_factory=lambda: os.getenv("TRUSTMESH_ENV", "demo"))
    demo_mode: bool = field(
        default_factory=lambda: os.getenv("TRUSTMESH_DEMO_MODE", "true").lower() == "true"
    )
    database_url: str = field(
        default_factory=lambda: os.getenv(
            "DATABASE_URL", f"sqlite:///{(BASE_DIR / 'data' / 'trustmesh.db').as_posix()}"
        )
    )
    cors_origins: list[str] = field(
        default_factory=lambda: _parse_origins(
            os.getenv(
                "CORS_ORIGINS",
                "http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000,http://127.0.0.1:3000",
            )
        )
    )
    # Operator control authentication.
    # In demo mode, an empty token allows local zero-config testing while still accepting X-Operator-Token.
    # In production mode (TRUSTMESH_ENV=production), TRUSTMESH_OPERATOR_TOKEN must be set.
    operator_token: str = field(
        default_factory=lambda: os.getenv("TRUSTMESH_OPERATOR_TOKEN", "trustmesh-demo-operator")
    )
    require_operator_auth: bool = field(
        default_factory=lambda: os.getenv("TRUSTMESH_REQUIRE_AUTH", "false").lower() == "true"
    )
    rate_limit_per_minute: int = field(
        default_factory=lambda: int(os.getenv("RATE_LIMIT_PER_MINUTE", "240"))
    )
    # Optional LLM enhancement hook (disabled by default; core workflow is deterministic).
    llm_enabled: bool = field(
        default_factory=lambda: os.getenv("TRUSTMESH_LLM_ENABLED", "false").lower() == "true"
    )


settings = Settings()

