"""Permission boundaries and sensitivity enforcement for agent assignments."""

from __future__ import annotations

from typing import Any

from app.database.models import Agent


def check_permissions(
    agent: Agent,
    required_permissions: list[str],
    task_type: str | None = None,
) -> dict[str, Any]:
    """Verify agent holds every required permission boundary and task type allowance."""
    granted = set(agent.permission_boundaries or [])
    required = set(required_permissions or [])
    missing = sorted(required - granted)
    type_allowed = True
    if task_type and agent.allowed_task_types:
        type_allowed = task_type in set(agent.allowed_task_types)

    allowed = (len(missing) == 0) and type_allowed and agent.status not in {"suspended", "quarantined"}
    reasons: list[str] = []
    if missing:
        reasons.append(f"Missing permissions: {', '.join(missing)}")
    if not type_allowed:
        reasons.append(f"Task type '{task_type}' not allowed for agent '{agent.name}'")
    if agent.status in {"suspended", "quarantined"}:
        reasons.append(f"Agent status is '{agent.status}'")

    return {
        "allowed": allowed,
        "granted": sorted(granted),
        "required": sorted(required),
        "missing": missing,
        "task_type_allowed": type_allowed,
        "permission_level": agent.permission_level,
        "reasons": reasons,
    }


def requires_human_approval(sensitivity: str, required_permissions: list[str]) -> bool:
    """High-sensitivity tasks or write/execute/synthesis permissions require operator approval."""
    sensitive_perms = {"report:publish", "incident:contain", "evidence:export", "admin:override"}
    if sensitivity.lower() == "high":
        return True
    if any(p in sensitive_perms for p in (required_permissions or [])):
        return True
    return False

