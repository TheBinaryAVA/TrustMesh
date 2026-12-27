"""Autonomous Agent Discovery service.

Ranks registered agents dynamically using capability compatibility, verified task
history, Bayesian reliability, trust score, permission boundaries, format
compatibility, and live availability — without hardcoding agent names or IDs.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.database.models import Agent
from app.permissions.service import check_permissions


def rank_candidates_for_capability(
    db: Session,
    *,
    required_capability: str,
    required_permissions: list[str],
    trust_threshold: float,
    task_type: str = "incident_response",
    required_output_format: str = "json",
    exclude_ids: set[str] | None = None,
) -> dict[str, Any]:
    agents = db.query(Agent).all()
    excluded = exclude_ids or set()
    evaluated: list[dict[str, Any]] = []

    for agent in agents:
        if agent.id in excluded:
            continue

        caps = set(agent.capabilities or [])
        cap_match = required_capability in caps
        out_match = required_output_format in set(agent.output_formats or [])
        perm_check = check_permissions(agent, required_permissions, task_type=task_type)
        trust_ok = agent.trust_score >= trust_threshold
        avail_ok = agent.status == "available"
        id_ok = (
            agent.identity_verified
            and not agent.is_sybil_flagged
            and not agent.is_revoked
            and agent.incident_state not in {"COMPROMISED", "CONTAINED"}
        )

        disqualifiers: list[str] = []
        if agent.is_revoked:
            disqualifiers.append("Agent identity is revoked")
        if agent.incident_state in {"COMPROMISED", "CONTAINED"}:
            disqualifiers.append(f"Agent incident state is '{agent.incident_state}'")
        if not cap_match:
            disqualifiers.append(f"Missing required capability '{required_capability}'")
        if not perm_check["allowed"]:
            disqualifiers.extend(perm_check["reasons"])
        if not trust_ok:
            disqualifiers.append(f"Trust score {agent.trust_score:.1f} below threshold {trust_threshold:.1f}")
        if not avail_ok:
            disqualifiers.append(f"Agent status is '{agent.status}'")
        if not id_ok:
            disqualifiers.append("Identity unverified or flagged as Sybil")
        if not out_match:
            disqualifiers.append(f"Output format '{required_output_format}' not supported")

        eligible = len(disqualifiers) == 0

        # Composite ranking score (0..100)
        experience_norm = min(1.0, agent.verified_successes / 8.0)
        score = (
            (35.0 if cap_match else 0.0)
            + 0.30 * agent.trust_score
            + 20.0 * agent.reliability_estimate
            + 10.0 * experience_norm
            + (5.0 if out_match else 0.0)
        )
        if not eligible:
            score = round(score * 0.2, 2)
        else:
            score = round(score, 2)

        reasons: list[str] = []
        if cap_match:
            reasons.append(f"Matched required capability '{required_capability}'")
        if agent.verified_successes > 0:
            reasons.append(f"{agent.verified_successes} verified task completions (Bayesian reliability {agent.reliability_estimate:.2f})")
        else:
            reasons.append(f"New agent baseline reliability {agent.reliability_estimate:.2f}")
        if trust_ok:
            reasons.append(f"Trust score {agent.trust_score:.1f} satisfies threshold >= {trust_threshold:.1f}")
        if perm_check["allowed"]:
            reasons.append(f"Required permissions granted ({', '.join(required_permissions) or 'none'})")
        if out_match:
            reasons.append(f"Output format '{required_output_format}' compatible")

        evaluated.append(
            {
                "agent_id": agent.id,
                "agent_name": agent.name,
                "role_title": agent.role_title,
                "trust_score": round(agent.trust_score, 2),
                "reliability_estimate": round(agent.reliability_estimate, 4),
                "verified_successes": agent.verified_successes,
                "status": agent.status,
                "eligible": eligible,
                "ranking_score": score,
                "reasons": reasons,
                "disqualifiers": disqualifiers,
            }
        )

    evaluated.sort(key=lambda item: (item["eligible"], item["ranking_score"], item["trust_score"]), reverse=True)
    selected = next((c for c in evaluated if c["eligible"]), None)

    return {
        "required_capability": required_capability,
        "required_permissions": required_permissions,
        "trust_threshold": trust_threshold,
        "selected": selected,
        "candidates": evaluated,
    }


def discover_team_for_task(
    db: Session,
    *,
    step_specs: list[dict[str, Any]],
    trust_threshold: float,
    task_type: str = "incident_response",
    max_team_size: int = 3,
) -> dict[str, Any]:
    """Select an autonomous multi-agent team respecting separation of duties."""
    used_ids: set[str] = set()
    selections: list[dict[str, Any]] = []

    for spec in step_specs:
        # Separation of duties: avoid reusing the same agent across distinct workflow roles
        result = rank_candidates_for_capability(
            db,
            required_capability=spec["required_capability"],
            required_permissions=spec.get("required_permissions", []),
            trust_threshold=trust_threshold,
            task_type=task_type,
            required_output_format=spec.get("output_format", "json"),
            exclude_ids=used_ids if len(used_ids) < max_team_size else set(),
        )
        selected = result["selected"]
        if selected:
            used_ids.add(selected["agent_id"])
        selections.append(
            {
                "step_key": spec["step_key"],
                "step_title": spec["title"],
                "required_capability": spec["required_capability"],
                "required_permissions": spec.get("required_permissions", []),
                "selected_agent": selected,
                "alternatives_considered": [
                    c for c in result["candidates"] if not selected or c["agent_id"] != selected["agent_id"]
                ][:4],
            }
        )

    all_filled = all(s["selected_agent"] is not None for s in selections)
    return {
        "complete": all_filled,
        "team_size": len(used_ids),
        "trust_threshold": trust_threshold,
        "selections": selections,
    }

