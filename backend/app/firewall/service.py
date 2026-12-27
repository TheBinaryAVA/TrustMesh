"""Trust Firewall — real backend-enforced authorization system.

Every protected execution path (task step execution, delegation, discovery
assignment, direct API invocation) MUST call `enforce_firewall`.

Permission Tiers:
  - UNVERIFIED     : Read-only/low-risk prohibited above discovery; zero sensitive permissions
  - LIMITED        : Low/medium read/draft tasks within explicit boundaries
  - TRUSTED        : Medium/high collaboration with human gate for high-risk actions
  - HIGH_ASSURANCE : Full verified specialist eligibility; still gated on critical/publish actions

Decisions:
  - ALLOW
  - DENY
  - REQUIRE_HUMAN_APPROVAL
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.orm import Session

from app.audit.service import append_audit_event
from app.database.models import Agent, FirewallDecision, SecurityEvent
from app.intelligence.service import (
    TIER_HIGH_ASSURANCE,
    TIER_LIMITED,
    TIER_TRUSTED,
    TIER_UNVERIFIED,
    evaluate_trust_intelligence,
)

# Policy definitions inspected in the Firewall UI
FIREWALL_POLICIES: list[dict[str, Any]] = [
    {
        "id": "policy:zero_trust_hard_deny",
        "name": "Zero-Trust Hard Deny",
        "description": "Blocks revoked, compromised, contained, quarantined, Sybil-flagged, or signature-failed agents.",
        "decision": "DENY",
    },
    {
        "id": "policy:unverified_blocked_above_low_risk",
        "name": "Unverified Tier Restriction",
        "description": "UNVERIFIED agents are denied medium, high, and critical tasks.",
        "decision": "DENY",
    },
    {
        "id": "policy:high_risk_requires_trusted_tier",
        "name": "High-Risk Tier Requirement",
        "description": "High/critical risk or sensitive publish/contain scopes require TRUSTED or HIGH_ASSURANCE tier.",
        "decision": "DENY",
    },
    {
        "id": "policy:high_risk_human_gate",
        "name": "Human Approval Gate",
        "description": "Even TRUSTED / HIGH_ASSURANCE agents require operator sign-off for sensitive publish/contain permissions.",
        "decision": "REQUIRE_HUMAN_APPROVAL",
    },
    {
        "id": "policy:incident_exposure_review_gate",
        "name": "Incident Exposure Review Gate",
        "description": "Agents flagged UNDER_REVIEW or POTENTIALLY_EXPOSED require operator confirmation.",
        "decision": "REQUIRE_HUMAN_APPROVAL",
    },
    {
        "id": "policy:standard_evidence_backed_allow",
        "name": "Standard Evidence-Backed Allow",
        "description": "Permits verified, least-privilege execution within granted capability and permission scopes.",
        "decision": "ALLOW",
    },
]

TIER_MATRIX: list[dict[str, Any]] = [
    {
        "tier": TIER_UNVERIFIED,
        "criteria": "Revoked, unverified key, compromised, quarantined, or >= 2 violations",
        "max_task_risk": "none / read-only",
        "sensitive_permissions": "Denied",
    },
    {
        "tier": TIER_LIMITED,
        "criteria": "Verified key but < 2 verified successes, score < 58, or active review",
        "max_task_risk": "low / medium",
        "sensitive_permissions": "Denied",
    },
    {
        "tier": TIER_TRUSTED,
        "criteria": "Verified key, 0 violations, score >= 58, >= 2 verified successes",
        "max_task_risk": "high (human gate)",
        "sensitive_permissions": "Require Human Approval",
    },
    {
        "tier": TIER_HIGH_ASSURANCE,
        "criteria": "Verified key, 0 violations, score >= 76, >= 5 verified successes",
        "max_task_risk": "critical (human gate)",
        "sensitive_permissions": "Require Human Approval",
    },
]


def evaluate_firewall_policy(
    db: Session,
    *,
    agent: Agent,
    action: str,
    task_id: str | None = None,
    step_key: str | None = None,
    task_type: str = "incident_response",
    required_capability: str | None = None,
    required_permissions: list[str] | None = None,
    task_risk: str = "medium",
    human_approved: bool = False,
    persist_log: bool = True,
) -> dict[str, Any]:
    """Evaluate Trust Firewall decision using the unified Trust Intelligence Engine."""
    caps = [required_capability] if required_capability else []
    perms = required_permissions or []

    intel = evaluate_trust_intelligence(
        db,
        agent=agent,
        task_id=task_id,
        task_type=task_type,
        requested_capabilities=caps,
        requested_permissions=perms,
        task_risk=task_risk,
        persist=persist_log,
    )

    decision = intel["decision"]
    policy_rule = intel["applicable_policy"]
    explanation = intel["explanation"]
    reason_codes = list(intel["reason_codes"])

    # If human approval was genuinely recorded on the server, downgrade gate to ALLOW (never bypasses DENY!)
    if decision == "REQUIRE_HUMAN_APPROVAL" and human_approved:
        decision = "ALLOW"
        reason_codes.append("HUMAN_APPROVAL_VERIFIED")
        explanation = f"Allowed after verified human operator approval under {policy_rule}."

    fw_id = f"fwd-{uuid.uuid4().hex[:12]}"
    if persist_log:
        db.add(
            FirewallDecision(
                id=fw_id,
                agent_id=agent.id,
                task_id=task_id,
                step_key=step_key,
                action=action,
                task_risk=task_risk,
                requested_capability=required_capability,
                requested_permissions=perms,
                agent_tier=intel["trust_tier"],
                decision=decision,
                policy_rule=policy_rule,
                reason_codes=reason_codes,
                explanation=explanation,
                evidence_snapshot={
                    "effective_score": intel["effective_score"],
                    "confidence": intel["confidence"],
                    "uncertainty": intel["uncertainty"],
                    "incident_state": agent.incident_state,
                    "is_revoked": agent.is_revoked,
                    "human_approved": human_approved,
                },
                enforced_at_boundary=True,
            )
        )
        if decision == "DENY":
            db.add(
                SecurityEvent(
                    id=f"sec-{uuid.uuid4().hex[:10]}",
                    event_type="firewall_denied",
                    severity="high" if task_risk in {"high", "critical"} else "medium",
                    source_agent_id=agent.id,
                    task_id=task_id,
                    title=f"Trust Firewall DENIED '{agent.name}' for {action}",
                    description=explanation,
                    decision="blocked",
                    trust_consequence=f"Execution blocked at boundary ({policy_rule}).",
                    details={"firewall_decision_id": fw_id, "reason_codes": reason_codes},
                )
            )
            append_audit_event(
                db,
                event_type="firewall.denied",
                actor="trust-firewall",
                target=agent.id,
                summary=f"Firewall DENIED {agent.name} for {action} ({policy_rule})",
                payload={"decision_id": fw_id, "task_id": task_id, "reason_codes": reason_codes},
            )
        db.flush()

    return {
        "firewall_decision_id": fw_id,
        "agent_id": agent.id,
        "agent_name": agent.name,
        "agent_tier": intel["trust_tier"],
        "action": action,
        "task_risk": task_risk,
        "decision": decision,
        "policy_rule": policy_rule,
        "reason_codes": reason_codes,
        "explanation": explanation,
        "intelligence": intel,
        "enforced_at_boundary": True,
    }


def list_firewall_decisions(db: Session, limit: int = 80) -> list[dict[str, Any]]:
    rows = (
        db.query(FirewallDecision)
        .order_by(FirewallDecision.created_at.desc())
        .limit(limit)
        .all()
    )
    agents_map = {a.id: a.name for a in db.query(Agent).all()}
    return [
        {
            "id": r.id,
            "agent_id": r.agent_id,
            "agent_name": agents_map.get(r.agent_id, r.agent_id),
            "task_id": r.task_id,
            "step_key": r.step_key,
            "action": r.action,
            "task_risk": r.task_risk,
            "requested_capability": r.requested_capability,
            "requested_permissions": r.requested_permissions,
            "agent_tier": r.agent_tier,
            "decision": r.decision,
            "policy_rule": r.policy_rule,
            "reason_codes": r.reason_codes,
            "explanation": r.explanation,
            "evidence_snapshot": r.evidence_snapshot,
            "enforced_at_boundary": r.enforced_at_boundary,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in rows
    ]
