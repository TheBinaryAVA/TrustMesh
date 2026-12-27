"""Unified Trust Intelligence Engine.

Answers the core question:
  "Should this agent be trusted to perform this specific task, with these
   permissions, using this evidence, at this point in time?"

Combines:
- Verified task outcomes & capability relevance
- Identity assurance & cryptographic proof validity
- Bayesian reliability & repeated performance
- Recent security incidents & revocation status
- Evidence freshness & confidence/uncertainty estimation
- Endorsement provenance (including imported Trust Passport evidence)
- Incident / contagion state (COMPROMISED, CONTAINED, UNDER_REVIEW, etc.)

Honesty invariant: Trust scores are probabilistic evidence summaries with explicit
uncertainty intervals — never claims of mathematical certainty.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.database.models import (
    Agent,
    ImportedEvidence,
    IncidentRecord,
    NetworkEdge,
    Review,
    SecurityEvent,
    TrustDecision,
    TrustReceipt,
)
from app.trust.service import calculate_trust_breakdown

TIER_UNVERIFIED = "UNVERIFIED"
TIER_LIMITED = "LIMITED"
TIER_TRUSTED = "TRUSTED"
TIER_HIGH_ASSURANCE = "HIGH_ASSURANCE"

HIGH_RISK_PERMISSIONS = {"report:publish", "incident:contain", "evidence:export", "admin:override"}


def compute_trust_tier(agent: Agent, effective_score: float, recent_critical_incidents: int) -> str:
    """Derive meaningful backend-enforced Trust Tier from evidence & policy."""
    if agent.is_revoked or not agent.identity_verified or not agent.last_signature_check_ok:
        return TIER_UNVERIFIED
    if agent.incident_state in {"COMPROMISED", "CONTAINED"} or agent.status in {"quarantined", "suspended"}:
        return TIER_UNVERIFIED
    if agent.is_sybil_flagged or agent.security_violations >= 2:
        return TIER_UNVERIFIED
    if recent_critical_incidents > 0 or agent.incident_state == "UNDER_REVIEW":
        return TIER_LIMITED
    if effective_score >= 76.0 and agent.verified_successes >= 5 and agent.security_violations == 0:
        return TIER_HIGH_ASSURANCE
    if effective_score >= 58.0 and agent.verified_successes >= 2 and agent.security_violations == 0:
        return TIER_TRUSTED
    return TIER_LIMITED


def _compute_freshness(last_dt: datetime | None, receipts: list[TrustReceipt]) -> dict[str, Any]:
    candidates = [last_dt] if last_dt else []
    for r in receipts:
        if r.issued_at:
            candidates.append(r.issued_at)
    if not candidates:
        return {"freshness_score": 0.65, "days_since_last_evidence": None, "status": "no_recent_receipts"}
    latest = max(candidates)
    if latest.tzinfo is None:
        latest = latest.replace(tzinfo=timezone.utc)
    age_hours = max(0.0, (datetime.now(timezone.utc) - latest).total_seconds() / 3600.0)
    age_days = age_hours / 24.0
    if age_days <= 7:
        score, status = 1.0, "fresh"
    elif age_days <= 30:
        score, status = 0.85, "recent"
    elif age_days <= 90:
        score, status = 0.65, "aging"
    else:
        score, status = 0.40, "stale"
    return {
        "freshness_score": score,
        "days_since_last_evidence": round(age_days, 2),
        "latest_evidence_at": latest.isoformat(),
        "status": status,
    }


def _compute_confidence(agent: Agent, valid_receipt_count: int, imported_count: int, sec_count: int) -> tuple[float, float]:
    """Return (confidence, uncertainty) in [0, 1]. More verified evidence reduces uncertainty."""
    total_obs = agent.verified_successes + agent.verified_failures + valid_receipt_count + imported_count
    # Saturates smoothly toward 0.94 with real observations, never 1.0 (honest uncertainty).
    base_conf = 0.25 + 0.69 * (total_obs / (total_obs + 6.0))
    if not agent.identity_verified:
        base_conf *= 0.55
    if sec_count > 0:
        base_conf *= 0.90
    confidence = round(max(0.10, min(0.94, base_conf)), 3)
    uncertainty = round(1.0 - confidence, 3)
    return confidence, uncertainty


def evaluate_trust_intelligence(
    db: Session,
    *,
    agent: Agent,
    task_id: str | None = None,
    task_type: str = "incident_response",
    requested_capabilities: list[str] | None = None,
    requested_permissions: list[str] | None = None,
    task_risk: str = "medium",
    persist: bool = True,
) -> dict[str, Any]:
    """Evaluate contextual trust for a specific agent, task, permissions, and point in time."""
    req_caps = requested_capabilities or []
    req_perms = requested_permissions or []

    breakdown = calculate_trust_breakdown(db, agent)
    receipts = db.query(TrustReceipt).filter_by(agent_id=agent.id).all()
    valid_receipts = [r for r in receipts if r.signature_valid and r.review_status in {"valid", "imported_verified"}]
    flagged_receipts = [r for r in receipts if r.review_status in {"under_review", "revoked"}]

    imported = db.query(ImportedEvidence).filter_by(agent_id=agent.id).all()
    sec_events = db.query(SecurityEvent).filter(SecurityEvent.source_agent_id == agent.id).all()
    open_incidents = (
        db.query(IncidentRecord)
        .filter(
            IncidentRecord.compromised_agent_id == agent.id,
            IncidentRecord.status.in_(["open", "contained", "under_review"]),
        )
        .all()
    )
    reviews = db.query(Review).filter_by(target_agent_id=agent.id).all()
    verified_reviews = [r for r in reviews if r.status == "accepted"]
    sybil_reviews = [r for r in reviews if r.status == "flagged_sybil"]
    edges_count = (
        db.query(NetworkEdge)
        .filter((NetworkEdge.source_agent_id == agent.id) | (NetworkEdge.target_agent_id == agent.id))
        .count()
    )

    freshness = _compute_freshness(agent.last_evidence_at, valid_receipts)
    # Imported evidence contributes bounded bonus evidence without copying external numeric scores
    imported_bonus = min(6.0, sum(e.evidence_weight for e in imported) * 2.0)
    flagged_penalty = min(15.0, len(flagged_receipts) * 5.0)
    effective_score = round(
        max(0.0, min(100.0, breakdown["final_score"] + imported_bonus - flagged_penalty)),
        2,
    )

    tier = compute_trust_tier(agent, effective_score, len(open_incidents))
    # Persist synchronized tier on agent record
    agent.trust_tier = tier

    confidence, uncertainty = _compute_confidence(agent, len(valid_receipts), len(imported), len(sec_events))

    # Capability & task type relevance
    agent_caps = set(agent.capabilities or [])
    matched_caps = sorted(set(req_caps) & agent_caps)
    missing_caps = sorted(set(req_caps) - agent_caps)
    task_type_ok = (not agent.allowed_task_types) or (task_type in set(agent.allowed_task_types))

    # Permission boundary check
    granted_perms = set(agent.permission_boundaries or [])
    missing_perms = sorted(set(req_perms) - granted_perms)
    requests_high_risk_perm = any(p in HIGH_RISK_PERMISSIONS for p in req_perms)

    reason_codes: list[str] = []
    missing_evidence: list[str] = []

    if agent.is_revoked:
        reason_codes.append("IDENTITY_REVOKED")
    if not agent.identity_verified:
        reason_codes.append("IDENTITY_UNVERIFIED")
        missing_evidence.append("Verified Ed25519 identity registration")
    if not agent.last_signature_check_ok:
        reason_codes.append("SIGNATURE_CHECK_FAILED")
    if agent.incident_state in {"COMPROMISED", "CONTAINED"}:
        reason_codes.append(f"INCIDENT_{agent.incident_state}")
    if agent.incident_state == "UNDER_REVIEW":
        reason_codes.append("INCIDENT_UNDER_REVIEW")
    if agent.incident_state == "POTENTIALLY_EXPOSED":
        reason_codes.append("DOWNSTREAM_EXPOSURE_DETECTED")
    if agent.is_sybil_flagged:
        reason_codes.append("SYBIL_FLAGGED")
    if missing_caps:
        reason_codes.append("CAPABILITY_MISMATCH")
    if missing_perms:
        reason_codes.append("MISSING_PERMISSION_BOUNDARY")
    if not task_type_ok:
        reason_codes.append("TASK_TYPE_NOT_ALLOWED")
    if freshness["status"] == "stale":
        reason_codes.append("EVIDENCE_STALE")
        missing_evidence.append("Fresh verified receipt within last 90 days")
    if agent.verified_successes < 2:
        missing_evidence.append("Sufficient verified task history (minimum 2 completed runs)")
    if len(valid_receipts) == 0 and len(imported) == 0:
        missing_evidence.append("Signed Trust Receipts from verified collaborations")
    if len(flagged_receipts) > 0:
        reason_codes.append("FLAGGED_RECEIPTS_PRESENT")
    if len(imported) > 0:
        reason_codes.append("PORTABLE_PASSPORT_EVIDENCE_VERIFIED")
    if matched_caps and not missing_caps:
        reason_codes.append("CAPABILITY_MATCHED")

    # Contextual decision logic
    hard_deny_codes = {
        "IDENTITY_REVOKED",
        "SIGNATURE_CHECK_FAILED",
        "INCIDENT_COMPROMISED",
        "INCIDENT_CONTAINED",
        "SYBIL_FLAGGED",
        "CAPABILITY_MISMATCH",
        "MISSING_PERMISSION_BOUNDARY",
        "TASK_TYPE_NOT_ALLOWED",
    }
    if any(code in hard_deny_codes for code in reason_codes) or agent.status in {"quarantined", "suspended"}:
        decision = "DENY"
        applicable_policy = "policy:zero_trust_hard_deny"
        explanation = f"Denied: {', '.join(c for c in reason_codes if c in hard_deny_codes) or 'Agent status blocks execution'}."
    elif tier == TIER_UNVERIFIED and task_risk in {"medium", "high", "critical"}:
        decision = "DENY"
        applicable_policy = "policy:unverified_blocked_above_low_risk"
        reason_codes.append("TIER_INSUFFICIENT_FOR_RISK")
        explanation = f"Denied: UNVERIFIED agent cannot perform {task_risk}-risk task."
    elif requests_high_risk_perm or task_risk in {"high", "critical"}:
        if tier in {TIER_TRUSTED, TIER_HIGH_ASSURANCE} and agent.incident_state not in {"UNDER_REVIEW", "POTENTIALLY_EXPOSED"}:
            decision = "REQUIRE_HUMAN_APPROVAL"
            applicable_policy = "policy:high_risk_human_gate"
            reason_codes.append("HUMAN_APPROVAL_REQUIRED")
            explanation = (
                f"Agent '{agent.name}' meets {tier} tier (score {effective_score}, confidence {confidence:.2f}), "
                f"but {task_risk}-risk / sensitive permissions require human operator approval."
            )
        else:
            decision = "DENY"
            applicable_policy = "policy:high_risk_requires_trusted_tier"
            reason_codes.append("TIER_INSUFFICIENT_FOR_RISK")
            explanation = (
                f"Denied: {task_risk}-risk task requires TRUSTED or HIGH_ASSURANCE tier; "
                f"agent '{agent.name}' is currently {tier}."
            )
    elif agent.incident_state in {"UNDER_REVIEW", "POTENTIALLY_EXPOSED"}:
        decision = "REQUIRE_HUMAN_APPROVAL"
        applicable_policy = "policy:incident_exposure_review_gate"
        reason_codes.append("EXPOSED_AGENT_REVIEW_REQUIRED")
        explanation = f"Agent '{agent.name}' is {agent.incident_state}; operator confirmation required before execution."
    else:
        decision = "ALLOW"
        applicable_policy = "policy:standard_evidence_backed_allow"
        explanation = (
            f"Allowed under {applicable_policy}: {tier} tier, score {effective_score}/100 "
            f"(confidence {confidence:.2f}, uncertainty ±{uncertainty:.2f})."
        )

    decision_id = f"td-{uuid.uuid4().hex[:12]}"
    evidence_summary = {
        "verified_successes": agent.verified_successes,
        "verified_failures": agent.verified_failures,
        "security_violations": agent.security_violations,
        "identity_verified": agent.identity_verified,
        "identity_algorithm": agent.identity_algorithm,
        "key_fingerprint": agent.key_fingerprint,
        "is_revoked": agent.is_revoked,
        "incident_state": agent.incident_state,
        "valid_receipt_count": len(valid_receipts),
        "flagged_receipt_count": len(flagged_receipts),
        "imported_passport_evidence_count": len(imported),
        "imported_evidence_bonus": round(imported_bonus, 2),
        "verified_endorsements": len(verified_reviews),
        "quarantined_sybil_reviews": len(sybil_reviews),
        "collaboration_edges": edges_count,
        "freshness": freshness,
        "capability_match": {"matched": matched_caps, "missing": missing_caps},
        "permission_match": {"granted": sorted(granted_perms), "missing": missing_perms},
        "base_trust_score": breakdown["final_score"],
        "effective_score": effective_score,
        "formula": breakdown["formula"],
    }

    result = {
        "decision_id": decision_id,
        "agent_id": agent.id,
        "agent_name": agent.name,
        "key_fingerprint": agent.key_fingerprint,
        "requested_task": task_id or task_type,
        "task_type": task_type,
        "task_risk": task_risk,
        "requested_capabilities": req_caps,
        "requested_permissions": req_perms,
        "decision": decision,
        "trust_tier": tier,
        "effective_score": effective_score,
        "confidence": confidence,
        "uncertainty": uncertainty,
        "uncertainty_note": (
            "Probabilistic evidence summary — does not guarantee future task correctness."
        ),
        "trust_evidence": evidence_summary,
        "missing_evidence": missing_evidence,
        "relevant_incidents": [
            {"id": inc.id, "title": inc.title, "severity": inc.severity, "status": inc.status}
            for inc in open_incidents
        ],
        "applicable_policy": applicable_policy,
        "reason_codes": sorted(set(reason_codes)),
        "explanation": explanation,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

    if persist:
        db.add(
            TrustDecision(
                id=decision_id,
                agent_id=agent.id,
                task_id=task_id,
                task_type=task_type,
                requested_capabilities=req_caps,
                requested_permissions=req_perms,
                decision=decision,
                trust_tier=tier,
                confidence=confidence,
                uncertainty=uncertainty,
                effective_score=effective_score,
                evidence_summary=evidence_summary,
                missing_evidence=missing_evidence,
                reason_codes=sorted(set(reason_codes)),
                explanation=explanation,
                applicable_policy=applicable_policy,
            )
        )
        db.flush()

    return result
