"""Evidence-based Trust Engine with documented formula & explainability.

Formula (0 - 100 scale):
    trust_score = clamp(
        0, 100,
        100 * (
            0.25 * identity_confidence
          + 0.35 * reliability_estimate      # Bayesian smoothed: (successes + alpha) / (total + alpha + beta)
          + 0.25 * task_quality_score        # Verified evaluation quality average (0..1)
          + 0.15 * capped_reputation_score   # Peer reviews capped at 15% total weight
        ) - violation_penalty                # Each security violation applies explicit penalty (up to 35 pts)
    )

Key safety properties:
- A brand-new agent starts with alpha=2, beta=2 prior => reliability = 0.50, never 1.00.
- Unverified peer reviews have at most 15% influence and cannot override failed work.
- Security violations (impersonation, Sybil cluster, bad work) leave an immutable TrustEvent trail.
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.orm import Session

from app.database.models import Agent, Review, TrustEvent

# Bayesian smoothing prior for reliability estimate
BAYES_ALPHA = 2.0
BAYES_BETA = 2.0

# Component weights (must sum to 1.0)
W_IDENTITY = 0.25
W_RELIABILITY = 0.35
W_QUALITY = 0.25
W_REPUTATION = 0.15

# Penalty per verified security violation (capped at 35 points)
VIOLATION_PENALTY_PER_EVENT = 12.0
MAX_VIOLATION_PENALTY = 35.0


def compute_bayesian_reliability(successes: int, failures: int) -> float:
    return (successes + BAYES_ALPHA) / (successes + failures + BAYES_ALPHA + BAYES_BETA)


def compute_reputation_from_reviews(db: Session, agent_id: str) -> tuple[float, dict[str, Any]]:
    """Compute weighted review score strictly capped so unverified reviews cannot dominate."""
    reviews = (
        db.query(Review)
        .filter(
            Review.target_agent_id == agent_id,
            Review.status.in_(["accepted", "capped"]),
        )
        .all()
    )
    if not reviews:
        return 0.5, {
            "count": 0,
            "weighted_average_1_to_5": 3.0,
            "normalized_0_to_1": 0.5,
            "note": "No eligible peer reviews; neutral prior (0.50) applied.",
        }

    total_weight = sum(max(0.0, r.effective_weight) for r in reviews)
    if total_weight <= 0.0:
        return 0.5, {
            "count": len(reviews),
            "weighted_average_1_to_5": 3.0,
            "normalized_0_to_1": 0.5,
            "note": "All reviews carried zero effective weight (unverified or flagged).",
        }

    weighted_sum = sum(r.rating * max(0.0, r.effective_weight) for r in reviews)
    avg_rating = weighted_sum / total_weight
    normalized = max(0.0, min(1.0, (avg_rating - 1.0) / 4.0))
    return round(normalized, 4), {
        "count": len(reviews),
        "total_effective_weight": round(total_weight, 4),
        "weighted_average_1_to_5": round(avg_rating, 3),
        "normalized_0_to_1": round(normalized, 4),
        "max_contribution_points": round(W_REPUTATION * 100, 1),
    }


def calculate_trust_breakdown(db: Session, agent: Agent) -> dict[str, Any]:
    """Compute the full transparent trust calculation for Explain Trust."""
    reliability = compute_bayesian_reliability(agent.verified_successes, agent.verified_failures)
    reputation, rep_meta = compute_reputation_from_reviews(db, agent.id)
    identity_conf = max(0.0, min(1.0, agent.identity_confidence))
    quality = max(0.0, min(1.0, agent.task_quality_score))
    penalty = min(MAX_VIOLATION_PENALTY, agent.security_violations * VIOLATION_PENALTY_PER_EVENT)

    id_pts = W_IDENTITY * 100.0 * identity_conf
    rel_pts = W_RELIABILITY * 100.0 * reliability
    qual_pts = W_QUALITY * 100.0 * quality
    rep_pts = W_REPUTATION * 100.0 * reputation

    raw_score = id_pts + rel_pts + qual_pts + rep_pts - penalty
    final_score = round(max(0.0, min(100.0, raw_score)), 2)

    return {
        "agent_id": agent.id,
        "agent_name": agent.name,
        "final_score": final_score,
        "raw_before_clamp": round(raw_score, 2),
        "formula": (
            "clamp(0, 100, 25*identity + 35*bayesian_reliability + "
            "25*task_quality + 15*capped_reputation - violation_penalty)"
        ),
        "components": {
            "identity_confidence": {
                "value": round(identity_conf, 4),
                "weight_pct": int(W_IDENTITY * 100),
                "contribution_points": round(id_pts, 2),
                "detail": (
                    "Ed25519 key verified & valid last signature check"
                    if agent.identity_verified and agent.last_signature_check_ok
                    else "Identity or signature verification failed"
                ),
            },
            "reliability_estimate": {
                "value": round(reliability, 4),
                "weight_pct": int(W_RELIABILITY * 100),
                "contribution_points": round(rel_pts, 2),
                "prior": f"Beta(alpha={BAYES_ALPHA}, beta={BAYES_BETA})",
                "verified_successes": agent.verified_successes,
                "verified_failures": agent.verified_failures,
                "detail": f"({agent.verified_successes} + {BAYES_ALPHA}) / ({agent.verified_successes} + {agent.verified_failures} + {BAYES_ALPHA + BAYES_BETA})",
            },
            "task_quality": {
                "value": round(quality, 4),
                "weight_pct": int(W_QUALITY * 100),
                "contribution_points": round(qual_pts, 2),
                "detail": "Rolling score from independent validator evaluations.",
            },
            "reputation": {
                "value": round(reputation, 4),
                "weight_pct": int(W_REPUTATION * 100),
                "contribution_points": round(rep_pts, 2),
                "cap_note": "Peer reviews strictly capped at 15% maximum trust influence.",
                "review_summary": rep_meta,
            },
            "security_violation_penalty": {
                "violations": agent.security_violations,
                "penalty_per_violation": VIOLATION_PENALTY_PER_EVENT,
                "max_penalty": MAX_VIOLATION_PENALTY,
                "deducted_points": round(penalty, 2),
            },
        },
        "permission_level": agent.permission_level,
        "status": agent.status,
    }


def apply_trust_update(
    db: Session,
    agent: Agent,
    *,
    reason: str,
    evaluator: str,
    category: str,
    evidence: dict[str, Any] | None = None,
    task_id: str | None = None,
    verified_success: bool = False,
    verified_failure: bool = False,
    quality_sample: float | None = None,
    security_violation: bool = False,
    identity_confidence_override: float | None = None,
) -> TrustEvent:
    previous_score = round(agent.trust_score, 2)

    if verified_success:
        agent.verified_successes += 1
        agent.completed_tasks += 1
    if verified_failure:
        agent.verified_failures += 1
    if security_violation:
        agent.security_violations += 1
    if identity_confidence_override is not None:
        agent.identity_confidence = max(0.0, min(1.0, identity_confidence_override))
    if quality_sample is not None:
        q = max(0.0, min(1.0, quality_sample))
        total_evals = max(1, agent.verified_successes + agent.verified_failures)
        # Exponentially weighted moving average favoring recent verified evaluations
        alpha = max(0.25, 1.0 / min(total_evals, 4))
        agent.task_quality_score = round((1.0 - alpha) * agent.task_quality_score + alpha * q, 4)

    breakdown = calculate_trust_breakdown(db, agent)
    agent.reliability_estimate = breakdown["components"]["reliability_estimate"]["value"]
    agent.reputation_score = breakdown["components"]["reputation"]["value"]
    agent.trust_score = breakdown["final_score"]

    # Adjust permission level automatically if trust collapses
    if agent.security_violations >= 2 or agent.trust_score < 25.0:
        agent.status = "quarantined"
        agent.permission_level = "suspended"
    elif agent.trust_score >= 78.0 and agent.security_violations == 0:
        agent.permission_level = "elevated"
    elif agent.trust_score >= 55.0:
        agent.permission_level = "standard"
    else:
        agent.permission_level = "restricted"

    delta = round(agent.trust_score - previous_score, 2)
    event = TrustEvent(
        id=f"tr-{uuid.uuid4().hex[:12]}",
        agent_id=agent.id,
        task_id=task_id,
        previous_score=previous_score,
        new_score=agent.trust_score,
        delta=delta,
        reason=reason,
        evidence=evidence or {},
        evaluator=evaluator,
        category=category,
    )
    db.add(event)
    db.flush()
    return event

