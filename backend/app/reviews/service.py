"""Peer review & anti-Sybil manipulation defense service."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.audit.service import append_audit_event
from app.database.models import Agent, NetworkEdge, Review, SecurityEvent
from app.trust.service import apply_trust_update


def _has_verified_collaboration(db: Session, reviewer_id: str, target_id: str) -> bool:
    edge = (
        db.query(NetworkEdge)
        .filter(
            (
                ((NetworkEdge.source_agent_id == reviewer_id) & (NetworkEdge.target_agent_id == target_id))
                | ((NetworkEdge.source_agent_id == target_id) & (NetworkEdge.target_agent_id == reviewer_id))
            ),
            NetworkEdge.relation_type == "collaboration",
        )
        .first()
    )
    return edge is not None


def submit_review(
    db: Session,
    *,
    reviewer_agent_id: str,
    target_agent_id: str,
    rating: float,
    comment: str,
    task_id: str | None = None,
) -> dict[str, Any]:
    """Submit a peer review with self-review blocking, influence capping, and Sybil cluster detection."""
    reviewer = db.get(Agent, reviewer_agent_id)
    target = db.get(Agent, target_agent_id)
    if not reviewer or not target:
        raise ValueError("Reviewer or target agent not found.")

    clamped_rating = max(1.0, min(5.0, float(rating)))

    # 1. Hard block self-reviews
    if reviewer_agent_id == target_agent_id:
        rev = Review(
            id=f"rev-{uuid.uuid4().hex[:10]}",
            reviewer_agent_id=reviewer_agent_id,
            target_agent_id=target_agent_id,
            task_id=task_id,
            rating=clamped_rating,
            comment=comment,
            has_verified_collaboration=False,
            reviewer_verified=reviewer.identity_verified,
            effective_weight=0.0,
            status="blocked_self",
            flag_reason="Self-review is strictly prohibited.",
        )
        db.add(rev)
        db.add(
            SecurityEvent(
                id=f"sec-{uuid.uuid4().hex[:10]}",
                event_type="self_review_blocked",
                severity="medium",
                source_agent_id=reviewer_agent_id,
                target_agent_id=target_agent_id,
                task_id=task_id,
                title="Self-review attempt blocked",
                description=f"Agent '{reviewer.name}' attempted to review itself.",
                decision="blocked",
                trust_consequence="Review discarded (weight 0.0).",
                details={"rating": clamped_rating},
            )
        )
        append_audit_event(
            db,
            event_type="review.blocked_self",
            actor=reviewer_agent_id,
            target=target_agent_id,
            summary=f"Blocked self-review from {reviewer.name}",
            payload={"rating": clamped_rating},
        )
        db.flush()
        return {"review": rev, "accepted": False, "status": "blocked_self", "effective_weight": 0.0}

    # 2. Check collaboration history & recent burst / Sybil signals
    has_collab = _has_verified_collaboration(db, reviewer_agent_id, target_agent_id)
    recent_cutoff = datetime.now(timezone.utc) - timedelta(minutes=10)
    recent_reviews_for_target = (
        db.query(Review)
        .filter(
            Review.target_agent_id == target_agent_id,
            Review.created_at >= recent_cutoff,
            Review.status != "blocked_self",
        )
        .all()
    )
    duplicate_from_same = any(r.reviewer_agent_id == reviewer_agent_id for r in recent_reviews_for_target)
    burst_unverified = (
        sum(1 for r in recent_reviews_for_target if not r.has_verified_collaboration) >= 2
        and not has_collab
    )

    is_sybil = (
        reviewer.is_sybil_flagged
        or (not has_collab and clamped_rating >= 4.5 and burst_unverified)
        or (not reviewer.identity_verified and not has_collab)
        or (duplicate_from_same and not has_collab)
    )

    if is_sybil:
        status = "flagged_sybil"
        effective_weight = 0.0
        reasons = []
        if reviewer.is_sybil_flagged:
            reasons.append("Reviewer belongs to a flagged Sybil cluster")
        if burst_unverified:
            reasons.append("Coordinated burst of high reviews without verified task collaboration")
        if not reviewer.identity_verified:
            reasons.append("Reviewer identity is unverified")
        if duplicate_from_same:
            reasons.append("Duplicate unverified review inside detection window")
        flag_reason = "; ".join(reasons) or "Suspicious review pattern detected"
        reviewer.is_sybil_flagged = True
        db.add(
            SecurityEvent(
                id=f"sec-{uuid.uuid4().hex[:10]}",
                event_type="sybil_review_cluster",
                severity="high",
                source_agent_id=reviewer_agent_id,
                target_agent_id=target_agent_id,
                task_id=task_id,
                title="Suspicious Sybil / fake review flagged",
                description=f"Review from '{reviewer.name}' targeting '{target.name}' was quarantined: {flag_reason}.",
                decision="flagged",
                trust_consequence="Review assigned 0.0 effective weight; target trust protected.",
                details={"rating": clamped_rating, "has_verified_collaboration": has_collab, "flag_reason": flag_reason},
            )
        )
    elif not has_collab:
        status = "capped"
        effective_weight = 0.05  # Unverified peer review heavily capped
        flag_reason = "No verified task collaboration between reviewer and target; weight capped at 0.05."
    else:
        status = "accepted"
        effective_weight = 0.45 if reviewer.identity_verified else 0.15
        flag_reason = None

    rev = Review(
        id=f"rev-{uuid.uuid4().hex[:10]}",
        reviewer_agent_id=reviewer_agent_id,
        target_agent_id=target_agent_id,
        task_id=task_id,
        rating=clamped_rating,
        comment=comment,
        has_verified_collaboration=has_collab,
        reviewer_verified=reviewer.identity_verified,
        effective_weight=effective_weight,
        status=status,
        flag_reason=flag_reason,
    )
    db.add(rev)
    db.flush()

    if status in ("accepted", "capped"):
        apply_trust_update(
            db,
            target,
            reason=f"Peer review from {reviewer.name} ({clamped_rating:.1f}/5.0, weight {effective_weight:.2f})",
            evaluator="trust-engine/review-aggregator",
            category="peer_review",
            task_id=task_id,
            evidence={
                "review_id": rev.id,
                "reviewer": reviewer_agent_id,
                "rating": clamped_rating,
                "effective_weight": effective_weight,
                "has_verified_collaboration": has_collab,
            },
        )

    append_audit_event(
        db,
        event_type=f"review.{status}",
        actor=reviewer_agent_id,
        target=target_agent_id,
        summary=f"Review from {reviewer.name} for {target.name} marked {status} (weight {effective_weight})",
        payload={"review_id": rev.id, "rating": clamped_rating, "effective_weight": effective_weight},
    )
    db.flush()
    return {
        "review": rev,
        "accepted": status in ("accepted", "capped"),
        "status": status,
        "effective_weight": effective_weight,
        "flag_reason": flag_reason,
    }

