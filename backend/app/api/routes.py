"""Complete TrustMesh REST API routes."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.agents.service import register_agent, serialize_agent
from app.api.schemas import (
    AgentRegisterRequest,
    ApprovalDecisionRequest,
    ContagionSimulateRequest,
    DiscoveryQueryRequest,
    FirewallEvaluateRequest,
    IncidentCreateRequest,
    IncidentRecoverRequest,
    PassportExportRequest,
    PassportImportRequest,
    ReviewCreateRequest,
    SignatureVerifyRequest,
    TaskControlRequest,
    TaskCreateRequest,
    TrustEvaluateRequest,
)
from app.firewall.service import (
    FIREWALL_POLICIES,
    TIER_MATRIX,
    evaluate_firewall_policy,
    list_firewall_decisions,
)
from app.incidents.service import (
    analyze_contagion,
    contain_incident,
    recover_incident,
    serialize_incident,
    trigger_real_incident,
)
from app.intelligence.service import evaluate_trust_intelligence
from app.passports.service import (
    PARTNER_ISSUER_ID,
    ensure_default_issuers,
    export_trust_passport,
    import_and_verify_passport,
    revoke_passport,
)
from app.database.models import (
    Agent,
    ApprovalRequest,
    FirewallDecision,
    IncidentRecord,
    NetworkEdge,
    NetworkIssuer,
    Review,
    SecurityEvent,
    Task,
    TrustDecision,
    TrustEvent,
    TrustPassportRecord,
    TrustReceipt,
)
from app.attacks.service import (
    run_bad_work_attack,
    run_impersonation_attack,
    run_sybil_review_attack,
    simulate_audit_tamper_check,
)
from app.audit.service import append_audit_event, list_audit_events, verify_audit_chain
from app.config import settings
from app.database.models import (
    Agent,
    ApprovalRequest,
    NetworkEdge,
    Review,
    SecurityEvent,
    Task,
    TrustEvent,
    TrustReceipt,
)
from app.database.session import get_db
from app.discovery.service import rank_candidates_for_capability
from app.identity.service import verify_signature
from app.orchestration.service import (
    approve_task_assignments,
    create_incident_task,
    decide_single_approval,
    execute_next_step,
    run_all_steps,
    run_discovery_for_task,
    serialize_task,
)
from app.receipts.service import serialize_receipt
from app.reviews.service import submit_review
from app.security.auth import verify_operator
from app.seed.bootstrap import reset_demo_network
from app.trust.service import calculate_trust_breakdown

router = APIRouter(prefix="/api")


# ---------------------------------------------------------------------------
# Health & Network Overview
# ---------------------------------------------------------------------------
@router.get("/health")
def health_check(db: Session = Depends(get_db)) -> dict[str, Any]:
    agent_count = db.query(Agent).count()
    return {
        "status": "ok",
        "service": settings.app_name,
        "version": settings.app_version,
        "environment": settings.environment,
        "demo_mode": settings.demo_mode,
        "agents_registered": agent_count,
        "auth_required": settings.require_operator_auth or settings.environment.lower() == "production",
    }


@router.get("/overview")
def network_overview(db: Session = Depends(get_db)) -> dict[str, Any]:
    agents = db.query(Agent).all()
    tasks = db.query(Task).order_by(Task.created_at.desc()).all()
    sec_events = db.query(SecurityEvent).order_by(SecurityEvent.created_at.desc()).limit(25).all()
    receipts = db.query(TrustReceipt).order_by(TrustReceipt.issued_at.desc()).limit(20).all()
    pending_approvals = db.query(ApprovalRequest).filter_by(status="pending").count()
    audit_status = verify_audit_chain(db)
    recent_audit = list_audit_events(db, limit=18)

    verified_count = sum(1 for a in agents if a.identity_verified)
    quarantined_count = sum(1 for a in agents if a.status == "quarantined")
    avg_trust = round(sum(a.trust_score for a in agents) / len(agents), 1) if agents else 0.0

    return {
        "demo_mode": settings.demo_mode,
        "environment": settings.environment,
        "metrics": {
            "registered_agents": len(agents),
            "verified_identities": verified_count,
            "quarantined_agents": quarantined_count,
            "average_trust_score": avg_trust,
            "active_tasks": sum(1 for t in tasks if t.status in {"created", "discovered", "awaiting_approval", "running", "paused"}),
            "completed_tasks": sum(1 for t in tasks if t.status == "completed"),
            "receipts_issued": db.query(TrustReceipt).count(),
            "security_events": db.query(SecurityEvent).count(),
            "pending_approvals": pending_approvals,
            "audit_chain_valid": audit_status["valid"],
            "audit_chain_length": audit_status["total_events"],
        },
        "audit_head_hash": audit_status["head_hash"],
        "recent_tasks": [
            {
                "id": t.id,
                "title": t.title,
                "status": t.status,
                "sensitivity": t.sensitivity,
                "trust_threshold": t.trust_threshold,
                "created_at": t.created_at.isoformat() if t.created_at else None,
            }
            for t in tasks[:6]
        ],
        "recent_security_events": [
            {
                "id": e.id,
                "event_type": e.event_type,
                "severity": e.severity,
                "title": e.title,
                "decision": e.decision,
                "trust_consequence": e.trust_consequence,
                "created_at": e.created_at.isoformat() if e.created_at else None,
            }
            for e in sec_events[:6]
        ],
        "recent_receipts": [serialize_receipt(r) for r in receipts[:5]],
        "recent_activity": [
            {
                "event_id": a.event_id,
                "event_type": a.event_type,
                "actor": a.actor,
                "target": a.target,
                "summary": a.summary,
                "event_hash": a.event_hash,
                "created_at": a.created_at.isoformat() if a.created_at else None,
            }
            for a in recent_audit
        ],
    }


@router.get("/network/graph")
def get_network_graph(
    task_id: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    agents = db.query(Agent).all()
    edges = db.query(NetworkEdge).all()

    active_task_path: list[dict[str, Any]] = []
    active_agents: dict[str, str] = {}
    if task_id:
        task = db.get(Task, task_id)
        if task:
            steps = sorted(task.steps, key=lambda s: s.step_order)
            for s in steps:
                if s.assigned_agent_id:
                    active_agents[s.assigned_agent_id] = s.status
            for i in range(len(steps) - 1):
                src = steps[i].assigned_agent_id
                dst = steps[i + 1].assigned_agent_id
                if src and dst:
                    active_task_path.append(
                        {"source": src, "target": dst, "status": steps[i + 1].status}
                    )

    return {
        "nodes": [
            {
                "id": a.id,
                "name": a.name,
                "role_title": a.role_title,
                "trust_score": round(a.trust_score, 1),
                "reliability": round(a.reliability_estimate, 2),
                "status": a.status,
                "identity_verified": a.identity_verified,
                "is_sybil_flagged": a.is_sybil_flagged,
                "is_malicious_demo": a.is_malicious_demo,
                "capabilities": a.capabilities,
                "permission_level": a.permission_level,
                "trust_tier": a.trust_tier,
                "incident_state": a.incident_state,
                "is_revoked": a.is_revoked,
                "task_step_status": active_agents.get(a.id),
            }
            for a in agents
        ],
        "edges": [
            {
                "id": f"{e.source_agent_id}->{e.target_agent_id}",
                "source": e.source_agent_id,
                "target": e.target_agent_id,
                "relation_type": e.relation_type,
                "weight": e.weight,
                "last_task_id": e.last_task_id,
            }
            for e in edges
        ],
        "active_task_path": active_task_path,
    }


# ---------------------------------------------------------------------------
# Agents & Identity
# ---------------------------------------------------------------------------
@router.get("/agents")
def list_agents(
    search: str | None = Query(default=None),
    capability: str | None = Query(default=None),
    min_trust: float | None = Query(default=None, ge=0.0, le=100.0),
    agent_status: str | None = Query(default=None, alias="status"),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    query = db.query(Agent)
    agents = query.order_by(Agent.trust_score.desc()).all()
    out = []
    for a in agents:
        if search:
            q = search.lower()
            if q not in a.name.lower() and q not in a.role_title.lower() and q not in a.description.lower():
                continue
        if capability and capability not in (a.capabilities or []):
            continue
        if min_trust is not None and a.trust_score < min_trust:
            continue
        if agent_status and a.status != agent_status:
            continue
        out.append(serialize_agent(a))
    return out


@router.post("/agents", status_code=status.HTTP_201_CREATED)
def create_agent(
    body: AgentRegisterRequest,
    db: Session = Depends(get_db),
    operator: str = Depends(verify_operator),
) -> dict[str, Any]:
    try:
        agent = register_agent(
            db,
            name=body.name,
            role_title=body.role_title,
            description=body.description,
            owner=body.owner,
            capabilities=body.capabilities,
            permission_boundaries=body.permission_boundaries,
            allowed_task_types=body.allowed_task_types,
            input_formats=body.input_formats,
            output_formats=body.output_formats,
            public_key_hex=body.public_key_hex,
            store_demo_key=(body.public_key_hex is None),
        )
        db.commit()
        return serialize_agent(agent)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/agents/{agent_id}")
def get_agent_detail(agent_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    agent = db.get(Agent, agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found.")
    trust_breakdown = calculate_trust_breakdown(db, agent)
    trust_events = (
        db.query(TrustEvent)
        .filter_by(agent_id=agent_id)
        .order_by(TrustEvent.created_at.desc())
        .limit(30)
        .all()
    )
    receipts = (
        db.query(TrustReceipt)
        .filter_by(agent_id=agent_id)
        .order_by(TrustReceipt.issued_at.desc())
        .limit(20)
        .all()
    )
    sec_events = (
        db.query(SecurityEvent)
        .filter((SecurityEvent.source_agent_id == agent_id) | (SecurityEvent.target_agent_id == agent_id))
        .order_by(SecurityEvent.created_at.desc())
        .limit(20)
        .all()
    )
    reviews = (
        db.query(Review)
        .filter_by(target_agent_id=agent_id)
        .order_by(Review.created_at.desc())
        .limit(20)
        .all()
    )
    return {
        "agent": serialize_agent(agent),
        "trust_breakdown": trust_breakdown,
        "trust_events": [
            {
                "id": e.id,
                "task_id": e.task_id,
                "previous_score": e.previous_score,
                "new_score": e.new_score,
                "delta": e.delta,
                "reason": e.reason,
                "evidence": e.evidence,
                "evaluator": e.evaluator,
                "category": e.category,
                "created_at": e.created_at.isoformat() if e.created_at else None,
            }
            for e in trust_events
        ],
        "receipts": [serialize_receipt(r) for r in receipts],
        "security_events": [
            {
                "id": s.id,
                "event_type": s.event_type,
                "severity": s.severity,
                "title": s.title,
                "description": s.description,
                "decision": s.decision,
                "trust_consequence": s.trust_consequence,
                "created_at": s.created_at.isoformat() if s.created_at else None,
            }
            for s in sec_events
        ],
        "reviews": [
            {
                "id": r.id,
                "reviewer_agent_id": r.reviewer_agent_id,
                "rating": r.rating,
                "comment": r.comment,
                "has_verified_collaboration": r.has_verified_collaboration,
                "effective_weight": r.effective_weight,
                "status": r.status,
                "flag_reason": r.flag_reason,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in reviews
        ],
    }


@router.get("/agents/{agent_id}/explain-trust")
def explain_agent_trust(agent_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    agent = db.get(Agent, agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found.")
    return calculate_trust_breakdown(db, agent)


@router.post("/identity/verify")
def verify_agent_signature_endpoint(
    body: SignatureVerifyRequest, db: Session = Depends(get_db)
) -> dict[str, Any]:
    agent = db.get(Agent, body.agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found.")
    valid = verify_signature(agent.public_key_hex, body.payload, body.signature_b64)
    return {
        "agent_id": agent.id,
        "agent_name": agent.name,
        "key_fingerprint": agent.key_fingerprint,
        "signature_valid": valid,
    }


# ---------------------------------------------------------------------------
# Autonomous Discovery
# ---------------------------------------------------------------------------
@router.post("/discovery/rank")
def rank_discovery(body: DiscoveryQueryRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    return rank_candidates_for_capability(
        db,
        required_capability=body.required_capability,
        required_permissions=body.required_permissions,
        trust_threshold=body.trust_threshold,
        task_type=body.task_type,
        required_output_format=body.output_format,
    )


# ---------------------------------------------------------------------------
# Tasks & Orchestration
# ---------------------------------------------------------------------------
@router.get("/tasks")
def list_tasks(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    tasks = db.query(Task).order_by(Task.created_at.desc()).all()
    return [serialize_task(db, t) for t in tasks]


@router.post("/tasks", status_code=status.HTTP_201_CREATED)
def create_task(
    body: TaskCreateRequest,
    db: Session = Depends(get_db),
    operator: str = Depends(verify_operator),
) -> dict[str, Any]:
    task = create_incident_task(
        db,
        title=body.title,
        description=body.description,
        trust_threshold=body.trust_threshold,
        sensitivity=body.sensitivity,
        created_by=operator,
        auto_discover=body.auto_discover,
    )
    db.commit()
    db.refresh(task)
    return serialize_task(db, task)


@router.get("/tasks/{task_id}")
def get_task(task_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    task = db.get(Task, task_id)
    if not task:
        raise HTTPException(status_code=404, detail="Task not found.")
    return serialize_task(db, task)


@router.post("/tasks/{task_id}/discover")
def discover_for_task(
    task_id: str,
    db: Session = Depends(get_db),
    operator: str = Depends(verify_operator),
) -> dict[str, Any]:
    task = db.get(Task, task_id)
    if not task:
        raise HTTPException(status_code=404, detail="Task not found.")
    if task.status in {"stopped", "completed", "failed"}:
        raise HTTPException(
            status_code=400,
            detail=f"Cannot re-run discovery on task in terminal state '{task.status}'.",
        )
    run_discovery_for_task(db, task, actor=operator)
    db.commit()
    return serialize_task(db, task)


@router.post("/tasks/{task_id}/approve-all")
def approve_all(
    task_id: str,
    body: TaskControlRequest | None = None,
    db: Session = Depends(get_db),
    operator: str = Depends(verify_operator),
) -> dict[str, Any]:
    task = db.get(Task, task_id)
    if not task:
        raise HTTPException(status_code=404, detail="Task not found.")
    approve_task_assignments(db, task, actor=operator, note=(body.note if body else "Approved by operator"))
    db.commit()
    return serialize_task(db, task)


@router.post("/tasks/{task_id}/step")
def run_task_step(
    task_id: str,
    db: Session = Depends(get_db),
    operator: str = Depends(verify_operator),
) -> dict[str, Any]:
    task = db.get(Task, task_id)
    if not task:
        raise HTTPException(status_code=404, detail="Task not found.")
    outcome = execute_next_step(db, task, actor=operator)
    db.commit()
    return {"outcome": outcome, "task": serialize_task(db, task)}


@router.post("/tasks/{task_id}/run")
def run_task_to_completion(
    task_id: str,
    auto_approve: bool = Query(default=False),
    db: Session = Depends(get_db),
    operator: str = Depends(verify_operator),
) -> dict[str, Any]:
    task = db.get(Task, task_id)
    if not task:
        raise HTTPException(status_code=404, detail="Task not found.")
    outcome = run_all_steps(db, task, actor=operator, auto_approve=auto_approve)
    db.commit()
    return {"outcome": outcome, "task": serialize_task(db, task)}


@router.post("/tasks/{task_id}/pause")
def pause_task(
    task_id: str,
    body: TaskControlRequest | None = None,
    db: Session = Depends(get_db),
    operator: str = Depends(verify_operator),
) -> dict[str, Any]:
    task = db.get(Task, task_id)
    if not task:
        raise HTTPException(status_code=404, detail="Task not found.")
    if task.status in {"completed", "stopped", "failed", "awaiting_approval"}:
        raise HTTPException(status_code=400, detail=f"Cannot pause task in state '{task.status}'.")
    task.status = "paused"
    append_audit_event(
        db,
        event_type="task.paused",
        actor=operator,
        target=task.id,
        summary=f"Operator paused task {task.id}",
        payload={"note": body.note if body else ""},
    )
    db.commit()
    return serialize_task(db, task)


@router.post("/tasks/{task_id}/resume")
def resume_task(
    task_id: str,
    body: TaskControlRequest | None = None,
    db: Session = Depends(get_db),
    operator: str = Depends(verify_operator),
) -> dict[str, Any]:
    task = db.get(Task, task_id)
    if not task:
        raise HTTPException(status_code=404, detail="Task not found.")
    if task.status != "paused":
        raise HTTPException(status_code=400, detail="Only paused tasks can be resumed.")
    # Prevent pause/resume from ever bypassing pending human approvals
    pending_count = db.query(ApprovalRequest).filter_by(task_id=task.id, status="pending").count()
    task.status = "awaiting_approval" if pending_count > 0 else "running"
    append_audit_event(
        db,
        event_type="task.resumed",
        actor=operator,
        target=task.id,
        summary=f"Operator resumed task {task.id}",
        payload={"note": body.note if body else ""},
    )
    db.commit()
    return serialize_task(db, task)


@router.post("/tasks/{task_id}/stop")
def stop_task(
    task_id: str,
    body: TaskControlRequest | None = None,
    db: Session = Depends(get_db),
    operator: str = Depends(verify_operator),
) -> dict[str, Any]:
    task = db.get(Task, task_id)
    if not task:
        raise HTTPException(status_code=404, detail="Task not found.")
    if task.status == "completed":
        raise HTTPException(status_code=400, detail="Cannot stop a completed task.")
    task.status = "stopped"
    for step in task.steps:
        if step.status in {"pending", "ready", "awaiting_approval", "running"}:
            step.status = "stopped"
    task.error_message = (body.note if body and body.note else "Stopped by human operator.")
    append_audit_event(
        db,
        event_type="task.stopped",
        actor=operator,
        target=task.id,
        summary=f"Operator stopped task {task.id}; further scheduling halted.",
        payload={"note": task.error_message},
    )
    db.commit()
    return serialize_task(db, task)


# ---------------------------------------------------------------------------
# Human Control & Approvals
# ---------------------------------------------------------------------------
@router.get("/approvals")
def list_approvals(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    rows = db.query(ApprovalRequest).order_by(ApprovalRequest.created_at.desc()).all()
    agents_map = {a.id: a.name for a in db.query(Agent).all()}
    return [
        {
            "id": r.id,
            "task_id": r.task_id,
            "step_id": r.step_id,
            "agent_id": r.agent_id,
            "agent_name": agents_map.get(r.agent_id),
            "action_type": r.action_type,
            "summary": r.summary,
            "requested_permissions": r.requested_permissions,
            "risk_level": r.risk_level,
            "status": r.status,
            "decided_by": r.decided_by,
            "decision_note": r.decision_note,
            "created_at": r.created_at.isoformat() if r.created_at else None,
            "decided_at": r.decided_at.isoformat() if r.decided_at else None,
        }
        for r in rows
    ]


@router.post("/approvals/{approval_id}/decide")
def decide_approval(
    approval_id: str,
    body: ApprovalDecisionRequest,
    db: Session = Depends(get_db),
    operator: str = Depends(verify_operator),
) -> dict[str, Any]:
    approval = db.get(ApprovalRequest, approval_id)
    if not approval:
        raise HTTPException(status_code=404, detail="Approval request not found.")
    if approval.status != "pending":
        raise HTTPException(status_code=400, detail=f"Approval already decided ({approval.status}).")
    updated = decide_single_approval(db, approval, decision=body.decision, actor=operator, note=body.note)
    db.commit()
    return {"id": updated.id, "status": updated.status, "decided_by": updated.decided_by}


# ---------------------------------------------------------------------------
# Trust Analytics & Reviews
# ---------------------------------------------------------------------------
@router.get("/trust/analytics")
def trust_analytics(db: Session = Depends(get_db)) -> dict[str, Any]:
    agents = db.query(Agent).order_by(Agent.trust_score.desc()).all()
    events = db.query(TrustEvent).order_by(TrustEvent.created_at.asc()).all()
    reviews = db.query(Review).order_by(Review.created_at.desc()).limit(50).all()
    agents_map = {a.id: a.name for a in agents}

    return {
        "formula": (
            "clamp(0, 100, 25*identity + 35*bayesian_reliability + "
            "25*task_quality + 15*capped_reputation - violation_penalty)"
        ),
        "leaderboard": [
            {
                "id": a.id,
                "name": a.name,
                "trust_score": round(a.trust_score, 2),
                "identity_confidence": round(a.identity_confidence, 3),
                "reliability_estimate": round(a.reliability_estimate, 3),
                "task_quality_score": round(a.task_quality_score, 3),
                "reputation_score": round(a.reputation_score, 3),
                "verified_successes": a.verified_successes,
                "verified_failures": a.verified_failures,
                "security_violations": a.security_violations,
                "permission_level": a.permission_level,
                "status": a.status,
                "is_malicious_demo": a.is_malicious_demo,
            }
            for a in agents
        ],
        "trust_events": [
            {
                "id": e.id,
                "agent_id": e.agent_id,
                "agent_name": agents_map.get(e.agent_id, e.agent_id),
                "task_id": e.task_id,
                "previous_score": e.previous_score,
                "new_score": e.new_score,
                "delta": e.delta,
                "reason": e.reason,
                "evaluator": e.evaluator,
                "category": e.category,
                "created_at": e.created_at.isoformat() if e.created_at else None,
            }
            for e in reversed(events[-60:])
        ],
        "review_summary": {
            "total": len(reviews),
            "accepted": sum(1 for r in reviews if r.status == "accepted"),
            "capped": sum(1 for r in reviews if r.status == "capped"),
            "flagged_sybil": sum(1 for r in reviews if r.status == "flagged_sybil"),
            "blocked_self": sum(1 for r in reviews if r.status == "blocked_self"),
        },
        "recent_reviews": [
            {
                "id": r.id,
                "reviewer_name": agents_map.get(r.reviewer_agent_id, r.reviewer_agent_id),
                "target_name": agents_map.get(r.target_agent_id, r.target_agent_id),
                "rating": r.rating,
                "effective_weight": r.effective_weight,
                "status": r.status,
                "flag_reason": r.flag_reason,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in reviews[:25]
        ],
    }


@router.post("/reviews", status_code=status.HTTP_201_CREATED)
def create_review(body: ReviewCreateRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    try:
        res = submit_review(
            db,
            reviewer_agent_id=body.reviewer_agent_id,
            target_agent_id=body.target_agent_id,
            rating=body.rating,
            comment=body.comment,
            task_id=body.task_id,
        )
        db.commit()
        return {
            "review_id": res["review"].id,
            "accepted": res["accepted"],
            "status": res["status"],
            "effective_weight": res["effective_weight"],
            "flag_reason": res.get("flag_reason"),
        }
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


# ---------------------------------------------------------------------------
# Trust Receipts (Immutable)
# ---------------------------------------------------------------------------
@router.get("/receipts")
def list_receipts(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    rows = db.query(TrustReceipt).order_by(TrustReceipt.issued_at.desc()).limit(100).all()
    return [serialize_receipt(r) for r in rows]


@router.get("/receipts/{receipt_id}")
def get_receipt(receipt_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    row = db.get(TrustReceipt, receipt_id)
    if not row:
        raise HTTPException(status_code=404, detail="Trust Receipt not found.")
    return serialize_receipt(row)


# ---------------------------------------------------------------------------
# Security Events, Attack Lab & Audit Chain
# ---------------------------------------------------------------------------
@router.get("/security/events")
def list_security_events(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    rows = db.query(SecurityEvent).order_by(SecurityEvent.created_at.desc()).limit(100).all()
    agents_map = {a.id: a.name for a in db.query(Agent).all()}
    return [
        {
            "id": e.id,
            "event_type": e.event_type,
            "severity": e.severity,
            "source_agent_id": e.source_agent_id,
            "source_agent_name": agents_map.get(e.source_agent_id),
            "target_agent_id": e.target_agent_id,
            "target_agent_name": agents_map.get(e.target_agent_id),
            "task_id": e.task_id,
            "title": e.title,
            "description": e.description,
            "decision": e.decision,
            "trust_consequence": e.trust_consequence,
            "details": e.details,
            "created_at": e.created_at.isoformat() if e.created_at else None,
        }
        for e in rows
    ]


@router.post("/attacks/impersonation")
def trigger_impersonation_attack(
    db: Session = Depends(get_db),
    operator: str = Depends(verify_operator),
) -> dict[str, Any]:
    return run_impersonation_attack(db)


@router.post("/attacks/sybil-reviews")
def trigger_sybil_attack(
    db: Session = Depends(get_db),
    operator: str = Depends(verify_operator),
) -> dict[str, Any]:
    return run_sybil_review_attack(db)


@router.post("/attacks/bad-work")
def trigger_bad_work_attack(
    db: Session = Depends(get_db),
    operator: str = Depends(verify_operator),
) -> dict[str, Any]:
    return run_bad_work_attack(db)


@router.post("/attacks/tamper-check")
def trigger_tamper_check(
    db: Session = Depends(get_db),
    operator: str = Depends(verify_operator),
) -> dict[str, Any]:
    return simulate_audit_tamper_check(db)


@router.get("/audit/events")
def get_audit_events(limit: int = Query(default=100, ge=1, le=500), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    rows = list_audit_events(db, limit=limit)
    return [
        {
            "seq": r.seq,
            "event_id": r.event_id,
            "event_type": r.event_type,
            "actor": r.actor,
            "target": r.target,
            "summary": r.summary,
            "payload": r.payload,
            "previous_hash": r.previous_hash,
            "event_hash": r.event_hash,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in rows
    ]


@router.get("/audit/verify")
def verify_audit(db: Session = Depends(get_db)) -> dict[str, Any]:
    return verify_audit_chain(db)


# ---------------------------------------------------------------------------
# Trust Intelligence Engine
# ---------------------------------------------------------------------------
@router.post("/intelligence/evaluate")
def evaluate_trust(body: TrustEvaluateRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    agent = db.get(Agent, body.agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found.")
    res = evaluate_trust_intelligence(
        db,
        agent=agent,
        task_id=body.task_id,
        task_type=body.task_type,
        requested_capabilities=body.requested_capabilities,
        requested_permissions=body.requested_permissions,
        task_risk=body.task_risk,
        persist=True,
    )
    db.commit()
    return res


@router.get("/intelligence/decisions")
def list_trust_decisions(limit: int = Query(default=50, ge=1, le=200), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    rows = db.query(TrustDecision).order_by(TrustDecision.created_at.desc()).limit(limit).all()
    agents_map = {a.id: a.name for a in db.query(Agent).all()}
    return [
        {
            "id": r.id,
            "agent_id": r.agent_id,
            "agent_name": agents_map.get(r.agent_id, r.agent_id),
            "task_id": r.task_id,
            "task_type": r.task_type,
            "decision": r.decision,
            "trust_tier": r.trust_tier,
            "effective_score": r.effective_score,
            "confidence": r.confidence,
            "uncertainty": r.uncertainty,
            "applicable_policy": r.applicable_policy,
            "reason_codes": r.reason_codes,
            "missing_evidence": r.missing_evidence,
            "explanation": r.explanation,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in rows
    ]


# ---------------------------------------------------------------------------
# Trust Firewall (Real Backend-Enforced Authorization)
# ---------------------------------------------------------------------------
@router.get("/firewall/policies")
def get_firewall_policies() -> dict[str, Any]:
    return {"policies": FIREWALL_POLICIES, "tier_matrix": TIER_MATRIX}


@router.post("/firewall/evaluate")
def eval_firewall(body: FirewallEvaluateRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    agent = db.get(Agent, body.agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found.")
    res = evaluate_firewall_policy(
        db,
        agent=agent,
        action=body.action,
        task_id=body.task_id,
        task_type=body.task_type,
        required_capability=body.required_capability,
        required_permissions=body.required_permissions,
        task_risk=body.task_risk,
        human_approved=body.human_approved,
        persist_log=True,
    )
    db.commit()
    return res


@router.get("/firewall/decisions")
def get_firewall_decisions(limit: int = Query(default=80, ge=1, le=200), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    return list_firewall_decisions(db, limit=limit)


# ---------------------------------------------------------------------------
# Trust Contagion & Live Incident Response
# ---------------------------------------------------------------------------
@router.post("/incidents/simulate")
def simulate_contagion(body: ContagionSimulateRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    """Read-only graph contagion simulation. NEVER mutates DB state."""
    try:
        return analyze_contagion(db, body.compromised_agent_id, max_depth=body.max_depth)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.get("/incidents")
def list_incidents(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    rows = db.query(IncidentRecord).order_by(IncidentRecord.created_at.desc()).all()
    return [serialize_incident(r, db) for r in rows]


@router.post("/incidents", status_code=status.HTTP_201_CREATED)
def open_incident(
    body: IncidentCreateRequest,
    db: Session = Depends(get_db),
    operator: str = Depends(verify_operator),
) -> dict[str, Any]:
    try:
        inc = trigger_real_incident(
            db,
            compromised_agent_id=body.compromised_agent_id,
            title=body.title,
            description=body.description,
            severity=body.severity,
            trigger_type=body.trigger_type,
            actor=operator,
        )
        return serialize_incident(inc, db)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.post("/incidents/{incident_id}/contain")
def contain_incident_endpoint(
    incident_id: str,
    body: TaskControlRequest | None = None,
    db: Session = Depends(get_db),
    operator: str = Depends(verify_operator),
) -> dict[str, Any]:
    try:
        inc = contain_incident(db, incident_id, actor=operator, note=(body.note if body else ""))
        return serialize_incident(inc, db)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.post("/incidents/{incident_id}/recover")
def recover_incident_endpoint(
    incident_id: str,
    body: IncidentRecoverRequest,
    db: Session = Depends(get_db),
    operator: str = Depends(verify_operator),
) -> dict[str, Any]:
    try:
        inc = recover_incident(
            db,
            incident_id,
            remediation_evidence=body.remediation_evidence,
            key_rotated=body.key_rotated,
            actor=operator,
        )
        return serialize_incident(inc, db)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


# ---------------------------------------------------------------------------
# Portable Trust Passport (Export / Verify / Import / Multi-Network Demo)
# ---------------------------------------------------------------------------
@router.get("/passports/issuers")
def list_issuers(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    ensure_default_issuers(db)
    rows = db.query(NetworkIssuer).all()
    return [
        {
            "id": r.id,
            "name": r.name,
            "public_key_hex": r.public_key_hex,
            "trusted": r.trusted,
            "is_local": r.is_local,
            "revoked_passport_ids": r.revoked_passport_ids,
        }
        for r in rows
    ]


@router.get("/passports/revocations/{issuer_id}")
def get_revocations(issuer_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    ensure_default_issuers(db)
    issuer = db.get(NetworkIssuer, issuer_id)
    if not issuer:
        raise HTTPException(status_code=404, detail="Issuer not found.")
    return {"issuer_id": issuer.id, "revoked_passport_ids": issuer.revoked_passport_ids or []}


@router.get("/passports")
def list_passports(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    ensure_default_issuers(db)
    rows = db.query(TrustPassportRecord).order_by(TrustPassportRecord.created_at.desc()).limit(50).all()
    return [
        {
            "id": r.id,
            "direction": r.direction,
            "agent_id": r.agent_id,
            "issuer_id": r.issuer_id,
            "issuer_name": r.issuer_name,
            "protocol_version": r.protocol_version,
            "passport_hash": r.passport_hash,
            "signature_valid": r.signature_valid,
            "verification_status": r.verification_status,
            "accepted_receipt_count": r.accepted_receipt_count,
            "rejected_receipt_count": r.rejected_receipt_count,
            "verification_report": r.verification_report,
            "expires_at": r.expires_at.isoformat() if r.expires_at else None,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in rows
    ]


@router.post("/passports/export")
def export_passport_endpoint(body: PassportExportRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    try:
        return export_trust_passport(
            db, agent_id=body.agent_id, issuer_id=body.issuer_id, ttl_days=body.ttl_days
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/passports/demo-partner")
def export_partner_passport_demo(body: PassportExportRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    """Two-network demo helper: generate a passport signed by trusted peer 'aegis-partner-net'."""
    try:
        return export_trust_passport(
            db, agent_id=body.agent_id, issuer_id=PARTNER_ISSUER_ID, ttl_days=body.ttl_days
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/passports/import")
def import_passport_endpoint(
    body: PassportImportRequest,
    db: Session = Depends(get_db),
    operator: str = Depends(verify_operator),
) -> dict[str, Any]:
    return import_and_verify_passport(
        db,
        full_passport=body.passport_envelope,
        target_agent_id=body.target_agent_id,
        actor=operator,
    )


@router.post("/passports/{issuer_id}/{passport_id}/revoke")
def revoke_passport_endpoint(
    issuer_id: str,
    passport_id: str,
    db: Session = Depends(get_db),
    operator: str = Depends(verify_operator),
) -> dict[str, Any]:
    try:
        return revoke_passport(db, issuer_id, passport_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


# ---------------------------------------------------------------------------
# Settings & Clean Demo Reset
# ---------------------------------------------------------------------------
@router.get("/settings")
def get_settings() -> dict[str, Any]:
    return {
        "app_name": settings.app_name,
        "version": settings.app_version,
        "environment": settings.environment,
        "demo_mode": settings.demo_mode,
        "database_dialect": "sqlite" if settings.database_url.startswith("sqlite") else "postgresql",
        "rate_limit_per_minute": settings.rate_limit_per_minute,
        "auth_required": settings.require_operator_auth or settings.environment.lower() == "production",
        "llm_enabled": settings.llm_enabled,
        "security_policies": {
            "identity_algorithm": "Ed25519 (PyNaCl)",
            "canonical_serialization": "Sorted-key UTF-8 JSON + SHA-256",
            "max_review_influence_pct": 15,
            "self_review_policy": "hard_blocked",
            "new_agent_prior": "Bayesian Beta(alpha=2, beta=2) => 0.50 reliability",
            "high_sensitivity_approval": "human_operator_required",
            "audit_chain": "Local SHA-256 hash-linked log (not externally anchored)",
        },
        "limitations": [
            "Central registry architecture (not decentralized consensus).",
            "Synthetic demo owners do not establish real-world human identity.",
            "Local hash chain detects tampering inside SQLite/Postgres but is not externally anchored.",
            "Deterministic workflow requires zero external LLM APIs.",
        ],
    }


@router.post("/demo/reset")
def reset_demo(
    db: Session = Depends(get_db),
    operator: str = Depends(verify_operator),
) -> dict[str, Any]:
    res = reset_demo_network(db)
    return {"status": "reset", "detail": res, "by": operator}

