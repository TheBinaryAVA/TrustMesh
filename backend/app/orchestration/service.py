"""Dependency-enforced 3-agent orchestration engine with human oversight."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.audit.service import append_audit_event
from app.database.models import Agent, ApprovalRequest, NetworkEdge, Task, TaskStep, TrustReceipt
from app.discovery.service import discover_team_for_task
from app.firewall.service import evaluate_firewall_policy
from app.identity.service import sign_as_demo_agent, verify_signature
from app.orchestration.workers import (
    run_evidence_collector,
    run_evidence_validator,
    run_report_synthesizer,
)
from app.permissions.service import check_permissions, requires_human_approval
from app.receipts.service import issue_trust_receipt
from app.security.canonical import sha256_hex
from app.tasks.synthetic_data import DEFAULT_INCIDENT_TASK, INCIDENT_EVIDENCE_CORPUS
from app.trust.service import apply_trust_update
from app.verification.service import validate_step_output

WORKFLOW_STEP_SPECS: list[dict[str, Any]] = [
    {
        "step_order": 1,
        "step_key": "evidence_collection",
        "title": "Evidence Collection & Summarization",
        "required_capability": "evidence_collection",
        "required_permissions": ["evidence:read"],
        "depends_on": [],
        "output_format": "json",
    },
    {
        "step_order": 2,
        "step_key": "evidence_validation",
        "title": "Independent Validation & Contradiction Detection",
        "required_capability": "evidence_validation",
        "required_permissions": ["evidence:read", "analysis:write"],
        "depends_on": ["evidence_collection"],
        "output_format": "json",
    },
    {
        "step_order": 3,
        "step_key": "report_synthesis",
        "title": "Incident Response Plan Synthesis",
        "required_capability": "report_synthesis",
        "required_permissions": ["evidence:read", "analysis:write", "report:publish"],
        "depends_on": ["evidence_collection", "evidence_validation"],
        "output_format": "json",
    },
]


def _record_edge(db: Session, src: str, dst: str, task_id: str, relation_type: str = "collaboration") -> None:
    edge = (
        db.query(NetworkEdge)
        .filter_by(source_agent_id=src, target_agent_id=dst, relation_type=relation_type)
        .first()
    )
    if edge:
        edge.weight += 1
        edge.last_task_id = task_id
    else:
        db.add(
            NetworkEdge(
                source_agent_id=src,
                target_agent_id=dst,
                relation_type=relation_type,
                weight=1,
                last_task_id=task_id,
            )
        )


def create_incident_task(
    db: Session,
    *,
    title: str | None = None,
    description: str | None = None,
    trust_threshold: float = 55.0,
    sensitivity: str = "high",
    created_by: str = "operator",
    evidence_payload: dict[str, Any] | None = None,
    auto_discover: bool = True,
) -> Task:
    task_id = f"tsk-{uuid.uuid4().hex[:10]}"
    task = Task(
        id=task_id,
        title=title or DEFAULT_INCIDENT_TASK["title"],
        description=description or DEFAULT_INCIDENT_TASK["description"],
        task_type="incident_response",
        sensitivity=sensitivity,
        status="created",
        required_capabilities=DEFAULT_INCIDENT_TASK["required_capabilities"],
        input_schema={"type": "object", "required": ["incident_id", "documents"]},
        output_schema={"type": "object", "required": ["summary", "containment_actions", "recovery_steps"]},
        acceptance_criteria=DEFAULT_INCIDENT_TASK["acceptance_criteria"],
        required_permissions=DEFAULT_INCIDENT_TASK["required_permissions"],
        trust_threshold=trust_threshold,
        max_team_size=3,
        evidence_payload=evidence_payload or INCIDENT_EVIDENCE_CORPUS,
        is_demo=True,
        created_by=created_by,
    )
    db.add(task)
    db.flush()

    for spec in WORKFLOW_STEP_SPECS:
        step = TaskStep(
            id=f"stp-{uuid.uuid4().hex[:10]}",
            task_id=task.id,
            step_order=spec["step_order"],
            step_key=spec["step_key"],
            title=spec["title"],
            required_capability=spec["required_capability"],
            required_permissions=spec["required_permissions"],
            depends_on=spec["depends_on"],
            status="pending",
        )
        db.add(step)

    append_audit_event(
        db,
        event_type="task.created",
        actor=created_by,
        target=task.id,
        summary=f"Created task '{task.title}' (trust threshold >= {trust_threshold})",
        payload={"task_id": task.id, "sensitivity": sensitivity, "trust_threshold": trust_threshold},
    )
    db.flush()

    if auto_discover:
        run_discovery_for_task(db, task, actor=created_by)
    return task


def run_discovery_for_task(db: Session, task: Task, actor: str = "discovery-engine") -> dict[str, Any]:
    discovery = discover_team_for_task(
        db,
        step_specs=WORKFLOW_STEP_SPECS,
        trust_threshold=task.trust_threshold,
        task_type=task.task_type,
        max_team_size=task.max_team_size,
    )
    task.discovery_result = discovery

    steps_by_key = {s.step_key: s for s in task.steps}
    needs_approval = False

    for sel in discovery["selections"]:
        step = steps_by_key.get(sel["step_key"])
        chosen = sel["selected_agent"]
        if not step or not chosen:
            continue
        agent = db.get(Agent, chosen["agent_id"])
        step.assigned_agent_id = chosen["agent_id"]
        step.selection_reason = chosen["reasons"]

        # Agent cryptographically signs task acceptance
        acceptance_payload = {
            "task_id": task.id,
            "step_id": step.id,
            "step_key": step.step_key,
            "agent_id": agent.id,
            "action": "accept_assignment",
        }
        sig = sign_as_demo_agent(db, agent.id, acceptance_payload)
        step.assignment_signature = sig

        if requires_human_approval(task.sensitivity, step.required_permissions):
            step.status = "awaiting_approval"
            needs_approval = True
            existing_appr = (
                db.query(ApprovalRequest)
                .filter_by(task_id=task.id, step_id=step.id)
                .first()
            )
            if not existing_appr:
                db.add(
                    ApprovalRequest(
                        id=f"apr-{uuid.uuid4().hex[:10]}",
                        task_id=task.id,
                        step_id=step.id,
                        agent_id=agent.id,
                        action_type="sensitive_assignment",
                        summary=(
                            f"Approve {agent.name} for '{step.title}' "
                            f"with permissions {step.required_permissions}."
                        ),
                        requested_permissions=step.required_permissions,
                        risk_level="high" if "report:publish" in step.required_permissions else "medium",
                        status="pending",
                    )
                )
        else:
            step.status = "ready"

    task.status = "awaiting_approval" if needs_approval else "discovered"
    append_audit_event(
        db,
        event_type="task.discovered",
        actor=actor,
        target=task.id,
        summary=f"Autonomous discovery matched {discovery['team_size']} agents for task {task.id}",
        payload={
            "task_id": task.id,
            "selected_agents": [
                {"step": s["step_key"], "agent": s["selected_agent"]["agent_name"] if s["selected_agent"] else None}
                for s in discovery["selections"]
            ],
            "needs_human_approval": needs_approval,
        },
    )
    db.flush()
    return discovery


def approve_task_assignments(db: Session, task: Task, actor: str = "operator", note: str = "Approved by operator") -> None:
    pending = db.query(ApprovalRequest).filter_by(task_id=task.id, status="pending").all()
    now = datetime.now(timezone.utc)
    for req in pending:
        req.status = "approved"
        req.decided_by = actor
        req.decision_note = note
        req.decided_at = now
    for step in task.steps:
        if step.status == "awaiting_approval":
            step.status = "ready"
    if task.status == "awaiting_approval":
        task.status = "discovered"
    append_audit_event(
        db,
        event_type="approval.approved",
        actor=actor,
        target=task.id,
        summary=f"Approved {len(pending)} pending assignment(s) for task {task.id}",
        payload={"task_id": task.id, "note": note},
    )
    db.flush()


def decide_single_approval(
    db: Session,
    approval: ApprovalRequest,
    *,
    decision: str,
    actor: str = "operator",
    note: str = "",
) -> ApprovalRequest:
    if decision not in {"approved", "rejected"}:
        raise ValueError("Decision must be 'approved' or 'rejected'.")
    approval.status = decision
    approval.decided_by = actor
    approval.decision_note = note or f"{decision.title()} by {actor}"
    approval.decided_at = datetime.now(timezone.utc)

    step = db.get(TaskStep, approval.step_id) if approval.step_id else None
    task = db.get(Task, approval.task_id)
    if step:
        if decision == "approved":
            step.status = "ready"
        else:
            step.status = "rejected"
            if task:
                task.status = "stopped"
                task.error_message = f"Assignment for step '{step.title}' was rejected by operator."

    if task and decision == "approved":
        remaining = db.query(ApprovalRequest).filter_by(task_id=task.id, status="pending").count()
        if remaining == 0 and task.status == "awaiting_approval":
            task.status = "discovered"

    append_audit_event(
        db,
        event_type=f"approval.{decision}",
        actor=actor,
        target=approval.id,
        summary=f"Operator {decision} assignment {approval.id} ({approval.action_type})",
        payload={"approval_id": approval.id, "task_id": approval.task_id, "note": approval.decision_note},
    )
    db.flush()
    return approval


def execute_next_step(db: Session, task: Task, actor: str = "orchestrator") -> dict[str, Any]:
    """Execute exactly one ready step while strictly enforcing dependencies & operator state."""
    if task.status == "stopped":
        return {"executed": False, "reason": "Task is stopped. Execution cannot continue."}
    if task.status == "paused":
        return {"executed": False, "reason": "Task is paused. Resume before continuing."}
    if task.status == "completed":
        return {"executed": False, "reason": "Task is already completed."}

    # Auto-check if pending approvals block execution
    if task.status == "awaiting_approval":
        return {"executed": False, "reason": "Human approval required before sensitive assignments can execute."}

    steps = sorted(task.steps, key=lambda s: s.step_order)
    steps_by_key = {s.step_key: s for s in steps}

    next_step = None
    for step in steps:
        if step.status in {"ready", "pending"}:
            deps_met = all(
                steps_by_key[dep].status == "completed" for dep in (step.depends_on or []) if dep in steps_by_key
            )
            if deps_met:
                next_step = step
                break

    if not next_step:
        if all(s.status == "completed" for s in steps):
            task.status = "completed"
            task.completed_at = datetime.now(timezone.utc)
            db.flush()
        return {"executed": False, "reason": "No eligible step ready (dependencies incomplete or all finished)."}

    if not next_step.assigned_agent_id:
        return {"executed": False, "reason": f"Step '{next_step.step_key}' has no assigned agent."}

    agent = db.get(Agent, next_step.assigned_agent_id)
    if not agent:
        return {"executed": False, "reason": "Assigned agent no longer exists."}

    # Real Trust Firewall authorization enforced at the actual task execution boundary
    has_operator_approval = any(
        a.step_id == next_step.id and a.status == "approved"
        for a in db.query(ApprovalRequest).filter_by(task_id=task.id).all()
    )
    fw = evaluate_firewall_policy(
        db,
        agent=agent,
        action=f"execute_step:{next_step.step_key}",
        task_id=task.id,
        step_key=next_step.step_key,
        task_type=task.task_type,
        required_capability=next_step.required_capability,
        required_permissions=next_step.required_permissions,
        task_risk=task.sensitivity,
        human_approved=has_operator_approval,
        persist_log=True,
    )
    if fw["decision"] == "DENY":
        next_step.status = "failed"
        task.status = "failed"
        task.error_message = f"Trust Firewall DENIED execution: {fw['explanation']}"
        db.flush()
        return {"executed": False, "reason": task.error_message, "firewall_decision": fw}
    if fw["decision"] == "REQUIRE_HUMAN_APPROVAL":
        next_step.status = "awaiting_approval"
        task.status = "awaiting_approval"
        db.flush()
        return {"executed": False, "reason": fw["explanation"], "firewall_decision": fw}

    task.status = "running"
    if not task.started_at:
        task.started_at = datetime.now(timezone.utc)
    next_step.status = "running"
    next_step.started_at = datetime.now(timezone.utc)
    db.flush()

    # Build step input from task evidence + completed dependency outputs
    step_input: dict[str, Any] = {
        "task_id": task.id,
        "step_key": next_step.step_key,
        "incident_id": task.evidence_payload.get("incident_id"),
        "dependency_outputs": {
            dep: steps_by_key[dep].output_payload for dep in (next_step.depends_on or [])
        },
    }
    next_step.input_hash = sha256_hex(step_input)

    # Execute actual deterministic specialist logic
    if next_step.step_key == "evidence_collection":
        output = run_evidence_collector(task.evidence_payload)
    elif next_step.step_key == "evidence_validation":
        output = run_evidence_validator(
            task.evidence_payload,
            steps_by_key["evidence_collection"].output_payload or {},
        )
    elif next_step.step_key == "report_synthesis":
        output = run_report_synthesizer(
            task.evidence_payload,
            steps_by_key["evidence_collection"].output_payload or {},
            steps_by_key["evidence_validation"].output_payload or {},
        )
    else:
        output = {"summary": "Unsupported step", "evidence_refs": []}

    # Agent cryptographically signs its output payload
    sign_envelope = {
        "task_id": task.id,
        "step_id": next_step.id,
        "step_key": next_step.step_key,
        "agent_id": agent.id,
        "input_hash": next_step.input_hash,
        "output_hash": sha256_hex(output),
    }
    output_sig = sign_as_demo_agent(db, agent.id, sign_envelope)
    sig_ok = verify_signature(agent.public_key_hex, sign_envelope, output_sig)

    next_step.output_payload = output
    next_step.output_hash = sha256_hex(output)
    next_step.output_signature = output_sig
    next_step.signature_verified = sig_ok

    # Independent verification check
    validation = validate_step_output(
        step_key=next_step.step_key,
        output=output,
        evidence_payload=task.evidence_payload,
        acceptance_criteria=task.acceptance_criteria,
    )
    next_step.validation_result = validation

    prev_trust = agent.trust_score
    if validation["passed"] and sig_ok:
        next_step.status = "completed"
        next_step.completed_at = datetime.now(timezone.utc)
        agent.last_evidence_at = next_step.completed_at
        trust_event = apply_trust_update(
            db,
            agent,
            reason=f"Verified completion of '{next_step.title}' on task {task.id}",
            evaluator="trustmesh-validator/v1",
            category="task_verification",
            task_id=task.id,
            verified_success=True,
            quality_sample=validation["quality_score"],
            evidence={
                "step_key": next_step.step_key,
                "quality_score": validation["quality_score"],
                "signature_verified": sig_ok,
                "evidence_refs": output.get("evidence_refs", []),
            },
        )
        receipt = issue_trust_receipt(
            db,
            task_id=task.id,
            step_id=next_step.id,
            step_key=next_step.step_key,
            agent=agent,
            input_data=step_input,
            output_data=output,
            verification_result="verified",
            acceptance_criteria=[c["criterion"] for c in validation["checks"]],
            evidence_references=output.get("evidence_refs", []),
            evaluator="trustmesh-validator/v1",
            previous_trust_score=prev_trust,
            new_trust_score=agent.trust_score,
        )
        next_step.receipt_id = receipt.id

        # Record real collaboration edges between dependency agents
        for dep in (next_step.depends_on or []):
            dep_agent_id = steps_by_key[dep].assigned_agent_id
            if dep_agent_id and dep_agent_id != agent.id:
                _record_edge(db, dep_agent_id, agent.id, task.id, "collaboration")

        append_audit_event(
            db,
            event_type="step.completed",
            actor=agent.id,
            target=task.id,
            summary=f"{agent.name} completed '{next_step.title}' (quality {validation['quality_score']:.2f}, receipt {receipt.id})",
            payload={
                "step_id": next_step.id,
                "step_key": next_step.step_key,
                "receipt_id": receipt.id,
                "trust_delta": trust_event.delta,
            },
        )
    else:
        next_step.status = "failed"
        task.status = "failed"
        task.error_message = "Step failed independent verification or signature validation."
        apply_trust_update(
            db,
            agent,
            reason=f"Verification failed on '{next_step.title}'",
            evaluator="trustmesh-validator/v1",
            category="task_failure",
            task_id=task.id,
            verified_failure=True,
            quality_sample=validation["quality_score"],
            evidence={"unsupported_claims": validation["unsupported_claims"]},
        )
        receipt = None

    # Check if whole workflow is completed
    if all(s.status == "completed" for s in steps):
        task.status = "completed"
        task.completed_at = datetime.now(timezone.utc)
        task.final_output = steps_by_key["report_synthesis"].output_payload
        append_audit_event(
            db,
            event_type="task.completed",
            actor=actor,
            target=task.id,
            summary=f"Task {task.id} completed with all 3 agents verified and signed Trust Receipts issued.",
            payload={"task_id": task.id, "steps_completed": len(steps)},
        )

    db.flush()
    return {
        "executed": True,
        "step_key": next_step.step_key,
        "agent_id": agent.id,
        "agent_name": agent.name,
        "status": next_step.status,
        "validation_passed": validation["passed"],
        "receipt_id": receipt.id if receipt else None,
        "task_status": task.status,
    }


def run_all_steps(db: Session, task: Task, actor: str = "orchestrator", auto_approve: bool = False) -> dict[str, Any]:
    if auto_approve and task.status == "awaiting_approval":
        approve_task_assignments(db, task, actor=actor, note="Auto-approved for guided demo run")

    results = []
    for _ in range(len(task.steps) + 1):
        res = execute_next_step(db, task, actor=actor)
        if not res.get("executed"):
            break
        results.append(res)
    return {
        "task_id": task.id,
        "task_status": task.status,
        "steps_executed": results,
    }


def serialize_task(db: Session, task: Task) -> dict[str, Any]:
    agents_map = {a.id: a for a in db.query(Agent).all()}
    receipts_map = {
        r.id: r
        for r in db.query(TrustReceipt).filter_by(task_id=task.id).all()
    }
    approvals = db.query(ApprovalRequest).filter_by(task_id=task.id).all()

    return {
        "id": task.id,
        "title": task.title,
        "description": task.description,
        "task_type": task.task_type,
        "sensitivity": task.sensitivity,
        "status": task.status,
        "required_capabilities": task.required_capabilities,
        "acceptance_criteria": task.acceptance_criteria,
        "required_permissions": task.required_permissions,
        "trust_threshold": task.trust_threshold,
        "max_team_size": task.max_team_size,
        "evidence_payload": task.evidence_payload,
        "discovery_result": task.discovery_result,
        "final_output": task.final_output,
        "error_message": task.error_message,
        "is_demo": task.is_demo,
        "created_by": task.created_by,
        "created_at": task.created_at.isoformat() if task.created_at else None,
        "started_at": task.started_at.isoformat() if task.started_at else None,
        "completed_at": task.completed_at.isoformat() if task.completed_at else None,
        "steps": [
            {
                "id": s.id,
                "step_order": s.step_order,
                "step_key": s.step_key,
                "title": s.title,
                "required_capability": s.required_capability,
                "required_permissions": s.required_permissions,
                "depends_on": s.depends_on,
                "assigned_agent_id": s.assigned_agent_id,
                "assigned_agent_name": agents_map[s.assigned_agent_id].name if s.assigned_agent_id in agents_map else None,
                "status": s.status,
                "signature_verified": s.signature_verified,
                "input_hash": s.input_hash,
                "output_hash": s.output_hash,
                "output_signature": s.output_signature,
                "output_payload": s.output_payload,
                "validation_result": s.validation_result,
                "selection_reason": s.selection_reason,
                "receipt_id": s.receipt_id,
                "receipt_hash": receipts_map[s.receipt_id].receipt_hash if s.receipt_id in receipts_map else None,
                "started_at": s.started_at.isoformat() if s.started_at else None,
                "completed_at": s.completed_at.isoformat() if s.completed_at else None,
            }
            for s in sorted(task.steps, key=lambda x: x.step_order)
        ],
        "pending_approvals": [
            {
                "id": a.id,
                "step_id": a.step_id,
                "agent_id": a.agent_id,
                "agent_name": agents_map[a.agent_id].name if a.agent_id in agents_map else None,
                "action_type": a.action_type,
                "summary": a.summary,
                "requested_permissions": a.requested_permissions,
                "risk_level": a.risk_level,
                "status": a.status,
                "decided_by": a.decided_by,
                "decision_note": a.decision_note,
                "created_at": a.created_at.isoformat() if a.created_at else None,
            }
            for a in approvals
        ],
    }

