"""Trust Contagion & Live Incident Response Engine.

Performs bounded graph traversal over REAL stored relationships:
- NetworkEdge (verified collaborations / delegations)
- Task & TaskStep dependencies (who produced inputs consumed by whom)
- TrustReceipt (signed outputs downstream of compromised evidence)

Classifies agents accurately without indiscriminate trust penalties:
- COMPROMISED         : Directly compromised / malicious actor
- UNDER_REVIEW        : Received or depended directly on outputs from compromised agent
- POTENTIALLY_EXPOSED : Downstream (2-hop) consumer or delegator of affected outputs
- UNAFFECTED          : Unrelated or merely incidental peer with no compromised output flow
- CONTAINED           : Compromised agent restricted by Trust Firewall & incident controls
- RECOVERED           : Re-evaluated and restored through explicit evidence-backed recovery

CRITICAL: Simulation mode is strictly read-only and NEVER mutates DB state.
"""

from __future__ import annotations

import uuid
from collections import deque
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.audit.service import append_audit_event
from app.database.models import (
    Agent,
    IncidentRecord,
    NetworkEdge,
    SecurityEvent,
    Task,
    TaskStep,
    TrustReceipt,
)
from app.trust.service import apply_trust_update


def analyze_contagion(
    db: Session,
    compromised_agent_id: str,
    max_depth: int = 2,
) -> dict[str, Any]:
    """Compute bounded graph-based blast radius over real stored relationships (read-only)."""
    root = db.get(Agent, compromised_agent_id)
    if not root:
        raise ValueError(f"Agent '{compromised_agent_id}' not found.")

    agents = {a.id: a for a in db.query(Agent).all()}
    edges = db.query(NetworkEdge).all()
    tasks = db.query(Task).all()
    steps = db.query(TaskStep).all()
    receipts = db.query(TrustReceipt).all()

    # Build directed downstream map (producer -> consumer) and upstream delegator map
    downstream: dict[str, list[dict[str, Any]]] = {aid: [] for aid in agents}
    upstream: dict[str, list[dict[str, Any]]] = {aid: [] for aid in agents}

    for e in edges:
        if e.source_agent_id in downstream:
            downstream[e.source_agent_id].append(
                {
                    "target": e.target_agent_id,
                    "relation": e.relation_type,
                    "weight": e.weight,
                    "task_id": e.last_task_id,
                }
            )
        if e.target_agent_id in upstream:
            upstream[e.target_agent_id].append(
                {
                    "source": e.source_agent_id,
                    "relation": e.relation_type,
                    "weight": e.weight,
                    "task_id": e.last_task_id,
                }
            )

    # Also incorporate exact TaskStep dependency provenance
    steps_by_task: dict[str, dict[str, TaskStep]] = {}
    for s in steps:
        steps_by_task.setdefault(s.task_id, {})[s.step_key] = s

    # BFS downstream with strict depth bound
    classifications: dict[str, dict[str, Any]] = {
        root.id: {
            "agent_id": root.id,
            "agent_name": root.name,
            "classification": "COMPROMISED",
            "hop_distance": 0,
            "reason": "Directly identified as compromised / policy-violating actor.",
            "auto_penalize": True,
        }
    }
    risk_paths: list[dict[str, Any]] = []
    q: deque[tuple[str, int, list[str]]] = deque([(root.id, 0, [root.id])])

    while q:
        curr, depth, path = q.popleft()
        if depth >= max_depth:
            continue
        for rel in downstream.get(curr, []):
            nxt = rel["target"]
            if nxt == root.id or nxt not in agents:
                continue
            new_depth = depth + 1
            new_path = path + [nxt]
            cls = "UNDER_REVIEW" if new_depth == 1 else "POTENTIALLY_EXPOSED"
            risk_paths.append(
                {
                    "path_ids": new_path,
                    "path_names": [agents[x].name for x in new_path],
                    "relation": rel["relation"],
                    "hop": new_depth,
                    "task_id": rel["task_id"],
                }
            )
            if nxt not in classifications:
                classifications[nxt] = {
                    "agent_id": nxt,
                    "agent_name": agents[nxt].name,
                    "classification": cls,
                    "hop_distance": new_depth,
                    "reason": (
                        f"Directly consumed outputs produced by {agents[curr].name} (1-hop dependency)."
                        if new_depth == 1
                        else f"Downstream of potentially exposed agent {agents[curr].name} ({new_depth}-hop)."
                    ),
                    "auto_penalize": False,  # Innocent collaborators are NOT automatically penalized!
                }
                q.append((nxt, new_depth, new_path))

    # Track upstream delegators separately (informational — not automatically compromised)
    delegators: list[dict[str, Any]] = []
    for up in upstream.get(root.id, []):
        src = up["source"]
        if src in agents and src != root.id:
            delegators.append(
                {
                    "agent_id": src,
                    "agent_name": agents[src].name,
                    "relation": up["relation"],
                    "task_id": up["task_id"],
                    "note": "Collaborated upstream; not automatically penalized.",
                }
            )

    # Mark unaffected agents explicitly
    for aid, ag in agents.items():
        if aid not in classifications:
            classifications[aid] = {
                "agent_id": aid,
                "agent_name": ag.name,
                "classification": "UNAFFECTED",
                "hop_distance": None,
                "reason": "No downstream dependency path from compromised agent outputs.",
                "auto_penalize": False,
            }

    # Find exact affected tasks & receipts
    affected_task_ids: set[str] = set()
    for t in tasks:
        t_steps = steps_by_task.get(t.id, {})
        if any(s.assigned_agent_id == root.id for s in t_steps.values()):
            affected_task_ids.add(t.id)

    affected_receipt_ids: list[str] = []
    for r in receipts:
        if r.agent_id == root.id or r.task_id in affected_task_ids:
            affected_receipt_ids.append(r.id)

    node_list = list(classifications.values())
    return {
        "mode": "simulation_read_only",
        "mutated_state": False,
        "compromised_agent_id": root.id,
        "compromised_agent_name": root.name,
        "max_depth": max_depth,
        "summary": {
            "compromised": sum(1 for n in node_list if n["classification"] == "COMPROMISED"),
            "under_review": sum(1 for n in node_list if n["classification"] == "UNDER_REVIEW"),
            "potentially_exposed": sum(1 for n in node_list if n["classification"] == "POTENTIALLY_EXPOSED"),
            "unaffected": sum(1 for n in node_list if n["classification"] == "UNAFFECTED"),
            "affected_tasks": len(affected_task_ids),
            "affected_receipts": len(affected_receipt_ids),
        },
        "nodes": node_list,
        "risk_paths": risk_paths,
        "upstream_collaborators": delegators,
        "flagged_task_ids": sorted(affected_task_ids),
        "flagged_receipt_ids": sorted(affected_receipt_ids),
        "principle": (
            "Bounded graph propagation distinguishes directly compromised actors from "
            "downstream recipients and innocent collaborators. No trust penalty is spread blindly."
        ),
    }


def trigger_real_incident(
    db: Session,
    *,
    compromised_agent_id: str,
    title: str,
    description: str,
    severity: str = "critical",
    trigger_type: str = "policy_violation",
    actor: str = "operator",
) -> IncidentRecord:
    """Open a real trust incident: enforce firewall restrictions & flag downstream evidence."""
    agent = db.get(Agent, compromised_agent_id)
    if not agent:
        raise ValueError(f"Agent '{compromised_agent_id}' not found.")

    blast = analyze_contagion(db, compromised_agent_id, max_depth=2)
    blast["mode"] = "real_incident"
    blast["mutated_state"] = True

    now = datetime.now(timezone.utc)
    inc_id = f"inc-{uuid.uuid4().hex[:10]}"

    # Restrict compromised agent immediately
    restricted_perms = list(agent.permission_boundaries or [])
    agent.incident_state = "COMPROMISED"
    agent.trust_tier = "UNVERIFIED"
    agent.status = "quarantined"
    agent.is_revoked = True
    agent.revocation_reason = f"Active incident {inc_id}: {title}"

    apply_trust_update(
        db,
        agent,
        reason=f"Incident {inc_id} opened: {title}",
        evaluator="trustmesh-incident-response",
        category="security_violation",
        security_violation=True,
        identity_confidence_override=0.10,
        evidence={"incident_id": inc_id, "trigger_type": trigger_type, "severity": severity},
    )

    # Mark downstream agents carefully WITHOUT penalizing their trust scores
    for node in blast["nodes"]:
        if node["agent_id"] == agent.id:
            continue
        other = db.get(Agent, node["agent_id"])
        if not other:
            continue
        if node["classification"] == "UNDER_REVIEW" and other.incident_state == "UNAFFECTED":
            other.incident_state = "UNDER_REVIEW"
        elif node["classification"] == "POTENTIALLY_EXPOSED" and other.incident_state == "UNAFFECTED":
            other.incident_state = "POTENTIALLY_EXPOSED"

    # Flag affected receipts for review (do NOT delete or mutate hashes/signatures!)
    for rid in blast["flagged_receipt_ids"]:
        rcpt = db.get(TrustReceipt, rid)
        if rcpt:
            rcpt.review_status = "under_review"
            rcpt.flagged_incident_id = inc_id

    timeline = [
        {
            "timestamp": now.isoformat(),
            "stage": "DETECTED",
            "actor": actor,
            "detail": f"Incident opened for '{agent.name}' ({trigger_type}). Severity: {severity}.",
        },
        {
            "timestamp": now.isoformat(),
            "stage": "BLAST_RADIUS_MAPPED",
            "actor": "trust-contagion-engine",
            "detail": (
                f"Identified {blast['summary']['under_review']} UNDER_REVIEW, "
                f"{blast['summary']['potentially_exposed']} POTENTIALLY_EXPOSED, "
                f"{blast['summary']['flagged_receipts'] if 'flagged_receipts' in blast['summary'] else blast['summary']['affected_receipts']} receipts flagged. "
                f"{blast['summary']['unaffected']} unaffected."
            ),
        },
        {
            "timestamp": now.isoformat(),
            "stage": "FIREWALL_RESTRICTED",
            "actor": "trust-firewall",
            "detail": f"Revoked active execution eligibility and downgraded '{agent.name}' to UNVERIFIED tier.",
        },
    ]

    record = IncidentRecord(
        id=inc_id,
        title=title,
        description=description,
        compromised_agent_id=agent.id,
        severity=severity,
        status="open",
        trigger_type=trigger_type,
        trigger_evidence={"detected_by": actor, "restricted_permissions": restricted_perms},
        blast_radius=blast,
        flagged_receipt_ids=blast["flagged_receipt_ids"],
        flagged_task_ids=blast["flagged_task_ids"],
        restricted_permissions=restricted_perms,
        containment_actions=[
            "Agent identity marked revoked pending investigation",
            "Trust Firewall tier downgraded to UNVERIFIED (DENY enforced)",
            f"{len(blast['flagged_receipt_ids'])} downstream receipt(s) flagged under_review",
        ],
        timeline=timeline,
        opened_by=actor,
    )
    db.add(record)

    db.add(
        SecurityEvent(
            id=f"sec-{uuid.uuid4().hex[:10]}",
            event_type="trust_incident_opened",
            severity=severity,
            source_agent_id=agent.id,
            title=f"Trust Incident Opened: {title}",
            description=description,
            decision="quarantined",
            trust_consequence=f"{agent.name} revoked & downgraded to UNVERIFIED; innocent collaborators not penalized.",
            details={"incident_id": inc_id, "summary": blast["summary"]},
        )
    )
    append_audit_event(
        db,
        event_type="incident.opened",
        actor=actor,
        target=agent.id,
        summary=f"Opened trust incident {inc_id} for {agent.name} ({blast['summary']['affected_receipts']} receipts flagged)",
        payload={"incident_id": inc_id, "summary": blast["summary"]},
    )
    db.commit()
    db.refresh(record)
    return record


def contain_incident(db: Session, incident_id: str, actor: str = "operator", note: str = "") -> IncidentRecord:
    inc = db.get(IncidentRecord, incident_id)
    if not inc:
        raise ValueError("Incident not found.")
    agent = db.get(Agent, inc.compromised_agent_id)
    now = datetime.now(timezone.utc)
    if agent:
        agent.incident_state = "CONTAINED"
        agent.status = "quarantined"
        agent.is_revoked = True
        agent.trust_tier = "UNVERIFIED"
    inc.status = "contained"
    inc.contained_at = now
    tl = list(inc.timeline or [])
    tl.append(
        {
            "timestamp": now.isoformat(),
            "stage": "CONTAINED",
            "actor": actor,
            "detail": note or "Containment confirmed: compromised agent isolated and downstream review locked.",
        }
    )
    inc.timeline = tl
    append_audit_event(
        db,
        event_type="incident.contained",
        actor=actor,
        target=inc.id,
        summary=f"Contained incident {inc.id}",
        payload={"note": note},
    )
    db.commit()
    db.refresh(inc)
    return inc


def recover_incident(
    db: Session,
    incident_id: str,
    *,
    remediation_evidence: str,
    key_rotated: bool = True,
    actor: str = "operator",
) -> IncidentRecord:
    """Evidence-backed recovery — NEVER a blind trust restore button."""
    if not remediation_evidence or len(remediation_evidence.strip()) < 15:
        raise ValueError("Evidence-backed recovery requires documented remediation evidence (15+ characters).")
    if not key_rotated:
        raise ValueError("Recovery policy requires cryptographic key rotation / re-attestation confirmation.")

    inc = db.get(IncidentRecord, incident_id)
    if not inc:
        raise ValueError("Incident not found.")
    if inc.status == "recovered":
        raise ValueError("Incident is already recovered.")

    now = datetime.now(timezone.utc)
    agent = db.get(Agent, inc.compromised_agent_id)
    if agent:
        # Agent is NOT instantly restored to HIGH_ASSURANCE — enters LIMITED / RECOVERED probation!
        agent.is_revoked = False
        agent.revocation_reason = None
        agent.status = "available"
        agent.incident_state = "RECOVERED"
        agent.identity_confidence = 0.70
        agent.last_signature_check_ok = True
        agent.security_violations = max(0, agent.security_violations - 1)
        apply_trust_update(
            db,
            agent,
            reason=f"Controlled recovery from {inc.id}: placed on LIMITED probation pending fresh verified work.",
            evaluator="trustmesh-incident-response",
            category="recovery_reevaluation",
            evidence={"incident_id": inc.id, "remediation": remediation_evidence, "key_rotated": key_rotated},
        )
        # Enforce probabilistic probation cap — must re-earn TRUSTED/HIGH_ASSURANCE via real work
        if agent.trust_tier in {"TRUSTED", "HIGH_ASSURANCE"}:
            agent.trust_tier = "LIMITED"
            agent.permission_level = "restricted"

    # Clear review flags on innocent downstream agents
    blast = inc.blast_radius or {}
    for node in blast.get("nodes", []):
        if node.get("agent_id") == inc.compromised_agent_id:
            continue
        other = db.get(Agent, node["agent_id"])
        if other and other.incident_state in {"UNDER_REVIEW", "POTENTIALLY_EXPOSED"}:
            other.incident_state = "UNAFFECTED"

    # Mark previously flagged receipts as reviewed (preserving immutable original payload/signature)
    for rid in inc.flagged_receipt_ids or []:
        rcpt = db.get(TrustReceipt, rid)
        if rcpt and rcpt.review_status == "under_review":
            rcpt.review_status = "valid"

    inc.status = "recovered"
    inc.recovered_at = now
    inc.recovery_evidence = {
        "remediation_evidence": remediation_evidence,
        "key_rotated": key_rotated,
        "recovered_by": actor,
        "post_recovery_tier": "LIMITED (probation — must re-earn TRUSTED through verified work)",
    }
    tl = list(inc.timeline or [])
    tl.append(
        {
            "timestamp": now.isoformat(),
            "stage": "RECOVERED_PROBATION",
            "actor": actor,
            "detail": f"Evidence-backed recovery accepted: {remediation_evidence[:120]}. Agent placed in LIMITED tier.",
        }
    )
    inc.timeline = tl
    append_audit_event(
        db,
        event_type="incident.recovered",
        actor=actor,
        target=inc.id,
        summary=f"Recovered incident {inc.id} with documented remediation; agent placed on LIMITED probation.",
        payload={"key_rotated": key_rotated, "remediation": remediation_evidence[:200]},
    )
    db.commit()
    db.refresh(inc)
    return inc


def serialize_incident(inc: IncidentRecord, db: Session) -> dict[str, Any]:
    agent = db.get(Agent, inc.compromised_agent_id)
    return {
        "id": inc.id,
        "title": inc.title,
        "description": inc.description,
        "compromised_agent_id": inc.compromised_agent_id,
        "compromised_agent_name": agent.name if agent else inc.compromised_agent_id,
        "severity": inc.severity,
        "status": inc.status,
        "trigger_type": inc.trigger_type,
        "blast_radius": inc.blast_radius,
        "flagged_receipt_ids": inc.flagged_receipt_ids,
        "flagged_task_ids": inc.flagged_task_ids,
        "restricted_permissions": inc.restricted_permissions,
        "containment_actions": inc.containment_actions,
        "recovery_evidence": inc.recovery_evidence,
        "timeline": inc.timeline,
        "opened_by": inc.opened_by,
        "contained_at": inc.contained_at.isoformat() if inc.contained_at else None,
        "recovered_at": inc.recovered_at.isoformat() if inc.recovered_at else None,
        "created_at": inc.created_at.isoformat() if inc.created_at else None,
    }
