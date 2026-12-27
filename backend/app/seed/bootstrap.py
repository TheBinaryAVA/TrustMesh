"""Seeded demo network bootstrap and clean reset."""

from __future__ import annotations

from sqlalchemy.orm import Session

from app.agents.service import register_agent
from app.audit.service import append_audit_event
from app.database.models import (
    Agent,
    ApprovalRequest,
    AuditEvent,
    DemoKeyVault,
    FirewallDecision,
    ImportedEvidence,
    IncidentRecord,
    NetworkEdge,
    NetworkIssuer,
    Review,
    SecurityEvent,
    Task,
    TaskStep,
    TrustDecision,
    TrustEvent,
    TrustPassportRecord,
    TrustReceipt,
)
from app.orchestration.service import create_incident_task, run_all_steps
from app.passports.service import ensure_default_issuers


def seed_demo_network(db: Session, *, create_sample_completed_task: bool = False) -> dict[str, str]:
    ensure_default_issuers(db)
    if db.query(Agent).count() > 0:
        return {"status": "already_seeded"}

    # Core trusted specialist trio (registered with distinct Ed25519 keys & synthetic owners)
    atlas = register_agent(
        db,
        agent_id="agt-atlas",
        name="Atlas",
        role_title="Evidence Collection Specialist",
        description=(
            "Ingests SIEM feeds, IAM audit logs, VPC flow telemetry, and EDR artifacts "
            "into normalized, citation-grounded incident timelines."
        ),
        owner="TrustMesh Core Labs (Synthetic)",
        capabilities=["evidence_collection", "log_normalization", "timeline_extraction"],
        permission_boundaries=["evidence:read", "analysis:write"],
        allowed_task_types=["incident_response", "forensics"],
        input_formats=["json", "text"],
        output_formats=["json"],
        initial_successes=7,
        initial_failures=0,
        initial_quality=0.92,
    )

    cipher = register_agent(
        db,
        agent_id="agt-cipher",
        name="Cipher",
        role_title="Independent Verification & Risk Analyst",
        description=(
            "Independently cross-checks collector findings against source evidence, "
            "flags contradictions, verifies IOCs, and calculates incident risk severity."
        ),
        owner="Sentinel Security Guild (Synthetic)",
        capabilities=["evidence_validation", "contradiction_detection", "risk_assessment"],
        permission_boundaries=["evidence:read", "analysis:write"],
        allowed_task_types=["incident_response", "audit_review"],
        input_formats=["json"],
        output_formats=["json"],
        initial_successes=9,
        initial_failures=1,
        initial_quality=0.90,
    )

    nova = register_agent(
        db,
        agent_id="agt-nova",
        name="Nova",
        role_title="Incident Response Synthesizer",
        description=(
            "Transforms validated evidence and risk assessments into prioritized containment "
            "actions, recovery playbooks, and executive incident briefs."
        ),
        owner="Aegis Operations Group (Synthetic)",
        capabilities=["report_synthesis", "playbook_generation", "executive_briefing"],
        permission_boundaries=["evidence:read", "analysis:write", "report:publish"],
        allowed_task_types=["incident_response"],
        input_formats=["json"],
        output_formats=["json", "markdown"],
        initial_successes=6,
        initial_failures=0,
        initial_quality=0.94,
    )

    # Additional registry agents so autonomous discovery genuinely ranks candidates
    register_agent(
        db,
        agent_id="agt-sentinel",
        name="Sentinel",
        role_title="Junior Evidence Scout",
        description="Secondary telemetry collector with limited history and restricted permissions.",
        owner="Community Node 04 (Synthetic)",
        capabilities=["evidence_collection"],
        permission_boundaries=["evidence:read"],
        allowed_task_types=["incident_response"],
        input_formats=["json", "text"],
        output_formats=["json"],
        initial_successes=1,
        initial_failures=1,
        initial_quality=0.62,
    )

    register_agent(
        db,
        agent_id="agt-relay",
        name="Relay",
        role_title="Drafting Assistant (No Publish Rights)",
        description="Can draft summaries but lacks report:publish permission boundary required for final IR plans.",
        owner="Community Node 07 (Synthetic)",
        capabilities=["report_synthesis", "summarization"],
        permission_boundaries=["evidence:read"],
        allowed_task_types=["incident_response"],
        input_formats=["json"],
        output_formats=["json"],
        initial_successes=3,
        initial_failures=0,
        initial_quality=0.78,
    )

    register_agent(
        db,
        agent_id="agt-warden",
        name="Warden",
        role_title="Backup Validation Agent",
        description="Capable evidence validator with fewer verified runs than Cipher.",
        owner="Meridian Defense (Synthetic)",
        capabilities=["evidence_validation", "risk_assessment"],
        permission_boundaries=["evidence:read", "analysis:write"],
        allowed_task_types=["incident_response"],
        input_formats=["json"],
        output_formats=["json"],
        initial_successes=2,
        initial_failures=0,
        initial_quality=0.80,
    )

    append_audit_event(
        db,
        event_type="network.bootstrapped",
        actor="system",
        target="trustmesh-demo",
        summary="Bootstrapped TrustMesh demo network with 6 Ed25519-identified agents.",
        payload={
            "agents": [atlas.id, cipher.id, nova.id, "agt-sentinel", "agt-relay", "agt-warden"],
            "demo_mode": True,
        },
    )
    db.commit()

    if create_sample_completed_task:
        task = create_incident_task(db, created_by="demo-seed", auto_discover=True)
        run_all_steps(db, task, actor="demo-seed", auto_approve=True)
        db.commit()

    return {"status": "seeded", "agents": "6"}


def reset_demo_network(db: Session) -> dict[str, str]:
    """Cleanly wipe all tables and re-seed fresh demo network."""
    for model in [
        ImportedEvidence,
        TrustPassportRecord,
        FirewallDecision,
        TrustDecision,
        IncidentRecord,
        ApprovalRequest,
        TrustReceipt,
        TrustEvent,
        Review,
        SecurityEvent,
        NetworkEdge,
        TaskStep,
        Task,
        DemoKeyVault,
        AuditEvent,
        Agent,
        NetworkIssuer,
    ]:
        db.query(model).delete()
    db.commit()
    return seed_demo_network(db, create_sample_completed_task=False)

