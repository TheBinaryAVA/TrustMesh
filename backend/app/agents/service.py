"""Agent registry service."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.orm import Session

from app.audit.service import append_audit_event
from app.database.models import Agent
from app.identity.service import (
    compute_fingerprint,
    generate_keypair,
    is_valid_ed25519_public_key_hex,
    store_demo_private_key,
)
from app.trust.service import calculate_trust_breakdown


def register_agent(
    db: Session,
    *,
    name: str,
    description: str,
    owner: str,
    capabilities: list[str],
    permission_boundaries: list[str] | None = None,
    allowed_task_types: list[str] | None = None,
    input_formats: list[str] | None = None,
    output_formats: list[str] | None = None,
    role_title: str = "Autonomous Agent",
    agent_id: str | None = None,
    public_key_hex: str | None = None,
    store_demo_key: bool = True,
    initial_verified: bool = True,
    is_sybil_flagged: bool = False,
    is_malicious_demo: bool = False,
    initial_successes: int = 0,
    initial_failures: int = 0,
    initial_quality: float = 0.5,
    owner_verified: bool = False,
) -> Agent:
    aid = agent_id or f"agt-{name.lower().replace(' ', '-')}-{uuid.uuid4().hex[:6]}"
    if db.get(Agent, aid):
        raise ValueError(f"Agent ID '{aid}' already exists.")

    private_hex: str | None = None
    if public_key_hex:
        if not is_valid_ed25519_public_key_hex(public_key_hex):
            raise ValueError("Invalid Ed25519 public key: must be 64 valid hex characters.")
        pub_hex = public_key_hex.strip().lower()
        fingerprint = compute_fingerprint(pub_hex)
    else:
        kp = generate_keypair()
        pub_hex = kp.public_key_hex
        private_hex = kp.private_key_hex
        fingerprint = kp.fingerprint

    # New agents NEVER start with unrestricted trust.
    identity_conf = 0.85 if initial_verified else 0.25
    agent = Agent(
        id=aid,
        name=name,
        role_title=role_title,
        description=description,
        owner=owner,
        owner_verified=owner_verified,
        owner_note="Synthetic demo owner (does not establish real-world human identity)",
        public_key_hex=pub_hex,
        key_fingerprint=fingerprint,
        identity_algorithm="Ed25519",
        identity_verified=initial_verified,
        is_sybil_flagged=is_sybil_flagged,
        is_malicious_demo=is_malicious_demo,
        capabilities=capabilities,
        permission_boundaries=permission_boundaries or ["evidence:read"],
        permission_level="restricted",
        allowed_task_types=allowed_task_types or ["incident_response"],
        input_formats=input_formats or ["json", "text"],
        output_formats=output_formats or ["json"],
        status="available",
        identity_confidence=identity_conf,
        task_quality_score=initial_quality,
        verified_successes=initial_successes,
        verified_failures=initial_failures,
        completed_tasks=initial_successes,
    )
    db.add(agent)
    db.flush()

    breakdown = calculate_trust_breakdown(db, agent)
    agent.reliability_estimate = breakdown["components"]["reliability_estimate"]["value"]
    agent.reputation_score = breakdown["components"]["reputation"]["value"]
    agent.trust_score = breakdown["final_score"]
    if agent.trust_score >= 78.0 and agent.security_violations == 0:
        agent.permission_level = "elevated"
    elif agent.trust_score >= 55.0:
        agent.permission_level = "standard"
    else:
        agent.permission_level = "restricted"

    if not initial_verified or is_sybil_flagged:
        agent.trust_tier = "UNVERIFIED"
    elif agent.trust_score >= 76.0 and initial_successes >= 5:
        agent.trust_tier = "HIGH_ASSURANCE"
    elif agent.trust_score >= 58.0 and initial_successes >= 2:
        agent.trust_tier = "TRUSTED"
    else:
        agent.trust_tier = "LIMITED"

    if store_demo_key and private_hex:
        store_demo_private_key(db, agent.id, private_hex)

    append_audit_event(
        db,
        event_type="agent.registered",
        actor=owner,
        target=agent.id,
        summary=f"Registered agent '{agent.name}' with Ed25519 key {fingerprint}",
        payload={
            "agent_id": agent.id,
            "capabilities": agent.capabilities,
            "fingerprint": fingerprint,
            "initial_trust_score": agent.trust_score,
        },
    )
    db.flush()
    return agent


def serialize_agent(agent: Agent) -> dict[str, Any]:
    """Public serialization — never exposes private keys."""
    return {
        "id": agent.id,
        "name": agent.name,
        "role_title": agent.role_title,
        "description": agent.description,
        "owner": agent.owner,
        "owner_verified": agent.owner_verified,
        "owner_note": agent.owner_note,
        "public_key_hex": agent.public_key_hex,
        "key_fingerprint": agent.key_fingerprint,
        "identity_algorithm": agent.identity_algorithm,
        "identity_verified": agent.identity_verified,
        "is_sybil_flagged": agent.is_sybil_flagged,
        "is_malicious_demo": agent.is_malicious_demo,
        "capabilities": agent.capabilities,
        "permission_boundaries": agent.permission_boundaries,
        "permission_level": agent.permission_level,
        "allowed_task_types": agent.allowed_task_types,
        "input_formats": agent.input_formats,
        "output_formats": agent.output_formats,
        "status": agent.status,
        "trust_score": round(agent.trust_score, 2),
        "identity_confidence": round(agent.identity_confidence, 4),
        "task_quality_score": round(agent.task_quality_score, 4),
        "reliability_estimate": round(agent.reliability_estimate, 4),
        "reputation_score": round(agent.reputation_score, 4),
        "completed_tasks": agent.completed_tasks,
        "verified_successes": agent.verified_successes,
        "verified_failures": agent.verified_failures,
        "security_violations": agent.security_violations,
        "last_signature_check_ok": agent.last_signature_check_ok,
        "is_revoked": agent.is_revoked,
        "revocation_reason": agent.revocation_reason,
        "trust_tier": agent.trust_tier,
        "incident_state": agent.incident_state,
        "last_evidence_at": agent.last_evidence_at.isoformat() if agent.last_evidence_at else None,
        "registered_at": agent.registered_at.isoformat() if agent.registered_at else None,
        "updated_at": agent.updated_at.isoformat() if agent.updated_at else None,
    }

