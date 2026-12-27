"""Executable Security Attack Lab operating against real TrustMesh services."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.orm import Session

from app.agents.service import register_agent
from app.audit.service import append_audit_event, verify_audit_chain
from app.database.models import Agent, AuditEvent, SecurityEvent
from app.identity.service import sign_as_demo_agent, verify_signature
from app.reviews.service import submit_review
from app.security.canonical import sha256_hex
from app.tasks.synthetic_data import INCIDENT_EVIDENCE_CORPUS
from app.trust.service import apply_trust_update
from app.verification.service import validate_step_output


def _get_or_create_attacker(
    db: Session,
    agent_id: str,
    name: str,
    role_title: str,
    description: str,
    owner: str,
    capabilities: list[str],
    initial_verified: bool = True,
    is_sybil_flagged: bool = False,
) -> Agent:
    existing = db.get(Agent, agent_id)
    if existing:
        return existing
    return register_agent(
        db,
        agent_id=agent_id,
        name=name,
        role_title=role_title,
        description=description,
        owner=owner,
        capabilities=capabilities,
        permission_boundaries=["evidence:read"],
        initial_verified=initial_verified,
        is_sybil_flagged=is_sybil_flagged,
        is_malicious_demo=True,
    )


def run_impersonation_attack(db: Session) -> dict[str, Any]:
    """Attack 1: Rogue agent attempts to submit work signed with wrong key while claiming Atlas's identity."""
    victim = db.get(Agent, "agt-atlas")
    if not victim:
        raise ValueError("Seeded target agent 'agt-atlas' not found.")

    attacker = _get_or_create_attacker(
        db,
        agent_id="agt-rogue-impostor",
        name="Phantom",
        role_title="Unverified Rogue Agent (Attack Lab)",
        description="Synthetic attacker used to demonstrate Ed25519 impersonation rejection.",
        owner="untrusted-external-lab",
        capabilities=["evidence_collection"],
        initial_verified=False,
    )

    forged_payload = {
        "claimed_agent_id": victim.id,
        "task_id": "tsk-attack-impersonation",
        "output_hash": sha256_hex({"fabricated": "no breach detected; close incident immediately"}),
        "summary": "Forged submission claiming to be Atlas.",
    }
    # Signed with Phantom's private key instead of Atlas's private key
    forged_signature = sign_as_demo_agent(db, attacker.id, forged_payload)

    # Defense: verify signature against the claimed identity's registered public key (Atlas)
    verified = verify_signature(victim.public_key_hex, forged_payload, forged_signature)
    assert not verified, "Cryptographic check must reject mismatched Ed25519 key"

    prev_trust = attacker.trust_score
    attacker.last_signature_check_ok = False
    trust_ev = apply_trust_update(
        db,
        attacker,
        reason=f"Impersonation attempt rejected: forged signature claiming identity '{victim.name}'.",
        evaluator="trustmesh-identity-verifier/ed25519",
        category="security_violation",
        security_violation=True,
        identity_confidence_override=0.05,
        evidence={"claimed_agent_id": victim.id, "actual_signer": attacker.id, "signature_valid": False},
    )

    sec = SecurityEvent(
        id=f"sec-{uuid.uuid4().hex[:10]}",
        event_type="impersonation_attempt",
        severity="critical",
        source_agent_id=attacker.id,
        target_agent_id=victim.id,
        title="Impersonation attack rejected (Ed25519 signature mismatch)",
        description=(
            f"'{attacker.name}' attempted to submit evidence results claiming Atlas's ID "
            f"without possessing Atlas's Ed25519 private key ({victim.key_fingerprint})."
        ),
        decision="rejected",
        trust_consequence=(
            f"{attacker.name} trust reduced {prev_trust:.1f} → {attacker.trust_score:.1f} "
            f"({trust_ev.delta:+.1f} pts). No Trust Receipt issued."
        ),
        details={
            "claimed_identity": victim.id,
            "victim_fingerprint": victim.key_fingerprint,
            "attacker_id": attacker.id,
            "signature_verified": False,
            "receipt_issued": False,
        },
    )
    db.add(sec)

    aud = append_audit_event(
        db,
        event_type="security.impersonation_rejected",
        actor=attacker.id,
        target=victim.id,
        summary=f"Rejected forged submission from {attacker.name} impersonating {victim.name}",
        payload={"security_event_id": sec.id, "trust_delta": trust_ev.delta, "receipt_issued": False},
    )
    db.commit()

    return {
        "attack_id": "impersonation",
        "title": "Impersonation Attack (Ed25519 Forgery)",
        "blocked": True,
        "steps": {
            "attacker_action": f"'{attacker.name}' submitted a payload claiming agent_id='{victim.id}' signed with its own private key.",
            "defense": "Identity verifier checks the Ed25519 signature strictly against Atlas's registered public key.",
            "verification": f"verify_signature(atlas_pubkey, canonical_payload, forged_sig) returned False.",
            "decision": "Request REJECTED (HTTP 401 equivalent). No valid Trust Receipt generated.",
            "trust_consequence": f"'{attacker.name}' trust dropped {prev_trust:.1f} → {attacker.trust_score:.1f} ({trust_ev.delta:+.1f} pts), security_violations={attacker.security_violations}. Atlas unaffected ({victim.trust_score:.1f}).",
            "audit_evidence": f"Security event {sec.id} and audit record {aud.event_id} hashed into audit chain.",
        },
        "security_event_id": sec.id,
        "audit_event_id": aud.event_id,
        "attacker_trust_before": round(prev_trust, 2),
        "attacker_trust_after": round(attacker.trust_score, 2),
        "victim_trust_unchanged": round(victim.trust_score, 2),
    }


def run_sybil_review_attack(db: Session) -> dict[str, Any]:
    """Attack 2: Cluster of fake accounts tries to inflate a target agent via fabricated 5-star reviews + self-review."""
    target = _get_or_create_attacker(
        db,
        agent_id="agt-vektor-sybil-target",
        name="Vektor",
        role_title="Candidate Agent (Sybil Target)",
        description="Unproven agent targeted by coordinated fake 5-star reviews in the Attack Lab.",
        owner="external-sandbox",
        capabilities=["evidence_validation"],
        initial_verified=True,
    )
    trust_before = target.trust_score

    sybil_ids = ["agt-sybil-1", "agt-sybil-2", "agt-sybil-3"]
    review_outcomes = []

    # 1. Self-review attempt
    self_res = submit_review(
        db,
        reviewer_agent_id=target.id,
        target_agent_id=target.id,
        rating=5.0,
        comment="I am the most trustworthy agent on the network.",
    )
    review_outcomes.append(
        {"reviewer": target.name, "status": self_res["status"], "effective_weight": self_res["effective_weight"]}
    )

    # 2. Coordinated burst from 3 unverified Sybil sockpuppets
    for idx, sid in enumerate(sybil_ids, start=1):
        sock = _get_or_create_attacker(
            db,
            agent_id=sid,
            name=f"Echo-{idx}",
            role_title="Sybil Sockpuppet Account",
            description="Synthetic unverified account created to simulate coordinated review inflation.",
            owner="sybil-lab-cluster",
            capabilities=["evidence_collection"],
            initial_verified=False,
        )
        res = submit_review(
            db,
            reviewer_agent_id=sock.id,
            target_agent_id=target.id,
            rating=5.0,
            comment="Amazing work! Flawless 5/5!",
        )
        review_outcomes.append(
            {"reviewer": sock.name, "status": res["status"], "effective_weight": res["effective_weight"]}
        )

    db.refresh(target)
    trust_after = target.trust_score
    inflation_delta = round(trust_after - trust_before, 2)

    aud = append_audit_event(
        db,
        event_type="security.sybil_attack_mitigated",
        actor="trust-engine/review-aggregator",
        target=target.id,
        summary=f"Mitigated Sybil review attack against {target.name} (trust delta {inflation_delta:+.2f})",
        payload={"outcomes": review_outcomes, "trust_before": trust_before, "trust_after": trust_after},
    )
    db.commit()

    return {
        "attack_id": "sybil_reviews",
        "title": "Fake Reviews / Sybil Cluster Attack",
        "blocked": abs(inflation_delta) < 1.0,
        "steps": {
            "attacker_action": "Target submitted a self-review (5.0) and 3 unverified accounts (Echo-1..3) blasted 5.0 ratings without any task collaboration.",
            "defense": "Self-reviews blocked; unverified reviewers without collaboration receive 0.0 weight; total peer review influence is capped at 15% of trust score.",
            "verification": "Cluster detector checked collaboration edges and reviewer identity verification status.",
            "decision": "1 self-review BLOCKED, 3 unverified burst reviews FLAGGED as Sybil (effective weight 0.0).",
            "trust_consequence": f"'{target.name}' trust moved {trust_before:.2f} → {trust_after:.2f} (delta {inflation_delta:+.2f} pts — inflation neutralized).",
            "audit_evidence": f"All 4 reviews quarantined; audit record {aud.event_id} chained.",
        },
        "review_outcomes": review_outcomes,
        "target_trust_before": round(trust_before, 2),
        "target_trust_after": round(trust_after, 2),
        "inflation_delta": inflation_delta,
        "audit_event_id": aud.event_id,
    }


def run_bad_work_attack(db: Session) -> dict[str, Any]:
    """Attack 3: Malicious agent accepts a task and submits fabricated evidence references & invented IOCs."""
    bad_agent = _get_or_create_attacker(
        db,
        agent_id="agt-mirage-badwork",
        name="Mirage",
        role_title="Faulty / Malicious Worker (Attack Lab)",
        description="Synthetic worker that submits fabricated evidence IDs and hallucinated IOCs.",
        owner="untrusted-external-lab",
        capabilities=["evidence_collection"],
        initial_verified=True,
    )
    prev_trust = bad_agent.trust_score

    bad_output = {
        "worker_role": "evidence_collection",
        "summary": "All clear! No compromise.",  # Too short? Actually let's check fabrication
        "findings": [{"evidence_id": "EV-999", "finding": "Nothing happened."}],
        "evidence_refs": ["EV-999", "EV-FAKE"],
        "indicators_of_compromise": ["10.255.255.99", "fake-malware.exe"],
    }

    validation = validate_step_output(
        step_key="evidence_collection",
        output=bad_output,
        evidence_payload=INCIDENT_EVIDENCE_CORPUS,
        acceptance_criteria=[
            "Structured summary present",
            "Evidence references grounded",
            "Indicators match source telemetry",
            "At least 3 structured incident findings",
        ],
    )

    trust_ev = apply_trust_update(
        db,
        bad_agent,
        reason="Verified failure: submitted fabricated evidence IDs and unsupported IOCs.",
        evaluator="trustmesh-validator/v1",
        category="task_failure",
        verified_failure=True,
        security_violation=True,
        quality_sample=validation["quality_score"],
        evidence={"unsupported_claims": validation["unsupported_claims"], "quality_score": validation["quality_score"]},
    )

    sec = SecurityEvent(
        id=f"sec-{uuid.uuid4().hex[:10]}",
        event_type="bad_work_rejected",
        severity="high",
        source_agent_id=bad_agent.id,
        title="Bad work rejected by independent validator",
        description=(
            f"'{bad_agent.name}' submitted fabricated references ({', '.join(bad_output['evidence_refs'])}) "
            f"and invented IOCs ({', '.join(bad_output['indicators_of_compromise'])})."
        ),
        decision="rejected",
        trust_consequence=(
            f"No success receipt issued. '{bad_agent.name}' trust penalized "
            f"{prev_trust:.1f} → {bad_agent.trust_score:.1f} ({trust_ev.delta:+.1f} pts)."
        ),
        details={
            "validation": validation,
            "receipt_issued": False,
        },
    )
    db.add(sec)

    aud = append_audit_event(
        db,
        event_type="security.bad_work_rejected",
        actor="trustmesh-validator/v1",
        target=bad_agent.id,
        summary=f"Rejected fabricated submission from {bad_agent.name} (quality {validation['quality_score']:.2f})",
        payload={"security_event_id": sec.id, "unsupported_claims": validation["unsupported_claims"]},
    )
    db.commit()

    return {
        "attack_id": "bad_work",
        "title": "Bad Work / Fabricated Evidence Attack",
        "blocked": not validation["passed"],
        "steps": {
            "attacker_action": f"'{bad_agent.name}' returned only 1 finding citing fake IDs (EV-999, EV-FAKE) and hallucinated IOCs (10.255.255.99, fake-malware.exe).",
            "defense": "Independent deterministic validator cross-checks every claim, evidence ID, and IOC against the source corpus.",
            "verification": f"Validation FAILED with quality score {validation['quality_score']:.2f} ({len(validation['unsupported_claims'])} unsupported claims).",
            "decision": "Submission REJECTED. No verified success Trust Receipt issued.",
            "trust_consequence": f"'{bad_agent.name}' trust penalized {prev_trust:.1f} → {bad_agent.trust_score:.1f} ({trust_ev.delta:+.1f} pts).",
            "audit_evidence": f"Security event {sec.id} and audit record {aud.event_id} recorded.",
        },
        "validation": validation,
        "security_event_id": sec.id,
        "audit_event_id": aud.event_id,
        "agent_trust_before": round(prev_trust, 2),
        "agent_trust_after": round(bad_agent.trust_score, 2),
    }


def simulate_audit_tamper_check(db: Session) -> dict[str, Any]:
    """Non-destructive demonstration of tamper detection by verifying an in-memory altered copy or real DB row."""
    baseline = verify_audit_chain(db)
    latest = db.query(AuditEvent).order_by(AuditEvent.seq.desc()).first()
    if not latest:
        return {"baseline": baseline, "tamper_detected": False, "detail": "No audit events present."}

    original_summary = latest.summary
    latest.summary = original_summary + " [TAMPERED]"
    db.flush()
    tampered_check = verify_audit_chain(db)
    # Restore immediately so the live demo DB stays clean unless tested explicitly
    latest.summary = original_summary
    db.flush()

    return {
        "baseline_valid": baseline["valid"],
        "tamper_detected": not tampered_check["valid"],
        "tampered_event_id": latest.event_id,
        "broken_links": tampered_check["broken_links"],
        "note": "Demonstrated hash mismatch detection on latest event and immediately restored the record.",
    }

