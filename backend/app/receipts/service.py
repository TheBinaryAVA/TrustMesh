"""Immutable signed Trust Receipts service."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.audit.service import append_audit_event
from app.database.models import Agent, TrustReceipt
from app.identity.service import sign_as_demo_agent, verify_signature
from app.security.canonical import sha256_hex


def issue_trust_receipt(
    db: Session,
    *,
    task_id: str,
    step_id: str | None,
    step_key: str | None,
    agent: Agent,
    input_data: Any,
    output_data: Any,
    verification_result: str,
    acceptance_criteria: list[str],
    evidence_references: list[str],
    evaluator: str,
    previous_trust_score: float,
    new_trust_score: float,
    provided_signature: str | None = None,
) -> TrustReceipt:
    receipt_id = f"rcpt-{uuid.uuid4().hex[:12]}"
    issued_at = datetime.now(timezone.utc)
    input_hash = sha256_hex(input_data)
    output_hash = sha256_hex(output_data)
    reputation_change = round(new_trust_score - previous_trust_score, 2)

    canonical_payload = {
        "receipt_id": receipt_id,
        "task_id": task_id,
        "step_id": step_id,
        "step_key": step_key,
        "agent_id": agent.id,
        "input_hash": input_hash,
        "output_hash": output_hash,
        "verification_result": verification_result,
        "acceptance_criteria": acceptance_criteria,
        "evidence_references": evidence_references,
        "evaluator": evaluator,
        "previous_trust_score": round(previous_trust_score, 2),
        "new_trust_score": round(new_trust_score, 2),
        "reputation_change": reputation_change,
        "issued_at": issued_at.isoformat(),
    }

    signature = provided_signature or sign_as_demo_agent(db, agent.id, canonical_payload)
    sig_valid = verify_signature(agent.public_key_hex, canonical_payload, signature)
    receipt_hash = sha256_hex({"payload": canonical_payload, "signature": signature})

    receipt = TrustReceipt(
        id=receipt_id,
        task_id=task_id,
        step_id=step_id,
        step_key=step_key,
        agent_id=agent.id,
        agent_public_key=agent.public_key_hex,
        input_hash=input_hash,
        output_hash=output_hash,
        canonical_payload=canonical_payload,
        agent_signature=signature,
        signature_valid=sig_valid,
        verification_result=verification_result,
        acceptance_criteria=acceptance_criteria,
        evidence_references=evidence_references,
        evaluator=evaluator,
        reputation_change=reputation_change,
        previous_trust_score=round(previous_trust_score, 2),
        new_trust_score=round(new_trust_score, 2),
        receipt_hash=receipt_hash,
        issued_at=issued_at,
    )
    db.add(receipt)
    append_audit_event(
        db,
        event_type="receipt.issued",
        actor=evaluator,
        target=receipt_id,
        summary=f"Issued signed Trust Receipt {receipt_id} for {agent.name} ({verification_result})",
        payload={
            "receipt_id": receipt_id,
            "task_id": task_id,
            "agent_id": agent.id,
            "receipt_hash": receipt_hash,
            "signature_valid": sig_valid,
            "reputation_change": reputation_change,
        },
    )
    db.flush()
    return receipt


def serialize_receipt(receipt: TrustReceipt) -> dict[str, Any]:
    live_sig_ok = verify_signature(receipt.agent_public_key, receipt.canonical_payload, receipt.agent_signature)
    return {
        "id": receipt.id,
        "task_id": receipt.task_id,
        "step_id": receipt.step_id,
        "step_key": receipt.step_key,
        "agent_id": receipt.agent_id,
        "agent_public_key": receipt.agent_public_key,
        "input_hash": receipt.input_hash,
        "output_hash": receipt.output_hash,
        "canonical_payload": receipt.canonical_payload,
        "agent_signature": receipt.agent_signature,
        "signature_valid": live_sig_ok,
        "verification_result": receipt.verification_result,
        "acceptance_criteria": receipt.acceptance_criteria,
        "evidence_references": receipt.evidence_references,
        "evaluator": receipt.evaluator,
        "reputation_change": receipt.reputation_change,
        "previous_trust_score": receipt.previous_trust_score,
        "new_trust_score": receipt.new_trust_score,
        "receipt_hash": receipt.receipt_hash,
        "issued_at": receipt.issued_at.isoformat() if receipt.issued_at else None,
        "review_status": receipt.review_status,
        "flagged_incident_id": receipt.flagged_incident_id,
        "source_network": receipt.source_network,
        "immutable_note": "Receipts cannot be edited or deleted through the public API.",
    }

