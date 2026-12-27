"""Portable, cryptographically verifiable Trust Passport service.

A Trust Passport carries signed EVIDENCE — never an unquestioned numeric score.

On import, the receiving network strictly verifies:
1. Protocol version & required schema fields
2. Issuer identity lookup (trusted vs unknown issuer)
3. Canonical JSON Ed25519 issuer signature
4. Expiry timestamp & revocation list
5. Individual Trust Receipt Ed25519 signatures and receipt hashes
6. Duplicate receipt detection
7. Preserves provenance and contributes bounded `ImportedEvidence` for local evaluation.

Honest disclaimer: A valid signature proves integrity and origin of the signed claim;
it does NOT prove the objective truth of the underlying task outcome.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.audit.service import append_audit_event
from app.database.models import (
    Agent,
    ImportedEvidence,
    NetworkIssuer,
    TrustPassportRecord,
    TrustReceipt,
)
from app.identity.service import generate_keypair, sign_payload, verify_signature
from app.intelligence.service import evaluate_trust_intelligence
from app.security.canonical import sha256_hex

PASSPORT_VERSION = "trustmesh-passport/v1"
LOCAL_ISSUER_ID = "trustmesh-primary"
PARTNER_ISSUER_ID = "aegis-partner-net"


def ensure_default_issuers(db: Session) -> None:
    if not db.get(NetworkIssuer, LOCAL_ISSUER_ID):
        kp = generate_keypair()
        db.add(
            NetworkIssuer(
                id=LOCAL_ISSUER_ID,
                name="TrustMesh Primary Network (Local Demo)",
                public_key_hex=kp.public_key_hex,
                private_key_hex=kp.private_key_hex,
                trusted=True,
                is_local=True,
                revoked_passport_ids=[],
            )
        )
    if not db.get(NetworkIssuer, PARTNER_ISSUER_ID):
        kp2 = generate_keypair()
        db.add(
            NetworkIssuer(
                id=PARTNER_ISSUER_ID,
                name="Aegis Partner Network (Trusted Peer Demo)",
                public_key_hex=kp2.public_key_hex,
                private_key_hex=kp2.private_key_hex,
                trusted=True,
                is_local=False,
                revoked_passport_ids=[],
            )
        )
    db.commit()


def export_trust_passport(
    db: Session,
    *,
    agent_id: str,
    issuer_id: str = LOCAL_ISSUER_ID,
    ttl_days: int = 30,
) -> dict[str, Any]:
    """Export a canonically serialized, Ed25519-signed Trust Passport for an agent."""
    ensure_default_issuers(db)
    agent = db.get(Agent, agent_id)
    if not agent:
        raise ValueError(f"Agent '{agent_id}' not found.")

    issuer = db.get(NetworkIssuer, issuer_id)
    if not issuer or not issuer.private_key_hex:
        raise ValueError(f"Signing issuer '{issuer_id}' is not available locally.")

    receipts = (
        db.query(TrustReceipt)
        .filter_by(agent_id=agent.id)
        .order_by(TrustReceipt.issued_at.desc())
        .limit(20)
        .all()
    )

    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(days=max(1, min(365, ttl_days)))
    passport_id = f"psp-{uuid.uuid4().hex[:12]}"

    embedded_receipts = [
        {
            "receipt_id": r.id,
            "task_id": r.task_id,
            "step_key": r.step_key,
            "agent_id": r.agent_id,
            "agent_public_key": r.agent_public_key,
            "input_hash": r.input_hash,
            "output_hash": r.output_hash,
            "verification_result": r.verification_result,
            "review_status": r.review_status,
            "receipt_hash": r.receipt_hash,
            "canonical_payload": r.canonical_payload,
            "agent_signature": r.agent_signature,
            "issued_at": r.issued_at.isoformat() if r.issued_at else now.isoformat(),
        }
        for r in receipts
    ]

    passport_body = {
        "protocol_version": PASSPORT_VERSION,
        "passport_id": passport_id,
        "issuer": {
            "id": issuer.id,
            "name": issuer.name,
            "public_key_hex": issuer.public_key_hex,
        },
        "subject": {
            "agent_id": agent.id,
            "agent_name": agent.name,
            "public_key_hex": agent.public_key_hex,
            "key_fingerprint": agent.key_fingerprint,
            "capabilities": agent.capabilities,
        },
        "issued_at": now.isoformat(),
        "expires_at": expires_at.isoformat(),
        "revocation_reference": f"/api/passports/revocations/{issuer.id}",
        "signed_receipts": embedded_receipts,
        "outcome_summary": {
            "verified_successes": agent.verified_successes,
            "verified_failures": agent.verified_failures,
            "security_violations": agent.security_violations,
        },
        "provenance_note": (
            "Cryptographic signature proves integrity and origin of these claims, "
            "NOT objective truth of task outcomes. Receiving network must evaluate locally."
        ),
    }

    issuer_signature = sign_payload(issuer.private_key_hex, passport_body)
    passport_hash = sha256_hex(passport_body)

    full_passport = {
        "passport": passport_body,
        "issuer_signature": issuer_signature,
        "passport_hash": passport_hash,
    }

    db.add(
        TrustPassportRecord(
            id=passport_id,
            direction="exported",
            agent_id=agent.id,
            agent_public_key=agent.public_key_hex,
            issuer_id=issuer.id,
            issuer_name=issuer.name,
            protocol_version=PASSPORT_VERSION,
            passport_json=full_passport,
            passport_hash=passport_hash,
            signature_valid=True,
            verification_status="verified",
            accepted_receipt_count=len(embedded_receipts),
            rejected_receipt_count=0,
            verification_report={"note": "Signed and exported cleanly."},
            issued_at=now,
            expires_at=expires_at,
        )
    )
    append_audit_event(
        db,
        event_type="passport.exported",
        actor=issuer.id,
        target=agent.id,
        summary=f"Exported signed Trust Passport {passport_id} for {agent.name} ({len(embedded_receipts)} receipts)",
        payload={"passport_id": passport_id, "receipt_count": len(embedded_receipts), "expires_at": expires_at.isoformat()},
    )
    db.commit()
    return full_passport


def import_and_verify_passport(
    db: Session,
    *,
    full_passport: dict[str, Any],
    target_agent_id: str | None = None,
    actor: str = "operator",
) -> dict[str, Any]:
    """Verify a portable Trust Passport and import ONLY cryptographically valid, non-duplicate evidence."""
    ensure_default_issuers(db)
    checks: list[dict[str, Any]] = []
    reasons: list[str] = []

    if not isinstance(full_passport, dict) or "passport" not in full_passport or "issuer_signature" not in full_passport:
        return {
            "verification_status": "rejected",
            "accepted_receipt_count": 0,
            "rejected_receipt_count": 0,
            "checks": [{"check": "Schema structure", "passed": False, "detail": "Missing 'passport' or 'issuer_signature' envelope."}],
            "reasons": ["MALFORMED_PASSPORT"],
        }

    body = full_passport["passport"]
    issuer_sig = full_passport["issuer_signature"]
    if not isinstance(body, dict) or not isinstance(issuer_sig, str):
        return {
            "verification_status": "rejected",
            "accepted_receipt_count": 0,
            "rejected_receipt_count": 0,
            "checks": [{"check": "Schema structure", "passed": False, "detail": "Invalid envelope types."}],
            "reasons": ["MALFORMED_PASSPORT"],
        }

    # 1. Protocol version
    proto_ok = body.get("protocol_version") == PASSPORT_VERSION
    checks.append({"check": "Protocol version", "passed": proto_ok, "detail": f"Expected {PASSPORT_VERSION}, got {body.get('protocol_version')}."})
    if not proto_ok:
        reasons.append("UNSUPPORTED_PROTOCOL_VERSION")

    # 2. Issuer lookup
    issuer_info = body.get("issuer") or {}
    issuer_id = issuer_info.get("id", "")
    issuer = db.get(NetworkIssuer, issuer_id)
    issuer_known = issuer is not None and issuer.trusted
    checks.append(
        {
            "check": "Trusted issuer identity",
            "passed": issuer_known,
            "detail": (
                f"Issuer '{issuer.name}' recognized as trusted."
                if issuer_known
                else f"Unknown or untrusted issuer '{issuer_id}'."
            ),
        }
    )
    if not issuer_known:
        reasons.append("UNKNOWN_ISSUER")

    # 3. Ed25519 issuer signature over canonical JSON
    pubkey_to_verify = issuer.public_key_hex if issuer else issuer_info.get("public_key_hex", "")
    sig_ok = bool(pubkey_to_verify) and verify_signature(pubkey_to_verify, body, issuer_sig)
    checks.append(
        {
            "check": "Issuer Ed25519 signature",
            "passed": sig_ok,
            "detail": "Canonical passport body matches issuer Ed25519 signature." if sig_ok else "Issuer signature INVALID (tampered or forged).",
        }
    )
    if not sig_ok:
        reasons.append("INVALID_ISSUER_SIGNATURE")

    # 4. Expiration check
    expired = False
    expires_raw = body.get("expires_at")
    try:
        expires_dt = datetime.fromisoformat(str(expires_raw).replace("Z", "+00:00"))
        if expires_dt.tzinfo is None:
            expires_dt = expires_dt.replace(tzinfo=timezone.utc)
        expired = expires_dt < datetime.now(timezone.utc)
    except Exception:
        expired = True
        expires_dt = datetime.now(timezone.utc)
    checks.append(
        {
            "check": "Expiry timestamp",
            "passed": not expired,
            "detail": f"Expires at {expires_raw}." if not expired else f"Passport EXPIRED ({expires_raw}).",
        }
    )
    if expired:
        reasons.append("PASSPORT_EXPIRED")

    # 5. Revocation check
    passport_id = body.get("passport_id", f"psp-imp-{uuid.uuid4().hex[:10]}")
    revoked = bool(issuer and passport_id in set(issuer.revoked_passport_ids or []))
    checks.append(
        {
            "check": "Revocation list",
            "passed": not revoked,
            "detail": "Passport ID not revoked." if not revoked else "Passport ID appears on issuer revocation list.",
        }
    )
    if revoked:
        reasons.append("PASSPORT_REVOKED")

    # Hard reject if envelope fails critical checks
    envelope_ok = proto_ok and issuer_known and sig_ok and (not expired) and (not revoked)

    accepted_receipts: list[dict[str, Any]] = []
    rejected_receipts: list[dict[str, Any]] = []
    subject = body.get("subject") or {}
    subject_agent_id = target_agent_id or subject.get("agent_id", "")
    local_agent = db.get(Agent, subject_agent_id) if subject_agent_id else None

    # Generate the stored passport record ID BEFORE inserting ImportedEvidence rows (FK order)
    record_id = f"imp-{passport_id}-{uuid.uuid4().hex[:4]}"
    pending_evidence_rows: list[ImportedEvidence] = []

    if envelope_ok:
        existing_hashes = {e.receipt_hash for e in db.query(ImportedEvidence).all()}
        for r in body.get("signed_receipts", []):
            rid = r.get("receipt_id", "unknown")
            rhash = r.get("receipt_hash", "")
            r_payload = r.get("canonical_payload") or {}
            r_sig = r.get("agent_signature", "")
            r_pub = r.get("agent_public_key", "")
            if r.get("review_status") == "revoked":
                rejected_receipts.append({"receipt_id": rid, "reason": "REVOKED_RECEIPT"})
                continue
            recomputed = sha256_hex({"payload": r_payload, "signature": r_sig})
            if recomputed != rhash:
                rejected_receipts.append({"receipt_id": rid, "reason": "RECEIPT_HASH_MISMATCH"})
                continue
            if not verify_signature(r_pub, r_payload, r_sig):
                rejected_receipts.append({"receipt_id": rid, "reason": "INVALID_RECEIPT_SIGNATURE"})
                continue
            if rhash in existing_hashes:
                rejected_receipts.append({"receipt_id": rid, "reason": "DUPLICATE_RECEIPT"})
                continue

            existing_hashes.add(rhash)
            accepted_receipts.append({"receipt_id": rid, "receipt_hash": rhash, "step_key": r.get("step_key")})

            if local_agent:
                pending_evidence_rows.append(
                    ImportedEvidence(
                        id=f"iev-{uuid.uuid4().hex[:12]}",
                        passport_id=record_id,
                        agent_id=local_agent.id,
                        source_network=issuer_id,
                        original_receipt_id=rid,
                        receipt_hash=rhash,
                        step_key=r.get("step_key"),
                        verification_result=r.get("verification_result", "verified"),
                        evidence_weight=0.6 if issuer_id == PARTNER_ISSUER_ID else 0.4,
                    )
                )

    if not envelope_ok:
        status = "rejected"
    elif rejected_receipts and not accepted_receipts:
        status = "rejected" if body.get("signed_receipts") else "verified"
    elif rejected_receipts:
        status = "partial"
    else:
        status = "verified"

    rec = TrustPassportRecord(
        id=record_id,
        direction="imported",
        agent_id=subject_agent_id or "unknown",
        agent_public_key=subject.get("public_key_hex", ""),
        issuer_id=issuer_id or "unknown",
        issuer_name=issuer.name if issuer else issuer_info.get("name", "Unknown Issuer"),
        protocol_version=str(body.get("protocol_version", "unknown")),
        passport_json=full_passport,
        passport_hash=sha256_hex(body),
        signature_valid=sig_ok,
        verification_status=status,
        accepted_receipt_count=len(accepted_receipts),
        rejected_receipt_count=len(rejected_receipts),
        verification_report={
            "checks": checks,
            "reasons": reasons,
            "accepted_receipts": accepted_receipts,
            "rejected_receipts": rejected_receipts,
        },
        issued_at=datetime.now(timezone.utc),
        expires_at=expires_dt,
    )
    db.add(rec)
    db.flush()
    for ev_row in pending_evidence_rows:
        db.add(ev_row)
    db.flush()

    local_evaluation = None
    if local_agent and envelope_ok:
        local_evaluation = evaluate_trust_intelligence(
            db,
            agent=local_agent,
            task_type="incident_response",
            requested_capabilities=local_agent.capabilities[:1],
            requested_permissions=["evidence:read"],
            task_risk="medium",
            persist=True,
        )

    append_audit_event(
        db,
        event_type=f"passport.import_{status}",
        actor=actor,
        target=subject_agent_id or passport_id,
        summary=(
            f"Passport import {status}: {len(accepted_receipts)} accepted, "
            f"{len(rejected_receipts)} rejected (issuer={issuer_id})"
        ),
        payload={"passport_id": passport_id, "status": status, "reasons": reasons},
    )
    db.commit()

    return {
        "record_id": record_id,
        "passport_id": passport_id,
        "issuer_id": issuer_id,
        "verification_status": status,
        "accepted_receipt_count": len(accepted_receipts),
        "rejected_receipt_count": len(rejected_receipts),
        "accepted_receipts": accepted_receipts,
        "rejected_receipts": rejected_receipts,
        "checks": checks,
        "reasons": reasons,
        "local_evaluation": local_evaluation,
        "policy_note": (
            "External numeric trust scores are NEVER copied blindly. "
            "Verified portable receipts feed the receiving network's local Trust Intelligence Engine."
        ),
    }


def revoke_passport(db: Session, issuer_id: str, passport_id: str) -> dict[str, Any]:
    issuer = db.get(NetworkIssuer, issuer_id)
    if not issuer:
        raise ValueError("Issuer not found.")
    revoked_list = list(issuer.revoked_passport_ids or [])
    if passport_id not in revoked_list:
        revoked_list.append(passport_id)
        issuer.revoked_passport_ids = revoked_list
    append_audit_event(
        db,
        event_type="passport.revoked",
        actor=issuer_id,
        target=passport_id,
        summary=f"Revoked passport {passport_id} under issuer {issuer_id}",
    )
    db.commit()
    return {"issuer_id": issuer_id, "passport_id": passport_id, "revoked": True}
