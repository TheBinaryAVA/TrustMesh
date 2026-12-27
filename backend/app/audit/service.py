"""Tamper-evident SHA-256 hash-linked audit log service.

Note: A local hash chain can detect post-hoc modification or deletion of records,
but is NOT an externally anchored immutable ledger (e.g. transparency log or blockchain).
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import asc
from sqlalchemy.orm import Session

from app.database.models import AuditEvent
from app.security.canonical import sha256_hex

GENESIS_HASH = "0" * 64


def _compute_event_hash(
    *,
    event_id: str,
    event_type: str,
    actor: str,
    target: str | None,
    summary: str,
    payload: dict[str, Any],
    previous_hash: str,
) -> str:
    return sha256_hex(
        {
            "event_id": event_id,
            "event_type": event_type,
            "actor": actor,
            "target": target,
            "summary": summary,
            "payload": payload,
            "previous_hash": previous_hash,
        }
    )


def append_audit_event(
    db: Session,
    *,
    event_type: str,
    actor: str,
    summary: str,
    target: str | None = None,
    payload: dict[str, Any] | None = None,
) -> AuditEvent:
    last = db.query(AuditEvent).order_by(AuditEvent.seq.desc()).first()
    previous_hash = last.event_hash if last else GENESIS_HASH
    event_id = f"aud-{uuid.uuid4().hex[:12]}"
    clean_payload = payload or {}
    event_hash = _compute_event_hash(
        event_id=event_id,
        event_type=event_type,
        actor=actor,
        target=target,
        summary=summary,
        payload=clean_payload,
        previous_hash=previous_hash,
    )
    record = AuditEvent(
        event_id=event_id,
        event_type=event_type,
        actor=actor,
        target=target,
        summary=summary,
        payload=clean_payload,
        previous_hash=previous_hash,
        event_hash=event_hash,
    )
    db.add(record)
    db.flush()
    return record


def verify_audit_chain(db: Session) -> dict[str, Any]:
    """Recompute every hash and link from genesis to head."""
    events = db.query(AuditEvent).order_by(asc(AuditEvent.seq)).all()
    expected_prev = GENESIS_HASH
    broken_links: list[dict[str, Any]] = []

    for ev in events:
        reasons: list[str] = []
        if ev.previous_hash != expected_prev:
            reasons.append("previous_hash mismatch (broken chain link)")
        recomputed = _compute_event_hash(
            event_id=ev.event_id,
            event_type=ev.event_type,
            actor=ev.actor,
            target=ev.target,
            summary=ev.summary,
            payload=ev.payload or {},
            previous_hash=ev.previous_hash,
        )
        if ev.event_hash != recomputed:
            reasons.append("event_hash mismatch (record content tampered)")
        if reasons:
            broken_links.append(
                {
                    "seq": ev.seq,
                    "event_id": ev.event_id,
                    "event_type": ev.event_type,
                    "reasons": reasons,
                    "expected_previous_hash": expected_prev,
                    "stored_previous_hash": ev.previous_hash,
                    "recomputed_hash": recomputed,
                    "stored_hash": ev.event_hash,
                }
            )
        expected_prev = ev.event_hash

    head_hash = events[-1].event_hash if events else GENESIS_HASH
    return {
        "valid": len(broken_links) == 0,
        "total_events": len(events),
        "head_hash": head_hash,
        "genesis_hash": GENESIS_HASH,
        "broken_links": broken_links,
        "limitation_note": (
            "Local SHA-256 hash chain detects tampering inside this database, "
            "but does not prevent a privileged DB admin from rewriting the entire chain "
            "without external anchoring."
        ),
    }


def list_audit_events(db: Session, limit: int = 100) -> list[AuditEvent]:
    return db.query(AuditEvent).order_by(AuditEvent.seq.desc()).limit(limit).all()

