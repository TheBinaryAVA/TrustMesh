"""SQLAlchemy ORM models for TrustMesh (SQLite local & PostgreSQL compatible)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import declarative_base, relationship

Base = declarative_base()


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Agent(Base):
    __tablename__ = "agents"

    id = Column(String(64), primary_key=True)
    name = Column(String(120), nullable=False)
    role_title = Column(String(160), nullable=False, default="Autonomous Agent")
    description = Column(Text, nullable=False)
    owner = Column(String(160), nullable=False)
    owner_verified = Column(Boolean, nullable=False, default=False)
    owner_note = Column(String(255), nullable=False, default="Synthetic demo owner (not real-world KYC)")
    public_key_hex = Column(String(128), nullable=False, unique=True)
    key_fingerprint = Column(String(32), nullable=False, unique=True)
    identity_algorithm = Column(String(32), nullable=False, default="Ed25519")
    identity_verified = Column(Boolean, nullable=False, default=True)
    is_sybil_flagged = Column(Boolean, nullable=False, default=False)
    is_malicious_demo = Column(Boolean, nullable=False, default=False)

    capabilities = Column(JSON, nullable=False, default=list)
    permission_boundaries = Column(JSON, nullable=False, default=list)
    permission_level = Column(String(32), nullable=False, default="restricted")
    allowed_task_types = Column(JSON, nullable=False, default=list)
    input_formats = Column(JSON, nullable=False, default=list)
    output_formats = Column(JSON, nullable=False, default=list)

    status = Column(String(32), nullable=False, default="available")  # available, busy, suspended, quarantined
    trust_score = Column(Float, nullable=False, default=50.0)
    identity_confidence = Column(Float, nullable=False, default=0.85)
    task_quality_score = Column(Float, nullable=False, default=0.5)
    reliability_estimate = Column(Float, nullable=False, default=0.5)
    reputation_score = Column(Float, nullable=False, default=0.5)

    completed_tasks = Column(Integer, nullable=False, default=0)
    verified_successes = Column(Integer, nullable=False, default=0)
    verified_failures = Column(Integer, nullable=False, default=0)
    security_violations = Column(Integer, nullable=False, default=0)
    last_signature_check_ok = Column(Boolean, nullable=False, default=True)
    is_revoked = Column(Boolean, nullable=False, default=False)
    revocation_reason = Column(Text, nullable=True)
    trust_tier = Column(String(32), nullable=False, default="LIMITED")  # UNVERIFIED, LIMITED, TRUSTED, HIGH_ASSURANCE
    incident_state = Column(String(32), nullable=False, default="UNAFFECTED")  # UNAFFECTED, COMPROMISED, UNDER_REVIEW, POTENTIALLY_EXPOSED, CONTAINED, RECOVERED
    last_evidence_at = Column(DateTime(timezone=True), nullable=True)

    registered_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)

    trust_events = relationship("TrustEvent", back_populates="agent", cascade="all, delete-orphan")


class DemoKeyVault(Base):
    """Local-only private key vault for seeded demo agents.

    Never exposed through public agent registry endpoints.
    Exists strictly so the local deterministic demo can produce real Ed25519 signatures.
    """

    __tablename__ = "demo_key_vault"

    agent_id = Column(String(64), ForeignKey("agents.id", ondelete="CASCADE"), primary_key=True)
    private_key_hex = Column(String(128), nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)


class Task(Base):
    __tablename__ = "tasks"

    id = Column(String(64), primary_key=True)
    title = Column(String(200), nullable=False)
    description = Column(Text, nullable=False)
    task_type = Column(String(64), nullable=False, default="incident_response")
    sensitivity = Column(String(32), nullable=False, default="high")  # low, medium, high
    status = Column(String(32), nullable=False, default="created")
    # created -> discovered -> awaiting_approval -> running -> paused -> completed | stopped | failed

    required_capabilities = Column(JSON, nullable=False, default=list)
    input_schema = Column(JSON, nullable=False, default=dict)
    output_schema = Column(JSON, nullable=False, default=dict)
    acceptance_criteria = Column(JSON, nullable=False, default=list)
    required_permissions = Column(JSON, nullable=False, default=list)
    trust_threshold = Column(Float, nullable=False, default=55.0)
    max_team_size = Column(Integer, nullable=False, default=3)

    evidence_payload = Column(JSON, nullable=False, default=dict)
    discovery_result = Column(JSON, nullable=False, default=dict)
    final_output = Column(JSON, nullable=True)
    error_message = Column(Text, nullable=True)

    is_demo = Column(Boolean, nullable=False, default=True)
    created_by = Column(String(120), nullable=False, default="operator")
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    started_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)

    steps = relationship("TaskStep", back_populates="task", cascade="all, delete-orphan", order_by="TaskStep.step_order")


class TaskStep(Base):
    __tablename__ = "task_steps"

    id = Column(String(64), primary_key=True)
    task_id = Column(String(64), ForeignKey("tasks.id", ondelete="CASCADE"), nullable=False, index=True)
    step_order = Column(Integer, nullable=False)
    step_key = Column(String(64), nullable=False)  # evidence_collection, evidence_validation, report_synthesis
    title = Column(String(160), nullable=False)
    required_capability = Column(String(64), nullable=False)
    required_permissions = Column(JSON, nullable=False, default=list)
    depends_on = Column(JSON, nullable=False, default=list)  # list of step_key

    assigned_agent_id = Column(String(64), ForeignKey("agents.id"), nullable=True)
    status = Column(String(32), nullable=False, default="pending")
    # pending -> awaiting_approval -> ready -> running -> completed | failed | rejected | stopped

    assignment_signature = Column(Text, nullable=True)
    output_signature = Column(Text, nullable=True)
    signature_verified = Column(Boolean, nullable=True)
    input_hash = Column(String(64), nullable=True)
    output_hash = Column(String(64), nullable=True)
    output_payload = Column(JSON, nullable=True)
    validation_result = Column(JSON, nullable=True)
    selection_reason = Column(JSON, nullable=False, default=list)
    receipt_id = Column(String(64), nullable=True)

    started_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)

    task = relationship("Task", back_populates="steps")


class ApprovalRequest(Base):
    __tablename__ = "approval_requests"

    id = Column(String(64), primary_key=True)
    task_id = Column(String(64), ForeignKey("tasks.id", ondelete="CASCADE"), nullable=False, index=True)
    step_id = Column(String(64), ForeignKey("task_steps.id", ondelete="CASCADE"), nullable=True)
    agent_id = Column(String(64), ForeignKey("agents.id"), nullable=True)
    action_type = Column(String(64), nullable=False)
    summary = Column(Text, nullable=False)
    requested_permissions = Column(JSON, nullable=False, default=list)
    risk_level = Column(String(32), nullable=False, default="high")
    status = Column(String(32), nullable=False, default="pending")  # pending, approved, rejected
    decided_by = Column(String(120), nullable=True)
    decision_note = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    decided_at = Column(DateTime(timezone=True), nullable=True)


class Review(Base):
    __tablename__ = "reviews"

    id = Column(String(64), primary_key=True)
    reviewer_agent_id = Column(String(64), ForeignKey("agents.id"), nullable=False, index=True)
    target_agent_id = Column(String(64), ForeignKey("agents.id"), nullable=False, index=True)
    task_id = Column(String(64), nullable=True)
    rating = Column(Float, nullable=False)  # 1.0 - 5.0
    comment = Column(Text, nullable=False)
    has_verified_collaboration = Column(Boolean, nullable=False, default=False)
    reviewer_verified = Column(Boolean, nullable=False, default=False)
    effective_weight = Column(Float, nullable=False, default=0.0)
    status = Column(String(32), nullable=False, default="accepted")  # accepted, capped, flagged_sybil, blocked_self
    flag_reason = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)


class TrustEvent(Base):
    __tablename__ = "trust_events"

    id = Column(String(64), primary_key=True)
    agent_id = Column(String(64), ForeignKey("agents.id", ondelete="CASCADE"), nullable=False, index=True)
    task_id = Column(String(64), nullable=True)
    previous_score = Column(Float, nullable=False)
    new_score = Column(Float, nullable=False)
    delta = Column(Float, nullable=False)
    reason = Column(Text, nullable=False)
    evidence = Column(JSON, nullable=False, default=dict)
    evaluator = Column(String(120), nullable=False)
    category = Column(String(64), nullable=False, default="task_verification")
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)

    agent = relationship("Agent", back_populates="trust_events")


class TrustReceipt(Base):
    """Immutable signed receipt for verified task step completion."""

    __tablename__ = "trust_receipts"

    id = Column(String(64), primary_key=True)
    task_id = Column(String(64), ForeignKey("tasks.id"), nullable=False, index=True)
    step_id = Column(String(64), nullable=True)
    step_key = Column(String(64), nullable=True)
    agent_id = Column(String(64), ForeignKey("agents.id"), nullable=False, index=True)
    agent_public_key = Column(String(128), nullable=False)

    input_hash = Column(String(64), nullable=False)
    output_hash = Column(String(64), nullable=False)
    canonical_payload = Column(JSON, nullable=False)
    agent_signature = Column(Text, nullable=False)
    signature_valid = Column(Boolean, nullable=False, default=True)

    verification_result = Column(String(32), nullable=False)  # verified, rejected
    acceptance_criteria = Column(JSON, nullable=False, default=list)
    evidence_references = Column(JSON, nullable=False, default=list)
    evaluator = Column(String(120), nullable=False)
    reputation_change = Column(Float, nullable=False, default=0.0)
    previous_trust_score = Column(Float, nullable=False)
    new_trust_score = Column(Float, nullable=False)
    receipt_hash = Column(String(64), nullable=False, unique=True)
    issued_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    review_status = Column(String(32), nullable=False, default="valid")  # valid, under_review, revoked, imported_verified
    flagged_incident_id = Column(String(64), nullable=True)
    source_network = Column(String(120), nullable=False, default="trustmesh-primary")


class TrustDecision(Base):
    """Persisted Trust Intelligence decision record."""

    __tablename__ = "trust_decisions"

    id = Column(String(64), primary_key=True)
    agent_id = Column(String(64), ForeignKey("agents.id", ondelete="CASCADE"), nullable=False, index=True)
    task_id = Column(String(64), nullable=True)
    task_type = Column(String(64), nullable=False, default="incident_response")
    requested_capabilities = Column(JSON, nullable=False, default=list)
    requested_permissions = Column(JSON, nullable=False, default=list)
    decision = Column(String(32), nullable=False)  # ALLOW, DENY, REQUIRE_HUMAN_APPROVAL
    trust_tier = Column(String(32), nullable=False)
    confidence = Column(Float, nullable=False, default=0.5)
    uncertainty = Column(Float, nullable=False, default=0.5)
    effective_score = Column(Float, nullable=False, default=50.0)
    evidence_summary = Column(JSON, nullable=False, default=dict)
    missing_evidence = Column(JSON, nullable=False, default=list)
    reason_codes = Column(JSON, nullable=False, default=list)
    explanation = Column(Text, nullable=False)
    applicable_policy = Column(String(120), nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)


class FirewallDecision(Base):
    """Real backend-enforced Trust Firewall authorization decision log."""

    __tablename__ = "firewall_decisions"

    id = Column(String(64), primary_key=True)
    agent_id = Column(String(64), ForeignKey("agents.id", ondelete="CASCADE"), nullable=False, index=True)
    task_id = Column(String(64), nullable=True)
    step_key = Column(String(64), nullable=True)
    action = Column(String(120), nullable=False)
    task_risk = Column(String(32), nullable=False, default="medium")  # low, medium, high, critical
    requested_capability = Column(String(64), nullable=True)
    requested_permissions = Column(JSON, nullable=False, default=list)
    agent_tier = Column(String(32), nullable=False)
    decision = Column(String(32), nullable=False)  # ALLOW, DENY, REQUIRE_HUMAN_APPROVAL
    policy_rule = Column(String(120), nullable=False)
    reason_codes = Column(JSON, nullable=False, default=list)
    explanation = Column(Text, nullable=False)
    evidence_snapshot = Column(JSON, nullable=False, default=dict)
    enforced_at_boundary = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)


class IncidentRecord(Base):
    """Real Trust Incident & Contagion Response record."""

    __tablename__ = "incident_records"

    id = Column(String(64), primary_key=True)
    title = Column(String(200), nullable=False)
    description = Column(Text, nullable=False)
    compromised_agent_id = Column(String(64), ForeignKey("agents.id"), nullable=False, index=True)
    severity = Column(String(32), nullable=False, default="high")
    status = Column(String(32), nullable=False, default="open")  # open, contained, under_review, recovered
    trigger_type = Column(String(64), nullable=False, default="operator_declared")
    trigger_evidence = Column(JSON, nullable=False, default=dict)
    blast_radius = Column(JSON, nullable=False, default=dict)
    flagged_receipt_ids = Column(JSON, nullable=False, default=list)
    flagged_task_ids = Column(JSON, nullable=False, default=list)
    restricted_permissions = Column(JSON, nullable=False, default=list)
    containment_actions = Column(JSON, nullable=False, default=list)
    recovery_evidence = Column(JSON, nullable=True)
    timeline = Column(JSON, nullable=False, default=list)
    opened_by = Column(String(120), nullable=False, default="operator")
    contained_at = Column(DateTime(timezone=True), nullable=True)
    recovered_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)


class NetworkIssuer(Base):
    """Cryptographic issuer identity for Trust Passports (supports multi-network verification)."""

    __tablename__ = "network_issuers"

    id = Column(String(64), primary_key=True)
    name = Column(String(160), nullable=False)
    public_key_hex = Column(String(128), nullable=False, unique=True)
    private_key_hex = Column(String(128), nullable=True)  # Local demo issuer key only
    trusted = Column(Boolean, nullable=False, default=True)
    is_local = Column(Boolean, nullable=False, default=False)
    revoked_passport_ids = Column(JSON, nullable=False, default=list)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)


class TrustPassportRecord(Base):
    """Imported or exported portable Trust Passport record."""

    __tablename__ = "trust_passports"

    id = Column(String(64), primary_key=True)
    direction = Column(String(16), nullable=False, default="exported")  # exported, imported
    agent_id = Column(String(64), nullable=False, index=True)
    agent_public_key = Column(String(128), nullable=False)
    issuer_id = Column(String(64), nullable=False)
    issuer_name = Column(String(160), nullable=False)
    protocol_version = Column(String(32), nullable=False, default="trustmesh-passport/v1")
    passport_json = Column(JSON, nullable=False)
    passport_hash = Column(String(64), nullable=False)
    signature_valid = Column(Boolean, nullable=False, default=True)
    verification_status = Column(String(32), nullable=False, default="verified")  # verified, partial, rejected
    accepted_receipt_count = Column(Integer, nullable=False, default=0)
    rejected_receipt_count = Column(Integer, nullable=False, default=0)
    verification_report = Column(JSON, nullable=False, default=dict)
    issued_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)


class ImportedEvidence(Base):
    """Verified portable evidence imported from external Trust Passports (contributes evidence, never copies numeric scores)."""

    __tablename__ = "imported_evidence"

    id = Column(String(64), primary_key=True)
    passport_id = Column(String(64), ForeignKey("trust_passports.id", ondelete="CASCADE"), nullable=False, index=True)
    agent_id = Column(String(64), ForeignKey("agents.id", ondelete="CASCADE"), nullable=False, index=True)
    source_network = Column(String(120), nullable=False)
    original_receipt_id = Column(String(64), nullable=False)
    receipt_hash = Column(String(64), nullable=False)
    step_key = Column(String(64), nullable=True)
    verification_result = Column(String(32), nullable=False)
    evidence_weight = Column(Float, nullable=False, default=0.5)
    imported_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)


class AuditEvent(Base):
    """Tamper-evident SHA-256 hash-linked audit log."""

    __tablename__ = "audit_events"

    seq = Column(Integer, primary_key=True, autoincrement=True)
    event_id = Column(String(64), nullable=False, unique=True)
    event_type = Column(String(64), nullable=False, index=True)
    actor = Column(String(120), nullable=False)
    target = Column(String(120), nullable=True)
    summary = Column(Text, nullable=False)
    payload = Column(JSON, nullable=False, default=dict)
    previous_hash = Column(String(64), nullable=False)
    event_hash = Column(String(64), nullable=False, unique=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id = Column(String(64), primary_key=True)
    event_type = Column(String(64), nullable=False, index=True)
    # impersonation_attempt, sybil_review_cluster, self_review_blocked, bad_work_rejected, permission_denied, audit_tamper_detected
    severity = Column(String(32), nullable=False, default="high")  # low, medium, high, critical
    source_agent_id = Column(String(64), nullable=True)
    target_agent_id = Column(String(64), nullable=True)
    task_id = Column(String(64), nullable=True)
    title = Column(String(200), nullable=False)
    description = Column(Text, nullable=False)
    decision = Column(String(64), nullable=False)  # rejected, blocked, flagged, quarantined
    trust_consequence = Column(Text, nullable=False)
    details = Column(JSON, nullable=False, default=dict)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)


class NetworkEdge(Base):
    """Actual collaboration edges recorded from verified or attempted task interactions."""

    __tablename__ = "network_edges"
    __table_args__ = (UniqueConstraint("source_agent_id", "target_agent_id", "relation_type", name="uq_edge"),)

    id = Column(Integer, primary_key=True, autoincrement=True)
    source_agent_id = Column(String(64), ForeignKey("agents.id", ondelete="CASCADE"), nullable=False)
    target_agent_id = Column(String(64), ForeignKey("agents.id", ondelete="CASCADE"), nullable=False)
    relation_type = Column(String(64), nullable=False, default="collaboration")
    weight = Column(Integer, nullable=False, default=1)
    last_task_id = Column(String(64), nullable=True)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)


def model_to_dict(obj: Any) -> dict[str, Any]:
    return {c.name: getattr(obj, c.name) for c in obj.__table__.columns}

