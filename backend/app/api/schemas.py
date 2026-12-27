"""Pydantic request/response schemas for TrustMesh REST API."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class AgentRegisterRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=80)
    role_title: str = Field(default="Autonomous Agent", max_length=120)
    description: str = Field(..., min_length=10, max_length=600)
    owner: str = Field(..., min_length=2, max_length=120)
    capabilities: list[str] = Field(..., min_length=1)
    permission_boundaries: list[str] = Field(default_factory=lambda: ["evidence:read"])
    allowed_task_types: list[str] = Field(default_factory=lambda: ["incident_response"])
    input_formats: list[str] = Field(default_factory=lambda: ["json"])
    output_formats: list[str] = Field(default_factory=lambda: ["json"])
    public_key_hex: str | None = Field(default=None, description="Optional external Ed25519 public key hex")


class SignatureVerifyRequest(BaseModel):
    agent_id: str
    payload: dict[str, Any]
    signature_b64: str


class DiscoveryQueryRequest(BaseModel):
    required_capability: str
    required_permissions: list[str] = Field(default_factory=list)
    trust_threshold: float = Field(default=55.0, ge=0.0, le=100.0)
    task_type: str = Field(default="incident_response")
    output_format: str = Field(default="json")


class TaskCreateRequest(BaseModel):
    title: str | None = Field(default=None, max_length=200)
    description: str | None = Field(default=None, max_length=2000)
    trust_threshold: float = Field(default=55.0, ge=0.0, le=100.0)
    sensitivity: str = Field(default="high", pattern="^(low|medium|high)$")
    auto_discover: bool = True


class ApprovalDecisionRequest(BaseModel):
    decision: str = Field(..., pattern="^(approved|rejected)$")
    note: str = Field(default="", max_length=500)


class ReviewCreateRequest(BaseModel):
    reviewer_agent_id: str
    target_agent_id: str
    rating: float = Field(..., ge=1.0, le=5.0)
    comment: str = Field(..., min_length=3, max_length=500)
    task_id: str | None = None


class TaskControlRequest(BaseModel):
    note: str = Field(default="", max_length=300)


class TrustEvaluateRequest(BaseModel):
    agent_id: str
    task_id: str | None = None
    task_type: str = Field(default="incident_response")
    requested_capabilities: list[str] = Field(default_factory=list)
    requested_permissions: list[str] = Field(default_factory=list)
    task_risk: str = Field(default="medium", pattern="^(low|medium|high|critical)$")


class FirewallEvaluateRequest(BaseModel):
    agent_id: str
    action: str = Field(default="execute_step:evidence_collection", max_length=120)
    task_id: str | None = None
    task_type: str = Field(default="incident_response")
    required_capability: str | None = None
    required_permissions: list[str] = Field(default_factory=list)
    task_risk: str = Field(default="high", pattern="^(low|medium|high|critical)$")
    human_approved: bool = False


class ContagionSimulateRequest(BaseModel):
    compromised_agent_id: str
    max_depth: int = Field(default=2, ge=1, le=5)


class IncidentCreateRequest(BaseModel):
    compromised_agent_id: str
    title: str = Field(..., min_length=5, max_length=200)
    description: str = Field(..., min_length=10, max_length=1000)
    severity: str = Field(default="critical", pattern="^(low|medium|high|critical)$")
    trigger_type: str = Field(default="policy_violation", max_length=64)


class IncidentRecoverRequest(BaseModel):
    remediation_evidence: str = Field(..., min_length=15, max_length=1000)
    key_rotated: bool = Field(default=True)


class PassportExportRequest(BaseModel):
    agent_id: str
    issuer_id: str = Field(default="trustmesh-primary")
    ttl_days: int = Field(default=30, ge=1, le=365)


class PassportImportRequest(BaseModel):
    passport_envelope: dict[str, Any]
    target_agent_id: str | None = None


