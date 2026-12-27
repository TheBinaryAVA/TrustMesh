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

