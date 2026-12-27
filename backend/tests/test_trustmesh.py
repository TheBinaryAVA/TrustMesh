"""Automated test suite for TrustMesh core security, trust, discovery, and orchestration."""

from __future__ import annotations

import os
import tempfile

import pytest
from fastapi.testclient import TestClient

# Isolate test database in a temporary file before importing app
_tmp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
_tmp_db.close()
os.environ["DATABASE_URL"] = f"sqlite:///{_tmp_db.name}"
os.environ["TRUSTMESH_ENV"] = "demo"
os.environ["TRUSTMESH_REQUIRE_AUTH"] = "false"

from app.audit.service import verify_audit_chain  # noqa: E402
from app.database.models import Agent, AuditEvent  # noqa: E402
from app.database.session import SessionLocal, init_db  # noqa: E402
from app.identity.service import generate_keypair, sign_payload, verify_signature  # noqa: E402
from app.main import app  # noqa: E402
from app.orchestration.service import create_incident_task, execute_next_step  # noqa: E402
from app.seed.bootstrap import reset_demo_network  # noqa: E402
from app.trust.service import compute_bayesian_reliability  # noqa: E402


@pytest.fixture(autouse=True)
def fresh_network():
    init_db()
    db = SessionLocal()
    try:
        reset_demo_network(db)
    finally:
        db.close()
    yield


def test_health_and_seeded_agents():
    with TestClient(app) as client:
        r = client.get("/api/health")
        assert r.status_code == 200
        assert r.json()["status"] == "ok"
        assert r.json()["agents_registered"] == 6

        agents = client.get("/api/agents").json()
        names = {a["name"] for a in agents}
        assert {"Atlas", "Cipher", "Nova", "Sentinel", "Relay", "Warden"}.issubset(names)
        # Ensure private keys are never exposed
        for a in agents:
            assert "private_key" not in a
            assert "private_key_hex" not in a


def test_agent_registration_starts_with_bounded_trust():
    with TestClient(app) as client:
        resp = client.post(
            "/api/agents",
            json={
                "name": "Helios",
                "description": "Newly registered test agent for verification.",
                "owner": "Test Lab",
                "capabilities": ["evidence_collection"],
                "permission_boundaries": ["evidence:read"],
            },
        )
        assert resp.status_code == 201
        data = resp.json()
        assert data["identity_algorithm"] == "Ed25519"
        # New agent must NOT get unrestricted trust
        assert 35.0 <= data["trust_score"] <= 65.0
        assert data["reliability_estimate"] == compute_bayesian_reliability(0, 0)
        assert data["permission_level"] in {"restricted", "standard"}


def test_ed25519_sign_and_forged_identity_rejection():
    kp_real = generate_keypair()
    kp_fake = generate_keypair()
    payload = {"task_id": "tsk-123", "result": "clean"}

    valid_sig = sign_payload(kp_real.private_key_hex, payload)
    forged_sig = sign_payload(kp_fake.private_key_hex, payload)

    assert verify_signature(kp_real.public_key_hex, payload, valid_sig) is True
    assert verify_signature(kp_real.public_key_hex, payload, forged_sig) is False
    # Tampered payload must fail signature verification
    assert verify_signature(kp_real.public_key_hex, {"task_id": "tsk-123", "result": "altered"}, valid_sig) is False


def test_autonomous_discovery_ranks_without_hardcoding():
    with TestClient(app) as client:
        res = client.post(
            "/api/discovery/rank",
            json={
                "required_capability": "evidence_validation",
                "required_permissions": ["evidence:read", "analysis:write"],
                "trust_threshold": 55.0,
            },
        )
        assert res.status_code == 200
        body = res.json()
        assert body["selected"]["agent_name"] == "Cipher"
        assert len(body["selected"]["reasons"]) >= 3

        # Relay lacks report:publish permission, so Nova should win for synthesis
        res2 = client.post(
            "/api/discovery/rank",
            json={
                "required_capability": "report_synthesis",
                "required_permissions": ["evidence:read", "analysis:write", "report:publish"],
                "trust_threshold": 55.0,
            },
        )
        assert res2.status_code == 200
        b2 = res2.json()
        assert b2["selected"]["agent_name"] == "Nova"
        relay_entry = next(c for c in b2["candidates"] if c["agent_name"] == "Relay")
        assert relay_entry["eligible"] is False


def test_three_agent_workflow_dependencies_and_receipts():
    with TestClient(app) as client:
        task = client.post("/api/tasks", json={"sensitivity": "high", "trust_threshold": 55.0}).json()
        task_id = task["id"]
        assert task["status"] == "awaiting_approval"

        # Cannot execute before human approval
        blocked = client.post(f"/api/tasks/{task_id}/step").json()
        assert blocked["outcome"]["executed"] is False

        # Approve assignments
        client.post(f"/api/tasks/{task_id}/approve-all", json={"note": "Approved in test"})

        # Step 1: Atlas (evidence collection)
        s1 = client.post(f"/api/tasks/{task_id}/step").json()
        assert s1["outcome"]["step_key"] == "evidence_collection"
        assert s1["outcome"]["agent_name"] == "Atlas"
        assert s1["outcome"]["validation_passed"] is True
        assert s1["outcome"]["receipt_id"] is not None

        # Step 2: Cipher (independent validation)
        s2 = client.post(f"/api/tasks/{task_id}/step").json()
        assert s2["outcome"]["step_key"] == "evidence_validation"
        assert s2["outcome"]["agent_name"] == "Cipher"
        assert s2["outcome"]["validation_passed"] is True

        # Step 3: Nova (synthesis)
        s3 = client.post(f"/api/tasks/{task_id}/step").json()
        assert s3["outcome"]["step_key"] == "report_synthesis"
        assert s3["outcome"]["agent_name"] == "Nova"
        assert s3["task"]["status"] == "completed"
        assert s3["task"]["final_output"] is not None
        assert len(s3["task"]["final_output"]["containment_actions"]) >= 3

        # Verify all 3 receipts have valid Ed25519 signatures
        receipts = client.get("/api/receipts").json()
        assert len(receipts) == 3
        for rcpt in receipts:
            assert rcpt["signature_valid"] is True
            assert rcpt["verification_result"] == "verified"

        # Verify network graph recorded actual collaboration edges
        graph = client.get("/api/network/graph").json()
        assert len(graph["edges"]) >= 2


def test_pause_resume_and_stop_controls():
    db = SessionLocal()
    try:
        task = create_incident_task(db, sensitivity="low", auto_discover=True)
        db.commit()
        tid = task.id
    finally:
        db.close()

    with TestClient(app) as client:
        # Approve pending sensitive assignment before testing pause/resume/stop
        client.post(f"/api/tasks/{tid}/approve-all", json={"note": "Approved for pause/resume test"})

        # Pause blocks execution
        p = client.post(f"/api/tasks/{tid}/pause")
        assert p.status_code == 200
        assert p.json()["status"] == "paused"
        blocked = client.post(f"/api/tasks/{tid}/step").json()
        assert blocked["outcome"]["executed"] is False

        # Resume allows step execution
        r = client.post(f"/api/tasks/{tid}/resume")
        assert r.status_code == 200
        s1 = client.post(f"/api/tasks/{tid}/step").json()
        assert s1["outcome"]["executed"] is True

        # Stop permanently prevents further steps
        st = client.post(f"/api/tasks/{tid}/stop", json={"note": "Emergency halt"})
        assert st.status_code == 200
        assert st.json()["status"] == "stopped"
        after_stop = client.post(f"/api/tasks/{tid}/step").json()
        assert after_stop["outcome"]["executed"] is False


def test_attack_lab_all_three_defenses():
    with TestClient(app) as client:
        imp = client.post("/api/attacks/impersonation").json()
        assert imp["blocked"] is True
        assert imp["attacker_trust_after"] < imp["attacker_trust_before"]

        syb = client.post("/api/attacks/sybil-reviews").json()
        assert syb["blocked"] is True
        assert abs(syb["inflation_delta"]) < 1.0
        statuses = [o["status"] for o in syb["review_outcomes"]]
        assert "blocked_self" in statuses
        assert "flagged_sybil" in statuses

        bad = client.post("/api/attacks/bad-work").json()
        assert bad["blocked"] is True
        assert bad["agent_trust_after"] < bad["agent_trust_before"]
        assert len(bad["validation"]["unsupported_claims"]) >= 2

        sec_events = client.get("/api/security/events").json()
        assert len(sec_events) >= 4


def test_audit_chain_integrity_and_tamper_detection():
    with TestClient(app) as client:
        verify_ok = client.get("/api/audit/verify").json()
        assert verify_ok["valid"] is True

        tamper_demo = client.post("/api/attacks/tamper-check").json()
        assert tamper_demo["baseline_valid"] is True
        assert tamper_demo["tamper_detected"] is True
        assert len(tamper_demo["broken_links"]) >= 1

        # Verify restored chain is clean again
        verify_after = client.get("/api/audit/verify").json()
        assert verify_after["valid"] is True


def test_explain_trust_endpoint_and_api_validation():
    with TestClient(app) as client:
        explain = client.get("/api/agents/agt-atlas/explain-trust").json()
        assert "formula" in explain
        assert "components" in explain
        assert explain["components"]["reputation"]["weight_pct"] == 15

        # Invalid task sensitivity rejected by Pydantic validation
        bad_task = client.post("/api/tasks", json={"sensitivity": "extreme"})
        assert bad_task.status_code == 422

