"""Comprehensive tests for Trust Intelligence, Firewall, Contagion/Incidents, Passports & QA Fixes."""

from __future__ import annotations

import copy
import os
import tempfile
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

_tmp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
_tmp_db.close()
os.environ["DATABASE_URL"] = f"sqlite:///{_tmp_db.name}"
os.environ["TRUSTMESH_ENV"] = "demo"
os.environ["TRUSTMESH_REQUIRE_AUTH"] = "false"

from app.database.models import Agent  # noqa: E402
from app.database.session import SessionLocal, init_db  # noqa: E402
from app.main import app  # noqa: E402
from app.seed.bootstrap import reset_demo_network  # noqa: E402


@pytest.fixture(autouse=True)
def fresh_network():
    init_db()
    db = SessionLocal()
    try:
        reset_demo_network(db)
    finally:
        db.close()
    yield


# ---------------------------------------------------------------------------
# QA Regression Fixes
# ---------------------------------------------------------------------------
def test_qa_bad_pubkey_rejected():
    with TestClient(app) as client:
        res = client.post(
            "/api/agents",
            json={
                "name": "BadKey",
                "description": "Malformed Ed25519 key test agent.",
                "owner": "QA",
                "capabilities": ["evidence_collection"],
                "public_key_hex": "not-a-valid-ed25519-key",
            },
        )
        assert res.status_code == 400


def test_qa_pause_resume_and_discover_cannot_bypass_gates():
    with TestClient(app) as client:
        t = client.post("/api/tasks", json={"sensitivity": "high", "trust_threshold": 55}).json()
        tid = t["id"]
        assert t["status"] == "awaiting_approval"

        # Cannot pause awaiting_approval task to skip gate
        p = client.post(f"/api/tasks/{tid}/pause")
        assert p.status_code == 400

        # Stop task then attempt /discover resurrection
        st = client.post(f"/api/tasks/{tid}/stop", json={"note": "halt"})
        assert st.status_code == 200
        resurrect = client.post(f"/api/tasks/{tid}/discover")
        assert resurrect.status_code == 400


def test_qa_review_bombing_any_polarity_flagged():
    with TestClient(app) as client:
        bots = []
        for i in range(4):
            a = client.post(
                "/api/agents",
                json={
                    "name": f"Bomb{i}",
                    "description": "Burst review test bot account.",
                    "owner": "QA",
                    "capabilities": ["evidence_collection"],
                },
            ).json()
            bots.append(a["id"])

        statuses = []
        for bid in bots:
            rv = client.post(
                "/api/reviews",
                json={
                    "reviewer_agent_id": bid,
                    "target_agent_id": "agt-atlas",
                    "rating": 1.0,
                    "comment": "Coordinated 1-star bomb",
                },
            ).json()
            statuses.append(rv["status"])
        assert "flagged_sybil" in statuses


# ---------------------------------------------------------------------------
# Trust Intelligence & Trust Firewall
# ---------------------------------------------------------------------------
def test_trust_intelligence_and_firewall_decisions():
    with TestClient(app) as client:
        # 1. Trusted / high-assurance agent requesting sensitive publish scope -> REQUIRE_HUMAN_APPROVAL
        fw_nova = client.post(
            "/api/firewall/evaluate",
            json={
                "agent_id": "agt-nova",
                "action": "execute_step:report_synthesis",
                "required_capability": "report_synthesis",
                "required_permissions": ["evidence:read", "analysis:write", "report:publish"],
                "task_risk": "high",
                "human_approved": False,
            },
        ).json()
        assert fw_nova["decision"] == "REQUIRE_HUMAN_APPROVAL"
        assert fw_nova["agent_tier"] in {"TRUSTED", "HIGH_ASSURANCE"}

        # 2. Same request WITH verified human approval -> ALLOW
        fw_nova_ok = client.post(
            "/api/firewall/evaluate",
            json={
                "agent_id": "agt-nova",
                "action": "execute_step:report_synthesis",
                "required_capability": "report_synthesis",
                "required_permissions": ["evidence:read", "analysis:write", "report:publish"],
                "task_risk": "high",
                "human_approved": True,
            },
        ).json()
        assert fw_nova_ok["decision"] == "ALLOW"

        # 3. Relay lacks report:publish -> DENY even if human_approved=True
        fw_relay = client.post(
            "/api/firewall/evaluate",
            json={
                "agent_id": "agt-relay",
                "action": "execute_step:report_synthesis",
                "required_capability": "report_synthesis",
                "required_permissions": ["evidence:read", "report:publish"],
                "task_risk": "high",
                "human_approved": True,
            },
        ).json()
        assert fw_relay["decision"] == "DENY"
        assert "MISSING_PERMISSION_BOUNDARY" in fw_relay["reason_codes"]

        # 4. Run impersonation attack -> Phantom becomes UNVERIFIED -> DENIED high risk
        client.post("/api/attacks/impersonation")
        fw_phantom = client.post(
            "/api/firewall/evaluate",
            json={
                "agent_id": "agt-rogue-impostor",
                "action": "execute_step:evidence_collection",
                "required_capability": "evidence_collection",
                "required_permissions": ["evidence:read"],
                "task_risk": "high",
            },
        ).json()
        assert fw_phantom["decision"] == "DENY"
        assert fw_phantom["agent_tier"] == "UNVERIFIED"

        # 5. Decision logs persisted
        logs = client.get("/api/firewall/decisions").json()
        assert len(logs) >= 4


# ---------------------------------------------------------------------------
# Trust Contagion & Live Incident Response
# ---------------------------------------------------------------------------
def test_contagion_simulation_readonly_and_incident_lifecycle():
    with TestClient(app) as client:
        # Execute real 3-agent task so real edges & receipts exist
        t = client.post("/api/tasks", json={"sensitivity": "high", "trust_threshold": 55}).json()
        client.post(f"/api/tasks/{t['id']}/run?auto_approve=true")

        atlas_before = client.get("/api/agents/agt-atlas").json()["agent"]
        cipher_before = client.get("/api/agents/agt-cipher").json()["agent"]

        # 1. Simulation mode MUST NOT mutate DB state
        sim = client.post("/api/incidents/simulate", json={"compromised_agent_id": "agt-atlas", "max_depth": 2}).json()
        assert sim["mode"] == "simulation_read_only"
        assert sim["mutated_state"] is False
        assert sim["summary"]["compromised"] == 1
        assert sim["summary"]["under_review"] >= 1  # Cipher
        assert sim["summary"]["unaffected"] >= 1    # Sentinel/Relay/Warden

        atlas_after_sim = client.get("/api/agents/agt-atlas").json()["agent"]
        assert atlas_after_sim["is_revoked"] is False
        assert atlas_after_sim["trust_score"] == atlas_before["trust_score"]

        # 2. Launch REAL incident on Atlas
        inc = client.post(
            "/api/incidents",
            json={
                "compromised_agent_id": "agt-atlas",
                "title": "Simulated key compromise",
                "description": "Demonstrates real firewall revocation and downstream receipt flagging.",
                "severity": "critical",
            },
        ).json()
        assert inc["status"] == "open"
        assert len(inc["flagged_receipt_ids"]) == 3

        # Atlas is revoked & DENIED by Firewall; innocent collaborator Cipher is NOT trust-penalized
        atlas_inc = client.get("/api/agents/agt-atlas").json()["agent"]
        cipher_inc = client.get("/api/agents/agt-cipher").json()["agent"]
        assert atlas_inc["is_revoked"] is True
        assert atlas_inc["trust_tier"] == "UNVERIFIED"
        assert cipher_inc["trust_score"] == cipher_before["trust_score"]

        fw_atlas = client.post(
            "/api/firewall/evaluate",
            json={
                "agent_id": "agt-atlas",
                "action": "execute_step:evidence_collection",
                "required_capability": "evidence_collection",
                "required_permissions": ["evidence:read"],
                "task_risk": "low",
            },
        ).json()
        assert fw_atlas["decision"] == "DENY"

        # 3. Contain incident
        contained = client.post(f"/api/incidents/{inc['id']}/contain").json()
        assert contained["status"] == "contained"

        # 4. Recovery rejects missing evidence or unrotated key
        bad_rec = client.post(
            f"/api/incidents/{inc['id']}/recover",
            json={"remediation_evidence": "short", "key_rotated": False},
        )
        assert bad_rec.status_code in {400, 422}

        # 5. Evidence-backed recovery places agent in LIMITED probation (never blind HIGH_ASSURANCE)
        rec = client.post(
            f"/api/incidents/{inc['id']}/recover",
            json={
                "remediation_evidence": "Rotated Ed25519 keypair, audited logs, and confirmed clean rerun.",
                "key_rotated": True,
            },
        ).json()
        assert rec["status"] == "recovered"
        atlas_rec = client.get("/api/agents/agt-atlas").json()["agent"]
        assert atlas_rec["is_revoked"] is False
        assert atlas_rec["incident_state"] == "RECOVERED"
        assert atlas_rec["trust_tier"] in {"LIMITED", "UNVERIFIED"}


# ---------------------------------------------------------------------------
# Portable Trust Passport (Export / Verify / Import / Security)
# ---------------------------------------------------------------------------
def test_trust_passport_security_matrix():
    with TestClient(app) as client:
        # Generate real signed receipts first
        t = client.post("/api/tasks", json={"sensitivity": "high", "trust_threshold": 55}).json()
        client.post(f"/api/tasks/{t['id']}/run?auto_approve=true")

        # 1. Valid two-network peer passport import
        env = client.post("/api/passports/demo-partner", json={"agent_id": "agt-atlas"}).json()
        imp_ok = client.post("/api/passports/import", json={"passport_envelope": env, "target_agent_id": "agt-atlas"}).json()
        assert imp_ok["verification_status"] == "verified"
        assert imp_ok["accepted_receipt_count"] >= 1

        # 2. Duplicate receipt detection on re-import
        imp_dup = client.post("/api/passports/import", json={"passport_envelope": env, "target_agent_id": "agt-atlas"}).json()
        assert imp_dup["rejected_receipt_count"] >= 1

        # 3. Tampered passport rejected
        tampered = copy.deepcopy(env)
        tampered["passport"]["outcome_summary"]["verified_successes"] = 999
        imp_tamp = client.post("/api/passports/import", json={"passport_envelope": tampered}).json()
        assert imp_tamp["verification_status"] == "rejected"
        assert "INVALID_ISSUER_SIGNATURE" in imp_tamp["reasons"]

        # 4. Unknown issuer rejected
        unknown = copy.deepcopy(env)
        unknown["passport"]["issuer"]["id"] = "rogue-fake-network"
        imp_unk = client.post("/api/passports/import", json={"passport_envelope": unknown}).json()
        assert imp_unk["verification_status"] == "rejected"
        assert "UNKNOWN_ISSUER" in imp_unk["reasons"]

        # 5. Expired passport rejected
        expired = copy.deepcopy(env)
        expired["passport"]["expires_at"] = (datetime.now(timezone.utc) - timedelta(days=5)).isoformat()
        imp_exp = client.post("/api/passports/import", json={"passport_envelope": expired}).json()
        assert imp_exp["verification_status"] == "rejected"
        assert "PASSPORT_EXPIRED" in imp_exp["reasons"]

        # 6. Revoked passport rejected
        pid = env["passport"]["passport_id"]
        client.post(f"/api/passports/aegis-partner-net/{pid}/revoke")
        imp_rev = client.post("/api/passports/import", json={"passport_envelope": env}).json()
        assert imp_rev["verification_status"] == "rejected"
        assert "PASSPORT_REVOKED" in imp_rev["reasons"]

        # 7. Malformed payload rejected
        imp_bad = client.post("/api/passports/import", json={"passport_envelope": {"junk": True}}).json()
        assert imp_bad["verification_status"] == "rejected"
        assert "MALFORMED_PASSPORT" in imp_bad["reasons"]
