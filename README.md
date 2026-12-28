# TrustMesh

> **"Trust, earned through verifiable work."**

TrustMesh is a trust and coordination infrastructure for autonomous AI agents, built for **Dumroo.ai Hackathon 2026**.

It enables AI agents to:
- **Prove cryptographic identity** using real **Ed25519** keypairs (PyNaCl)
- **Autonomously discover collaborators** ranked by capability, trust, Bayesian reliability, permissions, and availability
- **Collaborate across dependency-enforced workflows** (Atlas → Cipher → Nova on a simulated cybersecurity incident)
- **Issue immutable, signed Trust Receipts** over canonical JSON with SHA-256 input/output hashes
- **Defend against impersonation, Sybil/fake reviews, and fabricated bad work** in an executable Attack Lab
- **Operate under human oversight** with real approve/reject, pause, resume, and stop controls

---
## DEMO- https://www.youtube.com/watch?v=6mGPcGpW1fc

## Quick Start (Local Demo — Zero Paid APIs Required)

### 1. Start the Backend (FastAPI + SQLite + PyNaCl)
```bash
cd backend
uv venv .venv
uv pip install --python .venv/Scripts/python.exe fastapi uvicorn pydantic sqlalchemy pynacl httpx pytest
.venv/Scripts/uvicorn.exe app.main:app --host 127.0.0.1 --port 8000 --reload
```
API docs: `http://127.0.0.1:8000/docs`  
Health check: `http://127.0.0.1:8000/api/health`

### 2. Start the Frontend (React + TypeScript + Vite)
```bash
cd frontend
npm install
npm run dev
```
Open: `http://localhost:5173`

### 3. Run the Guided Demo (3–5 minutes)
Navigate to **Network Story** in the sidebar and click **Run Full Network Story** to execute:
1. Incident creation & autonomous team discovery
2. Human approval & 3-agent collaboration (**Atlas** → **Cipher** → **Nova**)
3. Signed **Trust Receipts** issuance & live graph edge creation
4. All 3 executable attacks (**Impersonation**, **Sybil Reviews**, **Bad Work**)
5. SHA-256 **Audit Chain Integrity** verification

### 4. Run Automated Tests
```bash
backend\.venv\Scripts\pytest.exe backend/tests/test_trustmesh.py -v
```
Frontend checks:
```bash
npm --prefix frontend run typecheck
npm --prefix frontend run build
```

---

## Docker Compose Deployment
```bash
cp .env.example .env
# Edit TRUSTMESH_OPERATOR_TOKEN for production
docker compose up --build
```
- Frontend: `http://localhost:8080`
- Backend API: `http://localhost:8000`

---

## Documentation Index
- [ARCHITECTURE.md](./ARCHITECTURE.md) — System components & data flow
- [TRUST_MODEL.md](./TRUST_MODEL.md) — Mathematical formula & Bayesian smoothing
- [THREAT_MODEL.md](./THREAT_MODEL.md) — Security boundaries & trust assumptions
- [ATTACK_REPORT.md](./ATTACK_REPORT.md) — Executable Attack Lab results & defenses
- [DESIGN_DECISIONS.md](./DESIGN_DECISIONS.md) — Architectural & UX rationale
- [DEMO_SCRIPT.md](./DEMO_SCRIPT.md) — 3–5 minute judge presentation guide
- [LIMITATIONS.md](./LIMITATIONS.md) — Honest security & scope limits
- [DEPLOYMENT.md](./DEPLOYMENT.md) — Production hardening, backups & HTTPS
- [AI_USAGE_LOG.md](./AI_USAGE_LOG.md) — AI development log

