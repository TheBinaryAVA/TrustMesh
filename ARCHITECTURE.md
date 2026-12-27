# TrustMesh Architecture

## Overview
TrustMesh is a cleanly separated full-stack platform:
- **Backend (`/backend`)**: Python + FastAPI + SQLAlchemy (SQLite local, PostgreSQL compatible) + PyNaCl (Ed25519).
- **Frontend (`/frontend`)**: React + TypeScript + Vite + Tailwind CSS + TanStack Query + Recharts + interactive SVG network graph.

## Backend Modules
| Module | Responsibility |
| --- | --- |
| `identity/` | Ed25519 key generation, canonical JSON signing, signature verification, demo key vault |
| `agents/` | Public agent registry CRUD (never exposes private keys) |
| `permissions/` | Least-privilege boundary checks and human approval gating |
| `discovery/` | Dynamic candidate ranking by capability, trust, Bayesian reliability, permissions, format, availability |
| `tasks/` | Synthetic cybersecurity incident evidence corpus (`INC-2026-0418`) |
| `orchestration/` | Dependency-enforced 3-agent execution engine (`Atlas` → `Cipher` → `Nova`) with pause/resume/stop |
| `verification/` | Independent deterministic validator checking grounded evidence IDs & IOCs |
| `trust/` | Bayesian-smoothed trust engine (0–100) with explainable score breakdowns |
| `reviews/` | Self-review blocking, collaboration checks, Sybil cluster detection, 15% influence cap |
| `receipts/` | Immutable signed Trust Receipts with canonical JSON, SHA-256 hashes, Ed25519 signature |
| `audit/` | Tamper-evident SHA-256 hash-linked audit chain with full verification & tamper test |
| `attacks/` | Executable Attack Lab (Impersonation, Sybil Reviews, Bad Work, Audit Tamper Check) |
| `security/` | Canonical JSON serializer, SHA-256 helpers, operator token auth, sliding-window rate limiter |
| `database/` | SQLAlchemy ORM models & session management (WAL mode for SQLite) |
| `api/` | Pydantic-validated REST endpoints under `/api` |

## Data Flow (3-Agent Incident Response)
1. Operator creates incident task (`INC-2026-0418`).
2. `discovery/` evaluates all registered agents and selects a team with separation of duties.
3. Selected agents sign task acceptance envelopes with their Ed25519 private keys.
4. High-sensitivity steps enter `awaiting_approval` until a human operator approves.
5. `orchestration/` executes steps strictly in dependency order:
   - **Step 1 (`evidence_collection`)**: Collects & normalizes synthetic telemetry (`EV-001`..`EV-005`).
   - **Step 2 (`evidence_validation`)**: Independently validates references & flags `EV-004` contradiction.
   - **Step 3 (`report_synthesis`)**: Synthesizes prioritized containment & recovery plan.
6. Each step is independently validated by `verification/`, signed by its agent, recorded as an immutable **Trust Receipt**, updates trust via `trust/`, records a real `NetworkEdge`, and appends a hash-linked `AuditEvent`.

