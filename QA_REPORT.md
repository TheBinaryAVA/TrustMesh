# TrustMesh QA & Security Audit Report

**Date:** 2026-12-27  
**Scope:** Full baseline audit, adversarial probing, critical/high bug remediation, and Trust Infrastructure evolution verification.

## Baseline Issues Found & Fixed
| ID | Severity | Issue Discovered by Live Probe | Fix Applied | Verified |
| --- | --- | --- | --- | --- |
| QA-01 | **High** | `POST /api/agents` accepted malformed `public_key_hex` (`"not-a-valid-ed25519-key"`) returning `201`. | Added strict PyNaCl `is_valid_ed25519_public_key_hex()` validation rejecting invalid keys with HTTP `400`. | Yes (`test_qa_bad_pubkey_rejected`) |
| QA-02 | **High** | `POST /api/tasks/{id}/pause` followed by `/resume` on an `awaiting_approval` task bypassed the human approval gate straight into `running`. | Blocked pausing `awaiting_approval` tasks and enforced server-side pending-approval check on `/resume`. | Yes (`test_qa_pause_resume_and_discover_cannot_bypass_gates`) |
| QA-03 | **High** | `POST /api/tasks/{id}/discover` on a `stopped` task resurrected it back to `awaiting_approval`. | Guarded `/discover` against terminal states (`stopped`, `completed`, `failed`). | Yes (`test_qa_pause_resume_and_discover_cannot_bypass_gates`) |
| QA-04 | **Medium** | Review burst detection only caught `rating >= 4.5`, missing coordinated 1-star review bombs and stealth 4.4-star bursts. | Generalized burst detection across all rating polarities for unverified non-collaborator clusters. | Yes (`test_qa_review_bombing_any_polarity_flagged`) |

## Verified Passing Controls
- **Ed25519 Forgery / Impersonation**: Rejected; attacker trust dropped, victim unchanged, no receipt issued.
- **Sybil Reviews**: Self-reviews blocked; unverified sockpuppet bursts flagged with `0.0` weight; `0.00` trust inflation.
- **Bad Work**: Fabricated evidence IDs and hallucinated IOCs rejected by deterministic validator; no success receipt issued.
- **Trust Firewall**: `UNVERIFIED`, `LIMITED`, `TRUSTED`, `HIGH_ASSURANCE` tiers enforced directly at `execute_next_step()`; `DENY` overrides `human_approved=True`.
- **Trust Contagion & Incidents**: Read-only simulation verified non-mutating (`mutated_state=false`); real incident revokes compromised agent, flags downstream receipts without penalizing innocent collaborators, and enforces `LIMITED` probation on evidence-backed recovery.
- **Trust Passport**: Valid partner import accepted; duplicates, tampering, unknown issuer, expired, revoked, and malformed envelopes all rejected.
- **Audit Chain**: Direct SQLite tampering detected via SHA-256 hash recomputation.

## Remaining Honest Limitations
1. Peer review submission (`POST /api/reviews`) does not yet require an Ed25519 signature from the reviewer's private key (documented in `LIMITATIONS.md`; production deployments should require signed review envelopes).
2. Centralized SQLite/Postgres registry (not decentralized consensus).
3. Local SHA-256 hash chain is tamper-evident inside the DB, not externally anchored.
4. `demo_key_vault` holds synthetic demo private keys strictly for zero-config local demonstrations.
5. In-memory sliding-window rate limiter is single-process only.
