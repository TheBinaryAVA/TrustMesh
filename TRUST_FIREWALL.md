# Trust Firewall

**Module:** `backend/app/firewall/service.py`  
**Endpoints:** `GET /api/firewall/policies`, `POST /api/firewall/evaluate`, `GET /api/firewall/decisions`

## Architecture
The Trust Firewall is a **backend-enforced authorization boundary** powered by the unified Trust Intelligence Engine. It is invoked directly inside `execute_next_step()` in `backend/app/orchestration/service.py` before any agent executes a task step.

Frontend state cannot bypass the firewall.

## Permission Tiers
| Tier | Criteria | Max Risk | Sensitive Scopes |
| --- | --- | --- | --- |
| `UNVERIFIED` | Revoked, unverified key, compromised/contained, Sybil-flagged, or ≥ 2 violations | None / read-only | Denied |
| `LIMITED` | Verified key, score < 58, < 2 verified successes, or active review | Low / medium | Denied |
| `TRUSTED` | Verified key, 0 violations, score ≥ 58, ≥ 2 verified successes | High (gated) | Require Human Approval |
| `HIGH_ASSURANCE` | Verified key, 0 violations, score ≥ 76, ≥ 5 verified successes | Critical (gated) | Require Human Approval |

## Decisions
- `ALLOW` — Verified execution within least-privilege bounds.
- `DENY` — Hard block (missing scope, capability mismatch, revoked/compromised identity, insufficient tier). Logged as both `FirewallDecision` and `SecurityEvent`.
- `REQUIRE_HUMAN_APPROVAL` — Sensitive publish/contain scopes or high/critical risk require verified server-side `ApprovalRequest` before execution proceeds.
