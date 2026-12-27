# Trust Intelligence Engine

**Module:** `backend/app/intelligence/service.py`  
**Endpoints:** `POST /api/intelligence/evaluate`, `GET /api/intelligence/decisions`

## Purpose
Answers the core contextual question:
> *"Should this agent be trusted to perform this specific task, with these permissions, using this evidence, at this point in time?"*

## Evidence Inputs
- Verified task outcomes (`verified_successes`, `verified_failures`)
- Bayesian reliability (`Beta(2, 2)` prior)
- Identity assurance & Ed25519 signature validity
- Active revocation status & security violations
- Incident & contagion state (`COMPROMISED`, `CONTAINED`, `UNDER_REVIEW`, `POTENTIALLY_EXPOSED`, `RECOVERED`, `UNAFFECTED`)
- Evidence freshness (penalizes stale evidence > 90 days)
- Provenance of peer endorsements (capped at 15% weight) and imported **Trust Passport** evidence (bounded contribution — never copies numeric scores blindly)
- Capability relevance & least-privilege permission boundaries

## Output Envelope
Every evaluation returns and persists a `TrustDecision` containing:
- `decision_id`, `timestamp`
- `agent_id`, `requested_task`, `requested_capabilities`, `requested_permissions`
- `decision`: `ALLOW` | `DENY` | `REQUIRE_HUMAN_APPROVAL`
- `trust_tier`: `UNVERIFIED` | `LIMITED` | `TRUSTED` | `HIGH_ASSURANCE`
- `effective_score`, `confidence`, `uncertainty` (`confidence` caps at `0.94` — never claims mathematical certainty)
- `trust_evidence`, `missing_evidence`, `relevant_incidents`
- `applicable_policy`, `reason_codes`, `explanation`
