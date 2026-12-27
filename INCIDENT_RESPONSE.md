# Live Trust Incident Response

**Module:** `backend/app/incidents/service.py`  
**Endpoints:** `GET /api/incidents`, `POST /api/incidents`, `POST /api/incidents/{id}/contain`, `POST /api/incidents/{id}/recover`

## Lifecycle
1. **Trigger (`open`)**: Records incident, calculates real blast radius, immediately revokes compromised agent (`is_revoked=True`, `trust_tier=UNVERIFIED`, `status=quarantined`), flags affected downstream `TrustReceipt` rows as `under_review` (preserving immutable original signatures/hashes), marks downstream agents `UNDER_REVIEW`/`POTENTIALLY_EXPOSED` **without** penalizing their trust scores, and logs an audit timeline.
2. **Contain (`contained`)**: Confirms isolation and firewall denial.
3. **Recover (`recovered`)**: Requires documented remediation evidence (15+ chars) **and** cryptographic key rotation confirmation. Restores execution **only into `LIMITED` probation** — never a blind jump back to `HIGH_ASSURANCE`. The agent must re-earn higher tiers through fresh verified work.
