# TrustMesh Attack Report

All three core attacks are executable live in the **Security & Attack Lab** UI and verified via `backend/tests/test_trustmesh.py`.

## Attack 1: Impersonation (Ed25519 Forgery)
- **Action**: Rogue agent `Phantom` submits a payload claiming `agent_id="agt-atlas"` signed with its own private key.
- **Defense**: `verify_signature(atlas.public_key_hex, canonical_payload, forged_sig)` rejects the mismatch.
- **Outcome**: Rejected, **no Trust Receipt issued**, `Phantom` identity confidence dropped to `0.05`, security violation recorded, `Atlas` trust unaffected.

## Attack 2: Fake Reviews / Sybil Cluster
- **Action**: Target `Vektor` submits a 5.0 self-review, followed by three unverified sockpuppet accounts (`Echo-1`, `Echo-2`, `Echo-3`) submitting 5.0 ratings without any verified task collaboration.
- **Defense**: Self-review hard-blocked; unverified burst reviews quarantined as `flagged_sybil` with `effective_weight = 0.0`. Peer reputation is also globally capped at 15% of trust score.
- **Outcome**: Target trust inflation delta is `0.00` (neutralized).

## Attack 3: Bad Work / Fabricated Evidence
- **Action**: Agent `Mirage` submits a shallow response citing nonexistent evidence IDs (`EV-999`, `EV-FAKE`) and hallucinated IOCs (`10.255.255.99`, `fake-malware.exe`).
- **Defense**: Independent validator checks every reference, IOC, and required structure against the source corpus.
- **Outcome**: Validation fails, **no success receipt issued**, trust penalized, and security event hashed into the audit chain.

## Audit Tamper Check
- Temporarily mutates the latest `AuditEvent.summary` in-session, verifies the chain detects the SHA-256 mismatch, and restores the clean record.

