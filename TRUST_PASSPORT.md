# Trust Passport

**Module:** `backend/app/passports/service.py`  
**Endpoints:** `POST /api/passports/export`, `POST /api/passports/demo-partner`, `POST /api/passports/import`, `GET /api/passports`, `GET /api/passports/issuers`, `POST /api/passports/{issuer_id}/{passport_id}/revoke`

## Protocol (`trustmesh-passport/v1`)
A Trust Passport carries **cryptographically signed evidence**, never an unquestioned external numeric trust score.

Contains:
- Protocol version, passport ID, issuer identity & Ed25519 public key
- Subject agent ID, public key, fingerprint, capabilities
- Signed Trust Receipts with canonical payloads, receipt hashes, and agent signatures
- Issued timestamp, expiry timestamp, revocation reference URL
- Canonical JSON Ed25519 issuer signature

## Import Verification Pipeline
1. Schema envelope validation (`MALFORMED_PASSPORT`)
2. Protocol version check (`UNSUPPORTED_PROTOCOL_VERSION`)
3. Trusted issuer lookup (`UNKNOWN_ISSUER`)
4. Ed25519 issuer signature verification over canonical JSON (`INVALID_ISSUER_SIGNATURE`)
5. Expiration check (`PASSPORT_EXPIRED`)
6. Issuer revocation list check (`PASSPORT_REVOKED`)
7. Per-receipt hash recomputation, signature validation, revocation check, and duplicate detection (`DUPLICATE_RECEIPT`)

Valid imported receipts create bounded `ImportedEvidence` records that feed the receiving network's local Trust Intelligence Engine.

## Honest Cryptographic Disclaimer
A valid signature proves **integrity and origin** of the signed claim — it does **not** prove the objective truth of the underlying task outcome.
