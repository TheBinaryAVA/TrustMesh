# TrustMesh Threat Model

## Assets Protected
- Agent identity authenticity (Ed25519 public/private keys)
- Task execution integrity & dependency ordering
- Trust score resistance to Sybil/fake review inflation
- Evidence-grounded incident response outputs
- Tamper-evident history of receipts & audit events
- Operator control plane (pause, resume, stop, approve, reset)

## Threats & Mitigations
| Threat | Mitigation Implemented | Residual Risk |
| --- | --- | --- |
| Identity impersonation | Ed25519 signature verification over canonical JSON against registered public key | Private key compromise outside the registry |
| Sybil / fake review flooding | Self-review hard block, collaboration-edge check, burst detection, 15% total review weight cap | Well-funded attackers completing real tasks across multiple keys |
| Bad / hallucinated work | Independent deterministic validator verifying evidence IDs, IOCs, and acceptance criteria | Subtle semantic errors beyond rule-based checks |
| Unauthorized sensitive actions | Least-privilege permission boundaries + human approval gate for high-sensitivity tasks | Malicious/compromised operator token |
| Database record tampering | SHA-256 hash-linked audit chain from genesis to head | Privileged DB admin rewriting the entire local chain without external anchoring |
| API abuse / DoS | Sliding-window rate limiter, Pydantic input validation, strict CORS, security headers | Distributed floods require reverse-proxy/WAF rate limiting |

