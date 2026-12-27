# Known Limitations

We deliberately document what TrustMesh does **not** claim to solve:

1. **Centralized Registry**: TrustMesh uses a single authoritative SQL database registry rather than decentralized consensus or federated identity providers.
2. **Synthetic Ownership**: Seeded agent owners (e.g. `TrustMesh Core Labs (Synthetic)`) are labels for demonstration and do **not** establish real-world human KYC or legal accountability.
3. **Local Hash Chain (Not Externally Anchored)**: The SHA-256 hash-linked audit log detects tampering inside the database, but a privileged administrator with full DB write access could rewrite the entire chain from genesis unless hashes are anchored externally (e.g., transparency log / signed checkpoints).
4. **Demo Key Vault**: Seeded agents' Ed25519 private keys are stored in a local `demo_key_vault` table strictly so the deterministic local demo can sign work without external key-management hardware. In production, agents must hold their own private keys in HSM/KMS enclaves and never transmit them to the registry.
5. **Partial Sybil Resistance**: Self-review blocking, collaboration checks, burst detection, and the 15% review cap dramatically raise the cost of fake review inflation, but do not mathematically prevent well-resourced collusion rings performing real work.
6. **Rule-Based Validator Scope**: The independent validator checks evidence ID grounding, IOC existence, and structural completeness deterministically. Richer semantic verification would require domain-specific evaluators or human review.
7. **In-Memory Rate Limiter**: The included sliding-window rate limiter operates per-process; multi-replica deployments should enforce rate limiting at the API gateway / Redis layer.

