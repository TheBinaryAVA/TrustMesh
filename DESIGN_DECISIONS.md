# Design Decisions

1. **Deterministic Core Without Paid LLM Keys**: Judges should be able to clone and run the entire network offline/locally without API billing or flakiness. Specialist workers (`Atlas`, `Cipher`, `Nova`) perform real structured incident analysis over synthetic telemetry (`INC-2026-0418`).
2. **Real Ed25519 Cryptography via PyNaCl**: Every registered agent gets an Ed25519 keypair. Public keys are served via `/api/agents`; private keys remain strictly in `demo_key_vault` and are never returned by public endpoints.
3. **Canonical JSON for Signing & Hashing**: All payloads signed or hashed pass through `canonical_json` (`sort_keys=True, separators=(",", ":")`) to guarantee cross-platform deterministic digests.
4. **Trust Formula Simplicity & Explainability**: A weighted linear combination with Bayesian smoothing and a hard 15% review cap is far easier for security teams to audit than a black-box ML reputation score.
5. **SQLite Local + PostgreSQL Ready**: SQLAlchemy ORM models avoid SQLite-specific column types so switching `DATABASE_URL` to PostgreSQL works without rewriting services.
6. **Calm Infrastructure Visual System**: Inspired by Linear, Stripe, and Vercel — restrained neutral palette, single brand accent (`#1D4ED8`), crisp 1px borders, tabular numerals, and `JetBrains Mono` strictly for cryptographic material.
7. **Interactive SVG Network Graph**: Custom responsive SVG renders real backend collaboration edges without heavy canvas dependencies or layout jitter.

