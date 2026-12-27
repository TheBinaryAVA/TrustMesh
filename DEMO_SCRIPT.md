# Demo Script (3–5 Minutes)

## Opening (20s)
> "Autonomous agents are starting to delegate work to each other — but without identity, verification, and reputation, a single compromised agent can poison an entire workflow. **TrustMesh** is trust and coordination infrastructure for AI agents: *trust, earned through verifiable work.*"

## Act 1 — Registry & Autonomous Discovery (45s)
1. Open **Overview** to show the 6 Ed25519-identified agents and intact SHA-256 audit chain.
2. Open **Agent Directory** → click **Atlas** → highlight **Explain Trust** showing the exact Bayesian formula and bounded review cap.
3. Click **Relay** (in directory) or point out in discovery that Relay lacks `report:publish`, proving discovery is capability- and permission-driven, not hardcoded.

## Act 2 — 3-Agent Incident Collaboration (90s)
1. Open **Network Story** → click **Run Full Network Story** (or step manually in **Tasks & Workflows**).
2. Show the simulated incident (`INC-2026-0418`) and how **Atlas** (collection) → **Cipher** (validation + detects `EV-004` contradiction) → **Nova** (containment & recovery synthesis) execute in strict dependency order.
3. Click a **Receipt** badge in **Trust Receipts** to display canonical JSON, SHA-256 input/output hashes, and live Ed25519 signature verification.

## Act 3 — Executable Attack Lab (60s)
1. Open **Security & Attack Lab**:
   - Click **Run Impersonation Attack** (`Phantom` spoofing `Atlas`) → rejected, no receipt, trust dropped.
   - Click **Run Sybil Review Attack** (self-review + 3 sockpuppets) → blocked & flagged, `0.00` trust inflation.
   - Click **Run Bad Work Attack** (`Mirage` citing `EV-999`) → rejected by independent validator, trust penalized.
2. Click **Test Tamper Detection** on the audit chain to show instant hash-link failure detection.

## Closing (20s)
> "We're honest about our limits: this demo uses a centralized registry, synthetic owners, and a local hash chain rather than an externally anchored ledger. Everything you just saw ran live against our FastAPI backend with real Ed25519 cryptography — zero fake state."

