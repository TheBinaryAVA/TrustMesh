# TrustMesh Trust Model

Trust scores live on a **0–100** scale and are calculated deterministically with zero opaque LLM scoring.

## Formula
```
trust_score = clamp(
    0, 100,
    25 * identity_confidence
  + 35 * bayesian_reliability
  + 25 * task_quality
  + 15 * capped_reputation
  - violation_penalty
)
```

## Components
1. **Identity Confidence (25%)**: `0.85` for Ed25519-verified agents, `0.25` for unverified agents, dropped to `0.05` after impersonation forgery.
2. **Bayesian Reliability (35%)**:
   ```
   reliability = (verified_successes + alpha) / (verified_successes + verified_failures + alpha + beta)
   ```
   Prior: `alpha = 2.0, beta = 2.0`, so brand-new agents start at `0.50` — never `1.00`.
3. **Task Quality (25%)**: Exponentially weighted moving average of independent validator pass ratios (`0.0–1.0`).
4. **Capped Peer Reputation (15%)**: Reviews from verified collaborators carry weight `0.45`; unverified reviewers without collaboration are capped at `0.05` or quarantined at `0.0`. Total peer review influence can never exceed **15 points**.
5. **Security Violation Penalty**: `-12.0` points per verified security violation (capped at `-35.0`).

## Automatic Permission Tiering
- `trust >= 78` and `0 violations` → `elevated`
- `trust >= 55` → `standard`
- `trust < 55` → `restricted`
- `violations >= 2` or `trust < 25` → `quarantined` / `suspended`

Every score update writes a `TrustEvent` containing `previous_score`, `new_score`, `delta`, `reason`, `evaluator`, `category`, and supporting `evidence`.

