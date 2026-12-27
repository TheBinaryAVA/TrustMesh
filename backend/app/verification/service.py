"""Independent deterministic validator for agent task outputs."""

from __future__ import annotations

from typing import Any


def validate_step_output(
    *,
    step_key: str,
    output: dict[str, Any],
    evidence_payload: dict[str, Any],
    acceptance_criteria: list[str] | None = None,
) -> dict[str, Any]:
    """Independently check output structure, grounded evidence IDs, and claims."""
    valid_doc_ids = {doc["id"] for doc in evidence_payload.get("documents", [])}
    valid_iocs = set(evidence_payload.get("known_iocs", []))

    checks: list[dict[str, Any]] = []
    unsupported_claims: list[str] = []

    # 1. Non-empty structured output check
    has_summary = isinstance(output.get("summary"), str) and len(output["summary"].strip()) >= 20
    checks.append(
        {
            "criterion": "Structured summary present",
            "passed": has_summary,
            "detail": "Summary meets minimum completeness." if has_summary else "Summary missing or too short (<20 chars).",
        }
    )

    # 2. Evidence citation grounding check
    cited_ids = output.get("evidence_refs", [])
    if not isinstance(cited_ids, list) or len(cited_ids) == 0:
        checks.append(
            {
                "criterion": "Evidence references grounded",
                "passed": False,
                "detail": "Output cites zero evidence document references.",
            }
        )
        unsupported_claims.append("No verifiable evidence IDs supplied for claims.")
    else:
        invalid_refs = [ref for ref in cited_ids if ref not in valid_doc_ids]
        if invalid_refs:
            checks.append(
                {
                    "criterion": "Evidence references grounded",
                    "passed": False,
                    "detail": f"Fabricated or unknown evidence IDs detected: {', '.join(invalid_refs)}",
                }
            )
            unsupported_claims.extend([f"Unknown evidence reference '{r}'" for r in invalid_refs])
        else:
            checks.append(
                {
                    "criterion": "Evidence references grounded",
                    "passed": True,
                    "detail": f"All {len(cited_ids)} evidence references verified in source corpus.",
                }
            )

    # 3. IOC fabrication check (rejects invented IPs/hashes when flagged)
    reported_iocs = output.get("indicators_of_compromise", [])
    if isinstance(reported_iocs, list) and reported_iocs and valid_iocs:
        unknown_iocs = [ioc for ioc in reported_iocs if ioc not in valid_iocs]
        if unknown_iocs:
            checks.append(
                {
                    "criterion": "Indicators match source telemetry",
                    "passed": False,
                    "detail": f"Unsupported IOCs not present in telemetry: {', '.join(unknown_iocs)}",
                }
            )
            unsupported_claims.extend([f"Unsupported IOC '{ioc}'" for ioc in unknown_iocs])
        else:
            checks.append(
                {
                    "criterion": "Indicators match source telemetry",
                    "passed": True,
                    "detail": f"All {len(reported_iocs)} reported IOCs match synthetic telemetry.",
                }
            )

    # 4. Step-specific quality checks
    if step_key == "evidence_collection":
        findings = output.get("findings", [])
        ok = isinstance(findings, list) and len(findings) >= 3
        checks.append(
            {
                "criterion": "At least 3 structured incident findings",
                "passed": ok,
                "detail": f"{len(findings)} findings extracted." if ok else "Insufficient findings extracted.",
            }
        )
    elif step_key == "evidence_validation":
        contradictions = output.get("contradictions_detected", [])
        risk_rating = output.get("risk_assessment", {}).get("severity")
        ok = isinstance(contradictions, list) and len(contradictions) >= 1 and bool(risk_rating)
        checks.append(
            {
                "criterion": "Contradiction & risk assessment performed",
                "passed": ok,
                "detail": (
                    f"{len(contradictions)} contradiction(s) flagged; severity={risk_rating}."
                    if ok
                    else "Missing contradiction analysis or risk severity rating."
                ),
            }
        )
    elif step_key == "report_synthesis":
        actions = output.get("containment_actions", [])
        recovery = output.get("recovery_steps", [])
        ok = isinstance(actions, list) and len(actions) >= 3 and isinstance(recovery, list) and len(recovery) >= 2
        checks.append(
            {
                "criterion": "Actionable containment & recovery plan",
                "passed": ok,
                "detail": (
                    f"{len(actions)} containment actions and {len(recovery)} recovery steps defined."
                    if ok
                    else "Plan lacks sufficient containment or recovery actions."
                ),
            }
        )

    passed_count = sum(1 for c in checks if c["passed"])
    total_count = len(checks)
    quality_score = round(passed_count / total_count, 4) if total_count else 0.0
    all_passed = passed_count == total_count and len(unsupported_claims) == 0

    return {
        "passed": all_passed,
        "quality_score": quality_score,
        "checks": checks,
        "unsupported_claims": unsupported_claims,
        "acceptance_criteria_checked": acceptance_criteria or [c["criterion"] for c in checks],
        "evaluator": "trustmesh-validator/v1",
    }

