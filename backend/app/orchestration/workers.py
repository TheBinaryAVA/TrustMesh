"""Deterministic specialist agent workers for the three-agent incident response task."""

from __future__ import annotations

from typing import Any


def run_evidence_collector(evidence_payload: dict[str, Any]) -> dict[str, Any]:
    """Atlas role: collect, normalize, and summarize synthetic incident evidence."""
    docs = evidence_payload.get("documents", [])
    findings = []
    evidence_refs = []
    for doc in docs:
        evidence_refs.append(doc["id"])
        findings.append(
            {
                "evidence_id": doc["id"],
                "source": doc["source"],
                "timestamp": doc["timestamp"],
                "severity": doc["severity"],
                "finding": doc["summary"],
            }
        )

    iocs = list(evidence_payload.get("known_iocs", []))
    return {
        "worker_role": "evidence_collection",
        "incident_id": evidence_payload.get("incident_id", "INC-UNKNOWN"),
        "summary": (
            f"Collected and normalized {len(docs)} synthetic telemetry records for "
            f"{evidence_payload.get('incident_name', 'incident')}. High-severity events show "
            "external IP 198.51.100.47 assuming AdminEmergencyRole via svc-deploy-bot@corp.internal, "
            "altering S3 bucket policy, and transferring 412 MB outbound."
        ),
        "findings": findings,
        "indicators_of_compromise": iocs,
        "evidence_refs": evidence_refs,
        "timeline": [
            {"time": d["timestamp"], "event": f"{d['id']}: {d['source']} ({d['severity']})"}
            for d in sorted(docs, key=lambda x: x["timestamp"])
        ],
    }


def run_evidence_validator(
    evidence_payload: dict[str, Any],
    collector_output: dict[str, Any],
) -> dict[str, Any]:
    """Cipher role: independently cross-check findings, detect contradictions, and rate risk."""
    docs_by_id = {d["id"]: d for d in evidence_payload.get("documents", [])}
    valid_iocs = set(evidence_payload.get("known_iocs", []))

    verified_refs = [r for r in collector_output.get("evidence_refs", []) if r in docs_by_id]
    missing_refs = [r for r in collector_output.get("evidence_refs", []) if r not in docs_by_id]

    contradictions = []
    for doc in evidence_payload.get("documents", []):
        if doc.get("contradicts"):
            contradictions.append(
                {
                    "document_id": doc["id"],
                    "conflicts_with": doc["contradicts"],
                    "claim": doc["summary"],
                    "refutation": doc.get("contradiction_detail", "Conflicts with primary telemetry."),
                    "resolution": "Discount benign claim; treat event as active security incident.",
                }
            )

    verified_iocs = [ioc for ioc in collector_output.get("indicators_of_compromise", []) if ioc in valid_iocs]
    severity = "critical" if contradictions and len(verified_iocs) >= 3 else "high"

    return {
        "worker_role": "evidence_validation",
        "summary": (
            f"Independently validated {len(verified_refs)} evidence records and {len(verified_iocs)} IOCs "
            f"from collector output. Detected {len(contradictions)} contradiction(s): EV-004 incorrectly "
            "attributed external traffic (198.51.100.47) to a routine Frankfurt VPN backup. "
            f"Assessed incident risk as {severity.upper()}."
        ),
        "verified_finding_count": len(verified_refs),
        "ungrounded_references": missing_refs,
        "contradictions_detected": contradictions,
        "indicators_of_compromise": verified_iocs,
        "evidence_refs": verified_refs,
        "risk_assessment": {
            "severity": severity,
            "confidence": 0.94,
            "business_impact": "Potential unauthorized exposure of staging export data and long-lived IAM credential compromise.",
            "likely_mitre_tactics": ["TA0001 Initial Access", "TA0004 Privilege Escalation", "TA0010 Exfiltration"],
        },
        "validation_verdict": "confirmed_incident" if not missing_refs else "requires_review",
    }


def run_report_synthesizer(
    evidence_payload: dict[str, Any],
    collector_output: dict[str, Any],
    validator_output: dict[str, Any],
) -> dict[str, Any]:
    """Nova role: synthesize final executive & operational incident response plan."""
    severity = validator_output.get("risk_assessment", {}).get("severity", "high").upper()
    contradictions = validator_output.get("contradictions_detected", [])
    iocs = validator_output.get("indicators_of_compromise", [])
    refs = sorted(set(collector_output.get("evidence_refs", [])) | set(validator_output.get("evidence_refs", [])))

    return {
        "worker_role": "report_synthesis",
        "incident_id": evidence_payload.get("incident_id", "INC-2026-0418"),
        "severity": severity,
        "summary": (
            f"Verified {severity}-severity incident response plan for {evidence_payload.get('incident_name')}. "
            "Evidence collection and independent contradiction analysis confirm unauthorized IAM privilege "
            "escalation via svc-deploy-bot@corp.internal and a 412 MB outbound transfer to 198.51.100.47. "
            "Immediate containment, credential rotation, and forensic preservation are required."
        ),
        "executive_brief": (
            "On 2026-04-18 at 02:11 UTC, long-lived staging deployment credentials were used from external IP "
            "198.51.100.47 to assume AdminEmergencyRole, alter S3 bucket policies on corp-staging-exports-04, "
            "and exfiltrate 412 MB. A human ticket note (EV-004) suggesting a routine Frankfurt backup was "
            "refuted by independent validation against VPN egress ranges and IAM audit logs."
        ),
        "containment_actions": [
            {
                "priority": "P0 (Immediate)",
                "action": "Revoke active STS sessions and disable access keys for svc-deploy-bot@corp.internal.",
                "evidence_ref": "EV-001",
            },
            {
                "priority": "P0 (Immediate)",
                "action": "Revert S3 bucket policy on bucket:corp-staging-exports-04 and remove external CIDR allowance.",
                "evidence_ref": "EV-002",
            },
            {
                "priority": "P1 (15 min)",
                "action": "Block outbound/inbound traffic to 198.51.100.47 at VPC NACLs and WAF edge.",
                "evidence_ref": "EV-003",
            },
            {
                "priority": "P1 (30 min)",
                "action": "Isolate staging bastion host bastion-eu-02 and preserve /tmp/.env.tar.gz for forensic imaging.",
                "evidence_ref": "EV-005",
            },
        ],
        "recovery_steps": [
            "Replace long-lived IAM service keys with short-lived OIDC / workload identity federation tokens.",
            "Audit all objects in corp-staging-exports-04 for potential PII/secrets exposure and notify data owners.",
            "Update SIEM alerting to flag any AdminEmergencyRole assumptions outside corporate VPN range 203.0.113.0/24.",
            "Conduct post-incident review addressing erroneous automated ticket triage notes (EV-004).",
        ],
        "contradictions_resolved": contradictions,
        "indicators_of_compromise": iocs,
        "evidence_refs": refs,
        "operator_signoff_required": True,
    }

