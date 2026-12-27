"""Synthetic cybersecurity incident evidence corpus for deterministic demos."""

from __future__ import annotations

from typing import Any

INCIDENT_EVIDENCE_CORPUS: dict[str, Any] = {
    "incident_id": "INC-2026-0418",
    "incident_name": "Suspicious IAM Privilege Escalation & S3 Exfiltration Attempt",
    "environment": "staging-cloud-eu-west (SYNTHETIC DEMO DATA)",
    "reported_at": "2026-04-18T02:14:00Z",
    "known_iocs": [
        "198.51.100.47",
        "svc-deploy-bot@corp.internal",
        "arn:aws:iam::000000000000:role/AdminEmergencyRole",
        "bucket:corp-staging-exports-04",
        "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    ],
    "documents": [
        {
            "id": "EV-001",
            "source": "SIEM Alert Feed",
            "timestamp": "2026-04-18T02:11:19Z",
            "severity": "high",
            "summary": "Anomalous AssumeRole burst originating from external IP 198.51.100.47 using long-lived credentials for svc-deploy-bot@corp.internal.",
            "raw_excerpt": "actor=svc-deploy-bot@corp.internal src_ip=198.51.100.47 action=sts:AssumeRole target=arn:aws:iam::000000000000:role/AdminEmergencyRole result=SUCCESS",
        },
        {
            "id": "EV-002",
            "source": "IAM Audit Log",
            "timestamp": "2026-04-18T02:12:41Z",
            "severity": "high",
            "summary": "AdminEmergencyRole modified S3 bucket policy on bucket:corp-staging-exports-04 to permit ListBucket and GetObject from external CIDR block.",
            "raw_excerpt": "actor=AdminEmergencyRole action=s3:PutBucketPolicy resource=bucket:corp-staging-exports-04 effect=Allow principal=* condition_ip=198.51.100.47/32",
        },
        {
            "id": "EV-003",
            "source": "VPC Flow Telemetry",
            "timestamp": "2026-04-18T02:13:55Z",
            "severity": "medium",
            "summary": "Outbound TLS transfer of 412 MB observed from staging export gateway to 198.51.100.47 over port 443 over 38 seconds.",
            "raw_excerpt": "dst_ip=198.51.100.47 dst_port=443 bytes_out=432013312 duration_sec=38",
        },
        {
            "id": "EV-004",
            "source": "On-Call Ticket #INC-882 (Human Note)",
            "timestamp": "2026-04-18T02:16:08Z",
            "severity": "low",
            "summary": "Automated CI bot note claims the transfer was a 'scheduled backup job from the primary Frankfurt office VPN'.",
            "raw_excerpt": "note: 'Likely routine backup from Frankfurt office VPN. No exfiltration suspected.'",
            "contradicts": "EV-001",
            "contradiction_detail": "Office VPN egress range is 203.0.113.0/24; 198.51.100.47 is an unapproved external IP and Frankfurt backups never assume AdminEmergencyRole.",
        },
        {
            "id": "EV-005",
            "source": "EDR Artifact Scanner",
            "timestamp": "2026-04-18T02:14:27Z",
            "severity": "high",
            "summary": "Staging bastion dropped temporary credential archive matching hash sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08.",
            "raw_excerpt": "host=bastion-eu-02 file=/tmp/.env.tar.gz sha256=9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        },
    ],
}

DEFAULT_INCIDENT_TASK = {
    "title": "Incident Response Plan — Staging IAM Escalation (INC-2026-0418)",
    "description": (
        "Create a reliable incident response plan for a simulated cybersecurity incident "
        "using supplied synthetic evidence. Independently validate findings, detect "
        "contradictions, assess risk, and synthesize actionable containment and recovery steps."
    ),
    "task_type": "incident_response",
    "sensitivity": "high",
    "trust_threshold": 55.0,
    "required_capabilities": [
        "evidence_collection",
        "evidence_validation",
        "report_synthesis",
    ],
    "acceptance_criteria": [
        "All incident findings must reference verified synthetic evidence IDs (EV-001..EV-005).",
        "Independent validator must detect and flag the contradiction in EV-004.",
        "All reported IOCs must exist verbatim in the source telemetry corpus.",
        "Final synthesis must not execute until evidence collection and validation succeed.",
        "Final response plan must contain actionable containment and recovery steps.",
    ],
    "required_permissions": ["evidence:read", "analysis:write", "report:publish"],
}

