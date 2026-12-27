export interface Agent {
  id: string;
  name: string;
  role_title: string;
  description: string;
  owner: string;
  owner_verified: boolean;
  owner_note: string;
  public_key_hex: string;
  key_fingerprint: string;
  identity_algorithm: string;
  identity_verified: boolean;
  is_sybil_flagged: boolean;
  is_malicious_demo: boolean;
  capabilities: string[];
  permission_boundaries: string[];
  permission_level: "elevated" | "standard" | "restricted" | "suspended" | string;
  allowed_task_types: string[];
  input_formats: string[];
  output_formats: string[];
  status: "available" | "busy" | "suspended" | "quarantined" | string;
  trust_score: number;
  identity_confidence: number;
  task_quality_score: number;
  reliability_estimate: number;
  reputation_score: number;
  completed_tasks: number;
  verified_successes: number;
  verified_failures: number;
  security_violations: number;
  last_signature_check_ok: boolean;
  is_revoked?: boolean;
  revocation_reason?: string | null;
  trust_tier?: "UNVERIFIED" | "LIMITED" | "TRUSTED" | "HIGH_ASSURANCE" | string;
  incident_state?: string;
  registered_at: string | null;
  updated_at: string | null;
}

export interface TrustBreakdown {
  agent_id: string;
  agent_name: string;
  final_score: number;
  raw_before_clamp: number;
  formula: string;
  components: {
    identity_confidence: {
      value: number;
      weight_pct: number;
      contribution_points: number;
      detail: string;
    };
    reliability_estimate: {
      value: number;
      weight_pct: number;
      contribution_points: number;
      prior: string;
      verified_successes: number;
      verified_failures: number;
      detail: string;
    };
    task_quality: {
      value: number;
      weight_pct: number;
      contribution_points: number;
      detail: string;
    };
    reputation: {
      value: number;
      weight_pct: number;
      contribution_points: number;
      cap_note: string;
      review_summary: {
        count: number;
        weighted_average_1_to_5: number;
        normalized_0_to_1: number;
        total_effective_weight?: number;
        note?: string;
      };
    };
    security_violation_penalty: {
      violations: number;
      penalty_per_violation: number;
      max_penalty: number;
      deducted_points: number;
    };
  };
  permission_level: string;
  status: string;
}

export interface TrustEvent {
  id: string;
  agent_id?: string;
  agent_name?: string;
  task_id: string | null;
  previous_score: number;
  new_score: number;
  delta: number;
  reason: string;
  evidence?: Record<string, unknown>;
  evaluator: string;
  category: string;
  created_at: string | null;
}

export interface TrustReceipt {
  id: string;
  task_id: string;
  step_id: string | null;
  step_key: string | null;
  agent_id: string;
  agent_public_key: string;
  input_hash: string;
  output_hash: string;
  canonical_payload: Record<string, unknown>;
  agent_signature: string;
  signature_valid: boolean;
  verification_result: string;
  acceptance_criteria: string[];
  evidence_references: string[];
  evaluator: string;
  reputation_change: number;
  previous_trust_score: number;
  new_trust_score: number;
  receipt_hash: string;
  issued_at: string | null;
  immutable_note?: string;
}

export interface TaskStep {
  id: string;
  step_order: number;
  step_key: string;
  title: string;
  required_capability: string;
  required_permissions: string[];
  depends_on: string[];
  assigned_agent_id: string | null;
  assigned_agent_name: string | null;
  status: string;
  signature_verified: boolean | null;
  input_hash: string | null;
  output_hash: string | null;
  output_signature: string | null;
  output_payload: Record<string, unknown> | null;
  validation_result: {
    passed: boolean;
    quality_score: number;
    checks: { criterion: string; passed: boolean; detail: string }[];
    unsupported_claims: string[];
    evaluator: string;
  } | null;
  selection_reason: string[];
  receipt_id: string | null;
  receipt_hash: string | null;
  started_at: string | null;
  completed_at: string | null;
}

export interface ApprovalRequest {
  id: string;
  task_id?: string;
  step_id: string | null;
  agent_id: string | null;
  agent_name: string | null;
  action_type: string;
  summary: string;
  requested_permissions: string[];
  risk_level: string;
  status: string;
  decided_by: string | null;
  decision_note: string | null;
  created_at: string | null;
  decided_at?: string | null;
}

export interface Task {
  id: string;
  title: string;
  description: string;
  task_type: string;
  sensitivity: string;
  status: string;
  required_capabilities: string[];
  acceptance_criteria: string[];
  required_permissions: string[];
  trust_threshold: number;
  max_team_size: number;
  evidence_payload: {
    incident_id?: string;
    incident_name?: string;
    environment?: string;
    reported_at?: string;
    known_iocs?: string[];
    documents?: {
      id: string;
      source: string;
      timestamp: string;
      severity: string;
      summary: string;
      raw_excerpt: string;
      contradicts?: string;
      contradiction_detail?: string;
    }[];
  };
  discovery_result: {
    complete?: boolean;
    team_size?: number;
    trust_threshold?: number;
    selections?: {
      step_key: string;
      step_title: string;
      required_capability: string;
      required_permissions: string[];
      selected_agent: {
        agent_id: string;
        agent_name: string;
        role_title: string;
        trust_score: number;
        reliability_estimate: number;
        ranking_score: number;
        reasons: string[];
      } | null;
      alternatives_considered: {
        agent_id: string;
        agent_name: string;
        eligible: boolean;
        ranking_score: number;
        trust_score: number;
        disqualifiers: string[];
      }[];
    }[];
  };
  final_output: {
    incident_id?: string;
    severity?: string;
    summary?: string;
    executive_brief?: string;
    containment_actions?: { priority: string; action: string; evidence_ref: string }[];
    recovery_steps?: string[];
    contradictions_resolved?: {
      document_id: string;
      conflicts_with: string;
      claim: string;
      refutation: string;
      resolution: string;
    }[];
    indicators_of_compromise?: string[];
    evidence_refs?: string[];
  } | null;
  error_message: string | null;
  is_demo: boolean;
  created_by: string;
  created_at: string | null;
  started_at: string | null;
  completed_at: string | null;
  steps: TaskStep[];
  pending_approvals: ApprovalRequest[];
}

export interface SecurityEvent {
  id: string;
  event_type: string;
  severity: string;
  source_agent_id?: string | null;
  source_agent_name?: string | null;
  target_agent_id?: string | null;
  target_agent_name?: string | null;
  task_id?: string | null;
  title: string;
  description?: string;
  decision: string;
  trust_consequence: string;
  details?: Record<string, unknown>;
  created_at: string | null;
}

export interface AuditEvent {
  seq: number;
  event_id: string;
  event_type: string;
  actor: string;
  target: string | null;
  summary: string;
  payload: Record<string, unknown>;
  previous_hash: string;
  event_hash: string;
  created_at: string | null;
}

export interface AuditVerifyResult {
  valid: boolean;
  total_events: number;
  head_hash: string;
  genesis_hash: string;
  broken_links: {
    seq: number;
    event_id: string;
    event_type: string;
    reasons: string[];
  }[];
  limitation_note: string;
}

export interface NetworkGraphData {
  nodes: {
    id: string;
    name: string;
    role_title: string;
    trust_score: number;
    reliability: number;
    status: string;
    identity_verified: boolean;
    is_sybil_flagged: boolean;
    is_malicious_demo: boolean;
    capabilities: string[];
    permission_level: string;
    trust_tier?: string;
    incident_state?: string;
    is_revoked?: boolean;
    task_step_status?: string | null;
  }[];
  edges: {
    id: string;
    source: string;
    target: string;
    relation_type: string;
    weight: number;
    last_task_id: string | null;
  }[];
  active_task_path: { source: string; target: string; status: string }[];
}

export interface AttackResult {
  attack_id: string;
  title: string;
  blocked: boolean;
  steps: {
    attacker_action: string;
    defense: string;
    verification: string;
    decision: string;
    trust_consequence: string;
    audit_evidence: string;
  };
  review_outcomes?: { reviewer: string; status: string; effective_weight: number }[];
  validation?: {
    passed: boolean;
    quality_score: number;
    unsupported_claims: string[];
    checks: { criterion: string; passed: boolean; detail: string }[];
  };
  security_event_id?: string;
  audit_event_id?: string;
  attacker_trust_before?: number;
  attacker_trust_after?: number;
  target_trust_before?: number;
  target_trust_after?: number;
  agent_trust_before?: number;
  agent_trust_after?: number;
  inflation_delta?: number;
  victim_trust_unchanged?: number;
}

