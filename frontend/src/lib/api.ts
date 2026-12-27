import type {
  Agent,
  ApprovalRequest,
  AttackResult,
  AuditEvent,
  AuditVerifyResult,
  NetworkGraphData,
  SecurityEvent,
  Task,
  TrustBreakdown,
  TrustEvent,
  TrustReceipt,
} from "../types";

const API_BASE = import.meta.env.VITE_API_URL ? `${import.meta.env.VITE_API_URL}/api` : "/api";

const TOKEN_KEY = "trustmesh_operator_token";

export function getOperatorToken(): string {
  return localStorage.getItem(TOKEN_KEY) || "";
}

export function setOperatorToken(token: string): void {
  if (token.trim()) {
    localStorage.setItem(TOKEN_KEY, token.trim());
  } else {
    localStorage.removeItem(TOKEN_KEY);
  }
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const token = getOperatorToken();
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(options.headers as Record<string, string> | undefined),
  };
  if (token) {
    headers["X-Operator-Token"] = token;
  }

  const res = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
  });

  if (!res.ok) {
    let detail = `Request failed (${res.status})`;
    try {
      const body = await res.json();
      detail = body.detail || detail;
    } catch {
      // ignore json parse error
    }
    throw new Error(detail);
  }

  return res.json() as Promise<T>;
}

export const api = {
  health: () =>
    request<{
      status: string;
      service: string;
      version: string;
      environment: string;
      demo_mode: boolean;
      agents_registered: number;
      auth_required: boolean;
    }>("/health"),

  overview: () =>
    request<{
      demo_mode: boolean;
      environment: string;
      metrics: {
        registered_agents: number;
        verified_identities: number;
        quarantined_agents: number;
        average_trust_score: number;
        active_tasks: number;
        completed_tasks: number;
        receipts_issued: number;
        security_events: number;
        pending_approvals: number;
        audit_chain_valid: boolean;
        audit_chain_length: number;
      };
      audit_head_hash: string;
      recent_tasks: {
        id: string;
        title: string;
        status: string;
        sensitivity: string;
        trust_threshold: number;
        created_at: string | null;
      }[];
      recent_security_events: SecurityEvent[];
      recent_receipts: TrustReceipt[];
      recent_activity: {
        event_id: string;
        event_type: string;
        actor: string;
        target: string | null;
        summary: string;
        event_hash: string;
        created_at: string | null;
      }[];
    }>("/overview"),

  networkGraph: (taskId?: string) =>
    request<NetworkGraphData>(taskId ? `/network/graph?task_id=${encodeURIComponent(taskId)}` : "/network/graph"),

  agents: (params?: { search?: string; capability?: string; min_trust?: number; status?: string }) => {
    const qs = new URLSearchParams();
    if (params?.search) qs.set("search", params.search);
    if (params?.capability) qs.set("capability", params.capability);
    if (params?.min_trust !== undefined && params.min_trust > 0) qs.set("min_trust", String(params.min_trust));
    if (params?.status) qs.set("status", params.status);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return request<Agent[]>(`/agents${suffix}`);
  },

  registerAgent: (body: {
    name: string;
    role_title: string;
    description: string;
    owner: string;
    capabilities: string[];
    permission_boundaries: string[];
  }) => request<Agent>("/agents", { method: "POST", body: JSON.stringify(body) }),

  agentDetail: (id: string) =>
    request<{
      agent: Agent;
      trust_breakdown: TrustBreakdown;
      trust_events: TrustEvent[];
      receipts: TrustReceipt[];
      security_events: SecurityEvent[];
      reviews: {
        id: string;
        reviewer_agent_id: string;
        rating: number;
        comment: string;
        has_verified_collaboration: boolean;
        effective_weight: number;
        status: string;
        flag_reason: string | null;
        created_at: string | null;
      }[];
    }>(`/agents/${encodeURIComponent(id)}`),

  tasks: () => request<Task[]>("/tasks"),

  createTask: (body?: { title?: string; description?: string; trust_threshold?: number; sensitivity?: string }) =>
    request<Task>("/tasks", { method: "POST", body: JSON.stringify(body || {}) }),

  task: (id: string) => request<Task>(`/tasks/${encodeURIComponent(id)}`),

  approveAllTask: (id: string, note = "Approved by operator") =>
    request<Task>(`/tasks/${encodeURIComponent(id)}/approve-all`, {
      method: "POST",
      body: JSON.stringify({ note }),
    }),

  stepTask: (id: string) =>
    request<{ outcome: { executed: boolean; reason?: string; step_key?: string; agent_name?: string; receipt_id?: string | null }; task: Task }>(
      `/tasks/${encodeURIComponent(id)}/step`,
      { method: "POST" }
    ),

  runTask: (id: string, autoApprove = false) =>
    request<{ outcome: unknown; task: Task }>(
      `/tasks/${encodeURIComponent(id)}/run?auto_approve=${autoApprove ? "true" : "false"}`,
      { method: "POST" }
    ),

  pauseTask: (id: string) => request<Task>(`/tasks/${encodeURIComponent(id)}/pause`, { method: "POST" }),
  resumeTask: (id: string) => request<Task>(`/tasks/${encodeURIComponent(id)}/resume`, { method: "POST" }),
  stopTask: (id: string, note = "Stopped by human operator") =>
    request<Task>(`/tasks/${encodeURIComponent(id)}/stop`, { method: "POST", body: JSON.stringify({ note }) }),

  approvals: () => request<ApprovalRequest[]>("/approvals"),

  decideApproval: (id: string, decision: "approved" | "rejected", note = "") =>
    request<{ id: string; status: string }>(`/approvals/${encodeURIComponent(id)}/decide`, {
      method: "POST",
      body: JSON.stringify({ decision, note }),
    }),

  trustAnalytics: () =>
    request<{
      formula: string;
      leaderboard: {
        id: string;
        name: string;
        trust_score: number;
        identity_confidence: number;
        reliability_estimate: number;
        task_quality_score: number;
        reputation_score: number;
        verified_successes: number;
        verified_failures: number;
        security_violations: number;
        permission_level: string;
        status: string;
        is_malicious_demo: boolean;
      }[];
      trust_events: TrustEvent[];
      review_summary: {
        total: number;
        accepted: number;
        capped: number;
        flagged_sybil: number;
        blocked_self: number;
      };
      recent_reviews: {
        id: string;
        reviewer_name: string;
        target_name: string;
        rating: number;
        effective_weight: number;
        status: string;
        flag_reason: string | null;
        created_at: string | null;
      }[];
    }>("/trust/analytics"),

  receipts: () => request<TrustReceipt[]>("/receipts"),
  receipt: (id: string) => request<TrustReceipt>(`/receipts/${encodeURIComponent(id)}`),

  securityEvents: () => request<SecurityEvent[]>("/security/events"),

  runAttackImpersonation: () => request<AttackResult>("/attacks/impersonation", { method: "POST" }),
  runAttackSybil: () => request<AttackResult>("/attacks/sybil-reviews", { method: "POST" }),
  runAttackBadWork: () => request<AttackResult>("/attacks/bad-work", { method: "POST" }),
  runTamperCheck: () =>
    request<{
      baseline_valid: boolean;
      tamper_detected: boolean;
      tampered_event_id: string;
      broken_links: { seq: number; event_id: string; reasons: string[] }[];
      note: string;
    }>("/attacks/tamper-check", { method: "POST" }),

  auditEvents: (limit = 100) => request<AuditEvent[]>(`/audit/events?limit=${limit}`),
  verifyAudit: () => request<AuditVerifyResult>("/audit/verify"),

  settings: () =>
    request<{
      app_name: string;
      version: string;
      environment: string;
      demo_mode: boolean;
      database_dialect: string;
      rate_limit_per_minute: number;
      auth_required: boolean;
      llm_enabled: boolean;
      security_policies: Record<string, string | number>;
      limitations: string[];
    }>("/settings"),

  resetDemo: () => request<{ status: string }>("/demo/reset", { method: "POST" }),
};

