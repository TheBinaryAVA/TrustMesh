import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, Lock, ShieldAlert, ShieldHalf, XCircle } from "lucide-react";
import { api } from "../lib/api";
import { Badge, Button, Card, CardHeader, ErrorBanner, PageHeader, statusTone } from "../components/ui";
import { formatTime, humanize } from "../lib/utils";

export function FirewallPage() {
  const qc = useQueryClient();
  const [agentId, setAgentId] = useState("agt-atlas");
  const [capability, setCapability] = useState("report_synthesis");
  const [permissions, setPermissions] = useState("evidence:read,report:publish");
  const [taskRisk, setTaskRisk] = useState("high");
  const [humanApproved, setHumanApproved] = useState(false);
  const [lastDecision, setLastDecision] = useState<Awaited<ReturnType<typeof api.evaluateFirewall>> | null>(null);
  const [err, setErr] = useState("");

  const { data: agents } = useQuery({ queryKey: ["agents"], queryFn: () => api.agents() });
  const { data: policyData } = useQuery({ queryKey: ["firewall-policies"], queryFn: api.firewallPolicies });
  const { data: decisions } = useQuery({
    queryKey: ["firewall-decisions"],
    queryFn: api.firewallDecisions,
    refetchInterval: 6000,
  });

  const evalMut = useMutation({
    mutationFn: () =>
      api.evaluateFirewall({
        agent_id: agentId,
        action: `evaluate:${capability}`,
        required_capability: capability || undefined,
        required_permissions: permissions.split(",").map((p) => p.trim()).filter(Boolean),
        task_risk: taskRisk,
        human_approved: humanApproved,
      }),
    onSuccess: (res) => {
      setErr("");
      setLastDecision(res);
      qc.invalidateQueries({ queryKey: ["firewall-decisions"] });
      qc.invalidateQueries({ queryKey: ["security-events"] });
      qc.invalidateQueries({ queryKey: ["audit-events"] });
    },
    onError: (e: Error) => setErr(e.message),
  });

  return (
    <div className="space-y-6">
      <PageHeader
        title="Trust Firewall"
        description="Real backend-enforced authorization layer invoked at task execution boundaries. Evaluates identity, trust tier, evidence freshness, incidents, and least-privilege scopes."
      />

      {err && <ErrorBanner message={err} />}

      {/* Interactive Policy Evaluator */}
      <Card>
        <CardHeader
          title="Live Policy Evaluation Workbench"
          description="Challenge the Trust Firewall with any agent, capability, permission scope, and task risk level."
          action={<Badge tone="info"><Lock className="w-3 h-3" /> Enforced at Backend Boundary</Badge>}
        />
        <div className="p-5 grid grid-cols-1 md:grid-cols-5 gap-3 items-end text-xs">
          <div>
            <label className="block text-[10px] uppercase tracking-wider text-ink-muted mb-1">Agent</label>
            <select
              value={agentId}
              onChange={(e) => setAgentId(e.target.value)}
              className="w-full px-3 py-2 rounded-md border"
            >
              {(agents || []).map((a) => (
                <option key={a.id} value={a.id}>
                  {a.name} ({a.trust_tier || "LIMITED"})
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-[10px] uppercase tracking-wider text-ink-muted mb-1">Capability</label>
            <select
              value={capability}
              onChange={(e) => setCapability(e.target.value)}
              className="w-full px-3 py-2 rounded-md border"
            >
              <option value="evidence_collection">evidence_collection</option>
              <option value="evidence_validation">evidence_validation</option>
              <option value="report_synthesis">report_synthesis</option>
            </select>
          </div>
          <div>
            <label className="block text-[10px] uppercase tracking-wider text-ink-muted mb-1">Requested Permissions</label>
            <input
              value={permissions}
              onChange={(e) => setPermissions(e.target.value)}
              className="w-full px-3 py-2 rounded-md border font-mono"
            />
          </div>
          <div>
            <label className="block text-[10px] uppercase tracking-wider text-ink-muted mb-1">Task Risk</label>
            <select
              value={taskRisk}
              onChange={(e) => setTaskRisk(e.target.value)}
              className="w-full px-3 py-2 rounded-md border"
            >
              <option value="low">low</option>
              <option value="medium">medium</option>
              <option value="high">high</option>
              <option value="critical">critical</option>
            </select>
          </div>
          <div className="flex flex-col gap-1.5">
            <label className="inline-flex items-center gap-1.5 text-[11px] text-ink-muted cursor-pointer">
              <input
                type="checkbox"
                checked={humanApproved}
                onChange={(e) => setHumanApproved(e.target.checked)}
                className="rounded border-line-strong"
              />
              Human approved?
            </label>
            <Button variant="primary" onClick={() => evalMut.mutate()} disabled={evalMut.isPending}>
              <ShieldHalf className="w-3.5 h-3.5" />
              {evalMut.isPending ? "Evaluating..." : "Evaluate Policy"}
            </Button>
          </div>
        </div>

        {lastDecision && (
          <div className="mx-5 mb-5 p-4 rounded-lg border border-line-strong bg-surface-elevated space-y-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                {lastDecision.decision === "ALLOW" ? (
                  <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
                ) : lastDecision.decision === "DENY" ? (
                  <XCircle className="w-4 h-4 text-red-600 dark:text-red-400" />
                ) : (
                  <ShieldAlert className="w-4 h-4 text-amber-600 dark:text-amber-400" />
                )}
                <span className="font-semibold text-ink">
                  Decision for {lastDecision.agent_name}
                </span>
                <Badge tone={statusTone(lastDecision.decision)}>{lastDecision.decision}</Badge>
                <Badge tone={statusTone(lastDecision.agent_tier)}>Tier: {lastDecision.agent_tier}</Badge>
              </div>
              <span className="font-mono text-[10px] text-ink-subtle">{lastDecision.firewall_decision_id}</span>
            </div>

            <p className="text-ink-secondary">{lastDecision.explanation}</p>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-3 pt-1">
              <div className="bg-surface border border-line rounded-lg p-2.5">
                <div className="text-[10px] uppercase text-ink-subtle">Policy Rule</div>
                <div className="font-mono text-[11px] text-blue-700 dark:text-blue-400 mt-0.5">{lastDecision.policy_rule}</div>
              </div>
              <div className="bg-surface border border-line rounded-lg p-2.5">
                <div className="text-[10px] uppercase text-ink-subtle">Score · Confidence · Uncertainty</div>
                <div className="font-mono text-[11px] text-ink mt-0.5">
                  {lastDecision.intelligence.effective_score}/100 · conf {lastDecision.intelligence.confidence} · ±{lastDecision.intelligence.uncertainty}
                </div>
              </div>
              <div className="bg-surface border border-line rounded-lg p-2.5">
                <div className="text-[10px] uppercase text-ink-subtle">Reason Codes</div>
                <div className="flex flex-wrap gap-1 mt-1">
                  {lastDecision.reason_codes.map((c) => (
                    <span key={c} className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-surface-subtle border border-line text-ink-secondary">
                      {c}
                    </span>
                  ))}
                </div>
              </div>
            </div>
          </div>
        )}
      </Card>

      {/* Permission Tier Matrix & Policies */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
        <Card>
          <CardHeader title="Permission Tier Matrix" description="Automatic tier derivation from verified trust evidence." />
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="bg-canvas border-b border-line text-[10px] uppercase text-ink-muted">
                  <th className="px-4 py-2.5">Tier</th>
                  <th className="px-3 py-2.5">Max Risk</th>
                  <th className="px-3 py-2.5">Sensitive Scopes</th>
                  <th className="px-3 py-2.5">Criteria</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {(policyData?.tier_matrix || []).map((row) => (
                  <tr key={row.tier}>
                    <td className="px-4 py-3"><Badge tone={statusTone(row.tier)}>{row.tier}</Badge></td>
                    <td className="px-3 py-3 font-mono text-ink-secondary">{row.max_task_risk}</td>
                    <td className="px-3 py-3 text-ink-secondary">{row.sensitive_permissions}</td>
                    <td className="px-3 py-3 text-[11px] text-ink-muted">{row.criteria}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>

        <Card>
          <CardHeader title="Active Firewall Rules" description="Ordered enforcement policies evaluated on every execution boundary." />
          <div className="divide-y divide-line">
            {(policyData?.policies || []).map((p) => (
              <div key={p.id} className="px-4 py-3 text-xs flex items-start justify-between gap-3">
                <div>
                  <div className="font-semibold text-ink">{p.name}</div>
                  <div className="text-[11px] text-ink-muted mt-0.5">{p.description}</div>
                  <div className="font-mono text-[10px] text-ink-subtle mt-0.5">{p.id}</div>
                </div>
                <Badge tone={statusTone(p.decision)}>{p.decision}</Badge>
              </div>
            ))}
          </div>
        </Card>
      </div>

      {/* Persisted Firewall Decision Log */}
      <Card>
        <CardHeader title="Enforced Firewall Decision Log" description="Every backend authorization check recorded during discovery, execution, and workbench tests." />
        <div className="overflow-x-auto max-h-80 overflow-y-auto">
          <table className="w-full text-left text-xs">
            <thead className="sticky top-0 bg-canvas border-b border-line text-[10px] uppercase text-ink-muted">
              <tr>
                <th className="px-4 py-2">Time</th>
                <th className="px-3 py-2">Agent</th>
                <th className="px-3 py-2">Tier</th>
                <th className="px-3 py-2">Action</th>
                <th className="px-3 py-2">Decision</th>
                <th className="px-3 py-2">Policy</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {(decisions || []).length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-ink-muted">
                    No firewall decisions logged yet. Run a task or use the Policy Evaluation Workbench above.
                  </td>
                </tr>
              ) : (
                (decisions || []).map((d) => (
                  <tr key={d.id} className="hover:bg-surface-elevated transition-colors">
                    <td className="px-4 py-2.5 font-mono text-[11px] text-ink-subtle">{formatTime(d.created_at)}</td>
                    <td className="px-3 py-2.5 font-medium text-ink">{d.agent_name}</td>
                    <td className="px-3 py-2.5"><Badge tone={statusTone(d.agent_tier)}>{d.agent_tier}</Badge></td>
                    <td className="px-3 py-2.5 font-mono text-[11px] text-ink-secondary">{humanize(d.action)}</td>
                    <td className="px-3 py-2.5"><Badge tone={statusTone(d.decision)}>{d.decision}</Badge></td>
                    <td className="px-3 py-2.5 font-mono text-[11px] text-ink-muted">{d.policy_rule}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
