import React, { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, Flame, Lock, Play, RefreshCw, ShieldCheck } from "lucide-react";
import { api } from "../lib/api";
import { Badge, Button, Card, CardHeader, ErrorBanner, PageHeader, statusTone } from "../components/ui";
import { NetworkGraph } from "../components/network/NetworkGraph";
import { formatDateTime } from "../lib/utils";

export function IncidentsPage() {
  const qc = useQueryClient();
  const [selectedAgent, setSelectedAgent] = useState("agt-atlas");
  const [simResult, setSimResult] = useState<Awaited<ReturnType<typeof api.simulateContagion>> | null>(null);
  const [recoverId, setRecoverId] = useState<string | null>(null);
  const [remediation, setRemediation] = useState("Rotated Ed25519 keypair, audited S3 exports, and verified clean telemetry output.");
  const [keyRotated, setKeyRotated] = useState(true);
  const [err, setErr] = useState("");

  const { data: agents } = useQuery({ queryKey: ["agents"], queryFn: () => api.agents() });
  const { data: graph } = useQuery({
    queryKey: ["network-graph"],
    queryFn: () => api.networkGraph(),
    refetchInterval: 6000,
  });
  const { data: incidents } = useQuery({
    queryKey: ["incidents"],
    queryFn: api.incidents,
    refetchInterval: 5000,
  });

  const refresh = () => {
    setErr("");
    qc.invalidateQueries({ queryKey: ["incidents"] });
    qc.invalidateQueries({ queryKey: ["network-graph"] });
    qc.invalidateQueries({ queryKey: ["agents"] });
    qc.invalidateQueries({ queryKey: ["receipts"] });
    qc.invalidateQueries({ queryKey: ["overview"] });
    qc.invalidateQueries({ queryKey: ["security-events"] });
  };

  const simMut = useMutation({
    mutationFn: () => api.simulateContagion(selectedAgent, 2),
    onSuccess: (res) => {
      setErr("");
      setSimResult(res);
    },
    onError: (e: Error) => setErr(e.message),
  });

  const openIncMut = useMutation({
    mutationFn: () =>
      api.openIncident({
        compromised_agent_id: selectedAgent,
        title: `Compromise & Policy Violation Detected on ${selectedAgent}`,
        description: "Simulated compromise trigger demonstrating real firewall revocation, bounded blast radius, and downstream receipt review.",
        severity: "critical",
      }),
    onSuccess: () => {
      setSimResult(null);
      refresh();
    },
    onError: (e: Error) => setErr(e.message),
  });

  const containMut = useMutation({
    mutationFn: (id: string) => api.containIncident(id, "Containment verified: agent isolated by Trust Firewall."),
    onSuccess: refresh,
    onError: (e: Error) => setErr(e.message),
  });

  const recoverMut = useMutation({
    mutationFn: (id: string) => api.recoverIncident(id, { remediation_evidence: remediation, key_rotated: keyRotated }),
    onSuccess: () => {
      setRecoverId(null);
      refresh();
    },
    onError: (e: Error) => setErr(e.message),
  });

  // Color the real graph from simulation OR active incident
  const highlightMap = useMemo(() => {
    const map: Record<string, string> = {};
    if (simResult) {
      simResult.nodes.forEach((n) => {
        map[n.agent_id] = n.classification;
      });
    } else if (incidents && incidents.length > 0) {
      const latestOpen = incidents.find((i) => i.status !== "recovered") || incidents[0];
      latestOpen.blast_radius?.nodes?.forEach((n) => {
        map[n.agent_id] = n.classification;
      });
    }
    return map;
  }, [simResult, incidents]);

  return (
    <div className="space-y-6">
      <PageHeader
        title="Trust Contagion & Live Incident Response"
        description="Bounded graph blast-radius analysis over real task dependencies. Distinguishes compromised actors from innocent collaborators — no blind trust penalties."
      />

      {err && <ErrorBanner message={err} />}

      {/* Control Strip */}
      <Card className="p-5 flex flex-col lg:flex-row lg:items-end justify-between gap-4">
        <div className="space-y-1.5 flex-1">
          <label className="block text-[10px] uppercase tracking-wider text-ink-muted font-semibold">
            Select Agent to Analyze / Trigger Incident
          </label>
          <select
            value={selectedAgent}
            onChange={(e) => setSelectedAgent(e.target.value)}
            className="w-full max-w-sm px-3 py-2 rounded-md border text-xs"
          >
            {(agents || []).map((a) => (
              <option key={a.id} value={a.id}>
                {a.name} — {a.trust_tier || "LIMITED"} ({a.incident_state || "UNAFFECTED"})
              </option>
            ))}
          </select>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button variant="secondary" onClick={() => simMut.mutate()} disabled={simMut.isPending}>
            <Play className="w-3.5 h-3.5 text-blue-600 dark:text-blue-400" />
            {simMut.isPending ? "Simulating..." : "Simulate Compromise (Read-Only)"}
          </Button>
          <Button
            variant="danger"
            onClick={() => {
              if (window.confirm("Trigger a REAL trust incident? This revokes the agent's execution rights, downgrades its Firewall tier to UNVERIFIED, and flags downstream receipts for review.")) {
                openIncMut.mutate();
              }
            }}
            disabled={openIncMut.isPending}
          >
            <Flame className="w-3.5 h-3.5" />
            {openIncMut.isPending ? "Triggering..." : "Launch Real Incident"}
          </Button>
        </div>
      </Card>

      {/* Interactive Contagion Graph */}
      <Card className="overflow-hidden">
        <CardHeader
          title="Live Dependency & Blast-Radius Graph"
          description={
            simResult
              ? `SIMULATION MODE (zero DB mutation) — ${simResult.compromised_agent_name}: ${simResult.summary.under_review} under review, ${simResult.summary.potentially_exposed} exposed, ${simResult.summary.unaffected} unaffected.`
              : "Real edges recorded from verified collaborations. Simulate or trigger an incident to illuminate affected risk paths."
          }
          action={
            simResult ? (
              <Badge tone="warning">Simulation · Read-Only</Badge>
            ) : (
              <div className="flex items-center gap-1.5 text-[10px]">
                <Badge tone="danger">COMPROMISED</Badge>
                <Badge tone="warning">REVIEW / EXPOSED</Badge>
                <Badge tone="success">UNAFFECTED</Badge>
              </div>
            )
          }
        />
        {graph && (
          <NetworkGraph
            data={graph}
            height={320}
            selectedAgentId={selectedAgent}
            onSelectAgent={(id) => setSelectedAgent(id)}
            highlightClassifications={highlightMap}
          />
        )}
      </Card>

      {/* Read-Only Simulation Breakdown */}
      {simResult && (
        <Card className="border-amber-300 dark:border-amber-700/60">
          <CardHeader
            title={`Contagion Simulation Report · ${simResult.compromised_agent_name}`}
            description={simResult.principle}
            action={<Badge tone="info">mutated_state: false</Badge>}
          />
          <div className="p-5 grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
            <div className="space-y-2">
              <div className="text-[10px] uppercase tracking-wider text-ink-muted font-semibold">
                Agent Risk Classifications
              </div>
              {simResult.nodes.map((n) => (
                <div key={n.agent_id} className="flex items-start justify-between gap-3 border border-line rounded p-2.5 bg-canvas">
                  <div>
                    <div className="font-semibold text-ink">{n.agent_name}</div>
                    <div className="text-[11px] text-ink-muted">{n.reason}</div>
                  </div>
                  <Badge tone={statusTone(n.classification)}>{n.classification}</Badge>
                </div>
              ))}
            </div>
            <div className="space-y-3">
              <div className="border border-line rounded p-3 bg-canvas">
                <div className="text-[10px] uppercase tracking-wider text-ink-muted mb-1">Affected Receipts</div>
                <div className="font-mono text-ink">
                  {simResult.flagged_receipt_ids.length > 0 ? simResult.flagged_receipt_ids.join(", ") : "None yet (run the 3-agent task first to generate dependency receipts)."}
                </div>
              </div>
              <div className="border border-line rounded p-3 bg-canvas">
                <div className="text-[10px] uppercase tracking-wider text-ink-muted mb-1">Observed Risk Paths</div>
                {simResult.risk_paths.length === 0 ? (
                  <div className="text-ink-muted">No downstream collaboration edges from this agent yet.</div>
                ) : (
                  <ul className="space-y-1 font-mono text-[11px] text-amber-800 dark:text-amber-300">
                    {simResult.risk_paths.map((p, i) => (
                      <li key={i}>{p.path_names.join(" → ")} ({p.hop}-hop · {p.relation})</li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          </div>
        </Card>
      )}

      {/* Active & Historical Real Incidents */}
      <Card>
        <CardHeader
          title="Real Trust Incidents & Lifecycle"
          description="Open → Contained → Evidence-Backed Recovery (LIMITED probation)."
        />
        {!incidents?.length ? (
          <div className="p-8 text-center text-xs text-ink-muted">
            No real trust incidents opened yet. Use <strong>Launch Real Incident</strong> above to test live Firewall revocation and receipt flagging.
          </div>
        ) : (
          <div className="divide-y divide-line">
            {incidents.map((inc) => (
              <div key={inc.id} className="p-5 space-y-4 text-xs">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                  <div className="space-y-1">
                    <div className="flex items-center gap-2 flex-wrap">
                      <AlertTriangle className="w-4 h-4 text-red-600 dark:text-red-400" />
                      <span className="text-sm font-semibold text-ink">{inc.title}</span>
                      <Badge tone={statusTone(inc.status)}>{inc.status.toUpperCase()}</Badge>
                      <Badge tone={statusTone(inc.severity)}>{inc.severity}</Badge>
                    </div>
                    <div className="font-mono text-[11px] text-ink-muted">
                      {inc.id} · agent: {inc.compromised_agent_name} · flagged receipts: {inc.flagged_receipt_ids.length} · {formatDateTime(inc.created_at)}
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    {inc.status === "open" && (
                      <Button size="sm" variant="secondary" onClick={() => containMut.mutate(inc.id)}>
                        <Lock className="w-3.5 h-3.5" /> Confirm Containment
                      </Button>
                    )}
                    {inc.status !== "recovered" && (
                      <Button size="sm" variant="primary" onClick={() => setRecoverId(recoverId === inc.id ? null : inc.id)}>
                        <RefreshCw className="w-3.5 h-3.5" /> Evidence-Backed Recovery
                      </Button>
                    )}
                  </div>
                </div>

                {/* Recovery form */}
                {recoverId === inc.id && (
                  <div className="bg-surface-elevated border border-line-strong rounded-md p-4 space-y-3">
                    <div className="font-semibold text-ink flex items-center gap-1.5">
                      <ShieldCheck className="w-4 h-4 text-blue-600 dark:text-blue-400" />
                      Controlled Recovery (Places Agent in LIMITED Probation — Never Blind Restore)
                    </div>
                    <textarea
                      rows={2}
                      value={remediation}
                      onChange={(e) => setRemediation(e.target.value)}
                      className="w-full px-3 py-2 rounded-md border text-xs"
                    />
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <label className="inline-flex items-center gap-2 text-ink-secondary cursor-pointer">
                        <input
                          type="checkbox"
                          checked={keyRotated}
                          onChange={(e) => setKeyRotated(e.target.checked)}
                        />
                        Cryptographic key rotation & re-attestation confirmed
                      </label>
                      <Button size="sm" variant="success" onClick={() => recoverMut.mutate(inc.id)} disabled={recoverMut.isPending}>
                        Submit Recovery Evidence
                      </Button>
                    </div>
                  </div>
                )}

                {/* Timeline */}
                <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
                  {(inc.timeline || []).map((step, i) => (
                    <div key={i} className="bg-canvas border border-line rounded p-2.5">
                      <div className="font-mono text-[10px] text-blue-700 dark:text-blue-400 font-semibold">{step.stage}</div>
                      <div className="text-[11px] text-ink-secondary mt-0.5">{step.detail}</div>
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>
        )}
      </Card>
    </div>
  );
}
