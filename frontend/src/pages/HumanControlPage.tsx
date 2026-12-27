import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { Check, Pause, Play, ShieldCheck, Square, X } from "lucide-react";
import { api } from "../lib/api";
import {
  Badge,
  Button,
  Card,
  CardHeader,
  EmptyState,
  ErrorBanner,
  PageHeader,
  statusTone,
} from "../components/ui";
import { formatDateTime, humanize } from "../lib/utils";

export function HumanControlPage() {
  const qc = useQueryClient();
  const [msg, setMsg] = useState("");

  const { data: approvals } = useQuery({
    queryKey: ["approvals"],
    queryFn: api.approvals,
    refetchInterval: 5000,
  });

  const { data: tasks } = useQuery({
    queryKey: ["tasks"],
    queryFn: api.tasks,
    refetchInterval: 5000,
  });

  const { data: agents } = useQuery({
    queryKey: ["agents"],
    queryFn: () => api.agents(),
  });

  const refresh = () => {
    setMsg("");
    qc.invalidateQueries({ queryKey: ["approvals"] });
    qc.invalidateQueries({ queryKey: ["tasks"] });
    qc.invalidateQueries({ queryKey: ["overview"] });
  };

  const decideMut = useMutation({
    mutationFn: ({ id, decision }: { id: string; decision: "approved" | "rejected" }) =>
      api.decideApproval(id, decision, `${decision} via Human Control console`),
    onSuccess: refresh,
    onError: (e: Error) => setMsg(e.message),
  });

  const pauseMut = useMutation({ mutationFn: (id: string) => api.pauseTask(id), onSuccess: refresh, onError: (e: Error) => setMsg(e.message) });
  const resumeMut = useMutation({ mutationFn: (id: string) => api.resumeTask(id), onSuccess: refresh, onError: (e: Error) => setMsg(e.message) });
  const stopMut = useMutation({
    mutationFn: (id: string) => api.stopTask(id, "Halted via Human Control console"),
    onSuccess: refresh,
    onError: (e: Error) => setMsg(e.message),
  });

  const pendingApprovals = (approvals || []).filter((a) => a.status === "pending");
  const activeTasks = (tasks || []).filter((t) => !["completed", "stopped"].includes(t.status));

  return (
    <div className="space-y-6">
      <PageHeader
        title="Human Control & Oversight"
        description="Real backend operator gates: approve/reject sensitive assignments, pause, resume, stop tasks, and inspect permission boundaries."
      />

      {msg && <ErrorBanner message={msg} />}

      {/* Pending Approvals */}
      <Card>
        <CardHeader
          title="Pending Sensitive Assignment Approvals"
          description="High-sensitivity steps cannot execute until approved by an operator."
          action={<Badge tone={pendingApprovals.length > 0 ? "warning" : "success"}>{pendingApprovals.length} pending</Badge>}
        />
        {pendingApprovals.length === 0 ? (
          <EmptyState
            icon={<ShieldCheck className="w-5 h-5" />}
            title="All clear — no pending approvals"
            description="Create a high-sensitivity incident task to observe operator approval gates."
          />
        ) : (
          <div className="divide-y divide-line">
            {pendingApprovals.map((req) => (
              <div key={req.id} className="px-5 py-4 flex flex-col md:flex-row md:items-center justify-between gap-4 text-xs">
                <div className="space-y-1">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="font-semibold text-ink">{req.summary}</span>
                    <Badge tone={statusTone(req.risk_level)}>Risk: {req.risk_level}</Badge>
                  </div>
                  <div className="font-mono text-[11px] text-ink-muted">
                    {req.id} · Permissions: {req.requested_permissions.join(", ")} · {formatDateTime(req.created_at)}
                  </div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <Button
                    size="sm"
                    variant="success"
                    onClick={() => decideMut.mutate({ id: req.id, decision: "approved" })}
                    disabled={decideMut.isPending}
                  >
                    <Check className="w-3.5 h-3.5" /> Approve
                  </Button>
                  <Button
                    size="sm"
                    variant="danger"
                    onClick={() => {
                      if (window.confirm("Reject this assignment? The task will be stopped.")) {
                        decideMut.mutate({ id: req.id, decision: "rejected" });
                      }
                    }}
                    disabled={decideMut.isPending}
                  >
                    <X className="w-3.5 h-3.5" /> Reject
                  </Button>
                </div>
              </div>
            ))}
          </div>
        )}
      </Card>

      {/* Active Tasks Execution Controls */}
      <Card>
        <CardHeader title="Active Task Controls" description="Pause, resume, or permanently stop in-flight agent workflows." />
        {activeTasks.length === 0 ? (
          <div className="p-6 text-xs text-ink-muted text-center">No active tasks right now.</div>
        ) : (
          <div className="divide-y divide-line">
            {activeTasks.map((t) => (
              <div key={t.id} className="px-5 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs">
                <div>
                  <Link to={`/tasks/${encodeURIComponent(t.id)}`} className="font-semibold text-ink hover:text-brand">
                    {t.title}
                  </Link>
                  <div className="font-mono text-[11px] text-ink-muted">{t.id}</div>
                </div>
                <div className="flex items-center gap-2">
                  <Badge tone={statusTone(t.status)}>{humanize(t.status)}</Badge>
                  {t.status === "paused" ? (
                    <Button size="sm" variant="primary" onClick={() => resumeMut.mutate(t.id)}>
                      <Play className="w-3 h-3" /> Resume
                    </Button>
                  ) : (
                    <Button size="sm" variant="secondary" onClick={() => pauseMut.mutate(t.id)}>
                      <Pause className="w-3 h-3" /> Pause
                    </Button>
                  )}
                  <Button
                    size="sm"
                    variant="danger"
                    onClick={() => {
                      if (window.confirm(`Stop task ${t.id}? Further scheduling will be blocked.`)) {
                        stopMut.mutate(t.id);
                      }
                    }}
                  >
                    <Square className="w-3 h-3" /> Stop
                  </Button>
                </div>
              </div>
            ))}
          </div>
        )}
      </Card>

      {/* Permission Inspection Matrix */}
      <Card>
        <CardHeader title="Agent Permission Boundaries" description="Inspect least-privilege scopes granted to every registered agent." />
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="bg-surface-elevated border-b border-line text-[10px] uppercase text-ink-muted">
                <th className="px-5 py-2.5">Agent</th>
                <th className="px-4 py-2.5">Permission Level</th>
                <th className="px-4 py-2.5">Scopes</th>
                <th className="px-4 py-2.5">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {(agents || []).map((a) => (
                <tr key={a.id}>
                  <td className="px-5 py-2.5 font-semibold text-ink">{a.name}</td>
                  <td className="px-4 py-2.5"><Badge tone={statusTone(a.permission_level)}>{a.permission_level}</Badge></td>
                  <td className="px-4 py-2.5">
                    <div className="flex flex-wrap gap-1">
                      {a.permission_boundaries.map((p) => (
                        <span key={p} className="font-mono text-[10px] px-2 py-0.5 rounded-md bg-surface-subtle border border-line text-ink-secondary">{p}</span>
                      ))}
                    </div>
                  </td>
                  <td className="px-4 py-2.5"><Badge tone={statusTone(a.status)}>{humanize(a.status)}</Badge></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}

