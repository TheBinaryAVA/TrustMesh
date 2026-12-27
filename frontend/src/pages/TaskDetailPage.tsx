import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useParams } from "react-router-dom";
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  FileCheck2,
  Pause,
  Play,
  ShieldCheck,
  Square,
  StepForward,
} from "lucide-react";
import { api } from "../lib/api";
import type { TrustReceipt } from "../types";
import {
  Badge,
  Button,
  Card,
  CardHeader,
  ErrorBanner,
  LoadingRows,
  PageHeader,
  statusTone,
} from "../components/ui";
import { NetworkGraph } from "../components/network/NetworkGraph";
import { ReceiptModal } from "../components/receipts/ReceiptModal";
import { humanize, truncateHash } from "../lib/utils";

export function TaskDetailPage() {
  const { id } = useParams<{ id: string }>();
  const qc = useQueryClient();
  const [selectedReceipt, setSelectedReceipt] = useState<TrustReceipt | null>(null);
  const [actionError, setActionError] = useState("");

  const { data: task, isLoading, error, refetch } = useQuery({
    queryKey: ["task", id],
    queryFn: () => api.task(id || ""),
    enabled: Boolean(id),
    refetchInterval: 4000,
  });

  const { data: graph } = useQuery({
    queryKey: ["network-graph", id],
    queryFn: () => api.networkGraph(id),
    enabled: Boolean(id),
    refetchInterval: 4000,
  });

  const invalidate = () => {
    setActionError("");
    qc.invalidateQueries({ queryKey: ["task", id] });
    qc.invalidateQueries({ queryKey: ["network-graph"] });
    qc.invalidateQueries({ queryKey: ["overview"] });
    qc.invalidateQueries({ queryKey: ["receipts"] });
    qc.invalidateQueries({ queryKey: ["agents"] });
    qc.invalidateQueries({ queryKey: ["approvals"] });
  };

  const approveAllMut = useMutation({ mutationFn: () => api.approveAllTask(id!), onSuccess: invalidate, onError: (e: Error) => setActionError(e.message) });
  const stepMut = useMutation({ mutationFn: () => api.stepTask(id!), onSuccess: invalidate, onError: (e: Error) => setActionError(e.message) });
  const runMut = useMutation({ mutationFn: () => api.runTask(id!, false), onSuccess: invalidate, onError: (e: Error) => setActionError(e.message) });
  const pauseMut = useMutation({ mutationFn: () => api.pauseTask(id!), onSuccess: invalidate, onError: (e: Error) => setActionError(e.message) });
  const resumeMut = useMutation({ mutationFn: () => api.resumeTask(id!), onSuccess: invalidate, onError: (e: Error) => setActionError(e.message) });
  const stopMut = useMutation({
    mutationFn: () => api.stopTask(id!, "Stopped by operator from Task Detail"),
    onSuccess: invalidate,
    onError: (e: Error) => setActionError(e.message),
  });

  const openReceipt = async (receiptId: string) => {
    const r = await api.receipt(receiptId);
    setSelectedReceipt(r);
  };

  if (isLoading) return <LoadingRows count={6} />;
  if (error || !task) {
    return (
      <div className="space-y-4">
        <Link to="/tasks" className="text-xs text-brand hover:underline inline-flex items-center gap-1">
          <ArrowLeft className="w-3.5 h-3.5" /> Back to Tasks
        </Link>
        <ErrorBanner message={error ? (error as Error).message : "Task not found"} onRetry={() => refetch()} />
      </div>
    );
  }

  const canRun = !["completed", "stopped", "failed", "paused", "awaiting_approval"].includes(task.status);
  const canPause = ["discovered", "running", "awaiting_approval"].includes(task.status);
  const canStop = !["completed", "stopped"].includes(task.status);

  return (
    <div className="space-y-6">
      <Link to="/tasks" className="text-xs text-ink-muted hover:text-ink inline-flex items-center gap-1">
        <ArrowLeft className="w-3.5 h-3.5" /> Tasks & Workflows
      </Link>

      <PageHeader
        title={task.title}
        description={task.description}
        actions={
          <>
            <Badge tone={statusTone(task.status)} className="px-2.5 py-1 text-xs">
              {humanize(task.status)}
            </Badge>
            {task.status === "awaiting_approval" && (
              <Button variant="success" onClick={() => approveAllMut.mutate()} disabled={approveAllMut.isPending}>
                <ShieldCheck className="w-3.5 h-3.5" /> Approve Assignments
              </Button>
            )}
            {canRun && (
              <>
                <Button variant="secondary" onClick={() => stepMut.mutate()} disabled={stepMut.isPending}>
                  <StepForward className="w-3.5 h-3.5" /> Run Next Step
                </Button>
                <Button variant="primary" onClick={() => runMut.mutate()} disabled={runMut.isPending}>
                  <Play className="w-3.5 h-3.5" /> Execute All
                </Button>
              </>
            )}
            {task.status === "paused" && (
              <Button variant="primary" onClick={() => resumeMut.mutate()}>
                <Play className="w-3.5 h-3.5" /> Resume
              </Button>
            )}
            {canPause && (
              <Button variant="secondary" onClick={() => pauseMut.mutate()}>
                <Pause className="w-3.5 h-3.5" /> Pause
              </Button>
            )}
            {canStop && (
              <Button
                variant="danger"
                onClick={() => {
                  if (window.confirm("Stop this task? Further execution scheduling will be halted.")) {
                    stopMut.mutate();
                  }
                }}
              >
                <Square className="w-3.5 h-3.5" /> Stop
              </Button>
            )}
          </>
        }
      />

      {actionError && <ErrorBanner message={actionError} />}
      {task.error_message && <ErrorBanner message={task.error_message} />}

      {/* Approval banner */}
      {task.status === "awaiting_approval" && (
        <div className="bg-amber-50 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-800/60 rounded-xl px-4 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs text-amber-900 dark:text-amber-200">
          <div className="flex items-start gap-2">
            <AlertTriangle className="w-4 h-4 mt-0.5 shrink-0 text-amber-700" />
            <div>
              <div className="font-semibold">Human Oversight Gate Active</div>
              <p className="text-amber-800 mt-0.5">
                This task requests sensitive permissions (<span className="font-mono">{task.required_permissions.join(", ")}</span>).
                Inspect the autonomously discovered agents below and approve before execution proceeds.
              </p>
            </div>
          </div>
          <Button variant="primary" size="sm" onClick={() => approveAllMut.mutate()}>
            Approve All ({task.pending_approvals.filter((a) => a.status === "pending").length})
          </Button>
        </div>
      )}

      {/* Live task path graph */}
      {graph && (
        <Card className="overflow-hidden">
          <CardHeader
            title="Active Collaboration Graph"
            description="Highlights the dependency chain selected by autonomous discovery for this task."
          />
          <NetworkGraph data={graph} height={270} />
        </Card>
      )}

      {/* 3-Step Execution Timeline */}
      <div className="space-y-4">
        {task.steps.map((step) => (
          <Card key={step.id} className="overflow-hidden">
            <div className="px-5 py-3.5 border-b border-line bg-surface-elevated flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div className="flex items-center gap-3">
                <span className="w-6 h-6 rounded-full bg-surface border border-line-strong text-xs font-mono font-semibold flex items-center justify-center text-ink">
                  {step.step_order}
                </span>
                <div>
                  <div className="text-sm font-semibold text-ink">{step.title}</div>
                  <div className="text-[11px] text-ink-muted font-mono">
                    capability: {step.required_capability}
                    {step.depends_on.length > 0 && ` · depends_on: [${step.depends_on.join(", ")}]`}
                  </div>
                </div>
              </div>
              <div className="flex items-center gap-2 flex-wrap">
                {step.assigned_agent_name && (
                  <Link to={`/agents/${encodeURIComponent(step.assigned_agent_id || "")}`}>
                    <Badge tone="info">Agent: {step.assigned_agent_name}</Badge>
                  </Link>
                )}
                <Badge tone={statusTone(step.status)}>{humanize(step.status)}</Badge>
                {step.receipt_id && (
                  <Button size="sm" variant="secondary" onClick={() => openReceipt(step.receipt_id!)}>
                    <FileCheck2 className="w-3.5 h-3.5 text-emerald-600" />
                    Receipt
                  </Button>
                )}
              </div>
            </div>

            <div className="p-5 grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
              {/* Discovery Selection Reason */}
              <div>
                <div className="text-[10px] uppercase tracking-wider text-ink-muted font-semibold mb-1.5">
                  Why {step.assigned_agent_name || "Agent"} Was Selected (Discovery)
                </div>
                <ul className="space-y-1 text-ink-secondary">
                  {step.selection_reason.map((r, i) => (
                    <li key={i} className="flex items-start gap-1.5">
                      <CheckCircle2 className="w-3.5 h-3.5 text-brand mt-0.5 shrink-0" />
                      <span>{r}</span>
                    </li>
                  ))}
                </ul>
              </div>

              {/* Verification / Hashes */}
              <div className="space-y-2">
                <div className="text-[10px] uppercase tracking-wider text-ink-muted font-semibold">
                  Cryptographic & Validation Proof
                </div>
                {step.output_hash ? (
                  <div className="bg-surface-elevated border border-line rounded-lg p-3 font-mono text-[11px] space-y-1">
                    <div>
                      <span className="text-ink-muted">input_hash:  </span>
                      <span className="text-ink">{truncateHash(step.input_hash, 12, 8)}</span>
                    </div>
                    <div>
                      <span className="text-ink-muted">output_hash: </span>
                      <span className="text-ink">{truncateHash(step.output_hash, 12, 8)}</span>
                    </div>
                    <div>
                      <span className="text-ink-muted">ed25519_sig: </span>
                      <span className={step.signature_verified ? "text-emerald-700 font-semibold" : "text-red-700 font-semibold"}>
                        {step.signature_verified ? "VALID" : "INVALID"}
                      </span>
                    </div>
                    {step.validation_result && (
                      <div>
                        <span className="text-ink-muted">quality:     </span>
                        <span className="text-ink font-semibold">
                          {(step.validation_result.quality_score * 100).toFixed(0)}% ({step.validation_result.passed ? "PASSED" : "FAILED"})
                        </span>
                      </div>
                    )}
                  </div>
                ) : (
                  <p className="text-ink-subtle italic">Pending execution — hashes and Ed25519 signature will appear here once run.</p>
                )}
              </div>

              {/* Step Output Summary */}
              {step.output_payload && (
                <div className="lg:col-span-2 border-t border-line pt-3">
                  <div className="text-[10px] uppercase tracking-wider text-ink-muted font-semibold mb-1">
                    Verified Output Summary
                  </div>
                  <p className="text-ink leading-relaxed">{String(step.output_payload.summary || "")}</p>
                </div>
              )}
            </div>
          </Card>
        ))}
      </div>

      {/* Final Synthesized Incident Response Plan */}
      {task.final_output && (
        <Card className="border-emerald-200">
          <CardHeader
            title="Final Incident Response Plan (Synthesized by Nova)"
            description={`Incident ${task.final_output.incident_id} · All claims grounded in verified synthetic evidence`}
            action={<Badge tone="danger">Severity: {task.final_output.severity}</Badge>}
          />
          <div className="p-5 space-y-5 text-xs">
            <div>
              <h4 className="font-semibold text-ink mb-1">Executive Brief</h4>
              <p className="text-ink-secondary leading-relaxed">{task.final_output.executive_brief}</p>
            </div>

            {task.final_output.contradictions_resolved && task.final_output.contradictions_resolved.length > 0 && (
              <div className="bg-amber-50 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-800/60 rounded-lg p-3.5">
                <h4 className="font-semibold text-amber-900 dark:text-amber-200 mb-1">Contradiction Detected & Resolved (Cipher)</h4>
                {task.final_output.contradictions_resolved.map((c, idx) => (
                  <div key={idx} className="text-amber-800 dark:text-amber-300 space-y-0.5">
                    <div><span className="font-mono font-semibold">{c.document_id}</span> conflicts with <span className="font-mono font-semibold">{c.conflicts_with}</span>: {c.claim}</div>
                    <div><strong>Refutation:</strong> {c.refutation}</div>
                  </div>
                ))}
              </div>
            )}

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <div>
                <h4 className="font-semibold text-ink mb-2">Prioritized Containment Actions</h4>
                <div className="space-y-2">
                  {(task.final_output.containment_actions || []).map((a, i) => (
                    <div key={i} className="border border-line rounded-lg p-3 bg-surface">
                      <div className="flex items-center justify-between gap-2 mb-1">
                        <Badge tone={a.priority.startsWith("P0") ? "danger" : "warning"}>{a.priority}</Badge>
                        <span className="font-mono text-[10px] text-ink-muted">{a.evidence_ref}</span>
                      </div>
                      <p className="text-ink">{a.action}</p>
                    </div>
                  ))}
                </div>
              </div>
              <div>
                <h4 className="font-semibold text-ink mb-2">Recovery & Hardening Steps</h4>
                <ul className="space-y-2">
                  {(task.final_output.recovery_steps || []).map((r, i) => (
                    <li key={i} className="flex items-start gap-2 border border-line rounded-lg p-3 bg-surface-elevated">
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600 mt-0.5 shrink-0" />
                      <span className="text-ink-secondary">{r}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          </div>
        </Card>
      )}

      <ReceiptModal receipt={selectedReceipt} onClose={() => setSelectedReceipt(null)} />
    </div>
  );
}

