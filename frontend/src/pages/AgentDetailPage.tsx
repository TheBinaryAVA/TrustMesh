import React, { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link, useParams } from "react-router-dom";
import { ArrowLeft, FileCheck2, KeyRound, Lock, ShieldCheck } from "lucide-react";
import { api } from "../lib/api";
import type { TrustReceipt } from "../types";
import {
  Badge,
  Card,
  CardHeader,
  EmptyState,
  ErrorBanner,
  LoadingRows,
  PageHeader,
  statusTone,
} from "../components/ui";
import { ReceiptModal } from "../components/receipts/ReceiptModal";
import { formatDateTime, humanize, truncateHash, trustColor } from "../lib/utils";

export function AgentDetailPage() {
  const { id } = useParams<{ id: string }>();
  const [selectedReceipt, setSelectedReceipt] = useState<TrustReceipt | null>(null);

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ["agent-detail", id],
    queryFn: () => api.agentDetail(id || ""),
    enabled: Boolean(id),
  });

  if (isLoading) return <LoadingRows count={6} />;
  if (error || !data) {
    return (
      <div className="space-y-4">
        <Link to="/agents" className="text-xs text-brand hover:underline inline-flex items-center gap-1">
          <ArrowLeft className="w-3.5 h-3.5" /> Back to Agents
        </Link>
        <ErrorBanner message={error ? (error as Error).message : "Agent not found"} onRetry={() => refetch()} />
      </div>
    );
  }

  const { agent, trust_breakdown: tb, trust_events, receipts, security_events, reviews } = data;
  const comps = tb.components;

  return (
    <div className="space-y-6">
      <Link to="/agents" className="text-xs text-ink-muted hover:text-ink inline-flex items-center gap-1">
        <ArrowLeft className="w-3.5 h-3.5" /> Agent Directory
      </Link>

      <PageHeader
        title={agent.name}
        description={agent.description}
        actions={
          <div className="flex items-center gap-2">
            <Badge tone={statusTone(agent.status)}>{humanize(agent.status)}</Badge>
            <Badge tone={statusTone(agent.permission_level)}>Permission: {agent.permission_level}</Badge>
            {agent.identity_verified ? (
              <Badge tone="success"><ShieldCheck className="w-3 h-3" /> Ed25519 Verified</Badge>
            ) : (
              <Badge tone="warning">Unverified Identity</Badge>
            )}
          </div>
        }
      />

      {/* Identity & Trust Formula Grid */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
        <Card className="p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-ink">Identity Profile</h3>
            <KeyRound className="w-4 h-4 text-ink-subtle" />
          </div>
          <div className="space-y-2.5 text-xs">
            <div>
              <div className="text-[10px] uppercase tracking-wider text-ink-muted">Agent ID</div>
              <div className="font-mono text-ink mt-0.5">{agent.id}</div>
            </div>
            <div>
              <div className="text-[10px] uppercase tracking-wider text-ink-muted">Public Key Fingerprint</div>
              <div className="font-mono text-ink mt-0.5">{agent.key_fingerprint}</div>
            </div>
            <div>
              <div className="text-[10px] uppercase tracking-wider text-ink-muted">Public Key (Ed25519 Hex)</div>
              <div className="font-mono text-[11px] text-ink-secondary break-all mt-0.5">{truncateHash(agent.public_key_hex, 20, 14)}</div>
            </div>
            <div>
              <div className="text-[10px] uppercase tracking-wider text-ink-muted">Owner</div>
              <div className="text-ink mt-0.5">{agent.owner}</div>
              <div className="text-[10px] text-ink-subtle">{agent.owner_note}</div>
            </div>
            <div>
              <div className="text-[10px] uppercase tracking-wider text-ink-muted mb-1">Capabilities</div>
              <div className="flex flex-wrap gap-1">
                {agent.capabilities.map((c) => <Badge key={c} tone="info">{humanize(c)}</Badge>)}
              </div>
            </div>
            <div>
              <div className="text-[10px] uppercase tracking-wider text-ink-muted mb-1 flex items-center gap-1">
                <Lock className="w-3 h-3" /> Permission Boundaries
              </div>
              <div className="flex flex-wrap gap-1">
                {agent.permission_boundaries.map((p) => (
                  <span key={p} className="font-mono text-[10px] px-2 py-0.5 rounded-md bg-surface-subtle border border-line text-ink-secondary">
                    {p}
                  </span>
                ))}
              </div>
            </div>
          </div>
        </Card>

        {/* Explain Trust Panel */}
        <Card className="xl:col-span-2">
          <CardHeader
            title="Explain Trust — Exact Score Breakdown"
            description={tb.formula}
            action={
              <div className="text-right">
                <div className={`text-2xl font-bold font-mono ${trustColor(tb.final_score)}`}>
                  {tb.final_score.toFixed(2)}
                </div>
                <div className="text-[10px] text-ink-muted">of 100</div>
              </div>
            }
          />
          <div className="p-5 grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div className="border border-line rounded-md p-3.5 space-y-1">
              <div className="flex justify-between">
                <span className="font-semibold text-ink">Identity Confidence ({comps.identity_confidence.weight_pct}%)</span>
                <span className="font-mono font-semibold text-ink">+{comps.identity_confidence.contribution_points}</span>
              </div>
              <div className="text-[11px] text-ink-muted">{comps.identity_confidence.detail}</div>
            </div>

            <div className="border border-line rounded-md p-3.5 space-y-1">
              <div className="flex justify-between">
                <span className="font-semibold text-ink">Bayesian Reliability ({comps.reliability_estimate.weight_pct}%)</span>
                <span className="font-mono font-semibold text-ink">+{comps.reliability_estimate.contribution_points}</span>
              </div>
              <div className="text-[11px] font-mono text-ink-secondary">{comps.reliability_estimate.detail}</div>
              <div className="text-[10px] text-ink-subtle">Prior: {comps.reliability_estimate.prior}</div>
            </div>

            <div className="border border-line rounded-md p-3.5 space-y-1">
              <div className="flex justify-between">
                <span className="font-semibold text-ink">Task Quality ({comps.task_quality.weight_pct}%)</span>
                <span className="font-mono font-semibold text-ink">+{comps.task_quality.contribution_points}</span>
              </div>
              <div className="text-[11px] text-ink-muted">{comps.task_quality.detail}</div>
            </div>

            <div className="border border-line rounded-md p-3.5 space-y-1">
              <div className="flex justify-between">
                <span className="font-semibold text-ink">Capped Reputation ({comps.reputation.weight_pct}%)</span>
                <span className="font-mono font-semibold text-ink">+{comps.reputation.contribution_points}</span>
              </div>
              <div className="text-[11px] text-ink-muted">{comps.reputation.cap_note}</div>
            </div>

            <div className="md:col-span-2 border border-line rounded-lg p-3.5 flex items-center justify-between bg-surface-elevated">
              <div>
                <div className="font-semibold text-ink">Security Violation Penalty</div>
                <div className="text-[11px] text-ink-muted">
                  {comps.security_violation_penalty.violations} violation(s) × {comps.security_violation_penalty.penalty_per_violation} pts (max -{comps.security_violation_penalty.max_penalty})
                </div>
              </div>
              <div className="font-mono text-sm font-semibold text-red-700">
                -{comps.security_violation_penalty.deducted_points.toFixed(1)}
              </div>
            </div>
          </div>
        </Card>
      </div>

      {/* Receipts & Trust History */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <Card>
          <CardHeader title="Signed Trust Receipts" description="Immutable receipts produced by verified tasks." />
          {!receipts.length ? (
            <EmptyState
              icon={<FileCheck2 className="w-5 h-5" />}
              title="No receipts yet"
              description="Receipts are issued automatically when this agent completes verified task steps."
            />
          ) : (
            <div className="divide-y divide-line">
              {receipts.map((r) => (
                <button
                  key={r.id}
                  onClick={() => setSelectedReceipt(r)}
                  className="w-full text-left px-5 py-3 hover:bg-surface-elevated transition-colors flex items-center justify-between gap-3 cursor-pointer"
                >
                  <div>
                    <div className="text-xs font-mono font-medium text-ink">{r.id}</div>
                    <div className="text-[11px] text-ink-muted">
                      {humanize(r.step_key || "step")} · {formatDateTime(r.issued_at)}
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-xs text-emerald-700">
                      {r.reputation_change >= 0 ? "+" : ""}{r.reputation_change.toFixed(2)}
                    </span>
                    <Badge tone={r.signature_valid ? "success" : "danger"}>
                      {r.signature_valid ? "Signed" : "Invalid"}
                    </Badge>
                  </div>
                </button>
              ))}
            </div>
          )}
        </Card>

        <Card>
          <CardHeader title="Trust Score History" description="Evidence-linked score changes recorded by evaluators." />
          {!trust_events.length ? (
            <EmptyState icon={<ShieldCheck className="w-5 h-5" />} title="No score updates yet" description="Initial baseline trust is derived from the Bayesian prior." />
          ) : (
            <div className="divide-y divide-line max-h-80 overflow-y-auto">
              {trust_events.map((ev) => (
                <div key={ev.id} className="px-5 py-3 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-medium text-ink">{ev.reason}</span>
                    <span className={`font-mono font-semibold shrink-0 ${ev.delta >= 0 ? "text-emerald-700 dark:text-emerald-400" : "text-red-700 dark:text-red-400"}`}>
                      {ev.delta >= 0 ? "+" : ""}{ev.delta.toFixed(2)}
                    </span>
                  </div>
                  <div className="text-[11px] text-ink-muted mt-0.5 font-mono">
                    {ev.previous_score.toFixed(1)} → {ev.new_score.toFixed(1)} · {ev.evaluator}
                  </div>
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>

      {/* Security & Reviews */}
      {(security_events.length > 0 || reviews.length > 0) && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          {security_events.length > 0 && (
            <Card>
              <CardHeader title="Security Events Involving Agent" />
              <div className="divide-y divide-line">
                {security_events.map((ev) => (
                  <div key={ev.id} className="px-5 py-3 text-xs">
                    <div className="flex justify-between gap-2">
                      <span className="font-medium text-ink">{ev.title}</span>
                      <Badge tone={statusTone(ev.decision)}>{ev.decision}</Badge>
                    </div>
                    <p className="text-[11px] text-ink-muted mt-0.5">{ev.trust_consequence}</p>
                  </div>
                ))}
              </div>
            </Card>
          )}
          {reviews.length > 0 && (
            <Card>
              <CardHeader title="Peer Reviews Received" description="Unverified and Sybil reviews are capped or quarantined." />
              <div className="divide-y divide-line">
                {reviews.map((rev) => (
                  <div key={rev.id} className="px-5 py-3 text-xs">
                    <div className="flex justify-between gap-2">
                      <span className="font-medium text-ink">Rating {rev.rating.toFixed(1)} / 5.0</span>
                      <Badge tone={statusTone(rev.status)}>{humanize(rev.status)}</Badge>
                    </div>
                    <div className="text-[11px] text-ink-muted mt-0.5">
                      Weight: <span className="font-mono">{rev.effective_weight}</span> · {rev.flag_reason || rev.comment}
                    </div>
                  </div>
                ))}
              </div>
            </Card>
          )}
        </div>
      )}

      <ReceiptModal receipt={selectedReceipt} onClose={() => setSelectedReceipt(null)} />
    </div>
  );
}

