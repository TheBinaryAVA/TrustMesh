import React from "react";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api } from "../lib/api";
import {
  Badge,
  Card,
  CardHeader,
  ErrorBanner,
  LoadingRows,
  MetricTile,
  PageHeader,
  statusTone,
} from "../components/ui";
import { formatDateTime, humanize, trustColor } from "../lib/utils";

export function TrustAnalyticsPage() {
  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ["trust-analytics"],
    queryFn: api.trustAnalytics,
    refetchInterval: 8000,
  });

  if (isLoading) return <LoadingRows count={6} />;
  if (error || !data) {
    return (
      <div className="space-y-4">
        <PageHeader title="Trust Analytics" />
        <ErrorBanner message={error ? (error as Error).message : "Failed to load"} onRetry={() => refetch()} />
      </div>
    );
  }

  const rs = data.review_summary;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Trust Analytics"
        description="Evidence-based reputation, Bayesian reliability, peer review capping, and auditable trust score updates."
      />

      <Card className="px-5 py-3.5 bg-surface-elevated">
        <div className="text-[10px] uppercase tracking-wider text-ink-muted font-semibold mb-1">
          Active Trust Formula
        </div>
        <div className="font-mono text-xs text-ink">{data.formula}</div>
      </Card>

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <MetricTile label="Total Peer Reviews" value={rs.total} sub="Logged in network" />
        <MetricTile label="Verified Reviews" value={rs.accepted} sub="Weighted up to 15% cap" tone="success" />
        <MetricTile label="Sybil Flagged" value={rs.flagged_sybil} sub="0.0 effective weight" tone="danger" />
        <MetricTile label="Self-Reviews Blocked" value={rs.blocked_self} sub="Hard-blocked by policy" tone="danger" />
      </div>

      {/* Bar chart of current agent trust scores */}
      <Card>
        <CardHeader
          title="Agent Trust Score Comparison"
          description="Live 0–100 trust scores derived strictly from identity confidence, Bayesian reliability, task quality, capped reviews, and penalties."
        />
        <div className="p-5 h-72">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={data.leaderboard} margin={{ top: 8, right: 16, left: 0, bottom: 8 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1F2633" />
              <XAxis dataKey="name" tick={{ fontSize: 11, fill: "#94A3B8" }} />
              <YAxis domain={[0, 100]} tick={{ fontSize: 11, fill: "#94A3B8" }} />
              <Tooltip
                contentStyle={{
                  backgroundColor: "#11141B",
                  border: "1px solid #2E384B",
                  borderRadius: 6,
                  fontSize: 12,
                  color: "#F1F5F9",
                }}
              />
              <Bar dataKey="trust_score" name="Trust Score" fill="#2563EB" radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </Card>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
        <Card>
          <CardHeader title="Explainable Trust Leaderboard" description="Click any agent to open Explain Trust breakdown." />
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="bg-surface-elevated border-b border-line text-[10px] font-semibold uppercase text-ink-muted">
                  <th className="px-4 py-2.5">Agent</th>
                  <th className="px-3 py-2.5">Trust</th>
                  <th className="px-3 py-2.5">Reliability</th>
                  <th className="px-3 py-2.5">W / L</th>
                  <th className="px-3 py-2.5">Violations</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {data.leaderboard.map((a) => (
                  <tr key={a.id} className="hover:bg-surface-elevated transition-colors">
                    <td className="px-4 py-2.5">
                      <Link to={`/agents/${encodeURIComponent(a.id)}`} className="font-semibold text-ink hover:text-brand">
                        {a.name}
                      </Link>
                    </td>
                    <td className={`px-3 py-2.5 font-mono font-semibold ${trustColor(a.trust_score)}`}>
                      {a.trust_score.toFixed(1)}
                    </td>
                    <td className="px-3 py-2.5 font-mono">{(a.reliability_estimate * 100).toFixed(0)}%</td>
                    <td className="px-3 py-2.5 font-mono text-ink-muted">
                      {a.verified_successes} / {a.verified_failures}
                    </td>
                    <td className="px-3 py-2.5 font-mono">
                      {a.security_violations > 0 ? (
                        <Badge tone="danger">{a.security_violations}</Badge>
                      ) : (
                        <span className="text-ink-subtle">0</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>

        <Card>
          <CardHeader title="Recent Trust Score Changes" description="Every change records previous score, evaluator, and evidence." />
          <div className="divide-y divide-line max-h-96 overflow-y-auto">
            {data.trust_events.length === 0 ? (
              <div className="p-6 text-xs text-ink-muted text-center">No score transitions recorded yet.</div>
            ) : (
              data.trust_events.map((ev) => (
                <div key={ev.id} className="px-4 py-3 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-ink">{ev.agent_name}</span>
                    <span className={`font-mono font-semibold ${ev.delta >= 0 ? "text-emerald-700 dark:text-emerald-400" : "text-red-700 dark:text-red-400"}`}>
                      {ev.previous_score.toFixed(1)} → {ev.new_score.toFixed(1)} ({ev.delta >= 0 ? "+" : ""}{ev.delta.toFixed(1)})
                    </span>
                  </div>
                  <p className="text-[11px] text-ink-muted mt-0.5">{ev.reason}</p>
                  <div className="text-[10px] font-mono text-ink-subtle mt-0.5">
                    {humanize(ev.category)} · {formatDateTime(ev.created_at)}
                  </div>
                </div>
              ))
            )}
          </div>
        </Card>
      </div>
    </div>
  );
}

