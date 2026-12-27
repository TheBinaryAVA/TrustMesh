import React from "react";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import {
  ArrowRight,
  Bot,
  CheckCircle2,
  FileCheck2,
  GitBranch,
  PlayCircle,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { api } from "../lib/api";
import {
  Badge,
  Button,
  Card,
  CardHeader,
  EmptyState,
  ErrorBanner,
  LoadingRows,
  MetricTile,
  PageHeader,
  statusTone,
} from "../components/ui";
import { NetworkGraph } from "../components/network/NetworkGraph";
import { formatTime, humanize, truncateHash } from "../lib/utils";

export function OverviewPage() {
  const {
    data: overview,
    isLoading,
    error,
    refetch,
  } = useQuery({
    queryKey: ["overview"],
    queryFn: api.overview,
    refetchInterval: 8000,
  });

  const { data: graph } = useQuery({
    queryKey: ["network-graph"],
    queryFn: () => api.networkGraph(),
    refetchInterval: 8000,
  });

  if (error) {
    return (
      <div className="space-y-4">
        <PageHeader title="Network Overview" description="Real-time health, trust, and coordination status." />
        <ErrorBanner message={(error as Error).message} onRetry={() => refetch()} />
      </div>
    );
  }

  const m = overview?.metrics;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Network Overview"
        description="Live identity verification, autonomous collaboration, trust receipts, and security telemetry."
        actions={
          <>
            <Link to="/story">
              <Button variant="primary">
                <PlayCircle className="w-3.5 h-3.5" />
                Guided Network Story
              </Button>
            </Link>
            <Link to="/security">
              <Button variant="secondary">
                <ShieldAlert className="w-3.5 h-3.5" />
                Open Attack Lab
              </Button>
            </Link>
          </>
        }
      />

      {/* Metric strip */}
      <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3">
        <MetricTile
          label="Registered Agents"
          value={m?.registered_agents ?? "—"}
          sub={`${m?.quarantined_agents ?? 0} quarantined`}
          icon={<Bot className="w-4 h-4" />}
        />
        <MetricTile
          label="Verified Identities"
          value={m?.verified_identities ?? "—"}
          sub="Ed25519 keys"
          tone="success"
          icon={<ShieldCheck className="w-4 h-4" />}
        />
        <MetricTile
          label="Avg Trust Score"
          value={m ? `${m.average_trust_score}` : "—"}
          sub="0–100 Bayesian scale"
          tone="info"
        />
        <MetricTile
          label="Active Tasks"
          value={m?.active_tasks ?? "—"}
          sub={`${m?.pending_approvals ?? 0} awaiting approval`}
          icon={<GitBranch className="w-4 h-4" />}
        />
        <MetricTile
          label="Trust Receipts"
          value={m?.receipts_issued ?? "—"}
          sub={`${m?.completed_tasks ?? 0} completed tasks`}
          icon={<FileCheck2 className="w-4 h-4" />}
        />
        <MetricTile
          label="Security Events"
          value={m?.security_events ?? "—"}
          sub={m?.audit_chain_valid ? "Audit chain intact" : "Chain alert"}
          tone={m && m.security_events > 0 ? "danger" : "default"}
          icon={<ShieldAlert className="w-4 h-4" />}
        />
      </div>

      {/* Main grid: Live Network Graph + Audit Integrity */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
        <Card className="xl:col-span-2 overflow-hidden">
          <CardHeader
            title="Live Agent Trust Graph"
            description="Nodes reflect real registered agents, Ed25519 verification state, and trust scores. Edges come strictly from verified collaborations."
            action={
              <Link to="/agents" className="text-xs font-medium text-brand hover:underline inline-flex items-center gap-1">
                Directory <ArrowRight className="w-3 h-3" />
              </Link>
            }
          />
          {graph ? <NetworkGraph data={graph} height={330} /> : <LoadingRows count={5} />}
        </Card>

        <Card className="flex flex-col">
          <CardHeader
            title="Audit Chain Status"
            description="SHA-256 hash-linked local audit log."
            action={
              <Badge tone={m?.audit_chain_valid ? "success" : "danger"}>
                <CheckCircle2 className="w-3 h-3" />
                {m?.audit_chain_valid ? "Valid" : "Broken"}
              </Badge>
            }
          />
          <div className="p-4 border-b border-line bg-canvas/60 space-y-1.5 text-xs">
            <div className="flex justify-between">
              <span className="text-ink-muted">Chained Events</span>
              <span className="font-mono font-semibold text-ink">{m?.audit_chain_length ?? "—"}</span>
            </div>
            <div className="flex justify-between gap-2">
              <span className="text-ink-muted shrink-0">Head Hash</span>
              <span className="font-mono text-[11px] text-ink truncate">
                {truncateHash(overview?.audit_head_hash, 12, 8)}
              </span>
            </div>
          </div>
          <div className="divide-y divide-line overflow-y-auto max-h-[250px] flex-1">
            {isLoading && <LoadingRows count={4} />}
            {overview?.recent_activity.slice(0, 8).map((ev) => (
              <div key={ev.event_id} className="px-4 py-2.5 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-medium text-ink truncate">{humanize(ev.event_type)}</span>
                  <span className="text-[10px] font-mono text-ink-subtle shrink-0">{formatTime(ev.created_at)}</span>
                </div>
                <p className="text-[11px] text-ink-muted mt-0.5 line-clamp-1">{ev.summary}</p>
              </div>
            ))}
          </div>
        </Card>
      </div>

      {/* Bottom split: Recent Tasks & Security Events */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <Card>
          <CardHeader
            title="Recent Tasks"
            description="Autonomous discovery and dependency-enforced workflows."
            action={
              <Link to="/tasks" className="text-xs font-medium text-brand hover:underline">
                View all
              </Link>
            }
          />
          {!overview?.recent_tasks.length ? (
            <EmptyState
              icon={<GitBranch className="w-5 h-5" />}
              title="No tasks created yet"
              description="Launch the simulated cybersecurity incident task to see Atlas, Cipher, and Nova collaborate."
              action={
                <Link to="/tasks">
                  <Button variant="primary" size="sm">Create Incident Task</Button>
                </Link>
              }
            />
          ) : (
            <div className="divide-y divide-line">
              {overview.recent_tasks.map((task) => (
                <Link
                  key={task.id}
                  to={`/tasks/${encodeURIComponent(task.id)}`}
                  className="flex items-center justify-between gap-4 px-5 py-3 hover:bg-white/[0.03] transition-colors"
                >
                  <div className="min-w-0">
                    <div className="text-xs font-medium text-ink truncate">{task.title}</div>
                    <div className="text-[11px] font-mono text-ink-muted mt-0.5">
                      {task.id} · threshold ≥ {task.trust_threshold}
                    </div>
                  </div>
                  <Badge tone={statusTone(task.status)}>{humanize(task.status)}</Badge>
                </Link>
              ))}
            </div>
          )}
        </Card>

        <Card>
          <CardHeader
            title="Recent Security Events"
            description="Impersonation rejections, Sybil clusters, and bad-work flags."
            action={
              <Link to="/security" className="text-xs font-medium text-brand hover:underline">
                Attack Lab
              </Link>
            }
          />
          {!overview?.recent_security_events.length ? (
            <EmptyState
              icon={<ShieldCheck className="w-5 h-5" />}
              title="No security incidents logged"
              description="Run the executable Attack Lab to test impersonation, Sybil reviews, and bad work defenses."
              action={
                <Link to="/security">
                  <Button variant="secondary" size="sm">Run Attacks</Button>
                </Link>
              }
            />
          ) : (
            <div className="divide-y divide-line">
              {overview.recent_security_events.map((ev) => (
                <div key={ev.id} className="px-5 py-3">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-medium text-ink truncate">{ev.title}</span>
                    <Badge tone={statusTone(ev.decision)}>{ev.decision}</Badge>
                  </div>
                  <p className="text-[11px] text-ink-muted mt-0.5">{ev.trust_consequence}</p>
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}

