import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate } from "react-router-dom";
import { ArrowRight, GitBranch, Plus } from "lucide-react";
import { api } from "../lib/api";
import {
  Badge,
  Button,
  Card,
  EmptyState,
  ErrorBanner,
  LoadingRows,
  PageHeader,
  statusTone,
} from "../components/ui";
import { formatDateTime, humanize } from "../lib/utils";

export function TasksPage() {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const [sensitivity, setSensitivity] = useState<"high" | "medium" | "low">("high");
  const [trustThreshold, setTrustThreshold] = useState(55);

  const { data: tasks, isLoading, error, refetch } = useQuery({
    queryKey: ["tasks"],
    queryFn: api.tasks,
    refetchInterval: 6000,
  });

  const createMutation = useMutation({
    mutationFn: () =>
      api.createTask({
        sensitivity,
        trust_threshold: trustThreshold,
      }),
    onSuccess: (task) => {
      qc.invalidateQueries({ queryKey: ["tasks"] });
      qc.invalidateQueries({ queryKey: ["overview"] });
      qc.invalidateQueries({ queryKey: ["approvals"] });
      navigate(`/tasks/${encodeURIComponent(task.id)}`);
    },
  });

  return (
    <div className="space-y-6">
      <PageHeader
        title="Tasks & Workflows"
        description="Create the simulated cybersecurity incident task, inspect autonomous discovery, and run dependency-enforced collaboration."
      />

      {/* Task launcher */}
      <Card className="p-5 flex flex-col lg:flex-row lg:items-end justify-between gap-4">
        <div className="space-y-1 max-w-2xl">
          <div className="text-xs font-semibold text-ink">
            Simulated Cybersecurity Incident · INC-2026-0418
          </div>
          <p className="text-xs text-ink-muted">
            "Create a reliable incident response plan for a simulated cybersecurity incident using supplied synthetic evidence."
            Discovery automatically ranks and selects agents for Evidence Collection, Independent Validation, and Plan Synthesis.
          </p>
        </div>

        <div className="flex flex-wrap items-end gap-3 shrink-0">
          <div>
            <label className="block text-[10px] uppercase tracking-wider text-ink-muted mb-1">Sensitivity</label>
            <select
              value={sensitivity}
              onChange={(e) => setSensitivity(e.target.value as "high" | "medium" | "low")}
              className="text-xs border border-line-strong rounded-lg px-3 py-2 bg-surface"
            >
              <option value="high">High (Approval Required)</option>
              <option value="medium">Medium</option>
              <option value="low">Low (Auto-ready)</option>
            </select>
          </div>
          <div>
            <label className="block text-[10px] uppercase tracking-wider text-ink-muted mb-1">Min Trust</label>
            <input
              type="number"
              min={0}
              max={95}
              value={trustThreshold}
              onChange={(e) => setTrustThreshold(Number(e.target.value))}
              className="w-20 text-xs font-mono border border-line-strong rounded-lg px-3 py-2 bg-surface"
            />
          </div>
          <Button variant="primary" onClick={() => createMutation.mutate()} disabled={createMutation.isPending}>
            <Plus className="w-3.5 h-3.5" />
            {createMutation.isPending ? "Discovering..." : "Create & Discover Team"}
          </Button>
        </div>
      </Card>

      {error && <ErrorBanner message={(error as Error).message} onRetry={() => refetch()} />}
      {createMutation.error && <ErrorBanner message={(createMutation.error as Error).message} />}

      <Card>
        {isLoading ? (
          <LoadingRows count={4} />
        ) : !tasks?.length ? (
          <EmptyState
            icon={<GitBranch className="w-5 h-5" />}
            title="No tasks yet"
            description="Click 'Create & Discover Team' above to start a real 3-agent incident response workflow."
          />
        ) : (
          <div className="divide-y divide-line">
            {tasks.map((task) => {
              const completed = task.steps.filter((s) => s.status === "completed").length;
              return (
                <Link
                  key={task.id}
                  to={`/tasks/${encodeURIComponent(task.id)}`}
                  className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 px-5 py-4 hover:bg-surface-elevated transition-colors"
                >
                  <div className="min-w-0 space-y-1">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="text-sm font-semibold text-ink">{task.title}</span>
                      <Badge tone={statusTone(task.status)}>{humanize(task.status)}</Badge>
                    </div>
                    <div className="text-xs text-ink-muted font-mono">
                      {task.id} · {completed}/{task.steps.length} steps verified · threshold ≥ {task.trust_threshold} · {formatDateTime(task.created_at)}
                    </div>
                    <div className="flex flex-wrap gap-2 pt-1">
                      {task.steps.map((s) => (
                        <span key={s.id} className="text-[11px] text-ink-secondary bg-surface-subtle border border-line px-2 py-0.5 rounded-md">
                          {s.step_order}. {s.assigned_agent_name || "Unassigned"} ({humanize(s.status)})
                        </span>
                      ))}
                    </div>
                  </div>
                  <ArrowRight className="w-4 h-4 text-ink-subtle shrink-0" />
                </Link>
              );
            })}
          </div>
        )}
      </Card>
    </div>
  );
}

