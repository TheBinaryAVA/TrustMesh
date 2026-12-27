import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { KeyRound, RotateCcw, ShieldCheck } from "lucide-react";
import { api, getOperatorToken, setOperatorToken } from "../lib/api";
import { Badge, Button, Card, CardHeader, PageHeader } from "../components/ui";
import { humanize } from "../lib/utils";

export function SettingsPage() {
  const qc = useQueryClient();
  const [token, setToken] = useState(getOperatorToken());
  const [saved, setSaved] = useState(false);

  const { data: cfg } = useQuery({ queryKey: ["settings"], queryFn: api.settings });

  const resetMut = useMutation({
    mutationFn: api.resetDemo,
    onSuccess: () => {
      qc.invalidateQueries();
      window.alert("Demo network cleanly reset to 6 seeded agents.");
    },
  });

  const saveToken = () => {
    setOperatorToken(token);
    setSaved(true);
    setTimeout(() => setSaved(false), 1800);
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Settings & Security Policies"
        description="Environment configuration, operator token authentication, active policy invariants, and demo reset."
      />

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <Card>
          <CardHeader title="Environment & Runtime" description="Live backend configuration reported by /api/settings." />
          <div className="p-5 space-y-2.5 text-xs">
            {[
              ["Application", `${cfg?.app_name ?? "TrustMesh"} v${cfg?.version ?? "1.0.0"}`],
              ["Environment", cfg?.environment ?? "demo"],
              ["Demo Mode", cfg?.demo_mode ? "Enabled (Synthetic Data)" : "Disabled"],
              ["Database Dialect", cfg?.database_dialect ?? "sqlite"],
              ["Rate Limit", `${cfg?.rate_limit_per_minute ?? 240} req / min`],
              ["Operator Auth Required", cfg?.auth_required ? "Yes (Strict)" : "Optional in Demo Mode"],
              ["External LLM Enabled", cfg?.llm_enabled ? "Yes" : "No (100% Deterministic)"],
            ].map(([k, v]) => (
              <div key={k} className="flex justify-between gap-4 border-b border-line pb-2 last:border-0 last:pb-0">
                <span className="text-ink-muted">{k}</span>
                <span className="font-mono font-medium text-ink">{v}</span>
              </div>
            ))}
          </div>
        </Card>

        <Card>
          <CardHeader title="Operator Authentication Token" description="Sent as X-Operator-Token on protected operator mutations." />
          <div className="p-5 space-y-3 text-xs">
            <div className="flex gap-2">
              <input
                type="password"
                value={token}
                onChange={(e) => setToken(e.target.value)}
                placeholder="Optional in demo mode (default: trustmesh-demo-operator)"
                className="flex-1 px-3 py-2 border border-line rounded-md font-mono text-xs"
              />
              <Button variant="primary" onClick={saveToken}>
                <KeyRound className="w-3.5 h-3.5" /> {saved ? "Saved" : "Save"}
              </Button>
            </div>
            <p className="text-[11px] text-ink-muted">
              In production (<span className="font-mono">TRUSTMESH_ENV=production</span> or{" "}
              <span className="font-mono">TRUSTMESH_REQUIRE_AUTH=true</span>), all pause/resume/stop/approve/register/attack/reset endpoints enforce this header.
            </p>
            <div className="pt-3 border-t border-line flex items-center justify-between">
              <span className="text-ink-muted">Clean Demo Database Reset</span>
              <Button
                variant="danger"
                size="sm"
                onClick={() => {
                  if (window.confirm("Wipe all tasks, receipts, attacks, and re-seed the 6 demo agents?")) {
                    resetMut.mutate();
                  }
                }}
                disabled={resetMut.isPending}
              >
                <RotateCcw className="w-3.5 h-3.5" /> Reset Network
              </Button>
            </div>
          </div>
        </Card>
      </div>

      <Card>
        <CardHeader title="Enforced Security Policies" />
        <div className="p-5 grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3 text-xs">
          {cfg && Object.entries(cfg.security_policies).map(([k, v]) => (
            <div key={k} className="border border-line rounded-lg p-3 bg-surface-elevated">
              <div className="text-[10px] uppercase tracking-wider text-ink-muted mb-1">{humanize(k)}</div>
              <div className="font-medium text-ink">{String(v)}</div>
            </div>
          ))}
        </div>
      </Card>

      <Card className="p-5 text-xs space-y-2">
        <div className="flex items-center gap-2 font-semibold text-ink">
          <ShieldCheck className="w-4 h-4 text-brand" />
          Known Limitations & Design Tradeoffs
        </div>
        <ul className="list-disc pl-5 text-ink-muted space-y-1">
          {(cfg?.limitations || []).map((l, i) => (
            <li key={i}>{l}</li>
          ))}
        </ul>
      </Card>
    </div>
  );
}

