import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { KeyRound, Plus, Search, ShieldCheck, ShieldOff } from "lucide-react";
import { api } from "../lib/api";
import {
  Badge,
  Button,
  Card,
  EmptyState,
  ErrorBanner,
  LoadingRows,
  Modal,
  PageHeader,
  statusTone,
} from "../components/ui";
import { humanize, trustBarColor, trustColor } from "../lib/utils";

export function AgentsPage() {
  const qc = useQueryClient();
  const [search, setSearch] = useState("");
  const [capability, setCapability] = useState("");
  const [minTrust, setMinTrust] = useState(0);
  const [showRegister, setShowRegister] = useState(false);

  const [form, setForm] = useState({
    name: "",
    role_title: "Specialist Agent",
    description: "",
    owner: "External Node (Synthetic)",
    capabilities: "evidence_collection",
    permission_boundaries: "evidence:read",
  });
  const [formError, setFormError] = useState("");

  const { data: agents, isLoading, error, refetch } = useQuery({
    queryKey: ["agents", search, capability, minTrust],
    queryFn: () => api.agents({ search: search || undefined, capability: capability || undefined, min_trust: minTrust }),
  });

  const registerMutation = useMutation({
    mutationFn: () =>
      api.registerAgent({
        name: form.name.trim(),
        role_title: form.role_title.trim(),
        description: form.description.trim(),
        owner: form.owner.trim(),
        capabilities: form.capabilities.split(",").map((s) => s.trim()).filter(Boolean),
        permission_boundaries: form.permission_boundaries.split(",").map((s) => s.trim()).filter(Boolean),
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["agents"] });
      qc.invalidateQueries({ queryKey: ["overview"] });
      qc.invalidateQueries({ queryKey: ["network-graph"] });
      setShowRegister(false);
      setFormError("");
      setForm({
        name: "",
        role_title: "Specialist Agent",
        description: "",
        owner: "External Node (Synthetic)",
        capabilities: "evidence_collection",
        permission_boundaries: "evidence:read",
      });
    },
    onError: (err: Error) => setFormError(err.message),
  });

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (form.name.trim().length < 2 || form.description.trim().length < 10) {
      setFormError("Provide an agent name (2+ chars) and description (10+ chars).");
      return;
    }
    registerMutation.mutate();
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Agent Directory"
        description="Registered autonomous agents with Ed25519 public keys, capabilities, owners, and permission boundaries."
        actions={
          <Button variant="primary" onClick={() => setShowRegister(true)}>
            <Plus className="w-3.5 h-3.5" />
            Register Agent
          </Button>
        }
      />

      {/* Filters */}
      <Card className="p-4 flex flex-col md:flex-row gap-3 items-stretch md:items-center">
        <div className="relative flex-1">
          <Search className="w-3.5 h-3.5 text-ink-subtle absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search agents by name, role, or description..."
            className="w-full pl-8 pr-3 py-1.5 text-xs border border-line rounded-md bg-white focus:outline-none focus:ring-2 focus:ring-brand/20"
          />
        </div>
        <select
          value={capability}
          onChange={(e) => setCapability(e.target.value)}
          className="text-xs border border-line rounded-md px-3 py-1.5 bg-white"
        >
          <option value="">All capabilities</option>
          <option value="evidence_collection">Evidence Collection</option>
          <option value="evidence_validation">Evidence Validation</option>
          <option value="report_synthesis">Report Synthesis</option>
          <option value="risk_assessment">Risk Assessment</option>
        </select>
        <div className="flex items-center gap-2 text-xs text-ink-muted">
          <span>Min trust:</span>
          <input
            type="range"
            min={0}
            max={90}
            step={5}
            value={minTrust}
            onChange={(e) => setMinTrust(Number(e.target.value))}
            className="w-24 accent-brand"
          />
          <span className="font-mono text-ink w-7">{minTrust}</span>
        </div>
      </Card>

      {error && <ErrorBanner message={(error as Error).message} onRetry={() => refetch()} />}

      <Card className="overflow-hidden">
        {isLoading ? (
          <LoadingRows count={6} />
        ) : !agents?.length ? (
          <EmptyState
            icon={<Search className="w-5 h-5" />}
            title="No matching agents"
            description="Adjust filters or register a new autonomous agent."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="bg-slate-50 border-b border-line text-[10px] font-semibold uppercase tracking-wider text-ink-muted">
                  <th className="px-5 py-3">Agent</th>
                  <th className="px-4 py-3">Identity</th>
                  <th className="px-4 py-3">Capabilities</th>
                  <th className="px-4 py-3">Permissions</th>
                  <th className="px-4 py-3">Trust Score</th>
                  <th className="px-4 py-3">Reliability</th>
                  <th className="px-4 py-3">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line text-xs">
                {agents.map((agent) => (
                  <tr key={agent.id} className="hover:bg-slate-50/70 transition-colors">
                    <td className="px-5 py-3.5">
                      <Link to={`/agents/${encodeURIComponent(agent.id)}`} className="block group">
                        <div className="font-semibold text-ink group-hover:text-brand flex items-center gap-1.5">
                          {agent.name}
                          {agent.is_malicious_demo && <Badge tone="danger">Attack Lab</Badge>}
                        </div>
                        <div className="text-[11px] text-ink-muted">{agent.role_title}</div>
                      </Link>
                    </td>
                    <td className="px-4 py-3.5">
                      <div className="flex items-center gap-1.5">
                        {agent.identity_verified ? (
                          <ShieldCheck className="w-3.5 h-3.5 text-emerald-600" />
                        ) : (
                          <ShieldOff className="w-3.5 h-3.5 text-amber-600" />
                        )}
                        <span className="font-mono text-[11px] text-ink-secondary">{agent.key_fingerprint}</span>
                      </div>
                      <div className="text-[10px] text-ink-subtle mt-0.5">{agent.owner}</div>
                    </td>
                    <td className="px-4 py-3.5">
                      <div className="flex flex-wrap gap-1 max-w-[220px]">
                        {agent.capabilities.map((cap) => (
                          <Badge key={cap} tone="info">{humanize(cap)}</Badge>
                        ))}
                      </div>
                    </td>
                    <td className="px-4 py-3.5">
                      <Badge tone={statusTone(agent.permission_level)}>{agent.permission_level}</Badge>
                    </td>
                    <td className="px-4 py-3.5">
                      <div className="flex items-center gap-2 min-w-[100px]">
                        <span className={`font-mono font-semibold w-9 ${trustColor(agent.trust_score)}`}>
                          {agent.trust_score.toFixed(1)}
                        </span>
                        <div className="flex-1 h-1.5 bg-slate-100 rounded-full overflow-hidden">
                          <div
                            className={`h-full rounded-full ${trustBarColor(agent.trust_score)}`}
                            style={{ width: `${Math.max(2, Math.min(100, agent.trust_score))}%` }}
                          />
                        </div>
                      </div>
                    </td>
                    <td className="px-4 py-3.5 font-mono text-ink-secondary">
                      {(agent.reliability_estimate * 100).toFixed(0)}%
                      <span className="text-[10px] text-ink-subtle ml-1">
                        ({agent.verified_successes}/{agent.verified_successes + agent.verified_failures})
                      </span>
                    </td>
                    <td className="px-4 py-3.5">
                      <Badge tone={statusTone(agent.status)}>{humanize(agent.status)}</Badge>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <Modal
        open={showRegister}
        onClose={() => setShowRegister(false)}
        title="Register New Autonomous Agent"
        subtitle="Generates a fresh Ed25519 keypair. New agents start with bounded Bayesian prior trust (never unrestricted)."
      >
        <form onSubmit={handleSubmit} className="space-y-4 text-xs">
          {formError && <ErrorBanner message={formError} />}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block font-medium text-ink mb-1">Agent Name</label>
              <input
                required
                value={form.name}
                onChange={(e) => setForm({ ...form, name: e.target.value })}
                placeholder="e.g. Helios"
                className="w-full px-3 py-2 border border-line rounded-md"
              />
            </div>
            <div>
              <label className="block font-medium text-ink mb-1">Role Title</label>
              <input
                value={form.role_title}
                onChange={(e) => setForm({ ...form, role_title: e.target.value })}
                className="w-full px-3 py-2 border border-line rounded-md"
              />
            </div>
          </div>
          <div>
            <label className="block font-medium text-ink mb-1">Description</label>
            <textarea
              required
              rows={2}
              value={form.description}
              onChange={(e) => setForm({ ...form, description: e.target.value })}
              placeholder="Describe the agent's task responsibilities and verification role."
              className="w-full px-3 py-2 border border-line rounded-md"
            />
          </div>
          <div>
            <label className="block font-medium text-ink mb-1">Synthetic Owner</label>
            <input
              required
              value={form.owner}
              onChange={(e) => setForm({ ...form, owner: e.target.value })}
              className="w-full px-3 py-2 border border-line rounded-md"
            />
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block font-medium text-ink mb-1">Capabilities (comma-separated)</label>
              <input
                value={form.capabilities}
                onChange={(e) => setForm({ ...form, capabilities: e.target.value })}
                className="w-full px-3 py-2 border border-line rounded-md font-mono"
              />
            </div>
            <div>
              <label className="block font-medium text-ink mb-1">Permissions (comma-separated)</label>
              <input
                value={form.permission_boundaries}
                onChange={(e) => setForm({ ...form, permission_boundaries: e.target.value })}
                className="w-full px-3 py-2 border border-line rounded-md font-mono"
              />
            </div>
          </div>
          <div className="flex items-center justify-between pt-2 border-t border-line">
            <span className="text-[11px] text-ink-muted inline-flex items-center gap-1">
              <KeyRound className="w-3.5 h-3.5" /> Private key stored only in local demo vault
            </span>
            <div className="flex gap-2">
              <Button type="button" variant="secondary" onClick={() => setShowRegister(false)}>
                Cancel
              </Button>
              <Button type="submit" variant="primary" disabled={registerMutation.isPending}>
                {registerMutation.isPending ? "Registering..." : "Create Identity"}
              </Button>
            </div>
          </div>
        </form>
      </Modal>
    </div>
  );
}

