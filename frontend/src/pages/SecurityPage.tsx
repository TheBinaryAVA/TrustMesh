import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  CheckCircle2,
  Fingerprint,
  Link2,
  ShieldAlert,
  ShieldCheck,
  Users,
  XOctagon,
} from "lucide-react";
import { api } from "../lib/api";
import type { AttackResult } from "../types";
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
import { formatDateTime, humanize, truncateHash } from "../lib/utils";

export function SecurityPage() {
  const qc = useQueryClient();
  const [latestResult, setLatestResult] = useState<AttackResult | null>(null);
  const [tamperOutput, setTamperOutput] = useState<{
    baseline_valid: boolean;
    tamper_detected: boolean;
    tampered_event_id: string;
    note: string;
  } | null>(null);
  const [attackErr, setAttackErr] = useState("");

  const { data: events } = useQuery({
    queryKey: ["security-events"],
    queryFn: api.securityEvents,
    refetchInterval: 6000,
  });

  const { data: auditVerify, refetch: refetchAudit } = useQuery({
    queryKey: ["audit-verify"],
    queryFn: api.verifyAudit,
    refetchInterval: 8000,
  });

  const { data: auditEvents } = useQuery({
    queryKey: ["audit-events"],
    queryFn: () => api.auditEvents(25),
    refetchInterval: 8000,
  });

  const invalidateAll = () => {
    setAttackErr("");
    qc.invalidateQueries({ queryKey: ["security-events"] });
    qc.invalidateQueries({ queryKey: ["audit-verify"] });
    qc.invalidateQueries({ queryKey: ["audit-events"] });
    qc.invalidateQueries({ queryKey: ["overview"] });
    qc.invalidateQueries({ queryKey: ["agents"] });
    qc.invalidateQueries({ queryKey: ["trust-analytics"] });
    qc.invalidateQueries({ queryKey: ["network-graph"] });
  };

  const impMut = useMutation({
    mutationFn: api.runAttackImpersonation,
    onSuccess: (res) => { setLatestResult(res); invalidateAll(); },
    onError: (e: Error) => setAttackErr(e.message),
  });

  const sybilMut = useMutation({
    mutationFn: api.runAttackSybil,
    onSuccess: (res) => { setLatestResult(res); invalidateAll(); },
    onError: (e: Error) => setAttackErr(e.message),
  });

  const badWorkMut = useMutation({
    mutationFn: api.runAttackBadWork,
    onSuccess: (res) => { setLatestResult(res); invalidateAll(); },
    onError: (e: Error) => setAttackErr(e.message),
  });

  const tamperMut = useMutation({
    mutationFn: api.runTamperCheck,
    onSuccess: (res) => { setTamperOutput(res); refetchAudit(); },
    onError: (e: Error) => setAttackErr(e.message),
  });

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security & Executable Attack Lab"
        description="Run deterministic live attacks against actual backend services: Ed25519 forgery, Sybil review inflation, fabricated work, and audit tampering."
      />

      {attackErr && <ErrorBanner message={attackErr} />}

      {/* 3 Core Attack Cards */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <Card className="p-5 flex flex-col justify-between gap-4">
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <div className="w-8 h-8 rounded-md bg-red-50 text-red-700 flex items-center justify-center">
                <Fingerprint className="w-4 h-4" />
              </div>
              <Badge tone="danger">Attack 1</Badge>
            </div>
            <h3 className="text-sm font-semibold text-ink">Impersonation Attack</h3>
            <p className="text-xs text-ink-muted">
              Rogue agent <strong>Phantom</strong> submits work claiming Atlas's identity signed with the wrong Ed25519 key.
            </p>
          </div>
          <Button variant="danger" onClick={() => impMut.mutate()} disabled={impMut.isPending}>
            {impMut.isPending ? "Executing..." : "Run Impersonation Attack"}
          </Button>
        </Card>

        <Card className="p-5 flex flex-col justify-between gap-4">
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <div className="w-8 h-8 rounded-md bg-amber-50 text-amber-700 flex items-center justify-center">
                <Users className="w-4 h-4" />
              </div>
              <Badge tone="warning">Attack 2</Badge>
            </div>
            <h3 className="text-sm font-semibold text-ink">Fake Reviews / Sybil Cluster</h3>
            <p className="text-xs text-ink-muted">
              Self-review + 3 unverified sockpuppets (Echo-1..3) flood 5-star ratings without verified collaboration.
            </p>
          </div>
          <Button variant="secondary" onClick={() => sybilMut.mutate()} disabled={sybilMut.isPending}>
            {sybilMut.isPending ? "Executing..." : "Run Sybil Review Attack"}
          </Button>
        </Card>

        <Card className="p-5 flex flex-col justify-between gap-4">
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <div className="w-8 h-8 rounded-md bg-blue-50 text-blue-700 flex items-center justify-center">
                <XOctagon className="w-4 h-4" />
              </div>
              <Badge tone="info">Attack 3</Badge>
            </div>
            <h3 className="text-sm font-semibold text-ink">Bad Work / Fabricated Evidence</h3>
            <p className="text-xs text-ink-muted">
              Agent <strong>Mirage</strong> submits fake evidence IDs (EV-999) and hallucinated IOCs to test independent validation.
            </p>
          </div>
          <Button variant="secondary" onClick={() => badWorkMut.mutate()} disabled={badWorkMut.isPending}>
            {badWorkMut.isPending ? "Executing..." : "Run Bad Work Attack"}
          </Button>
        </Card>
      </div>

      {/* Live Attack Trace */}
      {latestResult && (
        <Card className="border-slate-300">
          <CardHeader
            title={`Attack Execution Trace · ${latestResult.title}`}
            description="Actual response from TrustMesh backend security boundaries."
            action={
              <Badge tone={latestResult.blocked ? "success" : "danger"}>
                {latestResult.blocked ? "DEFENSE HELD · BLOCKED" : "CHECK REQUIRED"}
              </Badge>
            }
          />
          <div className="p-5 grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3 text-xs">
            {[
              ["1. Attacker Action", latestResult.steps.attacker_action],
              ["2. Defense Boundary", latestResult.steps.defense],
              ["3. Verification Check", latestResult.steps.verification],
              ["4. Decision", latestResult.steps.decision],
              ["5. Trust Consequence", latestResult.steps.trust_consequence],
              ["6. Audit Evidence", latestResult.steps.audit_evidence],
            ].map(([label, text]) => (
              <div key={label} className="border border-line rounded-lg p-3 bg-surface-elevated">
                <div className="text-[10px] font-semibold uppercase tracking-wider text-ink-muted mb-1">{label}</div>
                <p className="text-ink leading-relaxed">{text}</p>
              </div>
            ))}
          </div>
        </Card>
      )}

      {/* Audit Chain Verification */}
      <Card>
        <CardHeader
          title="Tamper-Evident Audit Chain"
          description={auditVerify?.limitation_note || "SHA-256 hash-linked audit log."}
          action={
            <div className="flex items-center gap-2">
              <Badge tone={auditVerify?.valid ? "success" : "danger"}>
                {auditVerify?.valid ? (
                  <><CheckCircle2 className="w-3 h-3" /> Chain Valid ({auditVerify.total_events})</>
                ) : (
                  <><AlertTriangle className="w-3 h-3" /> Tamper Detected</>
                )}
              </Badge>
              <Button size="sm" variant="secondary" onClick={() => tamperMut.mutate()} disabled={tamperMut.isPending}>
                <Link2 className="w-3.5 h-3.5" /> Test Tamper Detection
              </Button>
            </div>
          }
        />
        {tamperOutput && (
          <div className="px-5 py-3 bg-amber-50 dark:bg-amber-950/40 border-b border-amber-200 dark:border-amber-800/60 text-xs text-amber-900 dark:text-amber-200">
            <strong>Tamper test result:</strong> Baseline valid={String(tamperOutput.baseline_valid)},{" "}
            Tamper detected={String(tamperOutput.tamper_detected)} on event{" "}
            <span className="font-mono">{tamperOutput.tampered_event_id}</span>. {tamperOutput.note}
          </div>
        )}
        <div className="overflow-x-auto max-h-72 overflow-y-auto">
          <table className="w-full text-left text-xs">
            <thead className="sticky top-0 bg-surface-elevated border-b border-line text-[10px] uppercase text-ink-muted">
              <tr>
                <th className="px-4 py-2">#</th>
                <th className="px-3 py-2">Event</th>
                <th className="px-3 py-2">Actor</th>
                <th className="px-3 py-2">Prev Hash</th>
                <th className="px-3 py-2">Event Hash</th>
                <th className="px-3 py-2">Time</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {(auditEvents || []).map((ev) => (
                <tr key={ev.event_id} className="hover:bg-surface-elevated transition-colors">
                  <td className="px-4 py-2 font-mono text-ink-subtle">{ev.seq}</td>
                  <td className="px-3 py-2">
                    <div className="font-medium text-ink">{humanize(ev.event_type)}</div>
                    <div className="text-[11px] text-ink-muted truncate max-w-md">{ev.summary}</div>
                  </td>
                  <td className="px-3 py-2 font-mono text-[11px]">{ev.actor}</td>
                  <td className="px-3 py-2 font-mono text-[11px] text-ink-subtle">{truncateHash(ev.previous_hash, 6, 4)}</td>
                  <td className="px-3 py-2 font-mono text-[11px] text-ink">{truncateHash(ev.event_hash, 6, 4)}</td>
                  <td className="px-3 py-2 text-[11px] text-ink-muted whitespace-nowrap">{formatDateTime(ev.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>

      {/* Security Event Log */}
      <Card>
        <CardHeader title="Security Event Viewer" description="All blocked, rejected, and flagged security incidents." />
        {!events?.length ? (
          <EmptyState
            icon={<ShieldCheck className="w-5 h-5" />}
            title="No security events yet"
            description="Trigger any of the three attacks above to generate verifiable security evidence."
          />
        ) : (
          <div className="divide-y divide-line">
            {events.map((ev) => (
              <div key={ev.id} className="px-5 py-3.5 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <ShieldAlert className="w-3.5 h-3.5 text-red-600 shrink-0" />
                    <span className="font-semibold text-ink">{ev.title}</span>
                    <Badge tone={statusTone(ev.severity)}>{ev.severity}</Badge>
                    <Badge tone={statusTone(ev.decision)}>{ev.decision}</Badge>
                  </div>
                  <span className="text-[11px] font-mono text-ink-subtle">{formatDateTime(ev.created_at)}</span>
                </div>
                <p className="text-ink-muted mt-1">{ev.description}</p>
                <p className="text-[11px] font-medium text-ink-secondary mt-1">Consequence: {ev.trust_consequence}</p>
              </div>
            ))}
          </div>
        )}
      </Card>
    </div>
  );
}

