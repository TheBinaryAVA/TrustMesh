import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, FileBadge, Globe, ShieldAlert, Upload, XCircle } from "lucide-react";
import { api } from "../lib/api";
import { Badge, Button, Card, CardHeader, ErrorBanner, PageHeader, statusTone } from "../components/ui";
import { formatDateTime, truncateHash } from "../lib/utils";

export function PassportsPage() {
  const qc = useQueryClient();
  const [agentId, setAgentId] = useState("agt-atlas");
  const [exportedJson, setExportedJson] = useState("");
  const [importReport, setImportReport] = useState<Awaited<ReturnType<typeof api.importPassport>> | null>(null);
  const [err, setErr] = useState("");

  const { data: agents } = useQuery({ queryKey: ["agents"], queryFn: () => api.agents() });
  const { data: issuers } = useQuery({ queryKey: ["passport-issuers"], queryFn: api.passportIssuers });
  const { data: passports } = useQuery({ queryKey: ["passports"], queryFn: api.passports, refetchInterval: 6000 });

  const exportMut = useMutation({
    mutationFn: (usePartner: boolean) =>
      usePartner ? api.exportPartnerDemoPassport(agentId) : api.exportPassport(agentId),
    onSuccess: (res) => {
      setErr("");
      setExportedJson(JSON.stringify(res, null, 2));
      setImportReport(null);
      qc.invalidateQueries({ queryKey: ["passports"] });
    },
    onError: (e: Error) => setErr(e.message),
  });

  const importMut = useMutation({
    mutationFn: () => {
      const parsed = JSON.parse(exportedJson);
      return api.importPassport(parsed, agentId);
    },
    onSuccess: (res) => {
      setErr("");
      setImportReport(res);
      qc.invalidateQueries({ queryKey: ["passports"] });
      qc.invalidateQueries({ queryKey: ["agents"] });
    },
    onError: (e: Error) => setErr(e.message),
  });

  const tamperPayload = () => {
    try {
      const parsed = JSON.parse(exportedJson);
      if (parsed?.passport?.outcome_summary) {
        parsed.passport.outcome_summary.verified_successes = 999;
      }
      setExportedJson(JSON.stringify(parsed, null, 2));
    } catch {
      setErr("Invalid JSON — export a passport first.");
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Trust Passports"
        description="Portable, canonically serialized, Ed25519-signed evidence credentials. Receiving networks verify signatures and evaluate locally — never copying external scores blindly."
      />

      {err && <ErrorBanner message={err} />}

      {/* Two-Network Export & Import Demo */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
        <Card>
          <CardHeader
            title="1. Export Signed Trust Passport"
            description="Bundles agent public key, signed receipts, hashes, timestamps, expiry, and issuer signature."
          />
          <div className="p-5 space-y-4 text-xs">
            <div className="flex flex-wrap gap-2 items-end">
              <div className="flex-1 min-w-[200px]">
                <label className="block text-[10px] uppercase tracking-wider text-ink-muted mb-1">Subject Agent</label>
                <select
                  value={agentId}
                  onChange={(e) => setAgentId(e.target.value)}
                  className="w-full px-3 py-2 rounded-md border"
                >
                  {(agents || []).map((a) => (
                    <option key={a.id} value={a.id}>{a.name} ({a.id})</option>
                  ))}
                </select>
              </div>
              <Button variant="secondary" onClick={() => exportMut.mutate(false)} disabled={exportMut.isPending}>
                <FileBadge className="w-3.5 h-3.5" /> Export Local
              </Button>
              <Button variant="primary" onClick={() => exportMut.mutate(true)} disabled={exportMut.isPending}>
                <Globe className="w-3.5 h-3.5" /> Two-Network Demo (Aegis Peer)
              </Button>
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <label className="text-[10px] uppercase tracking-wider text-ink-muted">Portable Passport Envelope (JSON)</label>
                {exportedJson && (
                  <button
                    onClick={tamperPayload}
                    className="text-[11px] text-amber-700 dark:text-amber-400 hover:underline cursor-pointer font-medium"
                  >
                    Simulate Tampering (set successes = 999)
                  </button>
                )}
              </div>
              <textarea
                rows={11}
                value={exportedJson}
                onChange={(e) => setExportedJson(e.target.value)}
                placeholder="Click Export above or paste a signed Trust Passport JSON envelope..."
                className="w-full px-3 py-2 rounded-md border font-mono text-[11px]"
              />
            </div>

            <Button
              variant="success"
              onClick={() => importMut.mutate()}
              disabled={!exportedJson.trim() || importMut.isPending}
              className="w-full"
            >
              <Upload className="w-3.5 h-3.5" />
              {importMut.isPending ? "Verifying Signatures..." : "2. Verify & Import Evidence Into Local Network"}
            </Button>
          </div>
        </Card>

        {/* Verification Report */}
        <Card className="flex flex-col">
          <CardHeader
            title="Import Verification Report"
            description="Every cryptographic, expiry, revocation, and duplicate check executed strictly on the backend."
            action={
              importReport ? (
                <Badge tone={statusTone(importReport.verification_status)}>
                  {importReport.verification_status.toUpperCase()}
                </Badge>
              ) : undefined
            }
          />
          <div className="p-5 flex-1 text-xs space-y-4">
            {!importReport ? (
              <div className="h-full flex flex-col items-center justify-center text-center text-ink-muted py-12">
                <ShieldAlert className="w-6 h-6 mb-2 text-ink-subtle" />
                <p>Export a passport (or click <strong>Two-Network Demo</strong>), optionally tamper with it, then click <strong>Verify & Import</strong>.</p>
              </div>
            ) : (
              <>
                <div className="grid grid-cols-2 gap-3">
                  <div className="bg-canvas border border-line rounded p-3">
                    <div className="text-[10px] uppercase text-ink-subtle">Accepted Receipts</div>
                    <div className="text-xl font-mono font-semibold text-emerald-700 dark:text-emerald-400 mt-0.5">
                      {importReport.accepted_receipt_count}
                    </div>
                  </div>
                  <div className="bg-surface-elevated border border-line rounded-lg p-3">
                    <div className="text-[10px] uppercase text-ink-subtle">Rejected Receipts</div>
                    <div className="text-xl font-mono font-semibold text-red-700 dark:text-red-400 mt-0.5">
                      {importReport.rejected_receipt_count}
                    </div>
                  </div>
                </div>

                <div className="space-y-2">
                  {importReport.checks.map((c, i) => (
                    <div key={i} className="flex items-start gap-2 border border-line rounded p-2.5 bg-canvas">
                      {c.passed ? (
                        <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
                      ) : (
                        <XCircle className="w-4 h-4 text-red-600 dark:text-red-400 shrink-0 mt-0.5" />
                      )}
                      <div>
                        <div className="font-semibold text-ink">{c.check}</div>
                        <div className="text-[11px] text-ink-muted">{c.detail}</div>
                      </div>
                    </div>
                  ))}
                </div>

                <div className="text-[11px] text-blue-800 dark:text-blue-300 bg-blue-50 dark:bg-blue-950/40 border border-blue-200 dark:border-blue-800/50 rounded-lg p-3">
                  {importReport.policy_note}
                </div>
              </>
            )}
          </div>
        </Card>
      </div>

      {/* Trusted Issuers */}
      <Card>
        <CardHeader title="Recognized Network Issuers" description="Ed25519 public keys trusted for portable Trust Passport verification." />
        <div className="divide-y divide-line text-xs">
          {(issuers || []).map((iss) => (
            <div key={iss.id} className="px-5 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div>
                <div className="font-semibold text-ink flex items-center gap-2">
                  {iss.name}
                  <Badge tone={iss.trusted ? "success" : "danger"}>{iss.trusted ? "Trusted" : "Untrusted"}</Badge>
                </div>
                <div className="font-mono text-[11px] text-ink-muted mt-0.5">
                  id: {iss.id} · pubkey: {truncateHash(iss.public_key_hex, 16, 10)}
                </div>
              </div>
              <div className="text-[11px] font-mono text-ink-subtle">
                Revoked: {iss.revoked_passport_ids.length}
              </div>
            </div>
          ))}
        </div>
      </Card>

      {/* Passport History */}
      {(passports || []).length > 0 && (
        <Card>
          <CardHeader title="Passport Export / Import Ledger" />
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="bg-canvas border-b border-line text-[10px] uppercase text-ink-muted">
                  <th className="px-4 py-2.5">ID</th>
                  <th className="px-3 py-2.5">Direction</th>
                  <th className="px-3 py-2.5">Agent</th>
                  <th className="px-3 py-2.5">Issuer</th>
                  <th className="px-3 py-2.5">Status</th>
                  <th className="px-3 py-2.5">Receipts (Acc/Rej)</th>
                  <th className="px-3 py-2.5">Time</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {(passports || []).map((p) => (
                  <tr key={p.id}>
                    <td className="px-4 py-2.5 font-mono text-ink">{p.id}</td>
                    <td className="px-3 py-2.5"><Badge tone="info">{p.direction}</Badge></td>
                    <td className="px-3 py-2.5 font-mono text-ink-secondary">{p.agent_id}</td>
                    <td className="px-3 py-2.5 font-mono text-ink-muted">{p.issuer_id}</td>
                    <td className="px-3 py-2.5"><Badge tone={statusTone(p.verification_status)}>{p.verification_status}</Badge></td>
                    <td className="px-3 py-2.5 font-mono">{p.accepted_receipt_count} / {p.rejected_receipt_count}</td>
                    <td className="px-3 py-2.5 text-ink-muted">{formatDateTime(p.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </div>
  );
}
