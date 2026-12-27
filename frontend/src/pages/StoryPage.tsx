import React, { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import {
  CheckCircle2,
  FileCheck2,
  PlayCircle,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { api } from "../lib/api";
import type { AttackResult, Task } from "../types";
import { Badge, Button, Card, CardHeader, ErrorBanner, PageHeader, statusTone } from "../components/ui";
import { humanize } from "../lib/utils";

export function StoryPage() {
  const qc = useQueryClient();
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [task, setTask] = useState<Task | null>(null);
  const [attacks, setAttacks] = useState<AttackResult[]>([]);
  const [auditValid, setAuditValid] = useState<boolean | null>(null);
  const [stage, setStage] = useState(0);

  const invalidate = () => {
    qc.invalidateQueries();
  };

  const runGuidedDemo = async () => {
    setBusy(true);
    setErr("");
    setAttacks([]);
    setStage(1);
    try {
      // 1. Create incident task + autonomous discovery
      const created = await api.createTask({ sensitivity: "high", trust_threshold: 55 });
      setTask(created);
      setStage(2);

      // 2. Approve & execute all 3 dependent agents with receipts
      const runRes = await api.runTask(created.id, true);
      setTask(runRes.task);
      setStage(3);

      // 3. Execute all 3 real security attacks
      const a1 = await api.runAttackImpersonation();
      setAttacks([a1]);
      setStage(4);

      const a2 = await api.runAttackSybil();
      setAttacks([a1, a2]);
      setStage(5);

      const a3 = await api.runAttackBadWork();
      setAttacks([a1, a2, a3]);
      setStage(6);

      // 4. Verify hash-linked audit chain integrity
      const verify = await api.verifyAudit();
      setAuditValid(verify.valid);
      setStage(7);

      invalidate();
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const handleReset = async () => {
    if (!window.confirm("Reset the demo network to its clean initial state (6 agents, zero tasks/attacks)?")) return;
    setBusy(true);
    try {
      await api.resetDemo();
      setTask(null);
      setAttacks([]);
      setAuditValid(null);
      setStage(0);
      invalidate();
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Guided Network Story (3–5 Min Demo)"
        description="Runs the complete end-to-end TrustMesh backend workflow: autonomous discovery, 3-agent collaboration, signed receipts, all 3 attacks, and audit verification."
        actions={
          <>
            <Button variant="secondary" onClick={handleReset} disabled={busy}>
              <RotateCcw className="w-3.5 h-3.5" /> Reset Demo
            </Button>
            <Button variant="primary" onClick={runGuidedDemo} disabled={busy}>
              <PlayCircle className="w-3.5 h-3.5" /> {busy ? "Running Live Workflow..." : "Run Full Network Story"}
            </Button>
          </>
        }
      />

      {err && <ErrorBanner message={err} />}

      {/* Storyline progress */}
      <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-2">
        {[
          "1. Incident",
          "2. Discovery",
          "3. 3-Agent Run",
          "4. Impersonation",
          "5. Sybil Attack",
          "6. Bad Work",
          "7. Audit Proof",
        ].map((label, idx) => {
          const done = stage >= idx + 1;
          return (
            <div
              key={label}
              className={`px-3 py-2 rounded-lg border text-[11px] font-medium text-center transition-colors ${
                done
                  ? "bg-emerald-50 dark:bg-emerald-950/50 border-emerald-200 dark:border-emerald-800/60 text-emerald-800 dark:text-emerald-300"
                  : "bg-surface border-line text-ink-muted"
              }`}
            >
              {label}
            </div>
          );
        })}
      </div>

      {/* Act 1: 3-Agent Task */}
      <Card>
        <CardHeader
          title="Act I · Simulated Incident & 3-Agent Collaboration"
          description="INC-2026-0418: Suspicious IAM privilege escalation & S3 exfiltration attempt (synthetic telemetry)."
          action={
            task ? (
              <Link to={`/tasks/${encodeURIComponent(task.id)}`}>
                <Button size="sm" variant="secondary">Open Full Task View</Button>
              </Link>
            ) : undefined
          }
        />
        <div className="p-5 text-xs space-y-3">
          {!task ? (
            <p className="text-ink-muted">
              Click <strong>Run Full Network Story</strong> above to execute real discovery, dependency-enforced agent collaboration,
              Ed25519 receipt signing, and all three security attacks live against the FastAPI backend.
            </p>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              {task.steps.map((s) => (
                <div key={s.id} className="border border-line rounded-lg p-3.5 bg-surface-elevated space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-ink">{s.step_order}. {s.assigned_agent_name}</span>
                    <Badge tone={statusTone(s.status)}>{humanize(s.status)}</Badge>
                  </div>
                  <div className="text-[11px] text-ink-muted">{s.title}</div>
                  {s.receipt_id && (
                    <div className="text-[10px] font-mono text-emerald-700 flex items-center gap-1 pt-1">
                      <FileCheck2 className="w-3 h-3" /> {s.receipt_id} (Ed25519 valid)
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </Card>

      {/* Act 2: Security Attacks */}
      {attacks.length > 0 && (
        <Card>
          <CardHeader
            title="Act II · Live Attack Lab Defenses"
            description="Every attack executed against real TrustMesh cryptographic, review, and validation modules."
            action={
              <Link to="/security">
                <Button size="sm" variant="secondary">Inspect Attack Lab</Button>
              </Link>
            }
          />
          <div className="divide-y divide-line">
            {attacks.map((a) => (
              <div key={a.attack_id} className="px-5 py-4 text-xs space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <ShieldAlert className="w-4 h-4 text-red-600" />
                    <span className="font-semibold text-ink">{a.title}</span>
                  </div>
                  <Badge tone={a.blocked ? "success" : "danger"}>{a.blocked ? "BLOCKED" : "ALERT"}</Badge>
                </div>
                <p className="text-ink-muted">{a.steps.decision}</p>
                <p className="text-ink-secondary font-medium">{a.steps.trust_consequence}</p>
              </div>
            ))}
          </div>
        </Card>
      )}

      {/* Act 3: Audit & Honest Limitations */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <Card className="p-5 text-xs space-y-2">
          <div className="flex items-center gap-2 font-semibold text-ink">
            <ShieldCheck className="w-4 h-4 text-emerald-600" />
            Act III · Tamper-Evident Audit Integrity
          </div>
          <p className="text-ink-muted">
            {auditValid === null
              ? "Pending demo execution."
              : auditValid
                ? "Verified: every event from genesis to head recomputes its SHA-256 hash link cleanly."
                : "Audit chain integrity warning detected."}
          </p>
        </Card>

        <Card className="p-5 text-xs space-y-2">
          <div className="flex items-center gap-2 font-semibold text-ink">
            <CheckCircle2 className="w-4 h-4 text-brand" />
            Honest Security Limitations
          </div>
          <ul className="list-disc pl-4 text-ink-muted space-y-1">
            <li>Central registry model (not decentralized consensus).</li>
            <li>Synthetic demo owners do not establish real-world human KYC identity.</li>
            <li>Local SHA-256 hash chain is tamper-evident, not externally anchored.</li>
            <li>Sybil resistance raises cost and caps review impact; not mathematically impossible.</li>
          </ul>
        </Card>
      </div>
    </div>
  );
}

