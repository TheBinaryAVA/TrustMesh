import React, { useState } from "react";
import { CheckCircle2, Copy, FileCode2, ShieldCheck, XCircle } from "lucide-react";
import type { TrustReceipt } from "../../types";
import { Badge, Button, Modal, statusTone } from "../ui";
import { formatDateTime, truncateHash } from "../../lib/utils";

export function ReceiptModal({
  receipt,
  onClose,
}: {
  receipt: TrustReceipt | null;
  onClose: () => void;
}) {
  const [showRaw, setShowRaw] = useState(false);
  const [copied, setCopied] = useState(false);

  if (!receipt) return null;

  const copyJson = () => {
    navigator.clipboard.writeText(JSON.stringify(receipt, null, 2));
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  return (
    <Modal
      open={Boolean(receipt)}
      onClose={onClose}
      title={`Trust Receipt · ${receipt.id}`}
      subtitle={`Issued ${formatDateTime(receipt.issued_at)} by ${receipt.evaluator}`}
      maxWidth="max-w-3xl"
    >
      <div className="space-y-4">
        {/* Status strip */}
        <div className="flex flex-wrap items-center justify-between gap-3 bg-surface-elevated border border-line rounded-md px-4 py-3">
          <div className="flex items-center gap-2">
            {receipt.signature_valid ? (
              <CheckCircle2 className="w-4 h-4 text-emerald-600" />
            ) : (
              <XCircle className="w-4 h-4 text-red-600" />
            )}
            <span className="text-xs font-semibold text-ink">
              {receipt.signature_valid ? "Ed25519 Signature Valid" : "Signature Verification Failed"}
            </span>
            <Badge tone={statusTone(receipt.verification_result)}>
              {receipt.verification_result}
            </Badge>
          </div>
          <div className="flex items-center gap-2">
            <Button size="sm" variant="secondary" onClick={() => setShowRaw((v) => !v)}>
              <FileCode2 className="w-3.5 h-3.5" />
              {showRaw ? "Structured View" : "Raw Canonical JSON"}
            </Button>
            <Button size="sm" variant="ghost" onClick={copyJson}>
              <Copy className="w-3.5 h-3.5" />
              {copied ? "Copied" : "Copy"}
            </Button>
          </div>
        </div>

        {showRaw ? (
          <pre className="bg-slate-950 text-slate-100 text-[11px] font-mono p-4 rounded-md overflow-x-auto max-h-96 leading-relaxed">
            {JSON.stringify(receipt.canonical_payload, null, 2)}
          </pre>
        ) : (
          <div className="space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
              <div className="border border-line rounded-md p-3">
                <div className="text-[10px] uppercase tracking-wider text-ink-muted">Task ID</div>
                <div className="font-mono text-ink mt-1">{receipt.task_id}</div>
              </div>
              <div className="border border-line rounded-md p-3">
                <div className="text-[10px] uppercase tracking-wider text-ink-muted">Agent ID</div>
                <div className="font-mono text-ink mt-1">{receipt.agent_id}</div>
              </div>
              <div className="border border-line rounded-md p-3">
                <div className="text-[10px] uppercase tracking-wider text-ink-muted">Input Hash (SHA-256)</div>
                <div className="font-mono text-ink mt-1 break-all text-[11px]">{receipt.input_hash}</div>
              </div>
              <div className="border border-line rounded-md p-3">
                <div className="text-[10px] uppercase tracking-wider text-ink-muted">Output Hash (SHA-256)</div>
                <div className="font-mono text-ink mt-1 break-all text-[11px]">{receipt.output_hash}</div>
              </div>
            </div>

            <div className="border border-line rounded-md p-3 text-xs space-y-2">
              <div className="text-[10px] uppercase tracking-wider text-ink-muted flex items-center gap-1.5">
                <ShieldCheck className="w-3.5 h-3.5 text-brand" />
                Ed25519 Signature & Receipt Hash
              </div>
              <div className="grid grid-cols-1 gap-2 font-mono text-[11px]">
                <div>
                  <span className="text-ink-muted">Signature: </span>
                  <span className="break-all text-ink">{receipt.agent_signature}</span>
                </div>
                <div>
                  <span className="text-ink-muted">Receipt Hash: </span>
                  <span className="break-all text-ink">{receipt.receipt_hash}</span>
                </div>
                <div>
                  <span className="text-ink-muted">Signer PubKey: </span>
                  <span className="text-ink">{truncateHash(receipt.agent_public_key, 16, 12)}</span>
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
              <div className="border border-line rounded-md p-3">
                <div className="text-[10px] uppercase tracking-wider text-ink-muted mb-1.5">Trust Delta</div>
                <div className="font-mono text-sm font-semibold text-emerald-700">
                  {receipt.previous_trust_score.toFixed(1)} → {receipt.new_trust_score.toFixed(1)}{" "}
                  <span>({receipt.reputation_change >= 0 ? "+" : ""}{receipt.reputation_change.toFixed(2)})</span>
                </div>
              </div>
              <div className="border border-line rounded-md p-3">
                <div className="text-[10px] uppercase tracking-wider text-ink-muted mb-1.5">Evidence References</div>
                <div className="flex flex-wrap gap-1.5">
                  {receipt.evidence_references.map((ref) => (
                    <Badge key={ref} tone="info">{ref}</Badge>
                  ))}
                </div>
              </div>
            </div>

            <div className="border border-line rounded-md p-3 text-xs">
              <div className="text-[10px] uppercase tracking-wider text-ink-muted mb-1.5">Acceptance Criteria Verified</div>
              <ul className="space-y-1 text-ink-secondary">
                {receipt.acceptance_criteria.map((c, i) => (
                  <li key={i} className="flex items-center gap-2">
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600 shrink-0" />
                    <span>{c}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        )}

        <p className="text-[11px] text-ink-muted border-t border-line pt-3">
          Receipts are immutable through normal API operations. Note: local hash chains detect database tampering
          but are not an externally anchored ledger.
        </p>
      </div>
    </Modal>
  );
}

