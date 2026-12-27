import React, { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { CheckCircle2, FileCheck2, XCircle } from "lucide-react";
import { api } from "../lib/api";
import type { TrustReceipt } from "../types";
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
import { ReceiptModal } from "../components/receipts/ReceiptModal";
import { formatDateTime, humanize, truncateHash } from "../lib/utils";

export function ReceiptsPage() {
  const [selected, setSelected] = useState<TrustReceipt | null>(null);
  const { data: receipts, isLoading, error, refetch } = useQuery({
    queryKey: ["receipts"],
    queryFn: api.receipts,
    refetchInterval: 8000,
  });

  return (
    <div className="space-y-6">
      <PageHeader
        title="Trust Receipts"
        description="Immutable, Ed25519-signed cryptographic proofs issued for every verified task step."
      />

      {error && <ErrorBanner message={(error as Error).message} onRetry={() => refetch()} />}

      <Card className="overflow-hidden">
        {isLoading ? (
          <LoadingRows count={5} />
        ) : !receipts?.length ? (
          <EmptyState
            icon={<FileCheck2 className="w-5 h-5" />}
            title="No Trust Receipts issued yet"
            description="Complete a 3-agent incident response task to generate canonical JSON receipts with Ed25519 signatures."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="bg-surface-elevated border-b border-line text-[10px] font-semibold uppercase tracking-wider text-ink-muted">
                  <th className="px-5 py-3">Receipt ID</th>
                  <th className="px-4 py-3">Agent</th>
                  <th className="px-4 py-3">Step</th>
                  <th className="px-4 py-3">Receipt Hash</th>
                  <th className="px-4 py-3">Signature</th>
                  <th className="px-4 py-3">Trust Delta</th>
                  <th className="px-4 py-3">Issued</th>
                  <th className="px-4 py-3 text-right">Inspect</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line text-xs">
                {receipts.map((r) => (
                  <tr key={r.id} className="hover:bg-surface-elevated transition-colors">
                    <td className="px-5 py-3 font-mono font-medium text-ink">{r.id}</td>
                    <td className="px-4 py-3 font-mono text-ink-secondary">{r.agent_id}</td>
                    <td className="px-4 py-3">{humanize(r.step_key || "step")}</td>
                    <td className="px-4 py-3 font-mono text-[11px] text-ink-muted">
                      {truncateHash(r.receipt_hash, 10, 6)}
                    </td>
                    <td className="px-4 py-3">
                      <Badge tone={r.signature_valid ? "success" : "danger"}>
                        {r.signature_valid ? (
                          <><CheckCircle2 className="w-3 h-3" /> Valid</>
                        ) : (
                          <><XCircle className="w-3 h-3" /> Invalid</>
                        )}
                      </Badge>
                    </td>
                    <td className="px-4 py-3 font-mono font-semibold text-emerald-700 dark:text-emerald-400">
                      {r.reputation_change >= 0 ? "+" : ""}{r.reputation_change.toFixed(2)}
                    </td>
                    <td className="px-4 py-3 text-ink-muted">{formatDateTime(r.issued_at)}</td>
                    <td className="px-4 py-3 text-right">
                      <Button size="sm" variant="secondary" onClick={() => setSelected(r)}>
                        View JSON
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <ReceiptModal receipt={selected} onClose={() => setSelected(null)} />
    </div>
  );
}

