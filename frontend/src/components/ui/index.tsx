import React from "react";
import { cn } from "../../lib/utils";

export function Card({
  className,
  children,
}: {
  className?: string;
  children: React.ReactNode;
}) {
  return (
    <div
      className={cn(
        "bg-surface border border-line rounded-xl shadow-xs",
        className
      )}
    >
      {children}
    </div>
  );
}

export function CardHeader({
  title,
  description,
  action,
  className,
}: {
  title: string;
  description?: string;
  action?: React.ReactNode;
  className?: string;
}) {
  return (
    <div
      className={cn(
        "flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-5 py-4 border-b border-line",
        className
      )}
    >
      <div className="min-w-0">
        <h3 className="text-[13.5px] font-semibold text-ink tracking-[-0.01em]">{title}</h3>
        {description && (
          <p className="text-xs text-ink-muted mt-0.5 leading-relaxed">{description}</p>
        )}
      </div>
      {action && <div className="shrink-0 flex items-center gap-2">{action}</div>}
    </div>
  );
}

export function Button({
  variant = "secondary",
  size = "md",
  className,
  ...props
}: React.ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "primary" | "secondary" | "danger" | "ghost" | "success";
  size?: "sm" | "md" | "lg";
}) {
  const variants = {
    primary:
      "bg-[#2563EB] text-white font-medium hover:bg-[#1D4ED8] border border-[#1D4ED8] shadow-xs disabled:opacity-50",
    secondary:
      "bg-surface text-ink-secondary font-medium border border-line-strong hover:bg-surface-elevated hover:text-ink shadow-xs disabled:opacity-50",
    danger:
      "bg-[#DC2626] text-white font-medium border border-[#B91C1C] hover:bg-[#B91C1C] shadow-xs disabled:opacity-50",
    success:
      "bg-[#059669] text-white font-medium border border-[#047857] hover:bg-[#047857] shadow-xs disabled:opacity-50",
    ghost:
      "bg-transparent text-ink-muted font-medium hover:bg-surface-subtle hover:text-ink border border-transparent disabled:opacity-50",
  };
  const sizes = {
    sm: "text-xs px-2.5 py-1.5 rounded-lg",
    md: "text-xs px-3.5 py-2 rounded-lg",
    lg: "text-sm px-4 py-2.5 rounded-lg",
  };
  return (
    <button
      className={cn(
        "inline-flex items-center justify-center gap-1.5 transition-all duration-150 focus:outline-none focus:ring-2 focus:ring-brand/25 cursor-pointer disabled:cursor-not-allowed whitespace-nowrap",
        variants[variant],
        sizes[size],
        className
      )}
      {...props}
    />
  );
}

export function Badge({
  tone = "neutral",
  className,
  children,
}: {
  tone?: "neutral" | "success" | "warning" | "danger" | "info";
  className?: string;
  children: React.ReactNode;
}) {
  const tones = {
    neutral:
      "bg-slate-100 text-slate-700 border-slate-200 dark:bg-slate-800/80 dark:text-slate-300 dark:border-slate-700",
    success:
      "bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-emerald-950/60 dark:text-emerald-300 dark:border-emerald-800/70",
    warning:
      "bg-amber-50 text-amber-800 border-amber-200 dark:bg-amber-950/60 dark:text-amber-300 dark:border-amber-800/70",
    danger:
      "bg-red-50 text-red-700 border-red-200 dark:bg-red-950/60 dark:text-red-300 dark:border-red-800/70",
    info:
      "bg-blue-50 text-blue-700 border-blue-200 dark:bg-blue-950/60 dark:text-blue-300 dark:border-blue-800/70",
  };
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 px-2 py-0.5 text-[11px] font-medium rounded-md border whitespace-nowrap leading-tight",
        tones[tone],
        className
      )}
    >
      {children}
    </span>
  );
}

export function statusTone(status: string): "neutral" | "success" | "warning" | "danger" | "info" {
  switch (status) {
    case "completed":
    case "verified":
    case "available":
    case "approved":
    case "accepted":
    case "elevated":
    case "ALLOW":
    case "HIGH_ASSURANCE":
    case "TRUSTED":
    case "UNAFFECTED":
    case "RECOVERED":
    case "valid":
      return "success";
    case "running":
    case "discovered":
    case "ready":
    case "standard":
    case "partial":
      return "info";
    case "awaiting_approval":
    case "paused":
    case "pending":
    case "capped":
    case "restricted":
    case "medium":
    case "LIMITED":
    case "REQUIRE_HUMAN_APPROVAL":
    case "UNDER_REVIEW":
    case "POTENTIALLY_EXPOSED":
    case "under_review":
      return "warning";
    case "failed":
    case "rejected":
    case "stopped":
    case "quarantined":
    case "suspended":
    case "blocked":
    case "blocked_self":
    case "flagged":
    case "flagged_sybil":
    case "critical":
    case "high":
    case "DENY":
    case "UNVERIFIED":
    case "COMPROMISED":
    case "CONTAINED":
    case "open":
    case "revoked":
      return "danger";
    default:
      return "neutral";
  }
}

export function MetricTile({
  label,
  value,
  sub,
  icon,
  tone = "default",
}: {
  label: string;
  value: string | number;
  sub?: string;
  icon?: React.ReactNode;
  tone?: "default" | "success" | "danger" | "info";
}) {
  const valueTone =
    tone === "success"
      ? "text-emerald-700 dark:text-emerald-400"
      : tone === "danger"
        ? "text-red-700 dark:text-red-400"
        : tone === "info"
          ? "text-blue-700 dark:text-blue-400"
          : "text-ink";
  return (
    <Card className="p-4 flex flex-col justify-between gap-2.5 hover:border-line-strong transition-colors">
      <div className="flex items-center justify-between text-ink-muted">
        <span className="text-[11px] font-medium tracking-tight">{label}</span>
        {icon && <span className="text-ink-subtle">{icon}</span>}
      </div>
      <div>
        <div className={cn("text-2xl font-semibold tracking-[-0.02em] tabular-nums leading-none", valueTone)}>
          {value}
        </div>
        {sub && <div className="text-[11px] text-ink-muted mt-1.5">{sub}</div>}
      </div>
    </Card>
  );
}

export function PageHeader({
  title,
  description,
  actions,
}: {
  title: string;
  description?: string;
  actions?: React.ReactNode;
}) {
  return (
    <div className="flex flex-col sm:flex-row sm:items-end sm:justify-between gap-4 pb-5 border-b border-line mb-6">
      <div className="min-w-0">
        <h1 className="text-[20px] font-semibold text-ink tracking-[-0.02em] leading-snug">{title}</h1>
        {description && (
          <p className="text-[13px] text-ink-muted mt-1 leading-relaxed max-w-3xl">{description}</p>
        )}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2 shrink-0">{actions}</div>}
    </div>
  );
}

export function EmptyState({
  icon,
  title,
  description,
  action,
}: {
  icon: React.ReactNode;
  title: string;
  description: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center text-center py-12 px-6">
      <div className="w-10 h-10 rounded-xl bg-surface-subtle border border-line text-ink-muted flex items-center justify-center mb-3">
        {icon}
      </div>
      <h4 className="text-sm font-semibold text-ink">{title}</h4>
      <p className="text-xs text-ink-muted mt-1 max-w-sm leading-relaxed">{description}</p>
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function ErrorBanner({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="bg-red-50 dark:bg-red-950/50 border border-red-200 dark:border-red-800/70 rounded-lg px-4 py-3 flex items-center justify-between gap-4 text-xs text-red-800 dark:text-red-200">
      <span>{message}</span>
      {onRetry && (
        <Button size="sm" variant="secondary" onClick={onRetry}>
          Retry
        </Button>
      )}
    </div>
  );
}

export function LoadingRows({ count = 4 }: { count?: number }) {
  return (
    <div className="space-y-2.5 p-5">
      {Array.from({ length: count }).map((_, i) => (
        <div key={i} className="h-10 bg-surface-subtle animate-pulse rounded-lg" />
      ))}
    </div>
  );
}

export function Modal({
  open,
  onClose,
  title,
  subtitle,
  children,
  maxWidth = "max-w-2xl",
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  children: React.ReactNode;
  maxWidth?: string;
}) {
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/45 backdrop-blur-[2px]">
      <div
        className={cn(
          "bg-surface border border-line rounded-xl shadow-popover w-full max-h-[88vh] flex flex-col",
          maxWidth
        )}
      >
        <div className="flex items-start justify-between gap-4 px-5 py-4 border-b border-line">
          <div>
            <h2 className="text-sm font-semibold text-ink tracking-tight">{title}</h2>
            {subtitle && <p className="text-xs text-ink-muted mt-0.5">{subtitle}</p>}
          </div>
          <button
            onClick={onClose}
            className="text-xs font-medium text-ink-muted hover:text-ink px-2.5 py-1 rounded-md hover:bg-surface-subtle transition-colors cursor-pointer"
          >
            Close
          </button>
        </div>
        <div className="overflow-y-auto p-5">{children}</div>
      </div>
    </div>
  );
}
