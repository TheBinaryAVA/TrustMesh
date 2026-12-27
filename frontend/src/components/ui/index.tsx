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
    <div className={cn("bg-surface border border-line rounded-lg", className)}>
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
    <div className={cn("flex items-start justify-between gap-4 px-5 py-4 border-b border-line", className)}>
      <div>
        <h3 className="text-sm font-semibold text-ink tracking-tight">{title}</h3>
        {description && <p className="text-xs text-ink-muted mt-0.5">{description}</p>}
      </div>
      {action && <div className="shrink-0">{action}</div>}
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
    primary: "bg-brand text-white hover:bg-brand-hover border border-brand disabled:opacity-50",
    secondary: "bg-white text-ink border border-line-strong hover:bg-slate-50 disabled:opacity-50",
    danger: "bg-red-600 text-white border border-red-600 hover:bg-red-700 disabled:opacity-50",
    success: "bg-emerald-600 text-white border border-emerald-600 hover:bg-emerald-700 disabled:opacity-50",
    ghost: "bg-transparent text-ink-secondary hover:bg-slate-100 border border-transparent disabled:opacity-50",
  };
  const sizes = {
    sm: "text-xs px-2.5 py-1.5 rounded-md",
    md: "text-xs font-medium px-3.5 py-2 rounded-md",
    lg: "text-sm font-medium px-4 py-2.5 rounded-md",
  };
  return (
    <button
      className={cn(
        "inline-flex items-center justify-center gap-1.5 transition-colors focus:outline-none focus:ring-2 focus:ring-brand/20 cursor-pointer disabled:cursor-not-allowed",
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
    neutral: "bg-slate-100 text-slate-700 border-slate-200",
    success: "bg-emerald-50 text-emerald-700 border-emerald-200",
    warning: "bg-amber-50 text-amber-800 border-amber-200",
    danger: "bg-red-50 text-red-700 border-red-200",
    info: "bg-blue-50 text-blue-700 border-blue-200",
  };
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 px-2 py-0.5 text-[11px] font-medium rounded-full border whitespace-nowrap",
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
      return "success";
    case "running":
    case "discovered":
    case "ready":
    case "standard":
      return "info";
    case "awaiting_approval":
    case "paused":
    case "pending":
    case "capped":
    case "restricted":
    case "medium":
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
      ? "text-emerald-700"
      : tone === "danger"
        ? "text-red-700"
        : tone === "info"
          ? "text-brand"
          : "text-ink";
  return (
    <Card className="p-4 flex flex-col justify-between gap-2">
      <div className="flex items-center justify-between text-ink-muted">
        <span className="text-[11px] font-medium uppercase tracking-wider">{label}</span>
        {icon && <span className="text-ink-subtle">{icon}</span>}
      </div>
      <div>
        <div className={cn("text-2xl font-semibold tracking-tight tabular-nums", valueTone)}>{value}</div>
        {sub && <div className="text-[11px] text-ink-muted mt-0.5">{sub}</div>}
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
    <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 mb-6">
      <div>
        <h1 className="text-xl font-semibold text-ink tracking-tight">{title}</h1>
        {description && <p className="text-sm text-ink-muted mt-0.5">{description}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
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
      <div className="w-10 h-10 rounded-lg bg-slate-100 text-ink-muted flex items-center justify-center mb-3">
        {icon}
      </div>
      <h4 className="text-sm font-medium text-ink">{title}</h4>
      <p className="text-xs text-ink-muted mt-1 max-w-sm">{description}</p>
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function ErrorBanner({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="bg-red-50 border border-red-200 rounded-lg px-4 py-3 flex items-center justify-between gap-4 text-xs text-red-800">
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
        <div key={i} className="h-10 bg-slate-100 animate-pulse rounded-md" />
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
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/40 backdrop-blur-[1px]">
      <div className={cn("bg-white border border-line rounded-lg shadow-xl w-full max-h-[88vh] flex flex-col", maxWidth)}>
        <div className="flex items-start justify-between gap-4 px-5 py-4 border-b border-line">
          <div>
            <h2 className="text-sm font-semibold text-ink">{title}</h2>
            {subtitle && <p className="text-xs text-ink-muted mt-0.5">{subtitle}</p>}
          </div>
          <button
            onClick={onClose}
            className="text-xs text-ink-muted hover:text-ink px-2 py-1 rounded hover:bg-slate-100 cursor-pointer"
          >
            Close
          </button>
        </div>
        <div className="overflow-y-auto p-5">{children}</div>
      </div>
    </div>
  );
}

