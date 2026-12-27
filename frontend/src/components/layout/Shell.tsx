import React, { useState } from "react";
import { NavLink } from "react-router-dom";
import {
  Activity,
  BarChart3,
  Bot,
  FileCheck2,
  GitBranch,
  LayoutDashboard,
  Menu,
  PlayCircle,
  Settings,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  X,
} from "lucide-react";
import { cn } from "../../lib/utils";
import { useQuery } from "@tanstack/react-query";
import { api } from "../../lib/api";

const NAV_ITEMS = [
  { to: "/", label: "Overview", icon: LayoutDashboard, end: true },
  { to: "/story", label: "Network Story", icon: PlayCircle },
  { to: "/agents", label: "Agent Directory", icon: Bot },
  { to: "/tasks", label: "Tasks & Workflows", icon: GitBranch },
  { to: "/receipts", label: "Trust Receipts", icon: FileCheck2 },
  { to: "/trust", label: "Trust Analytics", icon: BarChart3 },
  { to: "/security", label: "Security & Attack Lab", icon: ShieldAlert },
  { to: "/control", label: "Human Control", icon: SlidersHorizontal },
  { to: "/settings", label: "Settings", icon: Settings },
];

export function Shell({ children }: { children: React.ReactNode }) {
  const [mobileOpen, setMobileOpen] = useState(false);
  const { data: health } = useQuery({
    queryKey: ["health"],
    queryFn: api.health,
    refetchInterval: 15000,
  });

  const navContent = (
    <div className="flex flex-col h-full">
      <div className="px-4 py-4 border-b border-line flex items-center justify-between">
        <div className="flex items-center gap-2.5">
          <div className="w-7 h-7 rounded-md bg-ink text-white flex items-center justify-center">
            <ShieldCheck className="w-4 h-4" />
          </div>
          <div>
            <div className="text-sm font-semibold text-ink leading-none tracking-tight">TrustMesh</div>
            <div className="text-[10px] text-ink-muted mt-0.5 leading-none">Agent Trust Network</div>
          </div>
        </div>
        <button
          className="lg:hidden p-1 text-ink-muted hover:text-ink"
          onClick={() => setMobileOpen(false)}
          aria-label="Close navigation"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      <nav className="flex-1 px-2.5 py-3 space-y-0.5 overflow-y-auto">
        {NAV_ITEMS.map(({ to, label, icon: Icon, end }) => (
          <NavLink
            key={to}
            to={to}
            end={end}
            onClick={() => setMobileOpen(false)}
            className={({ isActive }) =>
              cn(
                "flex items-center gap-2.5 px-2.5 py-2 rounded-md text-xs font-medium transition-colors",
                isActive
                  ? "bg-white text-ink border border-line shadow-sm"
                  : "text-ink-secondary hover:bg-slate-200/50 hover:text-ink border border-transparent"
              )
            }
          >
            <Icon className="w-3.5 h-3.5 shrink-0" />
            <span>{label}</span>
          </NavLink>
        ))}
      </nav>

      <div className="p-3 border-t border-line space-y-2">
        <div className="bg-white border border-line rounded-md px-3 py-2 text-[11px]">
          <div className="flex items-center justify-between">
            <span className="text-ink-muted font-medium">Backend API</span>
            <span className="inline-flex items-center gap-1 text-emerald-700 font-medium">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-500" />
              {health?.status === "ok" ? "Online" : "Checking"}
            </span>
          </div>
          <div className="flex items-center justify-between mt-1 text-ink-muted">
            <span>Mode</span>
            <span className="font-mono text-[10px] text-ink">
              {health?.demo_mode ? "SYNTHETIC DEMO" : health?.environment || "demo"}
            </span>
          </div>
        </div>
        <p className="text-[10px] text-ink-subtle leading-snug px-1">
          "Trust, earned through verifiable work."
        </p>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen flex bg-canvas">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:block w-60 shrink-0 bg-[#F2F4F7] border-r border-line sticky top-0 h-screen">
        {navContent}
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-40 lg:hidden flex">
          <div className="w-60 bg-[#F2F4F7] border-r border-line h-full shadow-xl">{navContent}</div>
          <div className="flex-1 bg-slate-900/30" onClick={() => setMobileOpen(false)} />
        </div>
      )}

      {/* Main Column */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="sticky top-0 z-30 h-12 bg-white/95 backdrop-blur border-b border-line px-4 lg:px-6 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <button
              className="lg:hidden p-1.5 rounded-md text-ink-secondary hover:bg-slate-100"
              onClick={() => setMobileOpen(true)}
              aria-label="Open navigation"
            >
              <Menu className="w-4 h-4" />
            </button>
            <div className="flex items-center gap-2 text-xs text-ink-muted">
              <Activity className="w-3.5 h-3.5 text-brand" />
              <span className="hidden sm:inline">Dumroo.ai Hackathon 2026</span>
              <span className="text-line-strong hidden sm:inline">/</span>
              <span className="text-amber-700 bg-amber-50 border border-amber-200 px-2 py-0.5 rounded-full text-[10px] font-medium">
                Demo Mode · Synthetic Data
              </span>
            </div>
          </div>
          <div className="flex items-center gap-3 text-[11px] text-ink-muted font-mono">
            <span>Ed25519 Verified</span>
            <span className="text-line-strong">·</span>
            <span>{health?.agents_registered ?? "—"} Agents</span>
          </div>
        </header>

        <main className="flex-1 p-4 lg:p-7 max-w-[1380px] w-full mx-auto">{children}</main>
      </div>
    </div>
  );
}

