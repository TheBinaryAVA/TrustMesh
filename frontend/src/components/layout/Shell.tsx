import React, { useState } from "react";
import { NavLink } from "react-router-dom";
import {
  Activity,
  BarChart3,
  Bot,
  FileBadge,
  FileCheck2,
  Flame,
  GitBranch,
  LayoutDashboard,
  Menu,
  Moon,
  PlayCircle,
  Settings,
  ShieldAlert,
  ShieldCheck,
  ShieldHalf,
  SlidersHorizontal,
  Sun,
  X,
} from "lucide-react";
import { cn } from "../../lib/utils";
import { useQuery } from "@tanstack/react-query";
import { api } from "../../lib/api";
import { useTheme } from "../../context/ThemeContext";

const NAV_GROUPS = [
  {
    label: "Command",
    items: [
      { to: "/", label: "Overview", icon: LayoutDashboard, end: true },
      { to: "/story", label: "Network Story", icon: PlayCircle },
      { to: "/incidents", label: "Incident Response", icon: Flame },
    ],
  },
  {
    label: "Trust Infrastructure",
    items: [
      { to: "/firewall", label: "Trust Firewall", icon: ShieldHalf },
      { to: "/passports", label: "Trust Passports", icon: FileBadge },
      { to: "/receipts", label: "Trust Receipts", icon: FileCheck2 },
      { to: "/trust", label: "Trust Intelligence", icon: BarChart3 },
    ],
  },
  {
    label: "Network & Safety",
    items: [
      { to: "/agents", label: "Agent Directory", icon: Bot },
      { to: "/tasks", label: "Tasks & Workflows", icon: GitBranch },
      { to: "/security", label: "Attack Lab", icon: ShieldAlert },
      { to: "/control", label: "Human Control", icon: SlidersHorizontal },
      { to: "/settings", label: "Settings", icon: Settings },
    ],
  },
];

export function Shell({ children }: { children: React.ReactNode }) {
  const [mobileOpen, setMobileOpen] = useState(false);
  const { theme, toggleTheme } = useTheme();
  const { data: health } = useQuery({
    queryKey: ["health"],
    queryFn: api.health,
    refetchInterval: 15000,
  });

  const navContent = (
    <div className="flex flex-col h-full text-slate-300">
      {/* Brand Header */}
      <div className="px-4 h-14 border-b border-slate-800/80 flex items-center justify-between shrink-0">
        <div className="flex items-center gap-2.5">
          <div className="w-7 h-7 rounded-lg bg-blue-600 text-white flex items-center justify-center shadow-sm">
            <ShieldCheck className="w-4 h-4" />
          </div>
          <div>
            <div className="text-[13.5px] font-semibold text-white leading-none tracking-[-0.01em]">
              TrustMesh
            </div>
            <div className="text-[10px] text-slate-400 mt-0.5 leading-none">
              Agent Trust Infrastructure
            </div>
          </div>
        </div>
        <button
          className="lg:hidden p-1 text-slate-400 hover:text-white"
          onClick={() => setMobileOpen(false)}
          aria-label="Close navigation"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      {/* Navigation Groups */}
      <nav className="flex-1 px-3 py-4 space-y-5 overflow-y-auto">
        {NAV_GROUPS.map((group) => (
          <div key={group.label} className="space-y-0.5">
            <div className="px-2.5 pb-1.5 text-[10px] font-semibold uppercase tracking-[0.06em] text-slate-500">
              {group.label}
            </div>
            {group.items.map(({ to, label, icon: Icon, end }) => (
              <NavLink
                key={to}
                to={to}
                end={end}
                onClick={() => setMobileOpen(false)}
                className={({ isActive }) =>
                  cn(
                    "flex items-center gap-2.5 px-2.5 py-1.5 rounded-lg text-[12.5px] font-medium transition-colors",
                    isActive
                      ? "bg-slate-800/90 text-white shadow-xs"
                      : "text-slate-400 hover:bg-slate-800/45 hover:text-slate-100"
                  )
                }
              >
                <Icon className="w-4 h-4 shrink-0 opacity-85" />
                <span>{label}</span>
              </NavLink>
            ))}
          </div>
        ))}
      </nav>

      {/* Bottom Status Card */}
      <div className="p-3 border-t border-slate-800/80 space-y-2.5">
        <div className="bg-slate-900/90 border border-slate-800 rounded-lg px-3 py-2.5 text-[11px]">
          <div className="flex items-center justify-between">
            <span className="text-slate-400 font-medium">Control Plane</span>
            <span className="inline-flex items-center gap-1.5 text-emerald-400 font-medium">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
              {health?.status === "ok" ? "Online" : "Checking"}
            </span>
          </div>
          <div className="flex items-center justify-between mt-1.5 text-slate-500">
            <span>Environment</span>
            <span className="font-mono text-[10px] text-slate-300">
              {health?.demo_mode ? "SYNTHETIC DEMO" : health?.environment || "demo"}
            </span>
          </div>
        </div>
        <p className="text-[10.5px] text-slate-500 leading-snug px-1">
          “Trust, earned through verifiable work.”
        </p>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen flex bg-canvas text-ink">
      {/* Desktop Deep Navy Sidebar */}
      <aside className="hidden lg:block w-60 shrink-0 bg-[#0F172A] border-r border-slate-800/80 sticky top-0 h-screen">
        {navContent}
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-40 lg:hidden flex">
          <div className="w-60 bg-[#0F172A] border-r border-slate-800 h-full shadow-2xl">
            {navContent}
          </div>
          <div className="flex-1 bg-slate-900/40 backdrop-blur-[1px]" onClick={() => setMobileOpen(false)} />
        </div>
      )}

      {/* Main Column */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="sticky top-0 z-30 h-14 bg-surface/90 backdrop-blur-md border-b border-line px-4 lg:px-8 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              className="lg:hidden p-1.5 rounded-lg text-ink-secondary hover:bg-surface-subtle"
              onClick={() => setMobileOpen(true)}
              aria-label="Open navigation"
            >
              <Menu className="w-4 h-4" />
            </button>
            <div className="flex items-center gap-2.5 text-xs text-ink-muted truncate">
              <Activity className="w-3.5 h-3.5 text-brand shrink-0" />
              <span className="hidden sm:inline font-medium text-ink-secondary">
                Dumroo.ai Hackathon 2026
              </span>
              <span className="text-line-strong hidden sm:inline">/</span>
              <span className="text-amber-800 dark:text-amber-300 bg-amber-50 dark:bg-amber-950/60 border border-amber-200 dark:border-amber-800/70 px-2 py-0.5 rounded-md text-[10.5px] font-medium">
                Demo Mode · Synthetic Data
              </span>
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <div className="hidden md:flex items-center gap-2.5 text-[11px] text-ink-muted font-mono">
              <span className="text-emerald-700 dark:text-emerald-400 font-medium">Ed25519 Verified</span>
              <span className="text-line-strong">·</span>
              <span>Firewall Active</span>
              <span className="text-line-strong">·</span>
              <span>{health?.agents_registered ?? "—"} Agents</span>
            </div>
            <button
              onClick={toggleTheme}
              aria-label="Toggle color theme"
              title={theme === "light" ? "Switch to dark mode" : "Switch to light mode"}
              className="w-8 h-8 rounded-lg border border-line bg-surface-elevated hover:bg-surface-subtle text-ink-secondary flex items-center justify-center transition-colors cursor-pointer"
            >
              {theme === "light" ? <Moon className="w-3.5 h-3.5" /> : <Sun className="w-3.5 h-3.5" />}
            </button>
          </div>
        </header>

        <main className="flex-1 px-4 py-6 lg:px-8 lg:py-7 max-w-[1400px] w-full mx-auto">
          {children}
        </main>
      </div>
    </div>
  );
}
