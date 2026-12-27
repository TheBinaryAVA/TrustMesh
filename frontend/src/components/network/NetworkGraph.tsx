import React, { useMemo } from "react";
import { useNavigate } from "react-router-dom";
import type { NetworkGraphData } from "../../types";
import { cn } from "../../lib/utils";

interface NetworkGraphProps {
  data: NetworkGraphData;
  height?: number;
  selectedAgentId?: string | null;
  onSelectAgent?: (id: string) => void;
}

export function NetworkGraph({ data, height = 340, selectedAgentId, onSelectAgent }: NetworkGraphProps) {
  const navigate = useNavigate();

  const layout = useMemo(() => {
    const width = 760;
    const cx = width / 2;
    const cy = height / 2;
    const nodes = data.nodes;

    // Place core trio prominently across the middle when present, others arranged cleanly on outer ring
    const coreOrder = ["agt-atlas", "agt-cipher", "agt-nova"];
    const coreNodes = coreOrder
      .map((id) => nodes.find((n) => n.id === id))
      .filter((n): n is NonNullable<typeof n> => Boolean(n));
    const otherNodes = nodes.filter((n) => !coreOrder.includes(n.id));

    const positions: Record<string, { x: number; y: number }> = {};

    if (coreNodes.length === 3) {
      positions[coreNodes[0].id] = { x: cx - 185, y: cy - 10 };
      positions[coreNodes[1].id] = { x: cx, y: cy - 10 };
      positions[coreNodes[2].id] = { x: cx + 185, y: cy - 10 };
    } else {
      coreNodes.forEach((n, idx) => {
        const angle = (idx / Math.max(1, coreNodes.length)) * Math.PI * 2;
        positions[n.id] = { x: cx + Math.cos(angle) * 140, y: cy + Math.sin(angle) * 70 };
      });
    }

    const topCount = Math.ceil(otherNodes.length / 2);
    otherNodes.forEach((n, idx) => {
      if (idx < topCount) {
        const span = Math.min(480, Math.max(180, topCount * 150));
        const x = cx - span / 2 + (topCount === 1 ? span / 2 : (idx / (topCount - 1)) * span);
        positions[n.id] = { x, y: 56 };
      } else {
        const bIdx = idx - topCount;
        const bCount = otherNodes.length - topCount;
        const span = Math.min(540, Math.max(180, bCount * 150));
        const x = cx - span / 2 + (bCount === 1 ? span / 2 : (bIdx / (bCount - 1)) * span);
        positions[n.id] = { x, y: height - 56 };
      }
    });

    return { width, positions };
  }, [data.nodes, height]);

  const activeEdgeSet = useMemo(() => {
    const s = new Set<string>();
    data.active_task_path.forEach((p) => s.add(`${p.source}->${p.target}`));
    return s;
  }, [data.active_task_path]);

  const handleNodeClick = (id: string) => {
    if (onSelectAgent) {
      onSelectAgent(id);
    } else {
      navigate(`/agents/${encodeURIComponent(id)}`);
    }
  };

  return (
    <div className="w-full overflow-x-auto bg-[#FAFBFC] rounded-b-lg">
      <svg
        viewBox={`0 0 ${layout.width} ${height}`}
        className="w-full h-auto min-w-[520px] select-none"
        role="img"
        aria-label="TrustMesh Agent Collaboration Graph"
      >
        <defs>
          <pattern id="tm-grid" width="24" height="24" patternUnits="userSpaceOnUse">
            <path d="M 24 0 L 0 0 0 24" fill="none" stroke="#ECEFF3" strokeWidth="0.7" />
          </pattern>
          <marker
            id="arrow-collab"
            viewBox="0 0 10 10"
            refX="22"
            refY="5"
            markerWidth="6"
            markerHeight="6"
            orient="auto-start-reverse"
          >
            <path d="M 0 0 L 10 5 L 0 10 z" fill="#1D4ED8" />
          </marker>
          <marker
            id="arrow-muted"
            viewBox="0 0 10 10"
            refX="22"
            refY="5"
            markerWidth="6"
            markerHeight="6"
            orient="auto-start-reverse"
          >
            <path d="M 0 0 L 10 5 L 0 10 z" fill="#94A3B8" />
          </marker>
        </defs>

        <rect width={layout.width} height={height} fill="url(#tm-grid)" />

        {/* Real backend collaboration edges */}
        {data.edges.map((edge) => {
          const from = layout.positions[edge.source];
          const to = layout.positions[edge.target];
          if (!from || !to) return null;
          const isHighlighted = activeEdgeSet.has(`${edge.source}->${edge.target}`);
          return (
            <g key={edge.id}>
              <line
                x1={from.x}
                y1={from.y}
                x2={to.x}
                y2={to.y}
                stroke={isHighlighted ? "#1D4ED8" : "#64748B"}
                strokeWidth={isHighlighted ? 2.5 : Math.min(3, 1.2 + edge.weight * 0.4)}
                strokeOpacity={isHighlighted ? 0.95 : 0.55}
                markerEnd={isHighlighted ? "url(#arrow-collab)" : "url(#arrow-muted)"}
              />
              <rect
                x={(from.x + to.x) / 2 - 14}
                y={(from.y + to.y) / 2 - 9}
                width={28}
                height={16}
                rx={4}
                fill="#FFFFFF"
                stroke={isHighlighted ? "#BFDBFE" : "#E5E7EB"}
              />
              <text
                x={(from.x + to.x) / 2}
                y={(from.y + to.y) / 2 + 2.5}
                textAnchor="middle"
                className="font-mono text-[9px] fill-slate-600"
              >
                ×{edge.weight}
              </text>
            </g>
          );
        })}

        {/* Task path dashed preview if no historical edge yet */}
        {data.active_task_path.map((path) => {
          const exists = data.edges.some((e) => e.source === path.source && e.target === path.target);
          if (exists) return null;
          const from = layout.positions[path.source];
          const to = layout.positions[path.target];
          if (!from || !to) return null;
          return (
            <line
              key={`path-${path.source}-${path.target}`}
              x1={from.x}
              y1={from.y}
              x2={to.x}
              y2={to.y}
              stroke="#1D4ED8"
              strokeWidth={1.75}
              strokeDasharray="5 4"
              strokeOpacity={0.7}
              markerEnd="url(#arrow-collab)"
            />
          );
        })}

        {/* Agent nodes */}
        {data.nodes.map((node) => {
          const pos = layout.positions[node.id];
          if (!pos) return null;
          const isSelected = selectedAgentId === node.id;
          const stroke = node.is_sybil_flagged || node.status === "quarantined"
            ? "#DC2626"
            : !node.identity_verified
              ? "#D97706"
              : node.task_step_status === "completed"
                ? "#059669"
                : node.task_step_status === "running"
                  ? "#1D4ED8"
                  : "#0F172A";
          const fill = node.is_sybil_flagged || node.status === "quarantined"
            ? "#FEF2F2"
            : !node.identity_verified
              ? "#FFFBEB"
              : node.task_step_status === "completed"
                ? "#ECFDF5"
                : "#FFFFFF";

          return (
            <g
              key={node.id}
              transform={`translate(${pos.x}, ${pos.y})`}
              onClick={() => handleNodeClick(node.id)}
              className="cursor-pointer group"
            >
              {isSelected && (
                <rect
                  x={-68}
                  y={-30}
                  width={136}
                  height={60}
                  rx={10}
                  fill="none"
                  stroke="#1D4ED8"
                  strokeWidth={2}
                  strokeOpacity={0.35}
                />
              )}
              <rect
                x={-62}
                y={-24}
                width={124}
                height={48}
                rx={8}
                fill={fill}
                stroke={stroke}
                strokeWidth={isSelected ? 2 : 1.25}
                className={cn("transition-all")}
              />
              <circle
                cx={-46}
                cy={-6}
                r={4}
                fill={
                  node.status === "quarantined" || node.is_sybil_flagged
                    ? "#DC2626"
                    : node.identity_verified
                      ? "#059669"
                      : "#D97706"
                }
              />
              <text
                x={-36}
                y={-2.5}
                className="text-[11px] font-semibold fill-slate-900"
              >
                {node.name}
              </text>
              <text
                x={52}
                y={-2.5}
                textAnchor="end"
                className="font-mono text-[10px] font-semibold fill-slate-700"
              >
                {node.trust_score.toFixed(0)}
              </text>
              <text
                x={-46}
                y={13}
                className="text-[9.5px] fill-slate-500"
              >
                {node.status === "quarantined"
                  ? "Quarantined"
                  : node.is_sybil_flagged
                    ? "Sybil Flagged"
                    : node.task_step_status
                      ? `Step: ${node.task_step_status}`
                      : node.capabilities[0]?.replace(/_/g, " ") || "agent"}
              </text>
            </g>
          );
        })}
      </svg>

      {data.edges.length === 0 && data.active_task_path.length === 0 && (
        <div className="px-5 py-2.5 border-t border-line bg-white text-[11px] text-ink-muted flex items-center justify-between">
          <span>No verified collaboration edges recorded yet. Run the 3-agent incident task to observe real edges form.</span>
        </div>
      )}
    </div>
  );
}

