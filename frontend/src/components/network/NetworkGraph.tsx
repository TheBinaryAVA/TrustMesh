import React, { useMemo } from "react";
import { useNavigate } from "react-router-dom";
import type { NetworkGraphData } from "../../types";
import { useTheme } from "../../context/ThemeContext";

interface NetworkGraphProps {
  data: NetworkGraphData;
  height?: number;
  selectedAgentId?: string | null;
  onSelectAgent?: (id: string) => void;
  highlightClassifications?: Record<string, string>;
}

export function NetworkGraph({
  data,
  height = 340,
  selectedAgentId,
  onSelectAgent,
  highlightClassifications,
}: NetworkGraphProps) {
  const navigate = useNavigate();
  const { theme } = useTheme();
  const isDark = theme === "dark";

  const palette = useMemo(
    () =>
      isDark
        ? {
            bg: "#0E121A",
            grid: "#1C2331",
            edgeDefault: "#475569",
            edgeLabelBg: "#12161F",
            edgeLabelText: "#CBD5E1",
            nodeBg: "#161B26",
            nodeBorder: "#323C50",
            textPrimary: "#F1F5F9",
            textScore: "#E2E8F0",
            textSub: "#94A3B8",
          }
        : {
            bg: "#FAFBFD",
            grid: "#E6E9EF",
            edgeDefault: "#94A3B8",
            edgeLabelBg: "#FFFFFF",
            edgeLabelText: "#344054",
            nodeBg: "#FFFFFF",
            nodeBorder: "#D0D5DD",
            textPrimary: "#101828",
            textScore: "#1D2939",
            textSub: "#667085",
          },
    [isDark]
  );

  const layout = useMemo(() => {
    const width = 780;
    const cx = width / 2;
    const cy = height / 2;
    const nodes = data.nodes;

    const coreOrder = ["agt-atlas", "agt-cipher", "agt-nova"];
    const coreNodes = coreOrder
      .map((id) => nodes.find((n) => n.id === id))
      .filter((n): n is NonNullable<typeof n> => Boolean(n));
    const otherNodes = nodes.filter((n) => !coreOrder.includes(n.id));

    const positions: Record<string, { x: number; y: number }> = {};

    if (coreNodes.length === 3) {
      positions[coreNodes[0].id] = { x: cx - 195, y: cy };
      positions[coreNodes[1].id] = { x: cx, y: cy };
      positions[coreNodes[2].id] = { x: cx + 195, y: cy };
    } else {
      coreNodes.forEach((n, idx) => {
        const angle = (idx / Math.max(1, coreNodes.length)) * Math.PI * 2;
        positions[n.id] = { x: cx + Math.cos(angle) * 140, y: cy + Math.sin(angle) * 70 };
      });
    }

    const topCount = Math.ceil(otherNodes.length / 2);
    otherNodes.forEach((n, idx) => {
      if (idx < topCount) {
        const span = Math.min(500, Math.max(180, topCount * 155));
        const x = cx - span / 2 + (topCount === 1 ? span / 2 : (idx / (topCount - 1)) * span);
        positions[n.id] = { x, y: 56 };
      } else {
        const bIdx = idx - topCount;
        const bCount = otherNodes.length - topCount;
        const span = Math.min(560, Math.max(180, bCount * 155));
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
    <div
      className="w-full overflow-x-auto rounded-b-xl"
      style={{ backgroundColor: palette.bg }}
    >
      <svg
        viewBox={`0 0 ${layout.width} ${height}`}
        className="w-full h-auto min-w-[540px] select-none"
        role="img"
        aria-label="TrustMesh Agent Dependency & Trust Graph"
      >
        <defs>
          <pattern id="tm-dots" width="20" height="20" patternUnits="userSpaceOnUse">
            <circle cx="1.5" cy="1.5" r="1" fill={palette.grid} />
          </pattern>
          <marker
            id="arrow-blue"
            viewBox="0 0 10 10"
            refX="22"
            refY="5"
            markerWidth="6"
            markerHeight="6"
            orient="auto-start-reverse"
          >
            <path d="M 0 0 L 10 5 L 0 10 z" fill="#2563EB" />
          </marker>
          <marker
            id="arrow-red"
            viewBox="0 0 10 10"
            refX="22"
            refY="5"
            markerWidth="6"
            markerHeight="6"
            orient="auto-start-reverse"
          >
            <path d="M 0 0 L 10 5 L 0 10 z" fill="#DC2626" />
          </marker>
          <marker
            id="arrow-neutral"
            viewBox="0 0 10 10"
            refX="22"
            refY="5"
            markerWidth="6"
            markerHeight="6"
            orient="auto-start-reverse"
          >
            <path d="M 0 0 L 10 5 L 0 10 z" fill={palette.edgeDefault} />
          </marker>
          <filter id="node-shadow" x="-10%" y="-10%" width="120%" height="130%">
            <feDropShadow
              dx="0"
              dy="1"
              stdDeviation="2"
              floodColor={isDark ? "#000000" : "#101828"}
              floodOpacity={isDark ? "0.4" : "0.06"}
            />
          </filter>
        </defs>

        <rect width={layout.width} height={height} fill="url(#tm-dots)" />

        {/* Real backend collaboration edges */}
        {data.edges.map((edge) => {
          const from = layout.positions[edge.source];
          const to = layout.positions[edge.target];
          if (!from || !to) return null;
          const srcCls = highlightClassifications?.[edge.source];
          const dstCls = highlightClassifications?.[edge.target];
          const isRiskEdge =
            srcCls === "COMPROMISED" ||
            srcCls === "UNDER_REVIEW" ||
            dstCls === "UNDER_REVIEW" ||
            dstCls === "POTENTIALLY_EXPOSED";
          const isHighlighted = activeEdgeSet.has(`${edge.source}->${edge.target}`);
          const stroke = isRiskEdge ? "#DC2626" : isHighlighted ? "#2563EB" : palette.edgeDefault;

          return (
            <g key={edge.id}>
              <line
                x1={from.x}
                y1={from.y}
                x2={to.x}
                y2={to.y}
                stroke={stroke}
                strokeWidth={isRiskEdge || isHighlighted ? 2.2 : Math.min(2.6, 1.3 + edge.weight * 0.3)}
                strokeOpacity={isRiskEdge || isHighlighted ? 0.95 : 0.7}
                markerEnd={isRiskEdge ? "url(#arrow-red)" : isHighlighted ? "url(#arrow-blue)" : "url(#arrow-neutral)"}
              />
              <rect
                x={(from.x + to.x) / 2 - 14}
                y={(from.y + to.y) / 2 - 9}
                width={28}
                height={18}
                rx={5}
                fill={palette.edgeLabelBg}
                stroke={isRiskEdge ? "#FCA5A5" : isHighlighted ? "#93C5FD" : palette.nodeBorder}
              />
              <text
                x={(from.x + to.x) / 2}
                y={(from.y + to.y) / 2 + 3}
                textAnchor="middle"
                fill={palette.edgeLabelText}
                className="font-mono text-[9.5px] font-medium"
              >
                ×{edge.weight}
              </text>
            </g>
          );
        })}

        {/* Task path dashed preview */}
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
              stroke="#2563EB"
              strokeWidth={1.75}
              strokeDasharray="5 4"
              strokeOpacity={0.75}
              markerEnd="url(#arrow-blue)"
            />
          );
        })}

        {/* Agent nodes */}
        {data.nodes.map((node) => {
          const pos = layout.positions[node.id];
          if (!pos) return null;
          const isSelected = selectedAgentId === node.id;
          const cls = highlightClassifications?.[node.id] || node.incident_state || "UNAFFECTED";

          let stroke = palette.nodeBorder;
          let fill = palette.nodeBg;
          let dot = "#059669";
          let subText = node.trust_tier || node.capabilities[0]?.replace(/_/g, " ") || "agent";

          if (cls === "COMPROMISED" || cls === "CONTAINED" || node.is_revoked || node.status === "quarantined") {
            stroke = "#DC2626";
            fill = isDark ? "#2A1215" : "#FEF2F2";
            dot = "#DC2626";
            subText = cls === "CONTAINED" ? "CONTAINED" : "COMPROMISED";
          } else if (cls === "UNDER_REVIEW" || cls === "POTENTIALLY_EXPOSED") {
            stroke = "#D97706";
            fill = isDark ? "#281D0D" : "#FFFBEB";
            dot = "#D97706";
            subText = cls === "UNDER_REVIEW" ? "UNDER REVIEW" : "EXPOSED";
          } else if (cls === "RECOVERED") {
            stroke = "#2563EB";
            fill = isDark ? "#0F223D" : "#EFF6FF";
            dot = "#2563EB";
            subText = "RECOVERED";
          } else if (node.is_sybil_flagged || !node.identity_verified) {
            stroke = "#D97706";
            fill = isDark ? "#281D0D" : "#FFFBEB";
            dot = "#D97706";
            subText = node.is_sybil_flagged ? "SYBIL FLAGGED" : "UNVERIFIED";
          } else if (node.task_step_status === "completed") {
            stroke = "#059669";
            fill = isDark ? "#0C2119" : "#ECFDF5";
            dot = "#059669";
            subText = "VERIFIED STEP";
          } else if (node.task_step_status === "running") {
            stroke = "#2563EB";
            fill = isDark ? "#0F223D" : "#EFF6FF";
            dot = "#2563EB";
            subText = "RUNNING";
          }

          return (
            <g
              key={node.id}
              transform={`translate(${pos.x}, ${pos.y})`}
              onClick={() => handleNodeClick(node.id)}
              className="cursor-pointer"
              filter="url(#node-shadow)"
            >
              {isSelected && (
                <rect
                  x={-72}
                  y={-31}
                  width={144}
                  height={62}
                  rx={12}
                  fill="none"
                  stroke="#2563EB"
                  strokeWidth={2}
                  strokeOpacity={0.35}
                />
              )}
              <rect
                x={-67}
                y={-26}
                width={134}
                height={52}
                rx={10}
                fill={fill}
                stroke={stroke}
                strokeWidth={isSelected ? 2 : 1.25}
              />
              <circle cx={-50} cy={-6} r={3.5} fill={dot} />
              <text
                x={-40}
                y={-2.5}
                fill={palette.textPrimary}
                className="text-[11.5px] font-semibold"
              >
                {node.name}
              </text>
              <text
                x={56}
                y={-2.5}
                textAnchor="end"
                fill={palette.textScore}
                className="font-mono text-[10.5px] font-semibold"
              >
                {node.trust_score.toFixed(0)}
              </text>
              <text
                x={-50}
                y={13.5}
                fill={palette.textSub}
                className="font-mono text-[8.5px] tracking-wide"
              >
                {subText}
              </text>
            </g>
          );
        })}
      </svg>

      {data.edges.length === 0 && data.active_task_path.length === 0 && (
        <div className="px-5 py-2.5 border-t border-line bg-surface text-[11px] text-ink-muted">
          No verified collaboration edges recorded yet. Run the 3-agent incident task to observe real provenance edges form.
        </div>
      )}
    </div>
  );
}
