"use client";

import React, { useMemo, useState } from "react";
import { motion } from "framer-motion";
import { Share2, ZoomIn, ZoomOut, RefreshCw, Circle } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import {
  buildThreatGraph,
  forceLayout,
  NODE_COLORS,
  type ScanLike,
  type GraphNode,
  type GraphNodeType,
} from "@/lib/threat-intel";

const W = 820;
const H = 580;

const TYPE_LABEL: Record<GraphNodeType, string> = {
  target: "Scanned Target",
  family: "Threat Family",
  ioc: "Indicator (IOC)",
  technique: "ATT&CK Technique",
  tactic: "ATT&CK Tactic",
};

export default function ThreatGraph({ scans }: { scans: ScanLike[] }) {
  const [zoom, setZoom] = useState(1);
  const [hovered, setHovered] = useState<string | null>(null);
  const [nonce, setNonce] = useState(0);

  const graph = useMemo(() => {
    const g = buildThreatGraph(scans);
    return forceLayout(g, { width: W, height: H, iterations: 260 });
    // nonce forces a relayout when the user clicks "re-layout"
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [scans, nonce]);

  const nodeById = useMemo(() => new Map(graph.nodes.map((n) => [n.id, n])), [graph]);

  const neighborIds = useMemo(() => {
    if (!hovered) return null;
    const set = new Set<string>([hovered]);
    for (const e of graph.edges) {
      if (e.source === hovered) set.add(e.target);
      if (e.target === hovered) set.add(e.source);
    }
    return set;
  }, [hovered, graph]);

  const hoveredNode = hovered ? nodeById.get(hovered) : null;

  const typeCounts = useMemo(() => {
    const c: Record<string, number> = {};
    for (const n of graph.nodes) c[n.type] = (c[n.type] || 0) + 1;
    return c;
  }, [graph]);

  if (graph.nodes.length === 0) {
    return (
      <div className="p-4">
        <Card className="cyber-card">
          <CardContent className="flex flex-col items-center justify-center h-64 text-slate-600 gap-3">
            <Share2 className="h-10 w-10 opacity-40" />
            <span className="text-sm">No correlation data yet.</span>
            <span className="text-xs text-slate-700">Run scans to build the threat graph — shared IOCs and families link automatically.</span>
          </CardContent>
        </Card>
      </div>
    );
  }

  const vbW = W / zoom;
  const vbH = H / zoom;
  const vbX = (W - vbW) / 2;
  const vbY = (H - vbH) / 2;

  return (
    <div className="p-4 space-y-4">
      <Card className="cyber-card">
        <CardHeader className="pb-2 pt-4 px-4">
          <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-2">
            <CardTitle className="text-sm font-semibold tracking-wider text-cyber-cyan flex items-center gap-2">
              <Share2 className="h-4 w-4" /> THREAT CORRELATION GRAPH
              <span className="text-[9px] text-slate-600 font-normal tracking-normal ml-1">{graph.nodes.length} nodes · {graph.edges.length} links</span>
            </CardTitle>
            <div className="flex gap-1.5">
              <Button variant="outline" size="sm" onClick={() => setZoom((z) => Math.min(2.4, z + 0.2))} className="h-7 px-2 border-cyber-border text-slate-400">
                <ZoomIn className="h-3.5 w-3.5" />
              </Button>
              <Button variant="outline" size="sm" onClick={() => setZoom((z) => Math.max(0.6, z - 0.2))} className="h-7 px-2 border-cyber-border text-slate-400">
                <ZoomOut className="h-3.5 w-3.5" />
              </Button>
              <Button variant="outline" size="sm" onClick={() => setNonce((n) => n + 1)} className="h-7 px-2.5 border-cyber-border text-slate-400 gap-1.5 text-[10px]">
                <RefreshCw className="h-3.5 w-3.5" /> RE-LAYOUT
              </Button>
            </div>
          </div>
        </CardHeader>
        <CardContent className="p-4 pt-0">
          <div className="relative rounded-lg border border-cyber-border bg-cyber-darker/60 overflow-hidden cyber-grid-bg">
            <svg viewBox={`${vbX} ${vbY} ${vbW} ${vbH}`} className="w-full" style={{ height: 480 }}>
              <defs>
                <filter id="node-glow" x="-50%" y="-50%" width="200%" height="200%">
                  <feGaussianBlur stdDeviation="3" result="b" />
                  <feMerge>
                    <feMergeNode in="b" />
                    <feMergeNode in="SourceGraphic" />
                  </feMerge>
                </filter>
              </defs>

              {/* edges */}
              <g>
                {graph.edges.map((e, i) => {
                  const s = nodeById.get(e.source);
                  const t = nodeById.get(e.target);
                  if (!s || !t) return null;
                  const active = !neighborIds || (neighborIds.has(e.source) && neighborIds.has(e.target));
                  return (
                    <line
                      key={i}
                      x1={s.x}
                      y1={s.y}
                      x2={t.x}
                      y2={t.y}
                      stroke={active ? "#00f0ff" : "#1a2540"}
                      strokeOpacity={active ? 0.25 + e.weight * 0.4 : 0.08}
                      strokeWidth={active ? 0.8 + e.weight : 0.5}
                    />
                  );
                })}
              </g>

              {/* nodes */}
              <g>
                {graph.nodes.map((n) => {
                  const r = radiusFor(n);
                  const dim = neighborIds && !neighborIds.has(n.id);
                  const color = NODE_COLORS[n.type];
                  const showLabel = r >= 9 || hovered === n.id || (neighborIds?.has(n.id) ?? false);
                  return (
                    <g
                      key={n.id}
                      transform={`translate(${n.x} ${n.y})`}
                      onMouseEnter={() => setHovered(n.id)}
                      onMouseLeave={() => setHovered(null)}
                      style={{ cursor: "pointer", opacity: dim ? 0.25 : 1, transition: "opacity 0.2s" }}
                    >
                      {n.threatLevel === "critical" && (
                        <circle r={r + 4} fill="none" stroke="#ff3344" strokeOpacity={0.4} strokeWidth={1}>
                          <animate attributeName="r" values={`${r + 2};${r + 7};${r + 2}`} dur="2s" repeatCount="indefinite" />
                          <animate attributeName="stroke-opacity" values="0.5;0.05;0.5" dur="2s" repeatCount="indefinite" />
                        </circle>
                      )}
                      <circle r={r} fill={color} fillOpacity={0.18} stroke={color} strokeWidth={hovered === n.id ? 2 : 1.2} filter={hovered === n.id ? "url(#node-glow)" : undefined} />
                      {n.type === "target" && <circle r={r * 0.4} fill={color} fillOpacity={0.8} />}
                      {showLabel && (
                        <text x={r + 4} y={3} fontSize={8} fill="#cbd5e1" className="font-mono" style={{ pointerEvents: "none" }}>
                          {n.label}
                        </text>
                      )}
                    </g>
                  );
                })}
              </g>
            </svg>

            {/* hover tooltip */}
            {hoveredNode && (
              <div className="absolute top-3 left-3 cyber-card rounded border border-cyber-cyan/30 p-2.5 max-w-[240px] pointer-events-none">
                <div className="flex items-center gap-1.5 mb-1">
                  <Circle className="h-2.5 w-2.5" style={{ color: NODE_COLORS[hoveredNode.type], fill: NODE_COLORS[hoveredNode.type] }} />
                  <span className="text-[9px] tracking-wider uppercase text-slate-500">{TYPE_LABEL[hoveredNode.type]}</span>
                </div>
                <div className="text-xs font-mono text-slate-200 break-all">{hoveredNode.label}</div>
                {hoveredNode.iocType && <div className="text-[9px] text-cyber-amber mt-0.5 uppercase">{hoveredNode.iocType}</div>}
                {hoveredNode.threatLevel && <div className="text-[9px] text-slate-500 mt-0.5">severity: {hoveredNode.threatLevel}</div>}
              </div>
            )}

            {/* legend */}
            <div className="absolute bottom-3 right-3 cyber-card rounded border border-cyber-border p-2 flex flex-col gap-1">
              {(Object.keys(NODE_COLORS) as GraphNodeType[])
                .filter((t) => typeCounts[t])
                .map((t) => (
                  <div key={t} className="flex items-center gap-1.5">
                    <Circle className="h-2 w-2" style={{ color: NODE_COLORS[t], fill: NODE_COLORS[t] }} />
                    <span className="text-[9px] text-slate-400">{TYPE_LABEL[t]}</span>
                    <span className="text-[9px] text-slate-600 ml-auto">{typeCounts[t]}</span>
                  </div>
                ))}
            </div>
          </div>
          <p className="text-[10px] text-slate-600 mt-2">Hover a node to isolate its connections. Nodes linked to multiple targets (shared IOCs / families) surface pivot points for investigation.</p>
        </CardContent>
      </Card>
    </div>
  );
}

function radiusFor(n: GraphNode): number {
  const base = n.type === "target" ? 11 : n.type === "family" ? 9 : 6;
  return Math.round((base + n.weight * 6) * 100) / 100;
}
