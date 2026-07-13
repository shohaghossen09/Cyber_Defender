"use client";

import React, { useMemo, useState } from "react";
import { motion } from "framer-motion";
import { Crosshair, Target, GitBranch, ShieldAlert, ChevronRight, X, Layers } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { ScrollArea } from "@/components/ui/scroll-area";
import { cn } from "@/lib/utils";
import {
  mapToMitre,
  getAllTacticsWithTechniques,
  MITRE_TACTICS,
  MITRE_TECHNIQUES,
  type MitreInput,
  type MatchedTechnique,
  type MitreTechnique,
  type KillChainStage,
} from "@/lib/mitre-engine";

// Loose scan shape (structurally satisfied by the page's ScanResult)
interface MatrixScan {
  type: string;
  subType?: string;
  score: number;
  threatLevel: string;
  malwareType?: string;
  malwareFamily?: string;
  phishingType?: string;
  attackType?: string;
  indicators?: string[];
  detectionNames?: string[];
  tags?: string[];
  details?: string;
}

function toInput(s: MatrixScan): MitreInput {
  return {
    type: s.type,
    subType: s.subType,
    score: s.score,
    threatLevel: s.threatLevel,
    malwareType: s.malwareType,
    malwareFamily: s.malwareFamily,
    phishingType: s.phishingType,
    attackType: s.attackType,
    indicators: s.indicators,
    detectionNames: s.detectionNames,
    tags: s.tags,
    details: s.details,
  };
}

function heatClass(confidence: number): string {
  if (confidence >= 80) return "bg-cyber-red/25 border-cyber-red/60 text-cyber-red";
  if (confidence >= 60) return "bg-[#ff6b35]/20 border-[#ff6b35]/50 text-[#ff8c5a]";
  if (confidence >= 40) return "bg-cyber-amber/15 border-cyber-amber/40 text-cyber-amber";
  return "bg-cyber-cyan/10 border-cyber-cyan/30 text-cyber-cyan";
}

export default function MitreMatrix({ scans }: { scans: MatrixScan[] }) {
  const detected = useMemo(() => scans.filter((s) => s.threatLevel !== "safe"), [scans]);

  const { matched, killChain, coverage, killDepth, totalMatched } = useMemo(() => {
    const map = new Map<string, MatchedTechnique>();
    const phaseReached = new Map<string, KillChainStage>();
    let depth = 0;

    for (const s of detected) {
      const m = mapToMitre(toInput(s));
      for (const mt of m.techniques) {
        const prev = map.get(mt.technique.id);
        if (!prev || mt.confidence > prev.confidence) map.set(mt.technique.id, mt);
      }
      for (const stage of m.killChain) {
        const prev = phaseReached.get(stage.phase);
        if (!prev || stage.maxConfidence > prev.maxConfidence) phaseReached.set(stage.phase, stage);
      }
      depth = Math.max(depth, m.killChainDepth);
    }

    const kc = mapToMitre(toInput(detected[0] ?? { type: "malware", score: 0, threatLevel: "safe" })).killChain.map(
      (base) => phaseReached.get(base.phase) ?? { ...base, reached: false, techniqueCount: 0, maxConfidence: 0 },
    );

    const tacticsTouched = new Set([...map.values()].map((m) => m.technique.tactic)).size;
    return {
      matched: map,
      killChain: kc,
      coverage: Math.round((tacticsTouched / MITRE_TACTICS.length) * 100),
      killDepth: depth,
      totalMatched: map.size,
    };
  }, [detected]);

  const [selected, setSelected] = useState<MitreTechnique | null>(null);
  const groups = useMemo(() => getAllTacticsWithTechniques(), []);

  if (detected.length === 0) {
    return (
      <div className="p-4">
        <Card className="cyber-card">
          <CardContent className="flex flex-col items-center justify-center h-64 text-slate-600 gap-3">
            <Crosshair className="h-10 w-10 opacity-40" />
            <span className="text-sm">No ATT&amp;CK techniques mapped yet.</span>
            <span className="text-xs text-slate-700">Run a scan that detects a threat to populate the matrix.</span>
          </CardContent>
        </Card>
      </div>
    );
  }

  return (
    <div className="p-4 space-y-4">
      {/* KPI strip */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        <StatCard icon={Target} label="TECHNIQUES MAPPED" value={`${totalMatched}`} sub={`of ${MITRE_TECHNIQUES.length} tracked`} accent="text-cyber-red" />
        <StatCard icon={Layers} label="TACTIC COVERAGE" value={`${coverage}%`} sub={`${MITRE_TACTICS.length} tactics`} accent="text-cyber-amber" />
        <StatCard icon={GitBranch} label="KILL-CHAIN DEPTH" value={`${killDepth}/7`} sub="phases reached" accent="text-cyber-purple" />
        <StatCard icon={ShieldAlert} label="THREATS ANALYZED" value={`${detected.length}`} sub="detections" accent="text-cyber-cyan" />
      </div>

      {/* Kill chain */}
      <Card className="cyber-card">
        <CardHeader className="pb-2 pt-4 px-4">
          <CardTitle className="text-sm font-semibold tracking-wider text-cyber-cyan flex items-center gap-2">
            <GitBranch className="h-4 w-4" /> CYBER KILL CHAIN
          </CardTitle>
        </CardHeader>
        <CardContent className="p-4 pt-0">
          <div className="flex flex-wrap items-stretch gap-2">
            {killChain.map((stage, i) => (
              <React.Fragment key={stage.phase}>
                <motion.div
                  initial={{ opacity: 0, y: 6 }}
                  animate={{ opacity: 1, y: 0 }}
                  transition={{ delay: i * 0.05 }}
                  className={cn(
                    "flex-1 min-w-[110px] rounded border p-2.5",
                    stage.reached
                      ? heatClass(stage.maxConfidence)
                      : "border-cyber-border bg-slate-900/40 text-slate-600",
                  )}
                >
                  <div className="text-[9px] tracking-widest uppercase opacity-70">{`0${i + 1}`}</div>
                  <div className="text-[11px] font-semibold mt-0.5 leading-tight">{stage.label}</div>
                  {stage.reached ? (
                    <div className="text-[9px] mt-1 opacity-80">{stage.techniqueCount} technique(s) · {stage.maxConfidence}%</div>
                  ) : (
                    <div className="text-[9px] mt-1 opacity-50">not observed</div>
                  )}
                </motion.div>
                {i < killChain.length - 1 && (
                  <div className="hidden lg:flex items-center text-slate-700">
                    <ChevronRight className="h-4 w-4" />
                  </div>
                )}
              </React.Fragment>
            ))}
          </div>
        </CardContent>
      </Card>

      {/* Matrix */}
      <Card className="cyber-card">
        <CardHeader className="pb-2 pt-4 px-4">
          <CardTitle className="text-sm font-semibold tracking-wider text-cyber-cyan flex items-center gap-2">
            <Crosshair className="h-4 w-4" /> ATT&amp;CK NAVIGATOR
            <span className="text-[9px] text-slate-600 font-normal tracking-normal ml-1">MITRE ATT&amp;CK® Enterprise</span>
          </CardTitle>
        </CardHeader>
        <CardContent className="p-4 pt-0">
          <ScrollArea className="w-full cyber-scrollbar">
            <div className="flex gap-2 min-w-max pb-2">
              {groups.map((group) => {
                const groupMatched = group.techniques.filter((t) => matched.has(t.id)).length;
                return (
                  <div key={group.tactic.id} className="w-[168px] shrink-0">
                    <div className="mb-1.5 px-1">
                      <div className="text-[10px] font-semibold text-slate-300 tracking-wide leading-tight">{group.tactic.name}</div>
                      <div className="text-[8px] text-slate-600 font-mono">{group.tactic.id} · {groupMatched}/{group.techniques.length}</div>
                    </div>
                    <div className="space-y-1">
                      {group.techniques.map((tech) => {
                        const hit = matched.get(tech.id);
                        return (
                          <button
                            key={tech.id}
                            onClick={() => setSelected(tech)}
                            className={cn(
                              "w-full text-left rounded border px-2 py-1.5 transition-all cursor-pointer",
                              hit
                                ? cn(heatClass(hit.confidence), "hover:brightness-125")
                                : "border-cyber-border/60 bg-slate-900/30 text-slate-600 hover:border-slate-600",
                            )}
                          >
                            <div className="text-[10px] font-medium leading-tight truncate">{tech.name}</div>
                            <div className="flex items-center justify-between mt-0.5">
                              <span className="text-[8px] font-mono opacity-70">{tech.id}</span>
                              {hit && <span className="text-[8px] font-bold">{hit.confidence}%</span>}
                            </div>
                          </button>
                        );
                      })}
                    </div>
                  </div>
                );
              })}
            </div>
          </ScrollArea>
        </CardContent>
      </Card>

      {/* Detail drawer */}
      {selected && (
        <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} className="fixed inset-0 z-[120] flex items-end sm:items-center justify-center bg-black/60 backdrop-blur-sm p-4" onClick={() => setSelected(null)}>
          <motion.div
            initial={{ y: 20, opacity: 0 }}
            animate={{ y: 0, opacity: 1 }}
            className="cyber-card cyber-border-glow rounded-lg max-w-lg w-full p-5 relative"
            onClick={(e) => e.stopPropagation()}
          >
            <button onClick={() => setSelected(null)} className="absolute top-3 right-3 text-slate-500 hover:text-slate-300">
              <X className="h-4 w-4" />
            </button>
            <div className="flex items-center gap-2 mb-1">
              <Badge variant="outline" className="text-[9px] font-mono border-cyber-cyan/40 text-cyber-cyan">{selected.id}</Badge>
              {matched.get(selected.id) && (
                <Badge variant="outline" className={cn("text-[9px]", heatClass(matched.get(selected.id)!.confidence))}>
                  {matched.get(selected.id)!.confidence}% confidence
                </Badge>
              )}
            </div>
            <h3 className="text-base font-bold text-slate-100">{selected.name}</h3>
            <p className="text-xs text-slate-400 mt-2 leading-relaxed">{selected.description}</p>
            {matched.get(selected.id)?.rationale && (
              <div className="mt-3 rounded border border-cyber-red/30 bg-cyber-red/10 p-2.5">
                <div className="text-[9px] text-cyber-red tracking-wider uppercase mb-1">Why it matched</div>
                <p className="text-[11px] text-slate-300">{matched.get(selected.id)!.rationale}</p>
              </div>
            )}
            <div className="grid gap-2 mt-3">
              <DetailRow label="Detection" value={selected.detection} color="text-cyber-cyan" />
              <DetailRow label="Mitigation" value={selected.mitigation} color="text-cyber-green" />
            </div>
          </motion.div>
        </motion.div>
      )}
    </div>
  );
}

function StatCard({ icon: Icon, label, value, sub, accent }: { icon: React.ComponentType<{ className?: string }>; label: string; value: string; sub: string; accent: string }) {
  return (
    <Card className="cyber-card">
      <CardContent className="p-3">
        <div className="flex items-center gap-2 text-slate-500 mb-1">
          <Icon className={cn("h-3.5 w-3.5", accent)} />
          <span className="text-[9px] tracking-widest uppercase">{label}</span>
        </div>
        <div className={cn("text-2xl font-bold", accent)}>{value}</div>
        <div className="text-[9px] text-slate-600 mt-0.5">{sub}</div>
      </CardContent>
    </Card>
  );
}

function DetailRow({ label, value, color }: { label: string; value: string; color: string }) {
  return (
    <div className="rounded border border-cyber-border bg-slate-900/40 p-2.5">
      <div className={cn("text-[9px] tracking-wider uppercase mb-1", color)}>{label}</div>
      <p className="text-[11px] text-slate-300 leading-relaxed">{value}</p>
    </div>
  );
}
