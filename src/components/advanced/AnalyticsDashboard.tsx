"use client";

import React, { useMemo } from "react";
import {
  PieChart, Pie, Cell, AreaChart, Area, BarChart, Bar,
  XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid,
  RadarChart, Radar, PolarGrid, PolarAngleAxis,
} from "recharts";
import {
  Activity, ShieldCheck, Gauge, Bug, Fingerprint, AlertOctagon, TrendingUp, Radar as RadarIcon, Download,
} from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import { computeAnalytics, generateReport, toStixBundle, type ScanLike } from "@/lib/threat-intel";
import { mapToMitre, MITRE_TACTICS, type MitreInput } from "@/lib/mitre-engine";

interface AScan extends ScanLike {
  detectionNames?: string[];
}

function toInput(s: AScan): MitreInput {
  return {
    type: s.type, subType: s.subType, score: s.score, threatLevel: s.threatLevel,
    malwareType: s.malwareType, malwareFamily: s.malwareFamily, phishingType: s.phishingType,
    attackType: s.attackType, indicators: s.indicators, detectionNames: s.detectionNames,
    tags: s.tags, details: s.details,
  };
}

const AXIS = { fontSize: 9, fill: "#64748b" };

export default function AnalyticsDashboard({ scans }: { scans: AScan[] }) {
  const a = useMemo(() => computeAnalytics(scans), [scans]);

  const tacticRadar = useMemo(() => {
    const agg = new Map<string, number>();
    for (const s of scans.filter((x) => x.threatLevel !== "safe")) {
      const m = mapToMitre(toInput(s));
      for (const t of m.tactics) agg.set(t.tactic.name, Math.max(agg.get(t.tactic.name) || 0, t.confidence));
    }
    // show the six most-relevant tactics for readability
    return MITRE_TACTICS.map((t) => ({ tactic: t.name.split(" ")[0], value: agg.get(t.name) || 0 }))
      .filter((d) => d.value > 0)
      .sort((x, y) => y.value - x.value)
      .slice(0, 8);
  }, [scans]);

  const timelineData = useMemo(
    () => a.timeline.map((t, i) => ({ idx: i + 1, score: t.score, name: t.label })),
    [a.timeline],
  );

  const distData = a.threatDistribution.filter((d) => d.count > 0);
  const moduleData = a.typeBreakdown.map((t) => ({
    module: t.type.toUpperCase(),
    Detected: t.detected,
    Clean: t.count - t.detected,
  }));

  if (a.totalScans === 0) {
    return (
      <div className="p-4">
        <Card className="cyber-card">
          <CardContent className="flex flex-col items-center justify-center h-64 text-slate-600 gap-3">
            <Activity className="h-10 w-10 opacity-40" />
            <span className="text-sm">No analytics yet.</span>
            <span className="text-xs text-slate-700">Run scans across the modules to build the intelligence dashboard.</span>
          </CardContent>
        </Card>
      </div>
    );
  }

  const exportIntel = () => {
    const detected = scans.filter((s) => s.threatLevel !== "safe");
    const bundle = {
      generatedAt: new Date().toISOString(),
      tool: "CyberDefender SOC — Threat Intelligence Export",
      analytics: a,
      reports: detected.map((s) => ({
        report: generateReport(s),
        mitre: (() => {
          const m = mapToMitre(toInput(s));
          return {
            primaryTactic: m.primaryTactic,
            killChainDepth: m.killChainDepth,
            attackComplexity: m.attackComplexity,
            techniques: m.techniques.map((t) => ({ id: t.technique.id, name: t.technique.name, confidence: t.confidence })),
          };
        })(),
        stix: toStixBundle(s),
      })),
    };
    try {
      const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `cyberdefender-intel-${Date.now()}.json`;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      URL.revokeObjectURL(url);
    } catch {
      /* download unavailable in this environment */
    }
  };

  return (
    <div className="p-4 space-y-4">
      {/* Header + export */}
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-sm font-bold tracking-wider text-cyber-cyan cyber-glow">SECURITY ANALYTICS</h2>
          <p className="text-[10px] text-slate-600 tracking-wider uppercase">Cross-scan intelligence · {a.totalScans} operations analyzed</p>
        </div>
        <Button variant="outline" size="sm" onClick={exportIntel} disabled={a.threatsDetected === 0}
          className="h-8 px-3 gap-1.5 text-[10px] tracking-wider border-cyber-cyan/40 text-cyber-cyan hover:bg-cyber-cyan/10 disabled:opacity-40">
          <Download className="h-3.5 w-3.5" /> EXPORT INTEL (STIX)
        </Button>
      </div>

      {/* KPI cards */}
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3">
        <Kpi icon={Activity} label="TOTAL SCANS" value={`${a.totalScans}`} accent="text-cyber-cyan" />
        <Kpi icon={AlertOctagon} label="DETECTION RATE" value={`${a.detectionRate}%`} accent="text-cyber-red" />
        <Kpi icon={Gauge} label="AVG SCORE" value={`${a.avgScore}`} accent="text-cyber-amber" />
        <Kpi icon={ShieldCheck} label="CRITICAL" value={`${a.criticalCount}`} accent="text-cyber-red" />
        <Kpi icon={Bug} label="FAMILIES" value={`${a.uniqueFamilies}`} accent="text-cyber-purple" />
        <Kpi icon={Fingerprint} label="UNIQUE IOCs" value={`${a.uniqueIOCs}`} accent="text-cyber-green" />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Threat distribution donut */}
        <ChartCard title="THREAT SEVERITY DISTRIBUTION" icon={ShieldCheck}>
          <ResponsiveContainer width="100%" height={230}>
            <PieChart>
              <Pie data={distData} dataKey="count" nameKey="level" cx="50%" cy="50%" innerRadius={52} outerRadius={82} paddingAngle={2} stroke="#060a14" strokeWidth={2}>
                {distData.map((d) => <Cell key={d.level} fill={d.color} />)}
              </Pie>
              <Tooltip contentStyle={tooltipStyle} itemStyle={{ color: "#e2e8f0" }} />
            </PieChart>
          </ResponsiveContainer>
          <div className="flex flex-wrap justify-center gap-x-3 gap-y-1 -mt-2">
            {distData.map((d) => (
              <div key={d.level} className="flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full" style={{ background: d.color }} />
                <span className="text-[9px] text-slate-400 uppercase">{d.level}</span>
                <span className="text-[9px] text-slate-600">{d.count}</span>
              </div>
            ))}
          </div>
        </ChartCard>

        {/* Detection score timeline */}
        <ChartCard title="THREAT SCORE TIMELINE" icon={TrendingUp}>
          <ResponsiveContainer width="100%" height={230}>
            <AreaChart data={timelineData} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
              <defs>
                <linearGradient id="scoreGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#00f0ff" stopOpacity={0.5} />
                  <stop offset="100%" stopColor="#00f0ff" stopOpacity={0} />
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke="#1a2540" />
              <XAxis dataKey="idx" tick={AXIS} stroke="#1a2540" />
              <YAxis domain={[0, 100]} tick={AXIS} stroke="#1a2540" />
              <Tooltip contentStyle={tooltipStyle} itemStyle={{ color: "#00f0ff" }} labelStyle={{ color: "#64748b" }} />
              <Area type="monotone" dataKey="score" stroke="#00f0ff" strokeWidth={2} fill="url(#scoreGrad)" />
            </AreaChart>
          </ResponsiveContainer>
        </ChartCard>

        {/* Score histogram */}
        <ChartCard title="SCORE DISTRIBUTION" icon={Gauge}>
          <ResponsiveContainer width="100%" height={230}>
            <BarChart data={a.scoreHistogram} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1a2540" vertical={false} />
              <XAxis dataKey="bucket" tick={AXIS} stroke="#1a2540" />
              <YAxis allowDecimals={false} tick={AXIS} stroke="#1a2540" />
              <Tooltip contentStyle={tooltipStyle} cursor={{ fill: "#1a254033" }} itemStyle={{ color: "#ffaa00" }} labelStyle={{ color: "#64748b" }} />
              <Bar dataKey="count" radius={[3, 3, 0, 0]}>
                {a.scoreHistogram.map((d, i) => (
                  <Cell key={i} fill={["#00ff88", "#00f0ff", "#ffaa00", "#ff6b35", "#ff3344"][i] || "#00f0ff"} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </ChartCard>

        {/* Module breakdown */}
        <ChartCard title="DETECTIONS BY MODULE" icon={Bug}>
          <ResponsiveContainer width="100%" height={230}>
            <BarChart data={moduleData} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1a2540" vertical={false} />
              <XAxis dataKey="module" tick={AXIS} stroke="#1a2540" />
              <YAxis allowDecimals={false} tick={AXIS} stroke="#1a2540" />
              <Tooltip contentStyle={tooltipStyle} cursor={{ fill: "#1a254033" }} itemStyle={{ color: "#e2e8f0" }} labelStyle={{ color: "#64748b" }} />
              <Bar dataKey="Detected" stackId="s" fill="#ff3344" radius={[0, 0, 0, 0]} />
              <Bar dataKey="Clean" stackId="s" fill="#00ff88" radius={[3, 3, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </ChartCard>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* MITRE tactic radar */}
        <ChartCard title="ATT&CK TACTIC EXPOSURE" icon={RadarIcon}>
          {tacticRadar.length >= 3 ? (
            <ResponsiveContainer width="100%" height={250}>
              <RadarChart data={tacticRadar} outerRadius={90}>
                <PolarGrid stroke="#1a2540" />
                <PolarAngleAxis dataKey="tactic" tick={{ fontSize: 9, fill: "#94a3b8" }} />
                <Radar dataKey="value" stroke="#a855f7" fill="#a855f7" fillOpacity={0.35} />
                <Tooltip contentStyle={tooltipStyle} itemStyle={{ color: "#a855f7" }} labelStyle={{ color: "#64748b" }} />
              </RadarChart>
            </ResponsiveContainer>
          ) : (
            <div className="h-[250px] flex items-center justify-center text-xs text-slate-600">Need more detected threats to chart tactic exposure.</div>
          )}
        </ChartCard>

        {/* Top families + IOCs */}
        <ChartCard title="TOP THREAT FAMILIES & INDICATORS" icon={Fingerprint}>
          <div className="space-y-3 h-[250px] overflow-auto cyber-scrollbar pr-1">
            <div>
              <div className="text-[9px] text-slate-500 tracking-wider uppercase mb-1.5">Families</div>
              {a.topFamilies.length === 0 && <div className="text-[10px] text-slate-700">No named families yet.</div>}
              {a.topFamilies.map((f) => {
                const max = a.topFamilies[0]?.count || 1;
                return (
                  <div key={f.name} className="flex items-center gap-2 mb-1">
                    <span className="text-[10px] text-slate-300 w-28 truncate font-mono">{f.name}</span>
                    <div className="flex-1 h-1.5 bg-slate-800 rounded-full overflow-hidden">
                      <div className="h-full rounded-full bg-cyber-purple" style={{ width: `${(f.count / max) * 100}%` }} />
                    </div>
                    <span className="text-[9px] text-slate-500 w-6 text-right">{f.count}</span>
                  </div>
                );
              })}
            </div>
            <div>
              <div className="text-[9px] text-slate-500 tracking-wider uppercase mb-1.5">Indicators of Compromise</div>
              {a.topIOCs.length === 0 && <div className="text-[10px] text-slate-700">No IOCs extracted yet.</div>}
              {a.topIOCs.slice(0, 6).map((ioc) => (
                <div key={ioc.value} className="flex items-center gap-2 mb-1">
                  <span className="text-[8px] text-cyber-amber uppercase w-12 shrink-0">{ioc.type}</span>
                  <span className="text-[10px] text-slate-400 font-mono truncate flex-1">{ioc.value}</span>
                  <span className="text-[9px] text-slate-600">×{ioc.occurrences}</span>
                </div>
              ))}
            </div>
          </div>
        </ChartCard>
      </div>
    </div>
  );
}

const tooltipStyle = {
  background: "#0d1321",
  border: "1px solid #1a2540",
  borderRadius: 6,
  fontSize: 11,
} as const;

function Kpi({ icon: Icon, label, value, accent }: { icon: React.ComponentType<{ className?: string }>; label: string; value: string; accent: string }) {
  return (
    <Card className="cyber-card">
      <CardContent className="p-3">
        <div className="flex items-center gap-1.5 text-slate-500 mb-1">
          <Icon className={cn("h-3.5 w-3.5", accent)} />
          <span className="text-[8px] tracking-widest uppercase">{label}</span>
        </div>
        <div className={cn("text-xl font-bold", accent)}>{value}</div>
      </CardContent>
    </Card>
  );
}

function ChartCard({ title, icon: Icon, children }: { title: string; icon: React.ComponentType<{ className?: string }>; children: React.ReactNode }) {
  return (
    <Card className="cyber-card">
      <CardHeader className="pb-1 pt-4 px-4">
        <CardTitle className="text-xs font-semibold tracking-wider text-cyber-cyan flex items-center gap-2">
          <Icon className="h-3.5 w-3.5" /> {title}
        </CardTitle>
      </CardHeader>
      <CardContent className="p-3">{children}</CardContent>
    </Card>
  );
}
