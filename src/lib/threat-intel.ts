// ============================================================================
// Cyber Defender — Threat Intelligence & Correlation Engine
// ============================================================================
// Defensive analytics utilities:
//   • IOC extraction (IPs, domains, URLs, hashes, CVEs, emails, BTC, registry)
//   • Shannon entropy (packed/encoded detection)
//   • Threat-correlation graph builder + deterministic force-directed layout
//   • Cross-scan analytics aggregation (distributions, timeline, top families)
//   • Structured incident-report + STIX-lite bundle generation
//
// Self-contained and deterministic. No external dependencies.
// ============================================================================

// ======================== SHARED SCAN SHAPE ================================
// Loose, read-only view of a scan so this engine never couples to the UI types.
export interface ScanLike {
  id: string;
  type: string; // malware | phishing | ids
  subType?: string; // url | email
  target: string;
  threatLevel: string; // critical | high | medium | low | safe
  score: number;
  timestamp: string;
  malwareFamily?: string;
  malwareType?: string;
  phishingType?: string;
  attackType?: string;
  indicators?: string[];
  detectionNames?: string[];
  tags?: string[];
  engines?: { result: string }[];
  relations?: Record<string, unknown>;
  details?: string;
}

// ======================== ENTROPY ==========================================

/** Shannon entropy in bits/char (0..~log2(alphabet)). High ⇒ encoded/encrypted. */
export function shannonEntropy(input: string): number {
  if (!input) return 0;
  const freq = new Map<string, number>();
  for (const ch of input) freq.set(ch, (freq.get(ch) || 0) + 1);
  let entropy = 0;
  const len = input.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return Math.round(entropy * 1000) / 1000;
}

/** Normalised 0..1 entropy score; >0.75 suggests obfuscation/packing. */
export function entropyScore(input: string): number {
  const e = shannonEntropy(input);
  return Math.min(1, e / 8); // 8 bits = max for byte alphabet
}

// ======================== IOC EXTRACTION ===================================

export type IOCType =
  | "ipv4"
  | "ipv6"
  | "domain"
  | "url"
  | "md5"
  | "sha1"
  | "sha256"
  | "email"
  | "cve"
  | "btc"
  | "registry";

export interface IOC {
  type: IOCType;
  value: string;
}

const IOC_PATTERNS: { type: IOCType; re: RegExp }[] = [
  { type: "url", re: /\bhttps?:\/\/[^\s"'<>]+/gi },
  { type: "ipv4", re: /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g },
  { type: "ipv6", re: /\b(?:[a-f0-9]{1,4}:){7}[a-f0-9]{1,4}\b/gi },
  { type: "sha256", re: /\b[a-f0-9]{64}\b/gi },
  { type: "sha1", re: /\b[a-f0-9]{40}\b/gi },
  { type: "md5", re: /\b[a-f0-9]{32}\b/gi },
  { type: "cve", re: /\bCVE-\d{4}-\d{4,7}\b/gi },
  { type: "email", re: /\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b/gi },
  { type: "btc", re: /\b(?:bc1|[13])[a-hj-np-z0-9]{25,39}\b/g },
  { type: "registry", re: /\bHK(?:LM|CU|CR|U|CC)\\[\\A-Za-z0-9 _.-]+/g },
  // domains last (avoid swallowing url/email hosts): label.tld
  { type: "domain", re: /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b/gi },
];

/**
 * Extract indicators of compromise from arbitrary text.
 * Longer/more-specific patterns win; substrings already claimed are skipped.
 */
export function extractIOCs(text: string): IOC[] {
  if (!text) return [];
  const found: IOC[] = [];
  const claimed = new Set<string>();
  for (const { type, re } of IOC_PATTERNS) {
    const matches = text.match(re) || [];
    for (const raw of matches) {
      const value = raw.trim().replace(/[.,;)]+$/, "");
      const key = value.toLowerCase();
      if (claimed.has(key)) continue;
      // don't emit a bare domain that is really part of a URL/email already claimed
      if (type === "domain" && [...claimed].some((c) => c.includes(key))) continue;
      // a sha1/md5 that is a substring of an already-claimed sha256 is noise
      if ((type === "md5" || type === "sha1") && [...claimed].some((c) => c.includes(key))) continue;
      claimed.add(key);
      found.push({ type, value });
    }
  }
  return found;
}

export const IOC_LABELS: Record<IOCType, string> = {
  ipv4: "IPv4",
  ipv6: "IPv6",
  domain: "Domain",
  url: "URL",
  md5: "MD5",
  sha1: "SHA1",
  sha256: "SHA256",
  email: "Email",
  cve: "CVE",
  btc: "BTC Wallet",
  registry: "Registry Key",
};

// ======================== THREAT GRAPH =====================================

export type GraphNodeType = "target" | "family" | "ioc" | "technique" | "tactic";

export interface GraphNode {
  id: string;
  label: string;
  type: GraphNodeType;
  iocType?: IOCType;
  weight: number; // severity/importance 0..1
  threatLevel?: string;
  // layout (filled by forceLayout)
  x: number;
  y: number;
  vx: number;
  vy: number;
}

export interface GraphEdge {
  source: string;
  target: string;
  kind: string; // "resolves" | "family" | "similar" | "contacts"
  weight: number;
}

export interface ThreatGraph {
  nodes: GraphNode[];
  edges: GraphEdge[];
}

function severityWeight(level?: string): number {
  switch (level) {
    case "critical": return 1;
    case "high": return 0.8;
    case "medium": return 0.55;
    case "low": return 0.35;
    default: return 0.2;
  }
}

/** Build a correlation graph from scan history. Nodes: scans, families, IOCs. */
export function buildThreatGraph(scans: ScanLike[], maxIocsPerScan = 6): ThreatGraph {
  const nodes = new Map<string, GraphNode>();
  const edges: GraphEdge[] = [];
  const edgeKey = new Set<string>();

  const ensureNode = (n: Omit<GraphNode, "x" | "y" | "vx" | "vy">) => {
    if (!nodes.has(n.id)) nodes.set(n.id, { ...n, x: 0, y: 0, vx: 0, vy: 0 });
    else nodes.get(n.id)!.weight = Math.max(nodes.get(n.id)!.weight, n.weight);
    return nodes.get(n.id)!;
  };

  const addEdge = (source: string, target: string, kind: string, weight: number) => {
    const k = source < target ? `${source}|${target}|${kind}` : `${target}|${source}|${kind}`;
    if (edgeKey.has(k)) return;
    edgeKey.add(k);
    edges.push({ source, target, kind, weight });
  };

  for (const scan of scans) {
    const targetId = `scan:${scan.id}`;
    const w = severityWeight(scan.threatLevel);
    ensureNode({
      id: targetId,
      label: truncate(scan.target, 26),
      type: "target",
      weight: w,
      threatLevel: scan.threatLevel,
    });

    // family node
    const family = scan.malwareFamily || scan.phishingType || scan.attackType;
    if (family && family.toLowerCase() !== "unknown" && family.toLowerCase() !== "none") {
      const famId = `family:${family.toLowerCase()}`;
      ensureNode({ id: famId, label: family, type: "family", weight: Math.max(0.5, w) });
      addEdge(targetId, famId, "family", w);
    }

    // IOCs from relations + free text
    const relationBucket: string[] = [];
    const rel = (scan.relations || {}) as Record<string, unknown>;
    for (const key of ["contactedDomains", "contactedIPs", "contactedURLs"]) {
      const arr = rel[key];
      if (Array.isArray(arr)) relationBucket.push(...arr.filter((v): v is string => typeof v === "string"));
    }
    const textIOCs = extractIOCs(
      [scan.target, scan.details, ...(scan.indicators || [])].filter(Boolean).join(" "),
    ).map((i) => i.value);

    const iocValues = [...new Set([...relationBucket, ...textIOCs])].slice(0, maxIocsPerScan);
    for (const value of iocValues) {
      const detected = extractIOCs(value)[0];
      const iocType = detected?.type || "domain";
      const iocId = `ioc:${value.toLowerCase()}`;
      ensureNode({ id: iocId, label: truncate(value, 24), type: "ioc", iocType, weight: 0.45 });
      addEdge(targetId, iocId, "contacts", 0.4 + w * 0.4);
    }
  }

  // Correlate scans that share a family or IOC (creates the interesting clusters)
  const nodeList = [...nodes.values()];
  const iocOrFamily = nodeList.filter((n) => n.type === "ioc" || n.type === "family");
  for (const shared of iocOrFamily) {
    const connectedTargets = edges
      .filter((e) => e.source === shared.id || e.target === shared.id)
      .map((e) => (e.source === shared.id ? e.target : e.source))
      .filter((id) => id.startsWith("scan:"));
    // implicitly linked via shared node — bump the shared node's weight
    if (connectedTargets.length > 1) shared.weight = Math.min(1, shared.weight + 0.15 * connectedTargets.length);
  }

  return { nodes: nodeList, edges };
}

/**
 * Deterministic force-directed layout (Fruchterman–Reingold variant).
 * Same graph → same coordinates, so re-renders are stable.
 */
export function forceLayout(
  graph: ThreatGraph,
  opts: { width?: number; height?: number; iterations?: number } = {},
): ThreatGraph {
  const width = opts.width ?? 800;
  const height = opts.height ?? 560;
  const iterations = opts.iterations ?? 260;
  const { nodes, edges } = graph;
  const n = nodes.length;
  if (n === 0) return graph;

  const area = width * height;
  const k = Math.sqrt(area / n) * 0.85; // ideal edge length
  let temp = width / 8;

  // seed positions deterministically on a circle + jitter from id hash
  nodes.forEach((node, i) => {
    const h = hashStr(node.id);
    const angle = (i / n) * Math.PI * 2 + (h % 100) / 100;
    const radius = Math.min(width, height) * 0.32 * (0.6 + ((h >> 8) % 100) / 250);
    node.x = width / 2 + Math.cos(angle) * radius;
    node.y = height / 2 + Math.sin(angle) * radius;
    node.vx = 0;
    node.vy = 0;
  });

  const idToIndex = new Map(nodes.map((node, i) => [node.id, i]));

  for (let iter = 0; iter < iterations; iter++) {
    // repulsive forces
    for (let i = 0; i < n; i++) {
      nodes[i].vx = 0;
      nodes[i].vy = 0;
      for (let j = 0; j < n; j++) {
        if (i === j) continue;
        let dx = nodes[i].x - nodes[j].x;
        let dy = nodes[i].y - nodes[j].y;
        let dist = Math.sqrt(dx * dx + dy * dy) || 0.01;
        if (dist < 0.01) { dx = (hashStr(nodes[i].id + j) % 10) - 5; dy = (hashStr(nodes[j].id + i) % 10) - 5; dist = Math.sqrt(dx * dx + dy * dy) || 0.01; }
        const rep = (k * k) / dist;
        nodes[i].vx += (dx / dist) * rep;
        nodes[i].vy += (dy / dist) * rep;
      }
    }
    // attractive forces along edges
    for (const e of edges) {
      const si = idToIndex.get(e.source);
      const ti = idToIndex.get(e.target);
      if (si === undefined || ti === undefined) continue;
      const dx = nodes[si].x - nodes[ti].x;
      const dy = nodes[si].y - nodes[ti].y;
      const dist = Math.sqrt(dx * dx + dy * dy) || 0.01;
      const attr = (dist * dist) / k * (0.5 + e.weight);
      const fx = (dx / dist) * attr;
      const fy = (dy / dist) * attr;
      nodes[si].vx -= fx; nodes[si].vy -= fy;
      nodes[ti].vx += fx; nodes[ti].vy += fy;
    }
    // apply with temperature-limited displacement + gravity toward centre
    for (const node of nodes) {
      const gx = (width / 2 - node.x) * 0.012;
      const gy = (height / 2 - node.y) * 0.012;
      let dx = node.vx + gx;
      let dy = node.vy + gy;
      const disp = Math.sqrt(dx * dx + dy * dy) || 0.01;
      dx = (dx / disp) * Math.min(disp, temp);
      dy = (dy / disp) * Math.min(disp, temp);
      node.x += dx;
      node.y += dy;
      const pad = 40;
      node.x = Math.max(pad, Math.min(width - pad, node.x));
      node.y = Math.max(pad, Math.min(height - pad, node.y));
    }
    temp *= 0.965; // cool down
  }

  // round for stable SVG
  for (const node of nodes) {
    node.x = Math.round(node.x * 100) / 100;
    node.y = Math.round(node.y * 100) / 100;
  }
  return graph;
}

// ======================== ANALYTICS ========================================

export interface AnalyticsSummary {
  totalScans: number;
  threatsDetected: number;
  cleanScans: number;
  detectionRate: number; // %
  avgScore: number;
  highestScore: number;
  criticalCount: number;
  uniqueFamilies: number;
  uniqueIOCs: number;
  threatDistribution: { level: string; count: number; color: string }[];
  typeBreakdown: { type: string; count: number; detected: number }[];
  scoreHistogram: { bucket: string; count: number }[];
  timeline: { time: string; label: string; score: number; type: string; threatLevel: string }[];
  topFamilies: { name: string; count: number; maxScore: number }[];
  topIOCs: { value: string; type: IOCType; occurrences: number }[];
  engineEfficacy: { totalEngines: number; avgDetections: number };
}

const LEVEL_COLORS: Record<string, string> = {
  critical: "#ff3344",
  high: "#ff6b35",
  medium: "#ffaa00",
  low: "#00f0ff",
  safe: "#00ff88",
};

export function computeAnalytics(scans: ScanLike[]): AnalyticsSummary {
  const total = scans.length;
  const detected = scans.filter((s) => s.threatLevel !== "safe").length;
  const scores = scans.map((s) => s.score);
  const avg = total ? Math.round(scores.reduce((a, b) => a + b, 0) / total) : 0;
  const highest = total ? Math.max(...scores) : 0;

  // distribution
  const levels = ["critical", "high", "medium", "low", "safe"];
  const threatDistribution = levels.map((level) => ({
    level,
    count: scans.filter((s) => s.threatLevel === level).length,
    color: LEVEL_COLORS[level],
  }));

  // type breakdown
  const types = [...new Set(scans.map((s) => s.type))];
  const typeBreakdown = types.map((type) => {
    const subset = scans.filter((s) => s.type === type);
    return { type, count: subset.length, detected: subset.filter((s) => s.threatLevel !== "safe").length };
  });

  // score histogram (0-20,20-40,...)
  const buckets = [0, 20, 40, 60, 80];
  const scoreHistogram = buckets.map((b) => ({
    bucket: `${b}-${b + 20}`,
    count: scans.filter((s) => s.score >= b && s.score < b + 20 + (b === 80 ? 1 : 0)).length,
  }));

  // timeline (chronological)
  const timeline = [...scans]
    .sort((a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime())
    .map((s) => ({
      time: s.timestamp,
      label: truncate(s.target, 18),
      score: s.score,
      type: s.type,
      threatLevel: s.threatLevel,
    }));

  // families
  const famMap = new Map<string, { count: number; maxScore: number }>();
  for (const s of scans) {
    const fam = s.malwareFamily || s.phishingType || s.attackType;
    if (!fam || ["unknown", "none", "clean"].includes(fam.toLowerCase())) continue;
    const prev = famMap.get(fam) || { count: 0, maxScore: 0 };
    famMap.set(fam, { count: prev.count + 1, maxScore: Math.max(prev.maxScore, s.score) });
  }
  const topFamilies = [...famMap.entries()]
    .map(([name, v]) => ({ name, ...v }))
    .sort((a, b) => b.count - a.count || b.maxScore - a.maxScore)
    .slice(0, 8);

  // IOCs across all scans
  const iocMap = new Map<string, { type: IOCType; occurrences: number }>();
  for (const s of scans) {
    const text = [s.target, s.details, ...(s.indicators || [])].filter(Boolean).join(" ");
    for (const ioc of extractIOCs(text)) {
      const key = `${ioc.type}:${ioc.value.toLowerCase()}`;
      const prev = iocMap.get(key);
      if (prev) prev.occurrences++;
      else iocMap.set(key, { type: ioc.type, occurrences: 1 });
    }
  }
  const topIOCs = [...iocMap.entries()]
    .map(([key, v]) => ({ value: key.split(":").slice(1).join(":"), type: v.type, occurrences: v.occurrences }))
    .sort((a, b) => b.occurrences - a.occurrences)
    .slice(0, 10);

  // engine efficacy
  const withEngines = scans.filter((s) => Array.isArray(s.engines) && s.engines.length);
  const totalEngines = withEngines.reduce((a, s) => a + (s.engines?.length || 0), 0);
  const totalDetections = withEngines.reduce(
    (a, s) => a + (s.engines?.filter((e) => e.result === "malicious").length || 0),
    0,
  );

  return {
    totalScans: total,
    threatsDetected: detected,
    cleanScans: total - detected,
    detectionRate: total ? Math.round((detected / total) * 100) : 0,
    avgScore: avg,
    highestScore: highest,
    criticalCount: scans.filter((s) => s.threatLevel === "critical").length,
    uniqueFamilies: famMap.size,
    uniqueIOCs: iocMap.size,
    threatDistribution,
    typeBreakdown,
    scoreHistogram,
    timeline,
    topFamilies,
    topIOCs,
    engineEfficacy: {
      totalEngines,
      avgDetections: withEngines.length ? Math.round((totalDetections / withEngines.length) * 10) / 10 : 0,
    },
  };
}

// ======================== REPORT / STIX-LITE ===============================

export interface IncidentReport {
  reportId: string;
  generatedAt: string;
  target: string;
  module: string;
  verdict: string;
  score: number;
  severity: string;
  summary: string;
  iocs: IOC[];
  indicators: string[];
  recommendations: string[];
  detectionRatio: string;
}

export function generateReport(scan: ScanLike, recommendations: string[] = []): IncidentReport {
  const iocs = extractIOCs([scan.target, scan.details, ...(scan.indicators || [])].filter(Boolean).join(" "));
  const detections = scan.engines?.filter((e) => e.result === "malicious").length || 0;
  const totalEngines = scan.engines?.length || 0;
  return {
    reportId: `IR-${hashStr(scan.id).toString(16).toUpperCase().padStart(8, "0").slice(0, 8)}`,
    generatedAt: new Date().toISOString(),
    target: scan.target,
    module: scan.type.toUpperCase(),
    verdict: scan.threatLevel === "safe" ? "BENIGN" : "MALICIOUS",
    score: scan.score,
    severity: scan.threatLevel,
    summary: scan.details || "No summary available.",
    iocs,
    indicators: scan.indicators || [],
    recommendations,
    detectionRatio: `${detections}/${totalEngines}`,
  };
}

/** Minimal STIX-2.1-style bundle for export/interoperability. */
export function toStixBundle(scan: ScanLike): Record<string, unknown> {
  const iocs = extractIOCs([scan.target, scan.details, ...(scan.indicators || [])].filter(Boolean).join(" "));
  const now = new Date().toISOString();
  const objects: Record<string, unknown>[] = iocs.map((ioc, i) => ({
    type: "indicator",
    spec_version: "2.1",
    id: `indicator--${pseudoUuid(scan.id + ioc.value + i)}`,
    created: now,
    modified: now,
    name: `${IOC_LABELS[ioc.type]} indicator`,
    pattern_type: "stix",
    pattern: stixPattern(ioc),
    valid_from: now,
    labels: [scan.threatLevel === "safe" ? "benign" : "malicious-activity"],
  }));
  return {
    type: "bundle",
    id: `bundle--${pseudoUuid(scan.id)}`,
    objects,
  };
}

function stixPattern(ioc: IOC): string {
  switch (ioc.type) {
    case "ipv4": return `[ipv4-addr:value = '${ioc.value}']`;
    case "ipv6": return `[ipv6-addr:value = '${ioc.value}']`;
    case "domain": return `[domain-name:value = '${ioc.value}']`;
    case "url": return `[url:value = '${ioc.value}']`;
    case "email": return `[email-addr:value = '${ioc.value}']`;
    case "md5": return `[file:hashes.MD5 = '${ioc.value}']`;
    case "sha1": return `[file:hashes.'SHA-1' = '${ioc.value}']`;
    case "sha256": return `[file:hashes.'SHA-256' = '${ioc.value}']`;
    default: return `[x-custom:value = '${ioc.value}']`;
  }
}

// ======================== HELPERS ==========================================

function hashStr(str: string): number {
  let h = 5381;
  for (let i = 0; i < str.length; i++) h = ((h << 5) + h + str.charCodeAt(i)) >>> 0;
  return h >>> 0;
}

function pseudoUuid(seed: string): string {
  const h = hashStr(seed).toString(16).padStart(8, "0");
  const h2 = hashStr(seed + "x").toString(16).padStart(8, "0");
  return `${h}-${h2.slice(0, 4)}-4${h2.slice(4, 7)}-8${h.slice(0, 3)}-${h}${h2.slice(0, 4)}`;
}

function truncate(s: string, n: number): string {
  if (!s) return "";
  return s.length > n ? s.slice(0, n - 1) + "…" : s;
}

export const NODE_COLORS: Record<GraphNodeType, string> = {
  target: "#00f0ff",
  family: "#a855f7",
  ioc: "#ffaa00",
  technique: "#ff3344",
  tactic: "#00ff88",
};
