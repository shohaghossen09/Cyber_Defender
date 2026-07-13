# CyberDefender — Advanced Upgrade

This upgrade elevates CyberDefender from a multi-engine scan simulator into a
**SOC-grade (Security Operations Center) analysis platform**. It adds four
capabilities that professional threat-analysis tools ship with, built on top of
the existing Malware / Phishing / IDS modules **without breaking anything**.

Everything is **defensive**: the new code classifies, correlates, and explains
threats and recommends mitigations. It generates no offensive content.

---

## What's new

### 1. MITRE ATT&CK® mapping  → tab **ATT&CK MATRIX**
`src/lib/mitre-engine.ts` + `src/components/advanced/MitreMatrix.tsx`

- Curated ATT&CK Enterprise knowledge base: **14 tactics, 40 real technique IDs**
  (incl. sub-techniques like `T1566.002`, `T1027.002`).
- `mapToMitre()` inspects each detection's indicators/type/family and returns the
  matched techniques with a **confidence score and a "why it matched" rationale**.
- Maps the whole thing onto the **Lockheed-Martin Cyber Kill Chain** (7 phases),
  so you can see how far along an intrusion would be and where to break it first.
- The UI is an interactive **ATT&CK Navigator** (heat-colored cells) + kill-chain
  strip + click-through technique detail (detection & mitigation guidance).

### 2. Threat correlation graph  → tab **THREAT GRAPH**
`src/lib/threat-intel.ts` (graph + layout) + `src/components/advanced/ThreatGraph.tsx`

- Extracts **IOCs** (IPv4/IPv6, domains, URLs, MD5/SHA1/SHA256, emails, CVEs,
  BTC wallets, registry keys) from every scan.
- Builds a graph of *targets ↔ threat families ↔ IOCs* and **auto-links scans
  that share an indicator** — instantly surfacing pivot points for investigation.
- Rendered as an interactive **force-directed SVG graph** (deterministic
  Fruchterman–Reingold layout) with hover-to-isolate, zoom, and re-layout.

### 3. Security analytics  → tab **ANALYTICS**
`src/lib/threat-intel.ts` (`computeAnalytics`) + `src/components/advanced/AnalyticsDashboard.tsx`

- Cross-scan dashboard (recharts): severity donut, threat-score timeline,
  score histogram, detections-by-module, **ATT&CK tactic-exposure radar**, and
  top families / IOCs — plus 6 KPI cards.

### 4. Threat-intel export (STIX)
`generateReport()` + `toStixBundle()` in `src/lib/threat-intel.ts`

- One-click **EXPORT INTEL** button on the Analytics tab downloads a JSON package
  containing the analytics summary, a per-threat **incident report**, the ATT&CK
  mapping, and a **STIX-2.1-style bundle** for interoperability with other tools.

---

## Engineering notes

- **New engines are pure & deterministic** (no external deps, seeded math) — same
  input always yields the same output, matching the existing `analysis-engine.ts`
  design. This keeps them fully unit-testable and side-effect free.
- **No API rebuild required**: the advanced tabs derive their data client-side
  from the live scan history already in app state.
- **Bugs fixed while hardening**: widened `ScanResult.type` to include `"ids"`,
  guarded `confusionMatrix` access, and coerced loosely-typed `fileMetadata`
  values before render (cleared 4 latent TypeScript errors).

## Verification

- `npx tsc --noEmit` — clean across the app (only unrelated `examples/` and
  Prisma-generation stubs remain).
- `npx next build` — compiles successfully, all 7 routes generated.
  *(In a sandbox without internet, `next/font/google` and the Prisma engine
  binary can't be fetched; both work normally in a connected environment.)*

## Files added
```
src/lib/mitre-engine.ts                     MITRE ATT&CK mapping engine
src/lib/threat-intel.ts                     IOC / entropy / graph / analytics / STIX
src/components/advanced/MitreMatrix.tsx      ATT&CK Navigator UI
src/components/advanced/ThreatGraph.tsx      Force-directed correlation graph
src/components/advanced/AnalyticsDashboard.tsx  Recharts analytics + export
```

## Files modified
```
src/app/page.tsx        + imports, 3 tabs, 3 render branches, type/robustness fixes
worklog.md              + Task 10 entry
```
