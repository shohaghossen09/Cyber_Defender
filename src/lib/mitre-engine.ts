// ============================================================================
// Cyber Defender — MITRE ATT&CK® Mapping Engine
// ============================================================================
// Maps heuristic/ML analysis output to MITRE ATT&CK tactics & techniques and to
// the Lockheed Martin Cyber Kill Chain. Fully self-contained, deterministic, and
// dependency-free. Technique IDs are the real, public ATT&CK Enterprise IDs.
//
// This is a DEFENSIVE mapping layer: it explains *what a detected threat would
// attempt*, so analysts can prioritise containment. It generates no offensive
// content — only classifications, rationales, and mitigations.
// ============================================================================

export type KillChainPhase =
  | "reconnaissance"
  | "weaponization"
  | "delivery"
  | "exploitation"
  | "installation"
  | "command-control"
  | "actions-objectives";

export interface MitreTactic {
  id: string; // e.g. TA0001
  name: string;
  shortName: string;
}

export interface MitreTechnique {
  id: string; // e.g. T1566
  name: string;
  tactic: string; // tactic shortName
  killChain: KillChainPhase;
  description: string;
  mitigation: string;
  detection: string;
  // keyword signals used by the matcher
  signals: string[];
}

export interface MatchedTechnique {
  technique: MitreTechnique;
  confidence: number; // 0..100
  matchedSignals: string[];
  rationale: string;
}

export interface KillChainStage {
  phase: KillChainPhase;
  label: string;
  reached: boolean;
  techniqueCount: number;
  maxConfidence: number;
}

export interface MitreMapping {
  techniques: MatchedTechnique[];
  tactics: { tactic: MitreTactic; techniqueCount: number; confidence: number }[];
  killChain: KillChainStage[];
  coverage: number; // % of ATT&CK tactics touched
  killChainDepth: number; // how far along the kill chain (0..7)
  primaryTactic: string;
  threatNarrative: string;
  attackComplexity: "low" | "medium" | "high";
}

// ======================== ATT&CK KNOWLEDGE BASE ============================

export const MITRE_TACTICS: MitreTactic[] = [
  { id: "TA0043", name: "Reconnaissance", shortName: "recon" },
  { id: "TA0042", name: "Resource Development", shortName: "resource-dev" },
  { id: "TA0001", name: "Initial Access", shortName: "initial-access" },
  { id: "TA0002", name: "Execution", shortName: "execution" },
  { id: "TA0003", name: "Persistence", shortName: "persistence" },
  { id: "TA0004", name: "Privilege Escalation", shortName: "priv-esc" },
  { id: "TA0005", name: "Defense Evasion", shortName: "defense-evasion" },
  { id: "TA0006", name: "Credential Access", shortName: "credential-access" },
  { id: "TA0007", name: "Discovery", shortName: "discovery" },
  { id: "TA0008", name: "Lateral Movement", shortName: "lateral-movement" },
  { id: "TA0009", name: "Collection", shortName: "collection" },
  { id: "TA0011", name: "Command and Control", shortName: "command-control" },
  { id: "TA0010", name: "Exfiltration", shortName: "exfiltration" },
  { id: "TA0040", name: "Impact", shortName: "impact" },
];

const TACTIC_BY_SHORT = new Map(MITRE_TACTICS.map((t) => [t.shortName, t]));

// Curated technique set (real ATT&CK Enterprise IDs) relevant to malware,
// phishing, and network-intrusion detection.
export const MITRE_TECHNIQUES: MitreTechnique[] = [
  // --- Reconnaissance ---
  {
    id: "T1595", name: "Active Scanning", tactic: "recon", killChain: "reconnaissance",
    description: "Adversary probes infrastructure to map exposed services before intrusion.",
    mitigation: "Rate-limit and monitor inbound scans; minimise external attack surface.",
    detection: "Bursty connection attempts across many ports/IPs from a single source.",
    signals: ["scan", "port scan", "portscan", "recon", "probe", "sweep", "nmap", "enumeration"],
  },
  {
    id: "T1598", name: "Phishing for Information", tactic: "recon", killChain: "reconnaissance",
    description: "Solicitation of sensitive data via deceptive messages, without payload.",
    mitigation: "Security-awareness training; DMARC/DKIM/SPF enforcement.",
    detection: "Messages requesting credentials/PII with mismatched sender domains.",
    signals: ["credential request", "information", "survey", "verify your", "confirm your"],
  },
  // --- Initial Access ---
  {
    id: "T1566", name: "Phishing", tactic: "initial-access", killChain: "delivery",
    description: "Deceptive messages deliver malicious links or attachments to gain access.",
    mitigation: "Mail filtering, link rewriting/sandboxing, attachment detonation.",
    detection: "Lookalike domains, urgency language, credential-harvest landing pages.",
    signals: ["phishing", "phish", "spoof", "impersonat", "lookalike", "fake login", "credential harvest"],
  },
  {
    id: "T1566.002", name: "Spearphishing Link", tactic: "initial-access", killChain: "delivery",
    description: "A targeted message contains a malicious URL leading to a harvesting page.",
    mitigation: "URL rewriting + time-of-click analysis; block newly-registered domains.",
    detection: "Shortened/redirecting URLs, homograph domains, suspicious TLDs.",
    signals: ["url", "link", "redirect", "shorten", "homograph", "punycode", "suspicious tld"],
  },
  {
    id: "T1566.001", name: "Spearphishing Attachment", tactic: "initial-access", killChain: "delivery",
    description: "A weaponised document or archive is delivered as an email attachment.",
    mitigation: "Attachment sandboxing; block macro-enabled and double-extension files.",
    detection: "Macro documents, ISO/LNK/HTA lures, double extensions.",
    signals: ["attachment", "macro", ".docm", ".lnk", ".hta", ".iso", "double extension"],
  },
  {
    id: "T1190", name: "Exploit Public-Facing Application", tactic: "initial-access", killChain: "exploitation",
    description: "Exploitation of a vulnerability in an internet-exposed service.",
    mitigation: "Patch management, WAF, virtual patching, network segmentation.",
    detection: "Anomalous payloads (SQLi/RCE) against public endpoints; CVE signatures.",
    signals: ["exploit", "sqli", "sql injection", "rce", "cve", "xss", "lfi", "rfi", "deserialization", "public-facing"],
  },
  {
    id: "T1189", name: "Drive-by Compromise", tactic: "initial-access", killChain: "delivery",
    description: "Visiting a compromised site silently delivers a payload to the browser.",
    mitigation: "Browser hardening, script blocking, up-to-date endpoints.",
    detection: "Redirect chains to exploit kits; malicious JavaScript on landing pages.",
    signals: ["drive-by", "exploit kit", "malicious script", "watering hole", "iframe inject"],
  },
  {
    id: "T1133", name: "External Remote Services", tactic: "initial-access", killChain: "exploitation",
    description: "Abuse of exposed remote-access services (RDP/VPN/SSH) for entry.",
    mitigation: "MFA on all remote services; restrict exposure; monitor logins.",
    detection: "Logins from anomalous geolocations; exposed RDP/SSH on scans.",
    signals: ["rdp", "ssh brute", "vpn", "remote service", "exposed service"],
  },
  // --- Execution ---
  {
    id: "T1204", name: "User Execution", tactic: "execution", killChain: "exploitation",
    description: "Relies on a user opening a malicious file or link to run the payload.",
    mitigation: "Awareness training; application allow-listing; disable auto-run.",
    detection: "Process spawned from mail client / browser download folder.",
    signals: ["user execution", "open attachment", "double click", "run macro"],
  },
  {
    id: "T1059", name: "Command and Scripting Interpreter", tactic: "execution", killChain: "installation",
    description: "Abuse of shells/interpreters (PowerShell, cmd, JS, VBScript) to execute code.",
    mitigation: "Constrained language mode, script-block logging, AMSI.",
    detection: "Encoded PowerShell, suspicious child processes, LOLBins.",
    signals: ["powershell", "cmd", "script", "vbscript", "javascript", "wscript", "encoded command", "lolbin"],
  },
  // --- Persistence ---
  {
    id: "T1547.001", name: "Registry Run Keys / Startup Folder", tactic: "persistence", killChain: "installation",
    description: "Payload autostarts via Run keys or the Startup folder.",
    mitigation: "Monitor autostart locations; restrict registry write access.",
    detection: "New Run-key entries pointing to unusual paths.",
    signals: ["run key", "registry run", "autostart", "startup folder", "hkcu\\software\\microsoft\\windows\\currentversion\\run"],
  },
  {
    id: "T1053", name: "Scheduled Task/Job", tactic: "persistence", killChain: "installation",
    description: "Persistence/execution via scheduled tasks or cron jobs.",
    mitigation: "Audit scheduled tasks; least-privilege for task creation.",
    detection: "New tasks invoking script hosts or living in temp paths.",
    signals: ["scheduled task", "schtasks", "cron", "at.exe", "task scheduler"],
  },
  {
    id: "T1136", name: "Create Account", tactic: "persistence", killChain: "installation",
    description: "Adversary creates accounts to maintain access.",
    mitigation: "Alert on new privileged accounts; enforce approval workflow.",
    detection: "Unexpected account-creation events, especially admin/local.",
    signals: ["create account", "new user", "net user /add", "add account"],
  },
  // --- Privilege Escalation ---
  {
    id: "T1055", name: "Process Injection", tactic: "priv-esc", killChain: "installation",
    description: "Code injected into a legitimate process to evade defenses and elevate.",
    mitigation: "Behavioral EDR; block untrusted DLL loads.",
    detection: "CreateRemoteThread, hollowing, APC injection patterns.",
    signals: ["process injection", "hollow", "inject", "createremotethread", "reflective dll"],
  },
  {
    id: "T1078", name: "Valid Accounts", tactic: "priv-esc", killChain: "exploitation",
    description: "Use of legitimate credentials to blend in and escalate.",
    mitigation: "MFA, credential hygiene, impossible-travel detection.",
    detection: "Anomalous use of valid accounts (time/location/behavior).",
    signals: ["valid account", "stolen credential", "reused password", "credential stuffing"],
  },
  // --- Defense Evasion ---
  {
    id: "T1027", name: "Obfuscated Files or Information", tactic: "defense-evasion", killChain: "weaponization",
    description: "Payloads are encoded, encrypted, or packed to hinder analysis.",
    mitigation: "Unpacking sandboxes; entropy-based detection.",
    detection: "High-entropy sections, base64 blobs, custom encoders.",
    signals: ["obfuscat", "encoded", "base64", "high entropy", "packed", "encrypt", "xor"],
  },
  {
    id: "T1027.002", name: "Software Packing", tactic: "defense-evasion", killChain: "weaponization",
    description: "Executable is compressed/encrypted by a packer to evade signatures.",
    mitigation: "Detect known packers; behavioral analysis post-unpack.",
    detection: "UPX/Themida/VMProtect markers; abnormal section entropy.",
    signals: ["packer", "upx", "themida", "vmprotect", "packed", "aspack", "mpress"],
  },
  {
    id: "T1112", name: "Modify Registry", tactic: "defense-evasion", killChain: "installation",
    description: "Registry changes disable defenses or hide configuration.",
    mitigation: "Registry-integrity monitoring; least privilege.",
    detection: "Edits to security-related keys (Defender, firewall).",
    signals: ["modify registry", "reg add", "disable defender", "registry edit"],
  },
  {
    id: "T1562", name: "Impair Defenses", tactic: "defense-evasion", killChain: "installation",
    description: "Disabling or tampering with security tooling and logging.",
    mitigation: "Tamper protection; ship logs off-host in real time.",
    detection: "Service-stop events for AV/EDR; cleared event logs.",
    signals: ["disable av", "kill edr", "stop service", "clear log", "tamper", "impair"],
  },
  // --- Credential Access ---
  {
    id: "T1110", name: "Brute Force", tactic: "credential-access", killChain: "exploitation",
    description: "Systematic guessing of credentials against a service.",
    mitigation: "Lockouts, MFA, rate limiting, credential monitoring.",
    detection: "High-rate failed logins from one/many sources.",
    signals: ["brute force", "bruteforce", "password spray", "login attempt", "failed login", "dictionary attack"],
  },
  {
    id: "T1003", name: "OS Credential Dumping", tactic: "credential-access", killChain: "actions-objectives",
    description: "Extraction of credentials from memory or credential stores.",
    mitigation: "Credential Guard, LSASS protection, EDR.",
    detection: "LSASS access, mimikatz-like behavior, SAM/NTDS access.",
    signals: ["credential dump", "lsass", "mimikatz", "ntds", "sam dump", "hashdump"],
  },
  {
    id: "T1552", name: "Unsecured Credentials", tactic: "credential-access", killChain: "actions-objectives",
    description: "Harvesting credentials left in files, code, or memory.",
    mitigation: "Secret scanning; vaulting; remove plaintext secrets.",
    detection: "Access to config/.env files, private keys, tokens.",
    signals: ["harvest credential", "phishing kit", "credential steal", "keylog", "form grab", ".env", "token steal"],
  },
  // --- Discovery ---
  {
    id: "T1046", name: "Network Service Discovery", tactic: "discovery", killChain: "reconnaissance",
    description: "Enumeration of services/ports to find exploitable targets.",
    mitigation: "Segmentation; monitor internal scanning.",
    detection: "Sequential port probes; service-banner grabbing.",
    signals: ["service discovery", "port scan", "banner grab", "service enum", "network discovery"],
  },
  {
    id: "T1082", name: "System Information Discovery", tactic: "discovery", killChain: "installation",
    description: "Collection of host/OS details to tailor the attack.",
    mitigation: "Behavioral detection of recon command clusters.",
    detection: "systeminfo/whoami/uname bursts post-compromise.",
    signals: ["system info", "systeminfo", "whoami", "uname", "host enumeration"],
  },
  // --- Lateral Movement ---
  {
    id: "T1021", name: "Remote Services", tactic: "lateral-movement", killChain: "actions-objectives",
    description: "Movement across hosts via RDP/SMB/SSH/WinRM.",
    mitigation: "Segmentation, MFA, monitor internal auth.",
    detection: "Unusual internal RDP/SMB/WinRM sessions.",
    signals: ["lateral", "psexec", "smb", "winrm", "remote desktop lateral", "wmi exec"],
  },
  {
    id: "T1210", name: "Exploitation of Remote Services", tactic: "lateral-movement", killChain: "exploitation",
    description: "Exploiting internal service vulns to spread (e.g., SMB, RPC).",
    mitigation: "Patch, segment, disable legacy protocols (SMBv1).",
    detection: "Exploit signatures against internal services; worm-like spread.",
    signals: ["eternalblue", "smb exploit", "rpc exploit", "worm", "wannacry", "lateral exploit"],
  },
  // --- Collection ---
  {
    id: "T1114", name: "Email Collection", tactic: "collection", killChain: "actions-objectives",
    description: "Harvesting mailbox contents for sensitive data.",
    mitigation: "Mailbox audit logging; DLP.",
    detection: "Bulk mailbox export; new forwarding rules.",
    signals: ["email collection", "mailbox export", "forwarding rule", "harvest email"],
  },
  {
    id: "T1560", name: "Archive Collected Data", tactic: "collection", killChain: "actions-objectives",
    description: "Compressing/encrypting staged data prior to exfiltration.",
    mitigation: "DLP on staging directories; egress inspection.",
    detection: "rar/zip/7z creation of large staged archives.",
    signals: ["archive", "staging", "rar a", "7z", "compress data", "stage data"],
  },
  // --- Command and Control ---
  {
    id: "T1071.001", name: "Application Layer Protocol: Web", tactic: "command-control", killChain: "command-control",
    description: "C2 over HTTP/HTTPS blends with normal web traffic.",
    mitigation: "TLS inspection; C2 domain reputation; beacon detection.",
    detection: "Regular-interval beacons; suspicious user-agents/URIs.",
    signals: ["c2", "command and control", "beacon", "http c2", "callback", "cobalt strike", "payload delivery"],
  },
  {
    id: "T1071.004", name: "Application Layer Protocol: DNS", tactic: "command-control", killChain: "command-control",
    description: "C2 or exfiltration tunneled through DNS queries.",
    mitigation: "DNS logging/filtering; detect anomalous query volume.",
    detection: "High-entropy subdomains; TXT-record abuse.",
    signals: ["dns tunnel", "dns c2", "dns exfil", "dga", "domain generation"],
  },
  {
    id: "T1568", name: "Dynamic Resolution", tactic: "command-control", killChain: "command-control",
    description: "Algorithmically-generated domains (DGA) evade blocklists.",
    mitigation: "DGA classifiers; sinkholing; NRD blocking.",
    detection: "High-entropy, short-lived domains with NXDOMAIN bursts.",
    signals: ["dga", "domain generation", "fast flux", "dynamic resolution", "algorithmic domain"],
  },
  {
    id: "T1573", name: "Encrypted Channel", tactic: "command-control", killChain: "command-control",
    description: "Custom/standard encryption hides C2 content.",
    mitigation: "JA3/JA3S fingerprinting; certificate anomaly detection.",
    detection: "Self-signed certs, abnormal TLS fingerprints.",
    signals: ["encrypted channel", "tls c2", "self-signed", "custom crypto", "ssl tunnel"],
  },
  {
    id: "T1090", name: "Proxy", tactic: "command-control", killChain: "command-control",
    description: "Traffic relayed through proxies/Tor to hide origin.",
    mitigation: "Block anonymizers; monitor egress to known relays.",
    detection: "Connections to Tor exit nodes / open proxies.",
    signals: ["proxy", "tor", "relay", "anonymizer", "socks proxy"],
  },
  // --- Exfiltration ---
  {
    id: "T1041", name: "Exfiltration Over C2 Channel", tactic: "exfiltration", killChain: "actions-objectives",
    description: "Stolen data leaves over the existing C2 channel.",
    mitigation: "Egress DLP; volumetric anomaly detection.",
    detection: "Large outbound transfers correlated with C2.",
    signals: ["exfiltration", "exfil", "data theft", "data leak", "upload to c2"],
  },
  {
    id: "T1567", name: "Exfiltration Over Web Service", tactic: "exfiltration", killChain: "actions-objectives",
    description: "Data exfiltrated to legitimate web services (paste/cloud).",
    mitigation: "CASB/DLP; restrict uploads to sanctioned services.",
    detection: "Uploads to pastebin/cloud from unusual hosts.",
    signals: ["pastebin", "cloud upload", "web service exfil", "telegram exfil", "discord webhook"],
  },
  // --- Impact ---
  {
    id: "T1486", name: "Data Encrypted for Impact", tactic: "impact", killChain: "actions-objectives",
    description: "Ransomware encrypts files to extort the victim.",
    mitigation: "Offline backups; least privilege; EDR ransomware canaries.",
    detection: "Mass file rename/encryption; ransom notes.",
    signals: ["ransomware", "ransom", "encrypt files", "lockbit", "encryptor", "crypto locker", "ransom note"],
  },
  {
    id: "T1490", name: "Inhibit System Recovery", tactic: "impact", killChain: "actions-objectives",
    description: "Deletion of backups/shadow copies to prevent recovery.",
    mitigation: "Immutable/offline backups; protect VSS.",
    detection: "vssadmin delete, wbadmin delete, bcdedit tampering.",
    signals: ["delete shadow", "vssadmin", "wbadmin", "inhibit recovery", "delete backup"],
  },
  {
    id: "T1498", name: "Network Denial of Service", tactic: "impact", killChain: "actions-objectives",
    description: "Flooding to exhaust network/service availability.",
    mitigation: "Upstream scrubbing; rate limiting; anycast.",
    detection: "Volumetric traffic spikes; SYN/UDP floods.",
    signals: ["ddos", "dos", "denial of service", "syn flood", "udp flood", "amplification", "flood"],
  },
  {
    id: "T1499", name: "Endpoint Denial of Service", tactic: "impact", killChain: "actions-objectives",
    description: "Resource exhaustion crashing an application/host.",
    mitigation: "Input validation; resource quotas; WAF.",
    detection: "Malformed-request floods; app-layer exhaustion.",
    signals: ["slowloris", "app dos", "resource exhaustion", "endpoint dos"],
  },
];

const TECH_BY_ID = new Map(MITRE_TECHNIQUES.map((t) => [t.id, t]));

// ======================== KILL CHAIN ======================================

const KILL_CHAIN_ORDER: KillChainPhase[] = [
  "reconnaissance",
  "weaponization",
  "delivery",
  "exploitation",
  "installation",
  "command-control",
  "actions-objectives",
];

const KILL_CHAIN_LABELS: Record<KillChainPhase, string> = {
  reconnaissance: "Reconnaissance",
  weaponization: "Weaponization",
  delivery: "Delivery",
  exploitation: "Exploitation",
  installation: "Installation",
  "command-control": "Command & Control",
  "actions-objectives": "Actions on Objectives",
};

// ======================== MATCHER =========================================

/** Signal object the mapper consumes; deliberately loose so any scan feeds it. */
export interface MitreInput {
  type: string; // "malware" | "phishing" | "ids"
  subType?: string; // "url" | "email"
  score: number; // 0..100
  threatLevel?: string;
  malwareType?: string;
  malwareFamily?: string;
  phishingType?: string;
  attackType?: string;
  attackVector?: string;
  indicators?: string[];
  detectionNames?: string[];
  tags?: string[];
  details?: string;
}

function collectHaystack(input: MitreInput): string {
  return [
    input.type,
    input.subType,
    input.malwareType,
    input.malwareFamily,
    input.phishingType,
    input.attackType,
    input.attackVector,
    input.details,
    ...(input.indicators || []),
    ...(input.detectionNames || []),
    ...(input.tags || []),
  ]
    .filter(Boolean)
    .join(" \n ")
    .toLowerCase();
}

/** Baseline techniques implied by the module type, so every scan maps somewhere. */
function baselineTechniques(input: MitreInput): string[] {
  if (input.type === "phishing") {
    return input.subType === "email" ? ["T1566.001", "T1566"] : ["T1566.002", "T1566"];
  }
  if (input.type === "ids") return ["T1595", "T1046"];
  return ["T1204", "T1059"]; // malware default
}

/**
 * Map an analysis result to ATT&CK techniques + kill chain.
 * Deterministic: identical input → identical mapping.
 */
export function mapToMitre(input: MitreInput): MitreMapping {
  const haystack = collectHaystack(input);
  const matched = new Map<string, MatchedTechnique>();

  const addMatch = (techId: string, matchedSignals: string[], base: number) => {
    const technique = TECH_BY_ID.get(techId);
    if (!technique) return;
    // confidence scales with the threat score and number of signal hits
    const scoreFactor = Math.min(1, Math.max(0.25, input.score / 100));
    const signalBoost = Math.min(35, matchedSignals.length * 12);
    const conf = Math.round(Math.min(99, base * scoreFactor + signalBoost));
    const existing = matched.get(techId);
    if (existing) {
      existing.confidence = Math.max(existing.confidence, conf);
      for (const s of matchedSignals) if (!existing.matchedSignals.includes(s)) existing.matchedSignals.push(s);
      return;
    }
    matched.set(techId, {
      technique,
      confidence: conf,
      matchedSignals,
      rationale:
        matchedSignals.length > 0
          ? `Indicators (${matchedSignals.slice(0, 3).join(", ")}) align with ${technique.name} (${technique.id}).`
          : `Behaviour typical of ${input.type} activity implies ${technique.name} (${technique.id}).`,
    });
  };

  // signal-driven matches
  for (const tech of MITRE_TECHNIQUES) {
    const hits = tech.signals.filter((sig) => haystack.includes(sig));
    if (hits.length > 0) addMatch(tech.id, hits, 55);
  }

  // baseline matches (lower confidence) so the kill chain always has an entry
  for (const techId of baselineTechniques(input)) {
    if (!matched.has(techId)) addMatch(techId, [], 40);
  }

  const techniques = [...matched.values()].sort((a, b) => b.confidence - a.confidence);

  // tactic rollup
  const tacticAgg = new Map<string, { count: number; conf: number }>();
  for (const m of techniques) {
    const key = m.technique.tactic;
    const prev = tacticAgg.get(key) || { count: 0, conf: 0 };
    tacticAgg.set(key, { count: prev.count + 1, conf: Math.max(prev.conf, m.confidence) });
  }
  const tactics = [...tacticAgg.entries()]
    .map(([short, agg]) => ({
      tactic: TACTIC_BY_SHORT.get(short) as MitreTactic,
      techniqueCount: agg.count,
      confidence: agg.conf,
    }))
    .filter((t) => !!t.tactic)
    .sort((a, b) => b.confidence - a.confidence);

  // kill chain rollup
  const killChain: KillChainStage[] = KILL_CHAIN_ORDER.map((phase) => {
    const inPhase = techniques.filter((t) => t.technique.killChain === phase);
    return {
      phase,
      label: KILL_CHAIN_LABELS[phase],
      reached: inPhase.length > 0,
      techniqueCount: inPhase.length,
      maxConfidence: inPhase.reduce((m, t) => Math.max(m, t.confidence), 0),
    };
  });

  let killChainDepth = 0;
  for (let i = 0; i < killChain.length; i++) if (killChain[i].reached) killChainDepth = i + 1;

  const coverage = Math.round((tactics.length / MITRE_TACTICS.length) * 100);
  const primaryTactic = tactics[0]?.tactic.name || "Unknown";

  const attackComplexity: MitreMapping["attackComplexity"] =
    tactics.length >= 6 ? "high" : tactics.length >= 3 ? "medium" : "low";

  const narrative = buildNarrative(input, techniques, killChain, killChainDepth);

  return {
    techniques,
    tactics,
    killChain,
    coverage,
    killChainDepth,
    primaryTactic,
    threatNarrative: narrative,
    attackComplexity,
  };
}

function buildNarrative(
  input: MitreInput,
  techniques: MatchedTechnique[],
  killChain: KillChainStage[],
  depth: number,
): string {
  if (techniques.length === 0) return "No ATT&CK techniques mapped for this target.";
  const reached = killChain.filter((k) => k.reached).map((k) => k.label);
  const top = techniques.slice(0, 3).map((t) => `${t.technique.name} (${t.technique.id})`);
  const stageWord = depth >= 6 ? "a full-chain" : depth >= 4 ? "a multi-stage" : "an early-stage";
  return (
    `This ${input.type} indicator maps to ${stageWord} attack pattern spanning ${reached.length} kill-chain ` +
    `phase(s): ${reached.join(" → ")}. Primary techniques observed: ${top.join(", ")}. ` +
    `Prioritise controls at the "${reached[0]}" phase to disrupt the intrusion earliest.`
  );
}

/** Convenience: full technique reference for the matrix UI. */
export function getAllTacticsWithTechniques(): { tactic: MitreTactic; techniques: MitreTechnique[] }[] {
  return MITRE_TACTICS.map((tactic) => ({
    tactic,
    techniques: MITRE_TECHNIQUES.filter((t) => t.tactic === tactic.shortName),
  })).filter((g) => g.techniques.length > 0);
}
