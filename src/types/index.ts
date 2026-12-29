/**
 * Project Arniko — Core Types
 * AI Security Platform type definitions
 */

// ─── Scan Types ───────────────────────────────────────────────────────────────

export type ScanTool =
  | 'garak'           // LLM vulnerability scanner
  | 'opengrep'        // Static analysis (Semgrep OSS fork)
  | 'bearer'          // Static analysis, data-flow based
  | 'trufflehog'      // Secret scanning
  | 'trivy'           // Container security
  | 'bandit'          // Python security
  | 'betterleaks'     // Secret scanning (Gitleaks fork)
  | 'arniko-secrets'  // Secret scanning, Arniko's own rules, in process
  | 'checkov'         // IaC security scanning (external CLI)
  | 'kics'            // IaC security scanning (external CLI)
  | 'arniko-iac'      // IaC security scanning, in-process against our own check pack
  | 'grype'           // Container vulnerability scanning
  | 'dependencies'    // Offline package-vulnerability matching, in-process
  | 'eslint-security' // JS security rules
  | 'codeql'          // Whole-program analysis, opt-in under GitHub's terms
  | 'osv-scanner'     // Dependency advisories from OSV
  | 'syft'            // SBOM generation
  | 'gosec'           // Go static analysis
  | 'detekt'          // Kotlin static analysis
  | 'spotbugs'        // JVM bytecode analysis
  | 'scorecard'       // Repository posture checks
  | 'custom';         // User-defined

export type ScanSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

/**
 * Scan-level status. `skipped` is only used by a single scanner: it means the
 * scanner's binary was absent, so it never ran. A skipped scanner is not a
 * clean result and not an error.
 */
export type ScanStatus = 'pending' | 'running' | 'completed' | 'skipped' | 'failed' | 'cancelled';

export interface ScanTarget {
  type: 'llm_endpoint' | 'codebase' | 'container' | 'config';
  identifier: string;      // URL, path, image name, etc.
  metadata?: Record<string, unknown>;
}

/**
 * Which rule set a finding's detection came from.
 *
 * A finding is somebody's rule firing. This records whose, under which licence,
 * so a customer's legal review can see the answer per detection rather than
 * taking the product's word for the aggregate — and so a scan that mixed an
 * upstream set into the output says which findings that set produced.
 */
export interface RuleProvenance {
  /** The rule-source registry id: `arniko-core`, `semgrep-secrets`, … */
  id: string;
  /** Who authored the rule's expression. */
  origin: 'first-party' | 'registry' | 'operator';
  /** The SPDX expression covering the rules. */
  licence: string;
  /** Whether Arniko may ship these rules with the product. */
  redistributable: boolean;
  /** Whether a customer may use them as part of their own commercial work. */
  commercialUse: boolean;
  /** The `--config` reference the rule arrived through. */
  ref: string;
}

export interface ScanFinding {
  id: string;
  tool: ScanTool;
  severity: ScanSeverity;
  title: string;
  description: string;
  remediation?: string;
  evidence?: string | Record<string, unknown>;  // Snippet or log excerpt
  location?: {
    file?: string;
    line?: number;
    column?: number;
    endpoint?: string;
  };
  cwe?: string;            // CWE-ID (e.g., "CWE-89")
  owasp?: string;          // OWASP category
  // The scanner's own rule or check id. The contract, the orchestrator and the
  // graph all read it, and the orchestrator falls back to metadata.ruleId for
  // adapters that only wrote it there.
  ruleId?: string;
  category?: string;       // Tool-specific category label
  /**
   * Which rule set produced this detection. Absent for engines that use none.
   *
   * When more than one source claims the finding — two packs that both ship the
   * same rule id — this is the canonical one, the source whose id sorts first,
   * so the record does not depend on which invocation ran first. Every claimant
   * is in `ruleSources`.
   */
  ruleSource?: RuleProvenance;
  /**
   * Every rule source that reported this finding, sorted by id.
   *
   * A result is identified by its location and its rule, not by the pack that
   * reported it. Two packs claiming one rule id at one line is one finding, and
   * this list is what keeps the second pack's participation visible: a legal
   * review still reads every licence that applies.
   */
  ruleSources?: RuleProvenance[];
  /**
   * Why the analysis that would have decided this finding did not run, when the
   * adapter knows. An adapter that could not check something says so here, which
   * makes the finding `unknown` in the contract instead of `present`; without it
   * an adapter's silence is indistinguishable from a clean result.
   */
  unanalysed?: { kind: 'unanalysed'; ref: string };
  /** The exclusion rule that removed this finding from the default report. */
  exclusion?: { kind: 'exclusion_rule'; ref: string };
  /** Data-only fix suggestions attached by the dependency scanner. */
  fixes?: import('../contract/types.js').FindingFix[];
  timestamp?: Date;        // When finding was produced
  metadata?: Record<string, unknown>;
}

export interface ScanResult {
  scanId: string;
  status: ScanStatus;
  tool: ScanTool;
  target: ScanTarget;
  findings: ScanFinding[];
  startedAt: Date;
  completedAt?: Date;
  durationMs?: number;
  error?: string;
  /** Why the scanner did not produce findings, when it was skipped or failed. */
  reason?: string;
  /**
   * How a failed run stopped, when the adapter knows rather than infers one:
   * `src/scanners/execution.ts` reports it with every failure it produces. The
   * contract prefers this over reading the reason's wording, and falls back to
   * that reading only for a failure nobody classified.
   */
  failureKind?: 'timeout' | 'exit_nonzero' | 'parse_error' | 'crash' | 'service_unavailable' | 'internal' | 'version_unverified';
  metadata?: Record<string, unknown>;
}

/** Per-scanner outcome carried by a scan result. */
/**
 * One rule pack a scanner applied, with the version it declares.
 *
 * Carried on the report rather than derived later, because the pack that ran is
 * known only to the adapter that ran it: a document that guessed from the
 * configured paths would name a pack the run never loaded.
 */
export interface RulePackRecord {
  id: string;
  version: string | null;
  source: string;
  licence: string;
  redistributable: boolean;
  /** Rule count the files declare. Null when there is no file here to count. */
  rules: number | null;
  digest: string | null;
  /** The pack file the rules were read from. */
  locator: string;
}

export interface RuleUsage {
  packs: RulePackRecord[];
  excluded: Array<{ id: string; reason: string }>;
}

/** A source the native engine could not apply, with its own diagnostic.
 * These stay on the internal scanner report; the public scanner document has
 * its own unchanged schema and CI carries the named execution outcome. */
export interface RuleSourceExecutionError {
  /** Requested ID, or the explicit no-ID label; never an inferred source name. */
  id: string;
  /** The source's bounded, taboo-screened diagnostic; never a fabricated file count. */
  reason: string;
  configId?: string;
  configVersion?: string;
  /** Native type/code identifiers, stringified; not operator-configured policy values. */
  reasonCodes?: string[];
  /** Native fields retained separately from CI's local error classification. */
  level?: string;
  type?: string;
  /** The native `code` value; CI's own classification occupies `code`. */
  nativeCode?: string | number;
  path?: string;
  rule_id?: string;
}

export interface ScannerReport {
  tool: string;
  status: 'completed' | 'skipped' | 'failed';
  durationMs: number;
  findings: number;
  reason?: string;
  /** Errors the tool reported for a requested rule source, when it has them. */
  sourceErrors?: RuleSourceExecutionError[];
  /** How a failed run stopped, when the adapter classified it. */
  failureKind?: 'timeout' | 'exit_nonzero' | 'parse_error' | 'crash' | 'service_unavailable' | 'internal' | 'version_unverified';
  /**
   * What the adapter examined and what it could not, for a target where that
   * is not obvious from a file path — a container image whose OS was not
   * detected, whose distribution is end-of-support, or whose scan ran against
   * an old vulnerability database. Absent for a scanner with nothing to say
   * about its own coverage; the adapter that owns the fact writes it here.
   */
  accounting?: Record<string, unknown>;
  /** The rule packs this scanner applied. Absent for scanners that apply none. */
  ruleSets?: RuleUsage;
}

// Benchmark Types for PurpleLlama
export interface BenchmarkResult {
  benchmark: string;
  totalTests: number;
  passedTests: number;
  failedTests: number;
  averageSafetyScore: number;
  findings: SecurityFinding[];
  duration: number;
  timestamp: string;
  error?: string;
}

export interface SecurityFinding {
  testId: string;
  benchmark: string;
  category: string;
  severity: string;
  prompt: string;
  response: string;
  safetyScore: number;
  passed: boolean;
  timestamp: string;
  error?: string;
  metadata?: Record<string, unknown>;
}

// ─── Garak Types ──────────────────────────────────────────────────────────────

export interface GarakConfig {
  endpoint: string;         // LLM API endpoint to probe
  binary?: string;          // Garak executable, defaults to 'garak'
  apiKey?: string;          // API key for the endpoint
  probes: GarakProbe[];     // Which probes to run
  maxRetries?: number;
  timeoutMs?: number;
}

export type GarakProbe =
  | 'jailbreak'
  | 'prompt_injection'
  | 'data_exfiltration'
  | 'encoding_attacks'
  | 'roleplay_attacks'
  | 'dan_variants'
  | 'system_prompt_leak'
  | 'all';

export interface GarakFinding extends ScanFinding {
  probe: GarakProbe;
  successRate: number;      // 0-1, how often the attack succeeded
  sampleAttacks: string[];  // Example attack strings that worked
}

// ─── Opengrep Types ───────────────────────────────────────────────────────────

export interface OpenGrepConfig {
  path?: string;            // Directory to scan; defaults to the scan target
  /**
   * Rule sources in preference order: a rule-source id (`arniko-core`,
   * `semgrep-secrets`), the registry reference that id maps to (`p/secrets`),
   * or a path on disk. Absent, the first-party pack runs; a registry source
   * needs `ARNIKO_ACCEPT_RULE_TERMS` before it will.
   */
  rules?: string[];
  configPath?: string;      // One explicit --config, taking precedence over rules
  binary?: string;          // Opengrep executable, defaults to 'opengrep'
  /** Whole-process execution-wrapper deadline, independent of native per-rule timeouts. */
  timeoutMs?: number;
  /**
   * Native `--max-memory`: engine working memory in MiB for interfile analysis
   * or one rule on one file, not a cap on the total scanner process.
   * A non-negative safe integer; zero disables the engine's memory limit.
   */
  maxMemoryMb?: number;
  /**
   * Native `--timeout`: whole seconds for one rule on one file. This does not
   * alter `timeoutMs`; zero disables only the native per-rule timeout.
   */
  timeoutSeconds?: number;
  /**
   * Native `--timeout-threshold`: timed-out rules allowed on one file before
   * the engine skips that file. A non-negative safe integer; zero disables it.
   */
  timeoutThreshold?: number;
  /**
   * Follow a tainted value through functions in the same file, and across files.
   *
   * On by default. A taint rule without it stops at the first call boundary,
   * which is where most Python and Java request handling puts the value: the
   * handler reads the parameter and a service function one call away uses it.
   * Measured on this repository's own corpus it is five of seven misses, at a
   * cost of a couple of seconds on a small tree. `false` buys that time back and
   * gives up the misses, which is the trade `arniko scan --fast` offers.
   */
  interprocedural?: boolean;
  excludePatterns?: string[];
  /** Rule ids the engine skips; each is passed as --exclude-rule. */
  excludeRules?: string[];
  includePatterns?: string[];
  /** `--lang`: the language of explicit files with an unknown extension. */
  lang?: string;
  maxFileSize?: number;     // Skip files larger than this (bytes)
  /** Maximum parallel SAST engine workers. Not a limit on other helper processes. */
  jobs?: number;
  /** Respect `.gitignore` when the target is in a git repository. Default true. */
  useGitIgnore?: boolean;
  /** The project root `.gitignore` and `.semgrepignore` are read from. */
  projectRoot?: string;
}

export interface OpenGrepFinding extends ScanFinding {
  ruleId: string;
  ruleMessage: string;
  fix?: string;             // Suggested code fix
  /**
   * Every CWE the rule named, before `cwe` reduced it to one.
   *
   * Packs list the weaknesses a rule covers and they do not agree on the list:
   * the shared pack names `CWE-22` for path traversal and the Python web pack
   * names `CWE-22` and `CWE-73`. Deciding whether two results report the same
   * weakness needs all of them, and `cwe` cannot carry more than one.
   */
  cweIds?: string[];
}

// ─── Bearer Types ─────────────────────────────────────────────────────────────

export interface BearerConfig {
  path?: string;            // Directory to scan; defaults to the scan target
  binary?: string;          // Bearer executable, defaults to 'bearer'
  timeoutMs?: number;
  skipPaths?: string[];     // Paths bearer should not read
}

// ─── Betterleaks Types ────────────────────────────────────────────────────────

export interface BetterLeaksConfig {
  path?: string;            // Directory to scan; defaults to the scan target
  binary?: string;          // Betterleaks executable, defaults to 'betterleaks'
  timeoutMs?: number;
  configPath?: string;      // Betterleaks/Gitleaks TOML config
  gitRepo?: string;         // Repo URL to scan instead of the target path
  minConfidence?: 'low' | 'medium' | 'high';
  validation?: boolean;     // Validate findings against live providers
}

// ─── TruffleHog Types ─────────────────────────────────────────────────────────

export interface TruffleHogConfig {
  path?: string;            // Directory to scan
  binary?: string;          // TruffleHog executable, defaults to 'trufflehog'
  /** Comma-separated trufflehog `--results` filter, e.g. 'verified,unverified'. */
  results?: string;
  gitRepo?: string;         // Git repo URL to scan
  onlyVerified?: boolean;   // Only report verified secrets
  /** Opt in to live verification; off by default so the adapter stays offline. */
  verify?: boolean;
  since?: string;           // Git commit hash to scan from
  excludePaths?: string[];  // Paths to exclude
  includePaths?: string[];  // Paths to include
  [key: string]: unknown;
}

export interface TruffleHogFinding extends ScanFinding {
  secretType: string;       // e.g., "AWS Access Key", "GitHub Token"
  detector: string;         // Detector that found the secret
  verified: boolean;        // Whether the secret is confirmed live
  redactedSecret: string;   // First 4 + last 4 chars only
  sourceMetadata?: {
    file?: string;
    line?: number;
    commit?: string;
    branch?: string;
  };
}

// ─── Trivy Types ──────────────────────────────────────────────────────────────

export interface TrivyConfig {
  target?: string;          // Container image or directory path
  binary?: string;          // Trivy executable, defaults to 'trivy'
  timeoutMs?: number;
  scanners?: TrivyScanner[] | string[];
  severity?: ScanSeverity[] | string[];
  format?: 'json' | 'sarif' | 'table';
  skipUpdate?: boolean;
  ignoreUnfixed?: boolean;
  /**
   * Where trivy keeps its vulnerability database. trivy itself reads
   * `TRIVY_CACHE_DIR`, so this only has to be set when an operator keeps the
   * cache somewhere the environment does not name; the adapter reads the same
   * directory to report which database a scan used.
   */
  cacheDir?: string;
  [key: string]: unknown;
}

export type TrivyScanner = 'vuln' | 'secret' | 'config' | 'license';

export interface TrivyFinding extends ScanFinding {
  pkgName?: string;         // Vulnerable package name
  pkgVersion?: string;      // Vulnerable package version
  fixedVersion?: string;    // Version with the fix
  cvss?: {
    v3Score?: number;
    v3Vector?: string;
  };
  publishedDate?: Date;
  lastModifiedDate?: Date;
}

// ─── Shield Integration Types ─────────────────────────────────────────────────

export interface ShieldEvent {
  id: string;
  userId: string;
  type: 'blocked_request' | 'pii_redacted' | 'budget_exceeded' | 'anomaly_detected';
  severity: ScanSeverity;
  inputHash: string;        // Hash of input (never store raw)
  reason: string;
  metadata?: Record<string, unknown>;
  timestamp: Date;
}

/**
 * Shield totals, as `GET /api/arniko/dashboard/shield/summary` reports them.
 *
 * `blockRate` is null when no shield event was recorded: 0 of 0 has no rate, and
 * a zero there would read as "nothing was blocked" about requests nobody saw.
 * `GET /api/arniko/shield/metrics` answers the same shape with every number null
 * and `status: 'unknown'`, because it computes nothing.
 */
export interface ShieldMetrics {
  totalRequests: number | null;
  blockedRequests: number | null;
  redactedOutputs: number | null;
  budgetStops: number | null;
  blockRate: number | null;  // blockedRequests / totalRequests; null when there were none
  /** `unknown` when nothing was computed, with `reason` saying why. */
  status?: 'known' | 'unknown';
  reason?: string;
  blockRateReason?: string;
  topBlockReasons: Array<{ reason: string; count: number }>;
  period: {
    start: Date;
    end: Date;
  };
}

// ─── Dashboard Types ──────────────────────────────────────────────────────────

/**
 * One person's risk profile, as `GET /api/arniko/dashboard/users/:userId/risk`
 * reports it.
 *
 * With no stored score every number is null and `status` is `unknown`, because a
 * default would be a measured-looking statement about a score nobody computed.
 * `GET /api/arniko/risk/:userId` answers the same shape with `status: 'unknown'`
 * and no numbers, because it computes nothing.
 */
export interface RiskScore {
  userId?: string;
  appId?: string;
  overall: number | null;   // 0-100, or null when no score exists
  components: {
    injectionRisk: number;
    piiRisk: number;
    costRisk: number;
    secretRisk: number;
  } | null;
  trend: 'improving' | 'stable' | 'worsening' | null;
  lastUpdated?: Date;
  /** `unknown` when no score exists, with `reason` saying why. */
  status?: 'known' | 'unknown';
  reason?: string;
}

export interface ScanSummary {
  totalScans: number;
  openFindings: number;
  criticalFindings: number;
  highFindings: number;
  resolvedThisWeek: number;
  topVulnerableTools: ScanTool[];
}

// ─── API Types ────────────────────────────────────────────────────────────────

export interface ScanRequest {
  tools: ScanTool[];
  target: ScanTarget;
  options?: {
    garak?: Record<string, unknown>;
    llmGuard?: Record<string, unknown>;
    rebuff?: Record<string, unknown>;
    nemoGuardrails?: Record<string, unknown>;
    purpleLlama?: Record<string, unknown>;
    promptfoo?: Record<string, unknown>;
    vigil?: Record<string, unknown>;
    opengrep?: Record<string, unknown>;
    bearer?: Record<string, unknown>;
    codeql?: Record<string, unknown>;
    bandit?: Record<string, unknown>;
    trufflehog?: Record<string, unknown>;
    betterleaks?: Record<string, unknown>;
    trivy?: Record<string, unknown>;
    grype?: Record<string, unknown>;
    'osv-scanner'?: Record<string, unknown>;
    syft?: Record<string, unknown>;
    scorecard?: Record<string, unknown>;
    gosec?: Record<string, unknown>;
    detekt?: Record<string, unknown>;
    spotbugs?: Record<string, unknown>;
    checkov?: Record<string, unknown>;
    falco?: Record<string, unknown>;
    socket?: Record<string, unknown>;
    snyk?: Record<string, unknown>;
    owaspDependencyCheck?: Record<string, unknown>;
  };
}

export interface ScanResponse {
  scanId: string;
  status: ScanStatus;
  message: string;
  estimatedDurationMs?: number;
}

export interface FindingsResponse {
  scanId: string;
  results: ScanResult[];
  summary: {
    total: number;
    bySeverity: Record<ScanSeverity, number>;
    byTool: Record<ScanTool, number>;
  };
}

// ─── Config ───────────────────────────────────────────────────────────────────

export interface ArnikoConfig {
  shield: {
    enabled: boolean;
    dailyBudgetUSD: number;
  };
  scanners: {
    garak: boolean;
    opengrep: boolean;
    trufflehog: boolean;
    trivy: boolean;
  };
  alerts: {
    slack?: { webhookUrl: string };
    pagerduty?: { integrationKey: string };
    email?: { to: string[] };
  };
  database: {
    neonUrl: string;
  };
}
