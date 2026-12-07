import { randomUUID } from 'crypto';
import { checkedNothing } from './cliOutcome.js';
import type { DatabaseClient, DatabaseSchema, Persistence } from './db/persistence.js';
import { normaliseSeverity, type ScannerOutcome } from './scanners/contract.js';
import { GarakScanner } from './scanners/garak.js';
import { OpenGrepScanner } from './scanners/opengrep.js';
import { BearerScanner } from './scanners/bearer.js';
import { LLMGuardScanner } from './scanners/llmGuard.js';
import { RebuffScanner } from './scanners/rebuff.js';
import { TrivyScanner } from './scanners/trivy.js';
import { BanditScanner } from './scanners/bandit.js';
import { CodeQLScanner } from './scanners/codeql.js';
import { BetterLeaksScanner } from './scanners/betterleaks.js';
import { SecretsScanner } from './secrets/index.js';
import { CheckovScanner } from './scanners/checkov.js';
import { ArnikoIacScanner } from './scanners/arnikoIac.js';
import { FalcoScanner } from './scanners/falco.js';
import { GrypeScanner } from './scanners/grype.js';
import { DependencyScanner } from './scanners/dependencies.js';
import { NeMoGuardrailsScanner } from './scanners/nemoGuardrails.js';
import { PurpleLlamaScanner } from './scanners/purpleLlama.js';
import { PromptfooScanner } from './scanners/promptfoo.js';
import { SnykScanner } from './scanners/snyk.js';
import { SocketScanner } from './scanners/socket.js';
import { VigilScanner } from './scanners/vigil.js';
import { OWASPDependencyCheckScanner } from './scanners/owaspDependencyCheck.js';
import { TruffleHogScanner } from './scanners/trufflehog.js';
import { DeepTeamScanner } from './scanners/deepteam.js';
import { AgenticSecurityScanner } from './scanners/agenticSecurity.js';
import { IndirectInjectionScanner } from './scanners/indirectInjection.js';
import { ToolAttestationScanner } from './scanners/toolAttestation.js';
import { OwaspLlmTop10Scanner } from './scanners/owaspLlmTop10.js';
import { ExtensionChecksScanner } from './scanners/extensionChecks.js';
import { scanners as scannerRegistry } from './scanners/index.js';
import {
  collectAdapterAdvisories,
  type AdapterAdvisory,
  type AdapterWiringConfig,
} from './adapters/wiring.js';
import { blockedReason, deploymentFrom, type Deployment } from './scanners/licensing.js';
import { networkDecision, networkModeFrom, type NetworkMode } from './scanners/network-profile.js';
import { ModelProvenance } from './scanners/slsaModel.js';
import {
  UNKNOWN_REACHABILITY,
  deserializeDeployment,
  findingRisk,
  rankFindings,
  readDeploymentInventory,
  scoreScan,
  serializeDeployment,
  type FindingRisk,
  type RiskScore,
  type ScoringOptions,
  type StoredDeployment,
} from './scoring/index.js';
import {
  captureReachability,
  capturedReachability,
  parseReachabilitySnapshot,
  reachabilityKey,
  stateFromStoredReachability,
  type ReachabilitySnapshot,
} from './scoring/reachabilityCapture.js';
import type { FindingState } from './contract/types.js';
import type { ReachabilityProvider as JudgeReachability } from './judge/types.js';
import {
  analysisRecordFor,
  describeGraph,
  readAnalysisRecord,
  scanCensus,
  type ScanAnalysisRecord,
  type ScanCensus,
} from './coverage/census.js';
import type { RuleApplication } from './detectors/ruleEngine.js';
import { attachExploitSignals, catalogOrEmpty } from './feeds/index.js';
import type {
  ScanTarget,
  ScanResult as ScannerResult,
  ScanSeverity,
  ScannerReport,
  RulePackRecord,
  RuleProvenance,
} from './types/index.js';
import {
  findingsFound,
  scannerSkips,
  shuttingDown,
  skipReasonClass,
  scanDuration,
  scanQueueDepth,
  scannerDuration,
  scannerRuns,
  scannersRunning,
  scansActive,
  scansFinished,
  scansStarted,
} from './observability/instruments.js';
import { logger } from './observability/logger.js';
import { stages } from './performance/stages.js';
import type { DrainResult } from './observability/shutdown.js';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type AnyScanner = { run(...args: any[]): Promise<any> };

/** Findings logged at debug level per scan, before the per-scan line is enough. */
const MAX_LOGGED_FINDINGS = 50;

export interface ArnikoConfig {
  /** Maximum scanners running at the same time. Defaults to 3. */
  concurrency?: number;
  /**
   * Which deployment this process serves, for the licence gate: `self-hosted`
   * (the default, and how Arniko is sold today) runs every scanner, while
   * `hosted` omits the ones whose licence forbids offering them as a service.
   * Read from `ARNIKO_DEPLOYMENT` when not set here.
   */
  deployment?: Deployment;
  /**
   * The scanners' network ceiling. `online` (the default) runs every enabled
   * scanner; `local` also runs the ones that use a service on this host; and
   * `offline` runs only scanners that declare they need no network at all.
   * Read from `ARNIKO_NETWORK_MODE` when not set here.
   */
  networkMode?: NetworkMode;
  scanners: {
    [key: string]: { enabled: boolean; config?: any } | undefined;
    garak?: { enabled: boolean; config?: any };
    opengrep?: { enabled: boolean; config?: any };
    bearer?: { enabled: boolean; config?: any };
    trufflehog?: { enabled: boolean; config?: any };
    trivy?: { enabled: boolean; config?: any };
    bandit?: { enabled: boolean; config?: any };
    codeql?: { enabled: boolean; config?: any };
    betterleaks?: { enabled: boolean; config?: any };
    'arniko-secrets'?: { enabled: boolean; config?: any };
    checkov?: { enabled: boolean; config?: any };
    falco?: { enabled: boolean; config?: any };
    grype?: { enabled: boolean; config?: any };
    nemoGuardrails?: { enabled: boolean; config?: any };
    purpleLlama?: { enabled: boolean; config?: any };
    promptfoo?: { enabled: boolean; config?: any };
    snyk?: { enabled: boolean; config?: any };
    socket?: { enabled: boolean; config?: any };
    vigil?: { enabled: boolean; config?: any };
    owaspDependencyCheck?: { enabled: boolean; config?: any };
    llmGuard?: { enabled: boolean; config?: any };
    rebuff?: { enabled: boolean; config?: any };
    deepteam?: { enabled: boolean; config?: any };
  };
  /**
   * Post-scan policy. `rulesFile` points at a JSON rules document that
   * suppresses or escalates findings after the scanners run; see
   * docs/policy-rules.md. The same value can be set with
   * `ARNIKO_POLICY_RULES`.
   */
  policy?: { rulesFile?: string };
  /**
   * What the scanned code is worth to its owner, for the asset-value factor:
   * `production`, `staging` or `scratch`. Scoring never invents it, so a scan
   * that does not declare one scores that factor as unknown.
   */
  risk?: { assetValue?: string };
  /**
   * The code graph, when one is open (`src/graph`'s `openScanGraph`).
   *
   * It is asked about each finding's location before the scan is scored, and the
   * answers are stored with the scan, so the reachability factor is the graph's
   * own answer rather than a default. Without it every finding scores `unknown`
   * reachability, which is what a scan that analysed nothing may claim.
   */
  graph?: JudgeReachability;
  /**
   * Opens the code graph for one scan's target, for callers that run scans
   * against many repositories: the HTTP server accepts a scan per request and
   * cannot know the target when it is constructed. Consulted only when `graph`
   * is absent. A scan whose factory returns null records no reachability, which
   * is what a container or model target deserves — there is no code to graph.
   */
  graphFor?: (target: string, targetType: string) => JudgeReachability | null;
  /**
   * The optional agent CLI port (`src/adapters/`). Off unless
   * `adapters.enabled` is exactly `true`.
   *
   * An enabled agent produces an advisory beside the scan's findings, never a
   * finding: its message has no rule id, no location contract and no evidence,
   * and this scan's verdict stays the deterministic scanners' answer. The
   * config is data from a closed shape; see `src/adapters/wiring.ts`.
   */
  adapters?: AdapterWiringConfig;
}

export type ScanStatus = 'pending' | 'running' | 'completed' | 'failed';

/** One row of an organisation's scan history, as the API reports it. */
export interface ScanHistoryRow {
  scanId: string;
  status: ScanStatus;
  targetType: string;
  targetId: string;
  projectId: string | null;
  createdAt: Date;
  startedAt?: Date;
  completedAt?: Date;
  durationMs?: number;
  error?: string;
  /**
   * Finding counts, or null when the scan has not finished or analysed nothing.
   * Null is not zero: a consumer that renders null as "clean" reverses the one
   * rule this product holds to.
   */
  findings: { total: number; bySeverity: Record<string, number> } | null;
  /** Null until the scan reaches a terminal state; then whether any scanner completed. */
  nothingAnalysed: boolean | null;
  scanners: { completed: number; skipped: number; failed: number };
  /**
   * What this scan can speak for: the coverage line, the scanners that did not
   * finish, and the findings by the state the scan recorded for each.
   *
   * It is computed once, by `src/coverage/census.ts`, from the same row — so a
   * client and the dashboard read one derivation rather than two that can drift.
   */
  census: ScanCensus;
}

/** A cursor that is not a cursor. A caller gets a 400, never a silent first page. */
export class HistoryCursorError extends Error {}

/** Keyset cursor: the creation instant and the id that broke the tie. */
export function encodeHistoryCursor(createdAt: Date, id: string): string {
  return Buffer.from(`${createdAt.getTime()}:${id}`, 'utf8').toString('base64url');
}

export function decodeHistoryCursor(raw: string): { createdAt: number; id: string } {
  const text = Buffer.from(raw, 'base64url').toString('utf8');
  const separator = text.indexOf(':');
  const createdAt = Number(text.slice(0, separator));
  const id = text.slice(separator + 1);
  if (separator < 1 || !Number.isFinite(createdAt) || id.length === 0) {
    throw new HistoryCursorError(`cursor is not a cursor this server issued: ${JSON.stringify(raw)}`);
  }
  return { createdAt, id };
}

function countScannerStatuses(reports: ScannerReport[]): { completed: number; skipped: number; failed: number } {
  const counts = { completed: 0, skipped: 0, failed: 0 };
  for (const report of reports) counts[report.status] += 1;
  return counts;
}

export interface Finding {
  tool: string;
  severity: ScanSeverity;
  title: string;
  description: string;
  /** `title: description`, for tables and logs that want one line. */
  message: string;
  file?: string;
  line?: number;
  rule?: string;
  ruleId?: string;
  cwe?: string;
  category?: string;
  owasp?: string;
  remediation?: string;
  evidence?: string;
  /** Which rule set produced the detection. Absent for engines that use none. */
  ruleSource?: RuleProvenance;
  /** Every rule source that claimed this finding, sorted by id. */
  ruleSources?: RuleProvenance[];
  metadata?: Record<string, unknown>;
  /**
   * The decomposed risk this finding was scored with: base × reachability ×
   * exposure × exploitability × asset value, with each factor's provenance.
   * Derived from severity plus `metadata.risk`, so a read recomputes it rather
   * than trusting a stored number.
   */
  risk?: FindingRisk;
  /**
   * The analysis's verdict on this finding, in the contract's vocabulary, from
   * what the scan recorded. `exploitable` is reserved for executable proof, which
   * a scan record does not hold, so a finding with proof reads `reachable` here.
   * Absent only where a caller built a finding without a scan behind it.
   */
  state?: FindingState;
  /**
   * The analysis answer `state` was derived from, as the scan recorded it: the
   * graph's own status and its evidence sentence, which for a path carries the
   * hops. A reader that shows a state without this is showing a verdict whose
   * support is not on the page.
   */
  stateEvidence?: { status: string | null; evidence: string | null };
  [key: string]: unknown;
}

export interface ScanResult {
  scanId: string;
  status: ScanStatus;
  /** The target as the request named it, so a stored scan can be re-rendered as a contract document. */
  targetId?: string;
  targetType?: string;
  findings: Finding[];
  /**
   * The scanners this scan's request named, as recorded at acceptance and
   * de-duplicated. A requested scanner with no report is absent from
   * `scanners` but still present here, so coverage counts it instead of
   * letting it vanish. Absent only on a record that predates it.
   */
  requestedScanners?: string[];
  /** One entry per requested scanner: what ran, how long, and why not. */
  scanners: ScannerReport[];
  /**
   * Weighted severity of the findings, most-dangerous first. Absent only in a
   * scan-list entry whose stored record predates the score; never a stand-in
   * for a scan that has findings.
   */
  risk?: RiskScore;
  /**
   * What the policy rules did: which rule, what it did, how many findings.
   * A suppressed finding is not in `findings`, so this is the only record that
   * the scan was filtered rather than narrow.
   */
  policy?: RuleApplication[];
  /**
   * What this scan recorded about the files it analysed, or null for a record
   * written before that field existed. Null is a gap in the record, never a
   * statement that the scan analysed nothing.
   */
  analysis?: ScanAnalysisRecord | null;
  /**
   * What the optional agent adapters said, with the run that supports each
   * message. Absent when the port was not enabled or no agent answered. An
   * advisory is not a finding: it never enters `findings` and never moves the
   * scan's status (ADR-0029).
   */
  advisories?: AdapterAdvisory[];
  startedAt: Date;
  completedAt?: Date;
  error?: string;
  durationMs?: number;
}

export interface FindingsResponse {
  scanId: string;
  status: ScanStatus;
  findings: Finding[];
  count: number;
  scanners: ScannerReport[];
  /** Weighted severity of the findings, most-dangerous first. */
  risk: RiskScore;
}

/**
 * The tenant an API scan is filed into. Local CLI scans pass nothing: they
 * belong to no organisation and are therefore unreachable through the API.
 */
export interface ScanTenant {
  organisationId: string;
  projectId: string;
}

/** A scan's scoring inputs in the shape the scan record stores them. */
interface StoredScoringContext {
  /**
   * The context was resolved for this scan, even though nothing was found in it.
   *
   * Without this marker an empty context is indistinguishable from a record that
   * never stored one, and the read path would resolve the context again from
   * today's checkout and configuration — the rescoring this field exists to
   * prevent.
   */
  captured?: true;
  assetValue?: string;
  deployment?: StoredDeployment;
  /**
   * Each analysed location's graph answer, keyed by `file:line`. Stored with the
   * scan because the graph is not open when the scan is read back, and a read
   * must score the scan the way it was scored when it ran.
   */
  reachability?: ReachabilitySnapshot;
}

interface MemScan {
  id: string;
  userId: string;
  organisationId?: string;
  projectId?: string;
  targetType: string;
  targetId: string;
  tools: string[];
  status: ScanStatus;
  scanners: ScannerReport[];
  /** Findings a policy rule suppressed, with the rule that excluded each. */
  suppressed?: Array<{ finding: Finding; ruleId: string }>;
  risk?: RiskScore;
  /**
   * The scoring context this scan captured, so every read of it scores the same
   * way however the checkout or the configuration has moved on.
   */
  scoring?: StoredScoringContext;
  /** What the policy rules did, when a rules file ran and anything matched. */
  policy?: RuleApplication[];
  /** What this scan recorded about the files it analysed. */
  analysis?: ScanAnalysisRecord;
  /** Optional agent advisories, kept beside the findings rather than among them. */
  advisories?: AdapterAdvisory[];
  durationMs?: number;
  error?: string;
  createdAt: Date;
  completedAt?: Date;
}

/**
 * The run evidence an adapter recorded in its result metadata, lifted onto
 * the scanner report: the scanner version, the VEX digest, and whether the
 * run's report/attestation was signed and whether that signature was
 * verified. This is the same lifting `ruleUsageOf` does for rule packs, for
 * the fields the evidence panel calls "Not recorded" when they never land.
 *
 * Every field is optional and stays absent when the adapter recorded
 * nothing: an absent version is not a version read off a package, an absent
 * `signed` is not unsigned, and `signatureVerified` is set only from an
 * explicit recorded boolean — a stored signature never verifies itself.
 * `signed` likewise comes only from an explicit recorded boolean: signature
 * text alone records `signatureTextPresent`, never `signed`. A generic
 * `verified` inside a VEX record counts as signature verification only when
 * a signed boolean was also explicitly recorded.
 * Keys mirror what the panel reads (`src/api/ui.ts`): `scannerVersion`,
 * `toolVersion` at the top level (a generic `version` key is not a scanner
 * version); the VEX record under `vex` (or `vexAttestation`) carrying
 * `digest`/`attestation_blake3`; `signed`, `vexSigned`, `isSigned`;
 * signature text `signature`, `vexSignature`, `ed25519_sig_hex`.
 */
interface RunEvidence {
  version?: string;
  vexDigest?: string;
  signed?: boolean;
  /** Signature text was present — never a claim that anything was signed. */
  signatureTextPresent?: boolean;
  signatureVerified?: boolean;
  /** The run's VEX record as recorded, attached to findings that carry none. */
  vex?: Record<string, unknown>;
}

function evidenceRecord(value: unknown): Record<string, unknown> | undefined {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

function evidenceText(record: Record<string, unknown> | undefined, keys: readonly string[]): string | undefined {
  if (!record) return undefined;
  for (const key of keys) {
    const value = record[key];
    if (typeof value === 'string' && value.length > 0) return value;
  }
  return undefined;
}

function evidenceBool(record: Record<string, unknown> | undefined, keys: readonly string[]): boolean | undefined {
  if (!record) return undefined;
  for (const key of keys) {
    const value = record[key];
    if (typeof value === 'boolean') return value;
  }
  return undefined;
}

const VEX_DIGEST_KEYS = ['vexDigest', 'vex_digest', 'attestationBlake3', 'attestation_blake3', 'blake3Digest', 'blake3'] as const;
const SIGNATURE_KEYS = ['signature', 'vexSignature', 'ed25519_sig_hex', 'ed25519SigHex'] as const;

/**
 * What a scanner version looks like: `9.9.9`, `v1.2`, `1.2.3-rc.1`, but not a
 * package name, a path, or prose that happened to sit under a version-shaped
 * key. Only explicit keys (`scannerVersion`, `toolVersion`) are read, and
 * only values in this shape are lifted: anything else stay not recorded.
 */
const SCANNER_VERSION_PATTERN = /^v?\d+(?:\.\d+){0,4}(?:[-+][0-9A-Za-z][0-9A-Za-z.+_-]*)?$/;

function evidenceVersion(record: Record<string, unknown> | undefined, keys: readonly string[]): string | undefined {
  if (!record) return undefined;
  for (const key of keys) {
    const value = record[key];
    if (typeof value !== 'string') continue;
    const trimmed = value.trim();
    if (trimmed.length > 0 && trimmed.length <= 64 && SCANNER_VERSION_PATTERN.test(trimmed)) return trimmed;
  }
  return undefined;
}

function evidenceOf(raw: ScannerResult): RunEvidence {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {};
  const rawRecord = raw as unknown as Record<string, unknown>;
  const metadata = evidenceRecord(raw.metadata);
  const vex = evidenceRecord(metadata?.['vex']) ?? evidenceRecord(metadata?.['vexAttestation']);

  // Explicit scanner-version keys only, and only version-shaped values: a
  // generic `version` key names many things that are not this scanner.
  const version =
    evidenceVersion(metadata, ['scannerVersion', 'toolVersion']) ??
    evidenceVersion(rawRecord, ['scannerVersion', 'toolVersion']);

  const vexDigest =
    evidenceText(metadata, VEX_DIGEST_KEYS) ??
    evidenceText(vex, [...VEX_DIGEST_KEYS, 'digest']) ??
    evidenceText(rawRecord, VEX_DIGEST_KEYS);

  // `signed` only from an explicit recorded boolean. Signature text is
  // recorded separately as `signatureTextPresent` and never sets `signed`:
  // the text is not kept, so a `signed:true` inferred from it could never
  // be checked against anything.
  const signed =
    evidenceBool(metadata, ['signed', 'vexSigned', 'isSigned']) ??
    evidenceBool(vex, ['signed', 'vexSigned', 'isSigned']);
  const signatureTextPresent =
    evidenceText(metadata, SIGNATURE_KEYS) !== undefined || evidenceText(vex, SIGNATURE_KEYS) !== undefined
      ? true
      : undefined;

  // A generic `verified` boolean inside a VEX record counts as signature
  // verification only when a signed boolean was explicitly recorded too;
  // the explicit verification keys stand on their own as recorded.
  const signatureVerified =
    evidenceBool(metadata, ['signatureVerified', 'vexVerified']) ??
    evidenceBool(vex, ['signatureVerified']) ??
    (signed === true ? evidenceBool(vex, ['verified']) : undefined);

  return {
    ...(version !== undefined ? { version } : {}),
    ...(vexDigest !== undefined ? { vexDigest } : {}),
    ...(signed !== undefined ? { signed } : {}),
    ...(signatureTextPresent !== undefined ? { signatureTextPresent } : {}),
    ...(signatureVerified !== undefined ? { signatureVerified } : {}),
    ...(vex ? { vex } : {}),
  };
}

/**
 * The rule packs an adapter recorded, lifted onto its report.
 *
 * An adapter that applies rules says which ones; an adapter that applies none —
 * a dependency scanner reports a package, not a rule — records nothing and the
 * report keeps nothing, which is the difference the contract's empty list
 * carries.
 */
function ruleUsageOf(metadata: Record<string, unknown> | undefined): ScannerReport['ruleSets'] {
  const packs = Array.isArray(metadata?.['rulePacks']) ? (metadata['rulePacks'] as RulePackRecord[]) : [];
  const excluded = Array.isArray(metadata?.['excludedRuleSources'])
    ? (metadata['excludedRuleSources'] as Array<{ id: string; reason: string }>)
    : [];
  // A refusal with no pack is still a fact about the scan: a source that may not
  // run explains a scan that found nothing, and dropping it here would make the
  // document claim no rule set was ever asked for.
  if (packs.length === 0 && excluded.length === 0) return undefined;
  return { packs, excluded };
}

/** Orchestrator target types → the target type adapters understand. */
function toScanTargetType(targetType: string): ScanTarget['type'] {
  switch (targetType) {
    case 'container':
      return 'container';
    case 'llm':
    case 'llm_endpoint':
    case 'api':
      return 'llm_endpoint';
    case 'infrastructure':
    case 'iac':
    case 'config':
      return 'config';
    case 'repository':
    case 'repo':
    case 'codebase':
    default:
      return 'codebase';
  }
}

/**
 * Runs scanners against a target and reports per-scanner outcomes.
 *
 * Isolation rules:
 *  - one scanner's throw or failure never aborts the run or discards other
 *    scanners' findings;
 *  - a scanner whose binary is absent is `skipped` with a reason, never
 *    `completed` with invented findings;
 *  - the scan status is derived from scanner outcomes, not from one exception.
 */
/**
 * Refused because the process is shutting down.
 *
 * A scan accepted while the drain is running would be persisted as `running`
 * and then cut off, which is exactly the stuck scan this work exists to avoid,
 * so the request is answered 503 with a reason instead.
 */
export class ShuttingDownError extends Error {
  readonly code = 'ARNIKO_SHUTTING_DOWN';
  constructor() {
    super('Arniko is shutting down and is not accepting new scans; retry against another instance or after this one restarts.');
    this.name = 'ShuttingDownError';
  }
}

/** Live counts for `/health` and the metrics endpoint. */
export interface OrchestratorStats {
  activeScans: number;
  queuedScanners: number;
  runningScanners: number;
  draining: boolean;
}

export class ArnikoOrchestrator {
  private config: ArnikoConfig;
  /** A client the caller owns; the pool behind it is never closed here. */
  private readonly injectedDb: DatabaseClient | null;
  /** Opened on first use, so a process with no database never loads the driver. */
  private persistence: Persistence | null = null;
  private openingPersistence: Promise<Persistence | null> | null = null;
  /** Set by `close()`: after it, nothing is persisted again. */
  private databaseClosed = false;
  private concurrency: number;
  private memScans: Map<string, MemScan> = new Map();
  private memFindings: Map<string, Finding[]> = new Map();
  private cliTarget: string = '.';
  private cliTargetType: 'repository' | 'container' | 'llm' | 'infrastructure' = 'repository';
  private cliTools: string[] = [];
  private cliScanId: string | null = null;
  private policyRulesFile: string | null = null;

  /**
   * Scans accepted and not yet finished. Shutdown waits on this set; the size
   * of the set is what `/health` reports as active work.
   */
  private inFlight: Map<string, Promise<void>> = new Map();
  /** Scans whose terminal state was written by `interruptInFlight`. */
  private interrupted: Set<string> = new Set();
  /** Scanner tasks waiting for one of the `concurrency` workers. */
  private queuedScanners = 0;
  private runningScanners = 0;
  private draining = false;
  /** Resolved once at construction: a licence decision must not change mid-process. */
  private readonly deployment: Deployment;
  /** Resolved with the deployment: egress policy is not re-read mid-scan. */
  private readonly networkMode: NetworkMode;

  constructor(
    config:
      | ArnikoConfig
      | {
          tools?: string[];
          target?: string;
          concurrency?: number;
          graph?: JudgeReachability;
          /**
           * Options for individual scanners, by id.
           *
           * The CLI knows which tools it selected and how each should behave;
           * this is how that reaches the adapter. Without it a scanner runs on
           * its defaults whatever the command line said, which made every
           * adapter option — rule paths, excludes, file-size limits, taint mode
           * — unreachable from `arniko scan`.
           */
          scanners?: Record<string, { config?: unknown } | undefined>;
        } = { scanners: {} },
    db?: DatabaseClient
  ) {
    // `tools` marks the command-line shape: it names the tools to run and the
    // target, and `start()` reads them. A config that carries only `scanners`
    // is the API shape, where the caller drives `startScan` itself.
    if (!('tools' in config) && 'scanners' in config && config.scanners) {
      this.config = config as ArnikoConfig;
      this.concurrency = config.concurrency ?? 3;
    } else {
      const cliCfg = config as {
        tools?: string[];
        target?: string;
        /**
         * What `target` is. The CLI passes `container` for an image reference;
         * everything else, and every caller that predates that flag, scans a
         * repository.
         */
        targetType?: 'repository' | 'container' | 'llm' | 'infrastructure';
        concurrency?: number;
        graph?: JudgeReachability;
        scanners?: Record<string, { config?: unknown } | undefined>;
      };
      const toolList = cliCfg.tools ?? [];
      const scannersMap: ArnikoConfig['scanners'] = {};
      for (const t of toolList) {
        const perTool = cliCfg.scanners?.[t];
        scannersMap[t] = { enabled: true, ...(perTool?.config !== undefined ? { config: perTool.config } : {}) };
      }
      this.config = { scanners: scannersMap, ...(cliCfg.graph ? { graph: cliCfg.graph } : {}) };
      this.concurrency = cliCfg.concurrency ?? 3;
      this.cliTools = toolList;
      this.cliTarget = cliCfg.target ?? '.';
      this.cliTargetType = cliCfg.targetType ?? 'repository';
    }

    this.policyRulesFile = this.config.policy?.rulesFile ?? process.env.ARNIKO_POLICY_RULES ?? null;
    this.deployment = this.config.deployment ?? deploymentFrom();
    this.networkMode = this.config.networkMode ?? networkModeFrom();

    // Whether there is anywhere to persist is decided here; the driver itself
    // is loaded the first time something is written. A CLI scan with no
    // connection string is the common case and it never loads it at all.
    this.injectedDb = db ?? null;
  }

  /**
   * Whether this process has anywhere to persist, answerable without waiting.
   *
   * The scan path asks this before its first `await`, because a run with no
   * database must start its scanners in the same turn it was accepted. Waiting
   * on `persistenceFor()` to say null would move the first scanner task behind
   * a microtask, and the queue depth the caller reads straight after
   * `startScan` would still be zero.
   */
  private get hasDatabase(): boolean {
    if (this.injectedDb) return true;
    // Once the answer has been acted on, it is the answer: the environment is
    // read at the first scan, not at every write. Two sources of truth here
    // would let a scan be admitted into memory and then have its row looked for
    // in a database, which is a scan that vanishes rather than a scan that was
    // never stored.
    if (this.persistence || this.openingPersistence) return true;
    if (this.databaseClosed) return false;
    return Boolean(process.env.ARNIKO_DATABASE_URL || process.env.DATABASE_URL);
  }

  /**
   * The database layer, or null when this process has no database.
   *
   * Resolved once. The connection string is read here rather than in the
   * constructor so an API server that sets it after construction still gets a
   * pool, and `testConnection` waits on the same promise the writers use.
   */
  private persistenceFor(): Promise<Persistence | null> {
    this.openingPersistence ??= this.openPersistence();
    return this.openingPersistence;
  }

  private async openPersistence(): Promise<Persistence | null> {
    // After `close()` there is nowhere to write, exactly as there was nowhere
    // to write before this layer was opened. A closed orchestrator must not
    // quietly open a second pool.
    if (this.databaseClosed) return null;

    if (this.injectedDb) {
      const module = await import('./db/persistence.js');
      this.persistence = await module.openPersistence(null, this.injectedDb);
      return this.persistence;
    }

    const connectionString = process.env.ARNIKO_DATABASE_URL || process.env.DATABASE_URL || '';
    // Zero-Postgres in-memory store for offline CLI / local scans.
    if (!connectionString) return null;

    const module = await import('./db/persistence.js');
    this.persistence = await module.openPersistence(connectionString);
    return this.persistence;
  }

  /**
   * Backward-compatible CLI `.start()` helper used by `src/cli.ts`.
   */
  start(): void {
    this.startScan('cli-user', this.cliTargetType, this.cliTarget, this.cliTools).then((id) => {
      this.cliScanId = id;
    }).catch((error: Error) => {
      // startScan already recorded the failure on the scan it created; this
      // keeps a persistence failure visible instead of leaving the CLI polling
      // a scan that will never advance.
      logger.error('scan.start_failed', { err: error });
    });
  }

  /**
   * Backward-compatible CLI `.getState()` helper used by `src/cli.ts`.
   */
  getState(): {
    status: 'idle' | 'running' | 'completed' | 'failed';
    findings: any[];
    progress: number;
    error?: string;
    scanners: ScannerReport[];
    suppressed: Array<{ finding: Finding; ruleId: string }>;
    risk: RiskScore;
    policy?: RuleApplication[];
    scanId: string | null;
    startedAt: Date | null;
    completedAt: Date | null;
    durationMs: number | null;
  } {
    if (!this.cliScanId) {
      return {
        status: 'running',
        findings: [],
        progress: 0,
        scanners: [],
        suppressed: [],
        risk: scoreScan([]),
        scanId: null,
        startedAt: null,
        completedAt: null,
        durationMs: null,
      };
    }
    const mem = this.memScans.get(this.cliScanId);
    if (!mem) {
      return {
        status: 'running',
        findings: [],
        progress: 0,
        scanners: [],
        suppressed: [],
        risk: scoreScan([]),
        scanId: this.cliScanId,
        startedAt: null,
        completedAt: null,
        durationMs: null,
      };
    }
    const done = mem.scanners.length;
    const total = Math.max(mem.tools.length, 1);
    const findings = this.memFindings.get(this.cliScanId) ?? [];
    return {
      policy: mem.policy,
      status: mem.status === 'pending' ? 'running' : mem.status,
      findings,
      progress: mem.status === 'completed' || mem.status === 'failed' ? 100 : Math.round((done / total) * 100),
      error: mem.error,
      scanners: mem.scanners,
      suppressed: mem.suppressed ?? [],
      risk: mem.risk ?? scoreScan(findings, this.scoringFor(mem)),
      scanId: mem.id,
      startedAt: mem.createdAt,
      completedAt: mem.completedAt ?? null,
      durationMs: mem.durationMs ?? null,
    };
  }

  async startScan(
    userId: string,
    targetType: 'repository' | 'container' | 'llm' | 'infrastructure',
    targetId: string,
    tools: string[],
    tenant?: ScanTenant
  ): Promise<string> {
    if (this.draining) {
      logger.warn('scan.rejected', { reason: 'draining' });
      throw new ShuttingDownError();
    }

    const scanId = randomUUID();
    const startedAt = new Date();
    this.cliScanId = scanId;

    // Captured here, before the row exists, so every read of this scan — running
    // or interrupted — scores it against the tree it was accepted against. A
    // process that exits mid-scan leaves the snapshot behind rather than nothing.
    const scoring = this.storedScoring(this.resolveScoring(targetId));

    this.memScans.set(scanId, {
      id: scanId,
      userId,
      organisationId: tenant?.organisationId,
      projectId: tenant?.projectId,
      targetType,
      targetId,
      tools,
      status: 'running',
      scanners: [],
      scoring,
      createdAt: startedAt,
    });
    this.memFindings.set(scanId, []);

    // The scan is registered with shutdown here, before the first await. The
    // insert below can sit in a pool queue for seconds; a scan that has been
    // accepted but is not yet visible to `drain()` would let shutdown report a
    // clean drain while this scan was still about to start.
    let admitted = false;
    let releaseAdmission!: () => void;
    const admission = new Promise<void>((resolve) => {
      releaseAdmission = resolve;
    });

    const task = admission.then(async () => {
      if (!admitted) return; // the insert failed; startScan threw and the record says so
      if (this.draining) {
        // Shutdown began while this scan was being admitted. Record it as
        // interrupted rather than starting scanners that the drain will not
        // wait for. The row was already inserted as `running`, so it has to be
        // written too: `drain()` counts this task as finished, which means no
        // later stage would come back for it.
        await this.persistInterrupted(
          scanId,
          'interrupted: the process shut down before the scan started'
        );
        scansFinished.inc({ status: 'interrupted' });
        logger.warn('scan.interrupted_before_start', { scan_id: scanId });
        return;
      }
      scansStarted.inc();
      await this.runScanners(scanId, targetType, targetId, tools, startedAt);
    });

    this.trackScan(scanId, task);

    // Resolving the store can fail on its own — the driver is a dynamic import
    // now, and an import that throws would otherwise leave the admission
    // unreleased, which parks this scan at `running` forever and makes `drain()`
    // time out. Every exit from this block releases it.
    let store: Persistence | null;
    try {
      store = this.hasDatabase ? await this.persistenceFor() : null;
    } catch (error) {
      const message = `scan could not be persisted: ${error instanceof Error ? error.message : String(error)}`;
      const mem = this.memScans.get(scanId);
      if (mem) {
        mem.status = 'failed';
        mem.error = message;
        mem.completedAt = new Date();
      }
      releaseAdmission();
      throw new Error(message);
    }
    if (store) {
      try {
        await store.db.insert(store.schema.scans).values({
          id: scanId,
          userId,
          organisationId: tenant?.organisationId ?? null,
          projectId: tenant?.projectId ?? null,
          targetType,
          targetId,
          tools,
          status: 'running',
          startedAt,
          createdAt: startedAt,
          metadata: { riskContext: scoring },
        });
      } catch (error) {
        const message = `scan could not be persisted: ${error instanceof Error ? error.message : String(error)}`;
        const mem = this.memScans.get(scanId);
        if (mem) {
          mem.status = 'failed';
          mem.error = message;
          mem.completedAt = new Date();
        }
        releaseAdmission();
        throw new Error(message);
      }
    }

    admitted = true;
    releaseAdmission();
    return scanId;
  }

  /**
   * Holds a scan's promise for the lifetime of the run.
   *
   * Shutdown has to know what is still running, so every scan is kept in one
   * set from acceptance to terminal state and the gauge is kept current. An
   * unexpected throw still leaves a terminal status on the scan: a caller
   * polling it must see `failed` with a reason, not `running` forever.
   */
  private trackScan(scanId: string, task: Promise<void>): void {
    const tracked = task
      .catch((error: unknown) => {
        logger.error('scan.failed', { scan_id: scanId, err: error });
        const completedAt = new Date();
        const mem = this.memScans.get(scanId);
        if (mem) {
          mem.status = 'failed';
          mem.error = error instanceof Error ? error.message : String(error);
          mem.durationMs = completedAt.getTime() - mem.createdAt.getTime();
          mem.completedAt = completedAt;
        }
        scansFinished.inc({ status: 'failed' });
      })
      .finally(() => {
        this.inFlight.delete(scanId);
        scansActive.set({}, this.inFlight.size);
      });

    this.inFlight.set(scanId, tracked);
    scansActive.set({}, this.inFlight.size);
  }

  /** Refuses new scans from this point on. Called by the shutdown handler. */
  markDraining(): void {
    this.draining = true;
    shuttingDown.set({}, 1);
  }

  get isDraining(): boolean {
    return this.draining;
  }

  /**
   * The numbers `/health` reports.
   *
   * `queuedScanners` is the one that answers "is a scan stuck": a queue that
   * stays above zero while `runningScanners` is at the concurrency limit is a
   * backlog, and a queue that grows without the running count moving is a
   * scanner that will not return.
   */
  stats(): OrchestratorStats {
    return {
      activeScans: this.inFlight.size,
      queuedScanners: Math.max(0, this.queuedScanners),
      runningScanners: this.runningScanners,
      draining: this.draining,
    };
  }

  /**
   * Waits for in-flight scans to finish, up to `timeoutMs`.
   *
   * Resolves either way: `drained` says whether everything finished. The
   * caller decides what an unfinished drain means for its exit code, and the
   * count says how much work was cut off.
   */
  async drain(timeoutMs: number): Promise<DrainResult> {
    this.draining = true;
    const pending = [...this.inFlight.values()];
    if (pending.length === 0) return { drained: true, remaining: 0 };

    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<'timeout'>((resolve) => {
      timer = setTimeout(() => resolve('timeout'), Math.max(0, timeoutMs));
      timer.unref?.();
    });

    const outcome = await Promise.race([
      Promise.allSettled(pending).then(() => 'finished' as const),
      timeout,
    ]);
    if (timer) clearTimeout(timer);

    return { drained: outcome === 'finished', remaining: this.inFlight.size };
  }

  /**
   * Marks whatever is still running as interrupted, and returns the count.
   *
   * Called after the drain times out. A scan cut off by shutdown is a fact, not
   * a gap: leaving the row at `running` makes every later reader poll a scan
   * that will never advance. The write is conditional on the row still being
   * `running`, so an interrupted scan cannot overwrite one that finished in the
   * same instant.
   */
  async interruptInFlight(reason = 'interrupted: the process shut down before the scan finished'): Promise<number> {
    const ids = [...this.inFlight.keys()];
    if (ids.length === 0) return 0;

    const completedAt = new Date();
    for (const scanId of ids) {
      this.interrupted.add(scanId);
      this.markInterrupted(scanId, reason, completedAt);
      scansFinished.inc({ status: 'interrupted' });
      logger.warn('scan.interrupted', { scan_id: scanId, reason });
    }

    // One round trip for every row, not one per scan: this runs on a fixed two
    // second floor during shutdown, and N sequential updates against a slow
    // database would overrun it and leave the last rows `running` — the state
    // the whole path exists to prevent.
    const store = await this.persistenceFor();
    if (store) {
      try {
        await store.db
          .update(store.schema.scans)
          .set({ status: 'failed', error: reason, completedAt, updatedAt: completedAt })
          .where(store.and(store.inArray(store.schema.scans.id, ids), store.eq(store.schema.scans.status, 'running')));
      } catch (error) {
        logger.error('scan.interrupt_not_persisted', { scan_ids: ids.length, err: error });
      }
    }
    return ids.length;
  }

  /**
   * Records one scan as interrupted, in memory and in the database.
   *
   * The database write is conditional on the row still being `running`, so an
   * interrupted scan cannot overwrite one that finished in the same instant.
   */
  private async persistInterrupted(scanId: string, reason: string): Promise<void> {
    const completedAt = new Date();
    this.markInterrupted(scanId, reason, completedAt);

    const store = await this.persistenceFor();
    if (!store) return;
    try {
      await store.db
        .update(store.schema.scans)
        .set({ status: 'failed', error: reason, completedAt, updatedAt: completedAt })
        .where(store.and(store.eq(store.schema.scans.id, scanId), store.eq(store.schema.scans.status, 'running')));
    } catch (error) {
      logger.error('scan.interrupt_not_persisted', { scan_id: scanId, err: error });
    }
  }

  /** The in-memory half of an interruption, shared by the single and bulk writes. */
  private markInterrupted(scanId: string, reason: string, completedAt: Date): void {
    const mem = this.memScans.get(scanId);
    if (!mem || mem.status !== 'running') return;
    mem.status = 'failed';
    mem.error = reason;
    mem.completedAt = completedAt;
    mem.durationMs = completedAt.getTime() - mem.createdAt.getTime();
  }

  /**
   * Ends a database pool this orchestrator opened for itself.
   *
   * A pool passed in by the caller belongs to the caller and is left alone.
   */
  async close(): Promise<void> {
    this.databaseClosed = true;
    const store = this.persistence;
    this.persistence = null;
    // The memo is what `persistenceFor()` would hand out next, so it has to go
    // with the pool. Without this a reader that arrives after close is given a
    // client whose pool is ended and throws, where the contract for a closed
    // orchestrator is that it reads from memory like a scan with no database.
    this.openingPersistence = null;
    await store?.close();
  }

  private async runScanners(
    scanId: string,
    targetType: string,
    targetId: string,
    tools: string[],
    startedAt: Date
  ): Promise<void> {
    const requested = [...new Set(tools)];

    // A scanner this deployment may not run is skipped with the licence named,
    // never dropped: the licence travels on the registry entry, so this reads
    // data rather than a list of names. The same is true of the network ceiling:
    // an adapter that declares it needs egress does not run in a mode that
    // forbids it, and the reason says so instead of leaving a clean-looking gap.
    const skipReasons = new Map<string, string>();
    const enabled = requested.filter((tool) => {
      const registration = scannerRegistry[tool];
      const blocked = blockedReason(tool, registration?.licence, this.deployment);
      if (blocked) {
        skipReasons.set(tool, blocked);
        return false;
      }
      if (registration) {
        const network = networkDecision(registration.network, this.networkMode);
        if (!network.ok) {
          skipReasons.set(tool, network.reason ?? 'the scanner may not reach the network in this mode');
          return false;
        }
      }
      return Boolean(this.config.scanners[tool]?.enabled);
    });
    const mem = this.memScans.get(scanId);

    // The deployment descriptors were read when the scan was accepted, before the
    // first scanner started: a scan is scored with the tree it began against, not
    // with whatever the tree looks like when the last scanner finishes.
    let context = mem?.scoring ?? this.storedScoring(this.resolveScoring(targetId));
    const findings = this.memFindings.get(scanId) ?? [];
    this.memFindings.set(scanId, findings);

    const reports: ScannerReport[] = requested
      .filter((tool) => !enabled.includes(tool))
      .map((tool) => ({
        tool,
        status: 'skipped' as const,
        durationMs: 0,
        findings: 0,
        reason: skipReasons.get(tool) ?? 'disabled in configuration',
      }));
    if (mem) mem.scanners = reports;

    // Resolved once for the whole scan: every write below needs the same
    // answer, and asking per finding would load the driver N times. Answered
    // without a suspension when there is no database, so a scan with no
    // database starts its workers in the turn it was accepted.
    const store = this.hasDatabase ? await this.persistenceFor() : null;

    // Start every availability probe at once, before any scanner runs. Each
    // answer costs 100-130 ms because these tools are interpreters, and asked
    // one at a time behind the concurrency limit they put a chain of process
    // starts in front of a scan. Started together they cost one, and the
    // adapters await the same promise through `src/scanners/availability.ts`,
    // so a faster tool is not waiting behind a slower one's probe.
    //
    // Not awaited: a probe that never answers must not delay a scan, and the
    // adapter's own check is what decides whether it runs.
    for (const tool of enabled) {
      const scanner = this.createScanner(tool, this.config.scanners[tool]?.config ?? {}) as {
        checkInstalled?: () => Promise<unknown>;
      } | null;
      void scanner?.checkInstalled?.().catch(() => false);
    }

    const queue = [...enabled];
    let persistenceError: string | undefined;
    let loggedFindings = 0;

    this.queuedScanners += queue.length;
    scanQueueDepth.set({}, this.queuedScanners);

    const scannerWorker = async (): Promise<void> => {
      for (;;) {
        const tool = queue.shift();
        if (!tool) return;

        this.queuedScanners -= 1;
        scanQueueDepth.set({}, this.queuedScanners);
        this.runningScanners += 1;
        scannersRunning.set({}, this.runningScanners);

        try {
          const outcome = await this.runOneScanner(tool, targetId, targetType);
          if (outcome.findings.length > 0) {
            if (store) {
              try {
                await this.persistFindings(scanId, outcome.findings);
              } catch (error) {
                const message = `findings from ${tool} could not be persisted: ${
                  error instanceof Error ? error.message : String(error)
                }`;
                persistenceError ??= message;
                outcome.report.status = 'failed';
                outcome.report.reason = message;
              }
            }
            // Findings stay in memory even when persistence failed, so a broken
            // database degrades storage, not the scan result.
            findings.push(...outcome.findings);
            // At debug level a finding is logged by where it is and what rule
            // fired — never the text that matched, which is the secret itself.
            // Capped so a scan with ten thousand findings does not become a
            // log flood; the scan's own record carries the count.
            for (const finding of outcome.findings) {
              if (loggedFindings >= MAX_LOGGED_FINDINGS) break;
              loggedFindings += 1;
              logger.debug('scan.finding', {
                scan_id: scanId,
                scanner: finding.tool,
                rule: finding.ruleId ?? finding.rule,
                severity: finding.severity,
                file: finding.file,
                line: finding.line,
              });
            }
          }

          if (outcome.report.status === 'skipped') {
            scannerSkips.inc({ scanner: tool, reason: skipReasonClass(outcome.report.reason) });
          }
          reports.push(outcome.report);
          if (mem) mem.scanners = [...reports];
        } finally {
          this.runningScanners -= 1;
          scannersRunning.set({}, this.runningScanners);
        }
      }
    };

    const workerCount = Math.max(1, Math.min(this.concurrency, queue.length));
    stages.begin('scanner_execution');
    try {
      await Promise.all(Array.from({ length: workerCount }, () => scannerWorker()));
    } finally {
      stages.end('scanner_execution');
      // A worker that threw leaves tasks in the queue; they will never run, so
      // they must not be counted as waiting work forever.
      this.queuedScanners -= queue.length;
      scanQueueDepth.set({}, Math.max(0, this.queuedScanners));
    }

    // The optional agent advisories. Off unless the operator enabled the port,
    // so the default scan never starts a process this repository does not own.
    // An advisory is kept beside the findings, never among them: an agent's
    // sentence has no rule and no evidence, and the scanner reports above remain
    // the only account of what was actually checked. A failed or refused
    // advisory changes this scan's status not at all; it says so in its own
    // `status` and `reason` instead (ADR-0029).
    let advisories: AdapterAdvisory[] | undefined;
    if (this.config.adapters?.enabled === true) {
      const collected = await stages.time('adapter_advisory', () =>
        collectAdapterAdvisories({
          config: this.config.adapters,
          scanId,
          targetType,
          targetId,
        })
      );
      if (collected.length > 0) {
        advisories = collected;
        if (mem) mem.advisories = collected;
      }
    }

    // The graph is asked about every location the scanners reported, once, here:
    // scoring is a synchronous pass, and the answers have to travel with the scan
    // record so a read of it later scores the same way on a machine where no
    // graph is open.
    const captured = await stages.time('graph_reachability', () =>
      this.captureScanReachability(findings, targetId, targetType),
    );
    if (captured.snapshot) {
      context = { ...context, reachability: captured.snapshot };
      if (mem) mem.scoring = context;
    }
    // Written whether or not the reachability capture succeeded: the census says
    // what was analysed, and a scan whose analysis failed is the one whose census
    // a reader most needs to see.
    if (mem) mem.analysis = captured.analysis;

    // Post-scan, in one place: policy rules may drop or reclassify findings,
    // then the risk model orders what survived and scores the scan. Readers get
    // the same array, so the order they see is the order the score was computed
    // from.
    const postScanStarted = Date.now();
    const postScan = await this.applyPostScan(
      findings,
      mem,
      this.optionsFrom(context) ?? this.resolveScoring(targetId)
    );
    stages.record('post_scan', Date.now() - postScanStarted);
    const postScanError = postScan.error;

    // Scanner workers persist findings as they arrive, so a crash keeps what
    // was found. Policy runs after that, which means the stored rows still hold
    // findings a rule suppressed and the severities a rule replaced. Rewriting
    // them to the post-policy set is the difference between "the API applies my
    // rules" and "the program applied my rules": every read path reads these
    // rows.
    if (store && this.policyRulesFile && !postScanError) {
      try {
        // One transaction: the delete removes rows the workers already
        // committed, so a failed re-insert has to roll back to those rows
        // rather than leave the scan with a prefix of the new set.
        await store.db.transaction(async (tx) => {
          await tx.delete(store.schema.findings).where(store.eq(store.schema.findings.scanId, scanId));
          for (const finding of findings) {
            await tx.insert(store.schema.findings).values(this.findingRow(scanId, finding));
          }
        });
      } catch (error) {
        persistenceError ??= `policy-adjusted findings could not be persisted: ${
          error instanceof Error ? error.message : String(error)
        }`;
      }
    }

    // The rules are the record that this scan was filtered: a suppressed finding
    // is not in the stored rows, so the applications are kept beside them.
    if (postScan.applied.length > 0 && mem) mem.policy = postScan.applied;

    const completed = reports.filter((r) => r.status === 'completed').length;
    const notRun = reports.filter((r) => r.status !== 'completed');
    const completedAt = new Date();
    const durationMs = completedAt.getTime() - startedAt.getTime();

    let status: ScanStatus = 'completed';
    let error: string | undefined;

    if (completed === 0) {
      status = 'failed';
      error = reports.length
        ? `no scanner completed a scan: ${notRun
            .map((r) => `${r.tool} ${r.status}${r.reason ? ` (${r.reason})` : ''}`)
            .join('; ')}`
        : 'no scanners were requested';
    }
    if (persistenceError) {
      status = 'failed';
      error = error ? `${error}; ${persistenceError}` : persistenceError;
    }
    if (postScanError) {
      status = 'failed';
      error = error ? `${error}; ${postScanError}` : postScanError;
    }

    if (this.interrupted.has(scanId)) {
      // Shutdown already wrote this scan's outcome. A scanner that finishes
      // during the exit sequence must not resurrect a record that says it was
      // interrupted.
      logger.debug('scan.finished_after_interrupt', { scan_id: scanId, status });
      return;
    }

    if (mem) {
      mem.status = status;
      mem.error = error;
      mem.durationMs = durationMs;
      mem.completedAt = completedAt;
    }

    scansFinished.inc({ status });
    scanDuration.observe({}, durationMs / 1000);
    logger[status === 'completed' ? 'info' : 'warn']('scan.finished', {
      scan_id: scanId,
      status,
      duration_ms: durationMs,
      scanners: reports.length,
      completed: completed,
      findings: findings.length,
      reason: error,
    });

    if (store) {
      try {
        await store.db
          .update(store.schema.scans)
          .set({
            status,
            error: error ?? null,
            durationMs,
            completedAt,
            updatedAt: completedAt,
            metadata: {
              scanners: reports,
              risk: postScan.risk,
              riskContext: context,
              analysis: captured.analysis,
              ...(advisories ? { advisories } : {}),
              // Absent rather than empty when no rule matched: a document built
              // from this row then says nothing about policy, which is the truth.
              ...(postScan.applied.length > 0 ? { policy: postScan.applied } : {}),
            },
          })
          .where(store.eq(store.schema.scans.id, scanId));
      } catch (updateError) {
        // The scan itself finished; only its terminal state did not land.
        // Readers with a database configured read the database, so leaving the
        // row at `running` would make it poll forever. The status becomes
        // `failed` because of the write, and the reason says both halves
        // plainly: what the scanners did, and that the record was not saved.
        const outcomes = reports
          .map((r) => `${r.tool} ${r.status}${r.findings > 0 ? ` (${r.findings} finding(s))` : ''}`)
          .join(', ');
        const message =
          `scanners finished (${outcomes || 'no scanners ran'}) but the scan status could not be persisted: ${
            updateError instanceof Error ? updateError.message : String(updateError)
          }`;
        if (mem) {
          mem.status = 'failed';
          mem.error = message;
        }
        logger.error('scan.terminal_state_not_persisted', { scan_id: scanId, reason: message });
        try {
          await store.db
            .update(store.schema.scans)
            .set({
              status: 'failed',
              error: message,
              durationMs,
              completedAt,
              updatedAt: completedAt,
              metadata: {
                scanners: reports,
                risk: postScan.risk,
                riskContext: context,
                analysis: captured.analysis,
                ...(advisories ? { advisories } : {}),
              },
            })
            .where(store.eq(store.schema.scans.id, scanId));
        } catch (retryError) {
          logger.error('scan.terminal_state_retry_failed', { scan_id: scanId, err: retryError });
        }
      }
    }
  }

  /**
   * Runs the post-scan detectors over one scan's findings, in place.
   *
   * A rules file that will not load fails the scan instead of being ignored:
   * an operator who wrote a suppression rule and got silence cannot tell a
   * clean scan from a policy that never ran. The findings themselves stand.
   */
  private async applyPostScan(
    findings: Finding[],
    mem: MemScan | undefined,
    options: ScoringOptions
  ): Promise<{ error?: string; risk: RiskScore; applied: RuleApplication[] }> {
    let error: string | undefined;
    let applied: RuleApplication[] = [];

    if (this.policyRulesFile) {
      try {
        // Loaded here and not at import: the rule engine is 70 ms of module
        // graph and a scan without a policy file never reads a rule.
        const { applyRules, loadRuleSet } = await import('./detectors/ruleEngine.js');
        const outcome = applyRules(findings, loadRuleSet(this.policyRulesFile));
        findings.splice(0, findings.length, ...outcome.findings);
        applied = outcome.applied;
        if (mem) mem.suppressed = outcome.suppressed;
      } catch (loadError) {
        error = `policy rules at ${this.policyRulesFile} were not applied: ${
          loadError instanceof Error ? loadError.message : String(loadError)
        }`;
      }
    }

    // The exploit feeds are joined before ranking, because the exploitability
    // factor is one of the five the order depends on. A scan that was not given a
    // catalog reads the install's own snapshot; a machine without one scores
    // exactly as it did before this existed, with the reason recorded on every
    // CVE-bearing finding rather than an invented answer.
    attachExploitSignals(findings, options.feeds ?? catalogOrEmpty());

    const ranked = rankFindings(findings, options);
    for (const finding of ranked) finding.risk = findingRisk(finding, options);
    findings.splice(0, findings.length, ...ranked);
    const risk = scoreScan(ranked, options);
    if (mem) mem.risk = risk;

    return { error, risk, applied };
  }

  /** Runs one scanner and maps its result. Never throws. */
  private async runOneScanner(
    tool: string,
    targetId: string,
    targetType: string
  ): Promise<{ report: ScannerReport; findings: Finding[] }> {
    const startedMs = Date.now();
    let outcome: ScannerOutcome = 'failed';
    let reason: string | undefined;
    let failureKind: 'timeout' | 'exit_nonzero' | 'parse_error' | 'crash' | 'service_unavailable' | 'internal' | undefined;
    let mapped: Finding[] = [];
    let accounting: Record<string, unknown> | undefined;
    let ruleSets: ScannerReport['ruleSets'];
    let runEvidence: RunEvidence = {};

    try {
      const raw = await this.runScanner(tool, targetId, targetType);
      if (!raw) {
        outcome = 'skipped';
        reason = `unknown scanner '${tool}'`;
      } else {
        outcome = raw.status === 'skipped' ? 'skipped' : raw.status === 'failed' ? 'failed' : 'completed';
        reason = raw.error ?? raw.reason;
        failureKind = raw.failureKind;
        mapped = this.mapFindings(raw, tool);
        accounting = this.accountingOf(raw);
        ruleSets = ruleUsageOf(raw.metadata);
        runEvidence = evidenceOf(raw);
      }
    } catch (error) {
      outcome = 'failed';
      reason = error instanceof Error ? error.message : String(error);
    }

    if (outcome === 'failed' && !reason) reason = 'scanner failed without reporting a reason';
    if (outcome === 'skipped' && !reason) reason = 'scanner reported itself as unavailable';

    const durationMs = Date.now() - startedMs;
    scannerRuns.inc({ scanner: tool, status: outcome });
    scannerDuration.observe({ scanner: tool }, durationMs / 1000);
    for (const finding of mapped) {
      findingsFound.inc({ severity: finding.severity });
    }

    return {
      report: {
        tool,
        status: outcome,
        durationMs,
        findings: mapped.length,
        reason,
        ...(failureKind ? { failureKind } : {}),
        ...(runEvidence.version !== undefined ? { version: runEvidence.version } : {}),
        ...(runEvidence.vexDigest !== undefined ? { vexDigest: runEvidence.vexDigest } : {}),
        ...(runEvidence.signed !== undefined ? { signed: runEvidence.signed } : {}),
        ...(runEvidence.signatureTextPresent !== undefined
          ? { signatureTextPresent: runEvidence.signatureTextPresent }
          : {}),
        ...(runEvidence.signatureVerified !== undefined
          ? { signatureVerified: runEvidence.signatureVerified }
          : {}),
        ...(accounting ? { accounting } : {}),
        ...(ruleSets ? { ruleSets } : {}),
      },
      findings: mapped,
    };
  }

  /**
   * What the adapter says it examined, for a target where that is a question.
   *
   * Kept out of `mapFindings` because it is not about any one finding: a
   * container scan's OS, layers and advisory database describe the scan, and the
   * CLI prints them so a reader learns what the run covered without opening the
   * adapter. Absent for every scanner that returns no accounting, which is most
   * of them.
   */
  private accountingOf(raw: ScannerResult): Record<string, unknown> | undefined {
    const image = raw.metadata?.['image'];
    return image && typeof image === 'object' ? { image } : undefined;
  }

  /**
   * Maps a scanner's ScanFinding[] onto the orchestrator's Finding shape.
   *
   * `tool` is the adapter that ran, and it names a finding the adapter left
   * unnamed. Several adapters report `custom` — a placeholder that tells a reader
   * nothing and, worse, gives two different scanners one indistinguishable row.
   * A finding with no location keeps none: pinning it to the scanned directory
   * produced a row that looked like a defect in that path.
   */
  private mapFindings(raw: ScannerResult, tool: string): Finding[] {
    const items: ScannerResult['findings'] = Array.isArray(raw) ? raw : raw?.findings ?? [];
    // The run's VEX record, when the adapter recorded one at run level. A
    // finding that carries no VEX record of its own inherits the run's, so
    // the per-finding evidence panel and the stored finding row show the
    // digest and signed state the run recorded; a finding's own record
    // always wins over the run's.
    const runEvidence = evidenceOf(raw);
    const derivedRunVex: Record<string, unknown> = {
      ...(runEvidence.vexDigest !== undefined ? { digest: runEvidence.vexDigest } : {}),
      ...(runEvidence.signed !== undefined ? { signed: runEvidence.signed } : {}),
      ...(runEvidence.signatureVerified !== undefined
        ? { verified: runEvidence.signatureVerified }
        : {}),
      ...(runEvidence.signatureTextPresent !== undefined
        ? { signatureTextPresent: runEvidence.signatureTextPresent }
        : {}),
    };
    // Merge, never shadow: the lifted run-level fields (which may have been
    // recorded beside the VEX record, in the run metadata) complete the
    // stamped record, so a VEX record with no signed/verified keys of its
    // own does not hide what the run recorded about them. Where the lifted
    // fields are defined they are the chosen precedence, so they are what
    // the stamped record carries.
    const runVex: Record<string, unknown> | undefined =
      runEvidence.vex || Object.keys(derivedRunVex).length > 0
        ? { ...(runEvidence.vex ?? {}), ...derivedRunVex }
        : undefined;
    return items.map((f: ScannerResult['findings'][number]) => {
      const location = (f.location ?? {}) as { file?: string; line?: number };
      const cvssScore = (f as { cvss?: { v3Score?: number } }).cvss?.v3Score;
      const title = String(f.title ?? (f as { message?: string }).message ?? 'Finding');
      const description = String(f.description ?? '');
      // The rule that fired is what the adapter calls a rule id, not the CWE
      // it maps to: a consumer that gates on a rule needs the rule, and the
      // CWE stays in its own field below.
      const rule =
        (f as { ruleId?: string }).ruleId ??
        (f.metadata?.['ruleId'] as string | undefined) ??
        f.cwe;
      let metadata = f.metadata;
      if (typeof cvssScore === 'number' || (runVex !== undefined && !('vex' in (f.metadata ?? {})))) {
        metadata = { ...(f.metadata ?? {}) };
        if (typeof cvssScore === 'number') metadata['cvssScore'] = cvssScore;
        if (runVex !== undefined && !('vex' in metadata)) metadata['vex'] = { ...runVex };
      }
      return {
        tool: f.tool && f.tool !== 'custom' ? String(f.tool) : tool,
        severity: normaliseSeverity(f.severity),
        title,
        description,
        message: description ? `${title}: ${description}` : title,
        file: typeof location.file === 'string' && location.file.length > 0 ? location.file : undefined,
        line: location.line,
        rule,
        ruleId: rule,
        cwe: f.cwe,
        category: f.category,
        owasp: f.owasp,
        remediation: f.remediation,
        evidence: typeof f.evidence === 'string' ? f.evidence : undefined,
        // Which rule set the detection came from travels with the finding, so a
        // contract document can answer a legal review per row rather than in
        // aggregate.
        ...(f.ruleSource ? { ruleSource: f.ruleSource } : {}),
        ...(f.ruleSources ? { ruleSources: f.ruleSources } : {}),
        // The risk model reads a measured CVSS base from metadata; a container
        // adapter that parsed one puts it on the finding, not in metadata.
        metadata,
      };
    });
  }

  private async persistFindings(scanId: string, findings: Finding[]): Promise<void> {
    const store = await this.persistenceFor();
    if (!store) return;
    for (const finding of findings) {
      await store.db.insert(store.schema.findings).values(this.findingRow(scanId, finding));
    }
  }

  /** One stored row for one finding, shared by arrival persistence and the policy rewrite. */
  private findingRow(scanId: string, finding: Finding): DatabaseSchema['findings']['$inferInsert'] {
    return {
      id: randomUUID(),
      scanId,
      tool: finding.tool,
      severity: finding.severity,
      title: finding.title,
      description: finding.description || finding.message,
      remediation: finding.remediation ?? null,
      evidence: finding.evidence ?? null,
      location: { file: finding.file, line: finding.line },
      cwe: finding.cwe ?? null,
      owasp: finding.owasp ?? null,
      // Stored when the adapter reported one, an empty id included: the read
      // path rebuilds the finding's rule identity from here, and a rule id that
      // disappears on the way to the database is a different question to the
      // graph than the one the scan asked.
      metadata:
        finding.ruleId !== undefined
          ? { ...(finding.metadata ?? {}), ruleId: finding.ruleId }
          : (finding.metadata ?? {}),
    };
  }

  /**
   * Builds the adapter for one tool, or null when the tool is unknown.
   *
   * Constructed per tool rather than per run: several adapters validate their
   * config in the constructor, so building all of them for every scanner would
   * let one adapter's config error break every other scanner.
   *
   * Protected so tests can substitute a stub scanner.
   */
  protected createScanner(tool: string, config: unknown): AnyScanner | null {
    switch (tool) {
      case 'garak': return new GarakScanner(config as never);
      case 'opengrep': return new OpenGrepScanner(config as never);
      case 'bearer': return new BearerScanner(config as never);
      case 'trufflehog': return new TruffleHogScanner(config as never);
      case 'trivy': return new TrivyScanner(config as never);
      case 'bandit': return new BanditScanner(config as never);
      case 'codeql': return new CodeQLScanner(config as never);
      case 'betterleaks': return new BetterLeaksScanner(config as never);
      case 'arniko-secrets': return new SecretsScanner(config as never);
      case 'checkov': return new CheckovScanner(config as never);
      case 'arniko-iac': return new ArnikoIacScanner(config as never);
      case 'falco': return new FalcoScanner(config as never);
      case 'grype': return new GrypeScanner(config as never);
      case 'dependencies': return new DependencyScanner(config as never);
      case 'nemoGuardrails': return new NeMoGuardrailsScanner(config as never);
      case 'purpleLlama': return new PurpleLlamaScanner(config as never);
      case 'promptfoo': return new PromptfooScanner(config as never);
      case 'snyk': return new SnykScanner(config as never);
      case 'socket': return new SocketScanner(config as never);
      case 'vigil': return new VigilScanner(config as never);
      case 'owasp-dependency-check': return new OWASPDependencyCheckScanner(config as never);
      case 'llm-guard': return new LLMGuardScanner(config as never);
      case 'rebuff': return new RebuffScanner(config as never);
      case 'deepteam': return new DeepTeamScanner(config as never);
      case 'agentic-security': return new AgenticSecurityScanner(config as never);
      case 'indirect-injection': return new IndirectInjectionScanner(config as never);
      case 'tool-attestation': return new ToolAttestationScanner(config as never);
      case 'owasp-llm-top10': return new OwaspLlmTop10Scanner(config as never);
      case 'slsa-model': return new ModelProvenance(config as never);
      case 'custom': return new ExtensionChecksScanner(config as never);
      default: return null;
    }
  }

  /** Runs one tool's adapter against a target. */
  private runScanner(
    tool: string,
    targetId: string,
    targetType: string
  ): Promise<ScannerResult> | null {
    const config = this.config.scanners[tool]?.config || {};
    const scanner = this.createScanner(tool, config);
    if (!scanner) return null;
    const target: ScanTarget = { type: toScanTargetType(targetType), identifier: targetId };
    return scanner.run(target);
  }

  private isValidUUID(id: string): boolean {
    return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id);
  }

  async getStatus(scanId: string): Promise<ScanStatus | null> {
    if (!this.isValidUUID(scanId)) return null;
    const store = await this.persistenceFor();
    if (!store) {
      return this.memScans.get(scanId)?.status ?? null;
    }
    const result = await store.db.query.scans.findFirst({
      where: store.eq(store.schema.scans.id, scanId),
    });

    if (result) {
      const reconciled = await this.reconcileTerminalState(scanId, result.status);
      if (reconciled) return reconciled.status;
      return result.status === 'cancelled' ? 'failed' : (result.status as ScanStatus);
    }

    return null;
  }

  async getFindings(scanId: string): Promise<FindingsResponse | null> {
    if (!this.isValidUUID(scanId)) return null;
    const store = await this.persistenceFor();
    if (!store) {
      const mem = this.memScans.get(scanId);
      if (!mem) return null;
      const options = this.scoringFor(mem);
      const list = rankFindings(this.memFindings.get(scanId) ?? [], options);
      return {
        scanId,
        status: mem.status,
        findings: this.withStates(list, this.storedSnapshot(null, mem.scoring)),
        count: list.length,
        scanners: mem.scanners,
        risk: mem.risk ?? scoreScan(list, options),
      };
    }
    const scan = await store.db.query.scans.findFirst({
      where: store.eq(store.schema.scans.id, scanId),
    });

    if (!scan) {
      return null;
    }

    const findingsResult = await store.db.query.findings.findMany({
      where: store.eq(store.schema.findings.scanId, scanId),
      orderBy: [
        store.desc(store.schema.findings.severity),
        store.desc(store.schema.findings.createdAt),
      ],
    });

    const reconciled = await this.reconcileTerminalState(scanId, scan.status);
    const options = this.storedOptions(scan.metadata, scan.targetId, reconciled?.scoring);
    const findingsList = rankFindings(findingsResult.map((f) => this.rowToFinding(f, options)), options);

    return {
      scanId,
      status: reconciled?.status ?? ((scan.status === 'cancelled' ? 'failed' : scan.status) as ScanStatus),
      findings: this.withStates(findingsList, this.storedSnapshot(scan.metadata, reconciled?.scoring)),
      count: findingsList.length,
      scanners: reconciled?.scanners ?? (scan.metadata?.['scanners'] as ScannerReport[] | undefined) ?? [],
      risk: scoreScan(findingsList, options),
    };
  }

  /**
   * Resolves the context a scan is scored with, from the target as it exists now.
   *
   * Reachability is `unknown` here on purpose: this is the context a scan starts
   * with, before anything was reported. The graph answers are added to it once
   * the scanners have finished (`captureScanReachability`), because a scan must
   * not claim reachability it never analysed. Exposure comes from the deployment
   * descriptors in the target, and asset value only from what the owner declared
   * in the config.
   */
  private resolveScoring(target: string | undefined): ScoringOptions {
    return {
      reachability: UNKNOWN_REACHABILITY,
      deployment: target ? readDeploymentInventory(target) : undefined,
      assetValue: this.config.risk?.assetValue,
    };
  }

  /** The context one scan is scoring with: its snapshot, or a fresh read. */
  private scoringFor(mem: MemScan): ScoringOptions {
    return (mem.scoring ? this.optionsFrom(mem.scoring) : undefined) ?? this.resolveScoring(mem.targetId);
  }

  /** The reachability answers a scan was scored with, from either stored place. */
  private storedSnapshot(
    metadata: Record<string, unknown> | null | undefined,
    recovered?: StoredScoringContext
  ): ReachabilitySnapshot | undefined {
    const context = metadata?.['riskContext'] as Record<string, unknown> | undefined;
    return (
      parseReachabilitySnapshot(recovered?.reachability) ?? parseReachabilitySnapshot(context?.['reachability'])
    );
  }

  /**
   * Each finding's state from the answers its scan recorded.
   *
   * A finding with no location has nothing to ask about, so it reads `present`;
   * one with a location and no recorded answer reads `unknown`, because a graph
   * that never ran did not earn `present`.
   */
  private withStates(findings: Finding[], snapshot: ReachabilitySnapshot | undefined): Finding[] {
    const analysed = snapshot !== undefined;
    return findings.map((finding) => {
      const located = typeof finding.file === 'string' && finding.file.length > 0 && typeof finding.line === 'number';
      const key = located ? reachabilityKey(finding.file, finding.line, finding.ruleId ?? finding.rule) : null;
      const answer = key ? snapshot?.[key] : undefined;
      return {
        ...finding,
        state: stateFromStoredReachability(answer, { located, analysed }),
        // The state's support travels with it. A page that printed the verdict
        // alone would be asking a reader to trust an answer it cannot check.
        ...(answer
          ? { stateEvidence: { status: answer.status ?? null, evidence: answer.evidence ?? null } }
          : {}),
      };
    });
  }

  /** The context in the shape a scan record stores, beside its risk. */
  private storedScoring(options: ScoringOptions): StoredScoringContext {
    return {
      captured: true,
      ...(typeof options.assetValue === 'string' ? { assetValue: options.assetValue } : {}),
      ...(options.deployment ? { deployment: serializeDeployment(options.deployment) } : {}),
    };
  }

  /** A stored context back in the shape scoring reads, or `undefined`. */
  private optionsFrom(stored: unknown): ScoringOptions | undefined {
    const record = stored && typeof stored === 'object' ? (stored as Record<string, unknown>) : undefined;
    if (!record) return undefined;

    const deployment = deserializeDeployment(record['deployment']);
    const assetValue = typeof record['assetValue'] === 'string' ? record['assetValue'] : undefined;
    const reachability = parseReachabilitySnapshot(record['reachability']);
    const captured = record['captured'] === true;
    if (!captured && !deployment && assetValue === undefined && !reachability) return undefined;

    return {
      reachability: reachability ? capturedReachability(reachability) : UNKNOWN_REACHABILITY,
      ...(deployment ? { deployment } : {}),
      ...(assetValue !== undefined ? { assetValue } : {}),
    };
  }

  /**
   * Asks the graph where each finding sits, before the scan is scored.
   *
   * A scan with no graph, or one whose analysis throws, keeps `undefined` and
   * scores reachability as unknown. The failure is logged rather than thrown: a
   * broken graph must not fail a scan whose scanners worked.
   */
  private async captureScanReachability(
    findings: readonly Finding[],
    target: string | undefined,
    targetType: string | undefined
  ): Promise<{ snapshot?: ReachabilitySnapshot; analysis: ScanAnalysisRecord }> {
    const record = (description: Parameters<typeof analysisRecordFor>[2]) =>
      analysisRecordFor(targetType ?? null, target ?? null, description);
    let graph: JudgeReachability | null = null;
    try {
      graph = this.config.graph ?? (target ? this.config.graphFor?.(target, targetType ?? 'repository') : null) ?? null;
      const snapshot = graph ? await captureReachability(graph, findings) : undefined;
      return { ...(snapshot ? { snapshot } : {}), analysis: record(describeGraph(graph)) };
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error);
      logger.warn('scan.reachability_not_captured', { reason });
      // The graph was asked and failed. Saying `off` here would report the same
      // thing as a scan nobody asked, so the refusal is passed on as the file
      // census's graph status and the files land in `analysis_not_run`.
      return { analysis: record({ status: 'unavailable', reason }) };
    }
  }

  /**
   * The context a stored scan was scored with.
   *
   * A read of a completed scan reports what that scan saw, not what the checkout
   * or the configuration says today, so the resolved context travels with the
   * scan record. A row written before that field existed falls back to reading
   * the target, which is the best available answer for it.
   */
  private storedOptions(
    metadata: Record<string, unknown> | null | undefined,
    target: string | undefined,
    recovered?: StoredScoringContext
  ): ScoringOptions {
    return (
      this.optionsFrom(recovered) ??
      this.optionsFrom(metadata?.['riskContext']) ??
      this.resolveScoring(target)
    );
  }

  private rowToFinding(f: DatabaseSchema['findings']['$inferSelect'], options: ScoringOptions): Finding {
    const title = f.title;
    const description = f.description;
    // `persistFindings` keeps the adapter's rule id in metadata because the
    // table has no column for it; preferring it here keeps a finding's ruleId
    // the same whether it was read from memory or from the database.
    const ruleId = (f.metadata?.['ruleId'] as string | undefined) ?? f.cwe ?? undefined;
    const finding: Finding = {
      tool: f.tool,
      severity: normaliseSeverity(f.severity),
      title,
      description,
      message: description ? `${title}: ${description}` : title,
      file: f.location?.file,
      line: f.location?.line,
      rule: ruleId,
      ruleId,
      cwe: f.cwe ?? undefined,
      owasp: f.owasp ?? undefined,
      remediation: f.remediation ?? undefined,
      evidence: f.evidence ?? undefined,
      metadata: f.metadata ?? undefined,
    };
    return { ...finding, risk: findingRisk(finding, options) };
  }

  /**
   * If a scan finished but its terminal write never landed, the database row
   * still says `running` while this process knows the outcome. Read paths
   * consult the in-memory state and try once more to persist it, so a scan
   * cannot stay `running` forever after a database failure.
   */
  private async reconcileTerminalState(
    scanId: string,
    dbStatus: string
  ): Promise<{
    status: ScanStatus;
    error?: string;
    scanners: ScannerReport[];
    durationMs?: number;
    /** The snapshot this recovery persisted, so the caller can read with it. */
    scoring?: StoredScoringContext;
    /** The census this recovery persisted, on the same terms. */
    analysis?: ScanAnalysisRecord;
    /** The advisories this recovery persisted, on the same terms. */
    advisories?: AdapterAdvisory[];
  } | null> {
    if (dbStatus !== 'running' && dbStatus !== 'pending') return null;
    const mem = this.memScans.get(scanId);
    if (!mem || (mem.status !== 'completed' && mem.status !== 'failed')) return null;

    const terminal = {
      status: mem.status,
      error: mem.error,
      scanners: mem.scanners,
      durationMs: mem.durationMs,
      ...(mem.scoring ? { scoring: mem.scoring } : {}),
      ...(mem.analysis ? { analysis: mem.analysis } : {}),
      ...(mem.advisories ? { advisories: mem.advisories } : {}),
    };

    const store = await this.persistenceFor();
    if (store) {
      try {
        await store.db
          .update(store.schema.scans)
          .set({
            status: mem.status,
            error: mem.error ?? null,
            durationMs: mem.durationMs,
            completedAt: mem.completedAt ?? new Date(),
            updatedAt: new Date(),
            metadata: {
              scanners: mem.scanners,
              risk: mem.risk,
              ...(mem.scoring ? { riskContext: mem.scoring } : {}),
              ...(mem.analysis ? { analysis: mem.analysis } : {}),
              ...(mem.advisories ? { advisories: mem.advisories } : {}),
            },
          })
          .where(store.eq(store.schema.scans.id, scanId));
      } catch (error) {
        logger.error('scan.terminal_state_reconcile_failed', { scan_id: scanId, err: error });
      }
    }

    return terminal;
  }

  /** The user a scan belongs to, or null when the scan is unknown. */
  async getScanOwner(scanId: string): Promise<string | null> {
    if (!this.isValidUUID(scanId)) return null;
    const store = await this.persistenceFor();
    if (!store) {
      return this.memScans.get(scanId)?.userId ?? null;
    }
    const scan = await store.db.query.scans.findFirst({
      where: store.eq(store.schema.scans.id, scanId),
    });
    return scan?.userId ?? null;
  }

  /**
   * The tenant a scan belongs to. Used by the API to decide whether the caller
   * may see it; a null organisation means a local CLI scan, which no API
   * caller can read.
   */
  async getScanTenant(scanId: string): Promise<ScanTenant | null> {
    if (!this.isValidUUID(scanId)) return null;
    const store = await this.persistenceFor();
    if (!store) {
      const mem = this.memScans.get(scanId);
      if (!mem?.organisationId || !mem.projectId) return null;
      return { organisationId: mem.organisationId, projectId: mem.projectId };
    }
    const scan = await store.db.query.scans.findFirst({
      where: store.eq(store.schema.scans.id, scanId),
      columns: { id: true, organisationId: true, projectId: true },
    });
    if (!scan?.organisationId || !scan.projectId) return null;
    return { organisationId: scan.organisationId, projectId: scan.projectId };
  }

  async isComplete(scanId: string): Promise<boolean> {
    if (!this.isValidUUID(scanId)) return false;
    const store = await this.persistenceFor();
    if (!store) {
      const mem = this.memScans.get(scanId);
      return mem ? mem.status === 'completed' || mem.status === 'failed' : false;
    }
    const scan = await store.db.query.scans.findFirst({
      where: store.eq(store.schema.scans.id, scanId),
    });

    if (scan) {
      // A row whose terminal write never landed still has a known outcome in
      // this process; without this the caller polls a scan that never reports
      // complete.
      const reconciled = await this.reconcileTerminalState(scanId, scan.status);
      const status = reconciled?.status ?? scan.status;
      return status === 'completed' || status === 'failed';
    }

    return false;
  }

  /**
   * Get scan details including per-scanner outcomes, duration and error.
   */
  async getScanDetails(scanId: string): Promise<ScanResult | null> {
    const store = await this.persistenceFor();
    if (!store) {
      const mem = this.memScans.get(scanId);
      if (!mem) return null;
      const options = this.scoringFor(mem);
      const findings = rankFindings(this.memFindings.get(scanId) ?? [], options);
      return {
        scanId: mem.id,
        status: mem.status,
        targetId: mem.targetId,
        targetType: mem.targetType,
        findings,
        requestedScanners: [...new Set(mem.tools)],
        scanners: mem.scanners,
        risk: mem.risk ?? scoreScan(findings, options),
        policy: mem.policy,
        analysis: mem.analysis ?? null,
        ...(mem.advisories ? { advisories: mem.advisories } : {}),
        startedAt: mem.createdAt,
        completedAt: mem.completedAt,
        error: mem.error,
        durationMs: mem.durationMs,
      };
    }
    const scan = await store.db.query.scans.findFirst({
      where: store.eq(store.schema.scans.id, scanId),
      with: {
        findings: true,
      },
    });

    if (!scan) {
      return null;
    }

    const reconciled = await this.reconcileTerminalState(scan.id, scan.status);

    const options = this.storedOptions(scan.metadata, scan.targetId, reconciled?.scoring);
    const findings = rankFindings((scan.findings || []).map((f) => this.rowToFinding(f, options)), options);
    return {
      scanId: scan.id,
      status: reconciled?.status ?? ((scan.status === 'cancelled' ? 'failed' : scan.status) as ScanStatus),
      targetId: scan.targetId,
      targetType: scan.targetType,
      findings,
      risk: scoreScan(findings, options),
      requestedScanners: [...new Set((scan.tools ?? []).filter((tool) => typeof tool === 'string' && tool.length > 0))],
      scanners: reconciled?.scanners ?? (scan.metadata?.['scanners'] as ScannerReport[] | undefined) ?? [],
      policy: (scan.metadata?.['policy'] as RuleApplication[] | undefined) ?? undefined,
      analysis: reconciled?.analysis ?? readAnalysisRecord(scan.metadata),
      ...(reconciled?.advisories || scan.metadata?.['advisories']
        ? {
            advisories:
              reconciled?.advisories ??
              (scan.metadata?.['advisories'] as AdapterAdvisory[] | undefined),
          }
        : {}),
      startedAt: scan.startedAt ?? scan.createdAt ?? new Date(),
      completedAt: scan.completedAt ?? undefined,
      error: reconciled?.error ?? scan.error ?? undefined,
      durationMs: reconciled?.durationMs ?? scan.durationMs ?? undefined,
    };
  }

  /**
   * List scans for a user with optional pagination
   */
  async listScans(userId: string, limit: number = 20): Promise<ScanResult[]> {
    const store = await this.persistenceFor();
    if (!store) {
      return [...this.memScans.values()]
        .filter((s) => s.userId === userId)
        .slice(0, limit)
        .map((s) => ({
          scanId: s.id,
          status: s.status,
          findings: [],
          scanners: s.scanners,
          risk: s.risk ?? scoreScan([]),
          startedAt: s.createdAt,
          completedAt: s.completedAt,
          error: s.error,
          durationMs: s.durationMs,
        }));
    }
    const scansResult = await store.db.query.scans.findMany({
      where: store.eq(store.schema.scans.userId, userId),
      orderBy: [store.desc(store.schema.scans.createdAt)],
      limit,
    });

    return scansResult.map((scan) => ({
      scanId: scan.id,
      status: (scan.status === 'cancelled' ? 'failed' : scan.status) as ScanStatus,
      findings: [], // Not loading findings for list view
      // The score was recorded when the scan finished; a list entry for a scan
      // whose record predates that has none, which is not the same as zero.
      risk: scan.metadata?.['risk'] as RiskScore | undefined,
      scanners: (scan.metadata?.['scanners'] as ScannerReport[] | undefined) ?? [],
      startedAt: scan.startedAt ?? scan.createdAt ?? new Date(),
      completedAt: scan.completedAt ?? undefined,
      error: scan.error ?? undefined,
      durationMs: scan.durationMs ?? undefined,
    }));
  }

  /**
   * One page of an organisation's scan history, newest first.
   *
   * This is the list a long-running server answers from, so every row carries
   * what a reader needs to tell three things apart that a findings count alone
   * cannot: a scan that finished and found nothing, a scan that finished and
   * failed, and a scan that never analysed anything. `findings` is null for the
   * last two, and `nothingAnalysed` says which. A row that could not be read
   * that way would make the history itself a false-clean surface.
   *
   * Paging is keyset, not offset: a scan inserted while a client pages would
   * otherwise shift every later row by one and repeat or skip a scan.
   */
  async scanHistory(
    organisationId: string,
    options: { limit?: number; status?: ScanStatus[]; cursor?: string } = {}
  ): Promise<{ rows: ScanHistoryRow[]; nextCursor: string | null }> {
    const limit = Math.min(Math.max(options.limit ?? 20, 1), 100);
    const status = options.status?.length ? new Set(options.status) : null;
    const cursor = options.cursor ? decodeHistoryCursor(options.cursor) : null;

    const row = (scan: {
      id: string;
      status: string;
      targetType: string;
      targetId: string;
      projectId: string | null;
      createdAt: Date;
      startedAt: Date | null;
      completedAt: Date | null;
      durationMs: number | null;
      error: string | null;
      /** The scanners the request named, when the record carries them. */
      requestedScanners?: readonly string[];
      scanners: ScannerReport[];
      findings: Finding[];
      /** The reachability answers the scan was scored with, when the row carries them. */
      snapshot: ReachabilitySnapshot | undefined;
      /** `metadata.analysis` as stored, or undefined when the record does not carry one. */
      analysis: unknown;
      /** The rules a scan applied, so a suppressed finding is not read as an absent one. */
      policy: RuleApplication[] | null;
    }): ScanHistoryRow => {
      const outcome = (scan.status === 'cancelled' ? 'failed' : scan.status) as Exclude<ScanStatus, 'pending'>;
      const report = {
        status: outcome === 'completed' ? ('completed' as const) : ('failed' as const),
        findings: scan.findings,
        scanners: scan.scanners,
      };
      const terminal = outcome === 'completed' || outcome === 'failed';
      // `checkedNothing` speaks about scanners; the findings array speaks about
      // results. Both have to be empty before a run examined nothing, or a
      // record whose scanner reports were never written would hide findings it
      // actually has.
      const nothingAnalysed = terminal ? checkedNothing(report) && scan.findings.length === 0 : null;
      const bySeverity: Record<string, number> = {};
      for (const finding of scan.findings) bySeverity[finding.severity] = (bySeverity[finding.severity] ?? 0) + 1;
      return {
        scanId: scan.id,
        status: outcome,
        targetType: scan.targetType,
        targetId: scan.targetId,
        projectId: scan.projectId,
        createdAt: scan.createdAt,
        startedAt: scan.startedAt ?? undefined,
        completedAt: scan.completedAt ?? undefined,
        durationMs: scan.durationMs ?? undefined,
        error: scan.error ?? undefined,
        // A verdict belongs to a finished scan. A running one has partial counts,
        // and a partial count under a "findings" heading reads as the answer.
        findings: terminal && !nothingAnalysed ? { total: scan.findings.length, bySeverity } : null,
        nothingAnalysed,
        scanners: countScannerStatuses(scan.scanners),
        census: scanCensus({
          scanId: scan.id,
          status: outcome,
          targetType: scan.targetType,
          targetId: scan.targetId,
          requestedScanners: scan.requestedScanners,
          scanners: scan.scanners,
          findings: this.withStates(scan.findings, scan.snapshot),
          analysis: scan.analysis,
          policy: scan.policy,
        }),
      };
    };

    const store = await this.persistenceFor();
    if (!store) {
      const all = [...this.memScans.values()]
        .filter((scan) => scan.organisationId === organisationId)
        .filter(
          (scan) =>
            !status ||
            status.has(scan.status) ||
            // Same mapping as the SQL branch: a cancelled scan is reported
            // failed, so a failed filter has to reach it here too.
            ((scan.status as string) === 'cancelled' && status.has('failed'))
        )
        .sort((a, b) => b.createdAt.getTime() - a.createdAt.getTime() || (a.id < b.id ? 1 : -1));
      const after = cursor
        ? all.filter((scan) => {
            const time = scan.createdAt.getTime();
            return time < cursor.createdAt || (time === cursor.createdAt && scan.id < cursor.id);
          })
        : all;
      const page = after.slice(0, limit + 1);
      const rows = page.slice(0, limit).map((scan) =>
        row({
          ...scan,
          requestedScanners: scan.tools,
          projectId: scan.projectId ?? null,
          startedAt: scan.createdAt,
          completedAt: scan.completedAt ?? null,
          durationMs: scan.durationMs ?? null,
          error: scan.error ?? null,
          findings: this.memFindings.get(scan.id) ?? [],
          snapshot: this.storedSnapshot(null, scan.scoring),
          analysis: scan.analysis,
          policy: scan.policy ?? null,
        })
      );
      const last = page.length > limit ? page[limit - 1] : undefined;
      return { rows, nextCursor: last ? encodeHistoryCursor(last.createdAt, last.id) : null };
    }

    const scansTable = store.schema.scans;
    const where = [store.eq(scansTable.organisationId, organisationId)];
    if (status) {
      // `cancelled` is stored by the orchestrator and reported as `failed`
      // everywhere else, so a filter for failed has to reach it. A row that the
      // filter cannot see is a scan missing from its own history.
      const statuses = [...status].flatMap((value) =>
        value === 'failed' ? ['failed', 'cancelled'] : [value]
      );
      where.push(store.inArray(scansTable.status, statuses as never));
    }
    if (cursor) {
      const at = new Date(cursor.createdAt);
      where.push(
        store.or(
          store.lt(scansTable.createdAt, at),
          store.and(store.eq(scansTable.createdAt, at), store.lt(scansTable.id, cursor.id))
        ) as never
      );
    }

    const page = await store.db.query.scans.findMany({
      where: store.and(...where) as never,
      orderBy: [store.desc(scansTable.createdAt), store.desc(scansTable.id)],
      limit: limit + 1,
      with: { findings: true },
    });

    const visible = page.slice(0, limit);
    const rows = visible.map((scan) =>
      row({
        ...scan,
        requestedScanners: scan.tools,
        projectId: scan.projectId ?? null,
        startedAt: scan.startedAt ?? null,
        completedAt: scan.completedAt ?? null,
        durationMs: scan.durationMs ?? null,
        error: scan.error ?? null,
        scanners: (scan.metadata?.['scanners'] as ScannerReport[] | undefined) ?? [],
        findings: (scan.findings ?? []).map((finding) =>
          this.rowToFinding(finding, this.storedOptions(scan.metadata, scan.targetId, undefined))
        ),
        snapshot: this.storedSnapshot(scan.metadata),
        analysis: scan.metadata?.['analysis'],
        policy: (scan.metadata?.['policy'] as RuleApplication[] | undefined) ?? null,
      })
    );
    const last = page.length > limit ? visible[visible.length - 1] : undefined;
    return { rows, nextCursor: last ? encodeHistoryCursor(last.createdAt, last.id) : null };
  }

  /** Scans filed into an organisation, newest first. */
  async listScansByOrganisation(organisationId: string, limit: number = 20): Promise<ScanResult[]> {
    const store = await this.persistenceFor();
    if (!store) {
      return [...this.memScans.values()]
        .filter((s) => s.organisationId === organisationId)
        .slice(-limit)
        .reverse()
        .map((s) => ({
          scanId: s.id,
          status: s.status,
          findings: [],
          scanners: s.scanners,
          startedAt: s.createdAt,
          completedAt: s.completedAt,
          error: s.error,
          durationMs: s.durationMs,
        }));
    }
    const scansResult = await store.db.query.scans.findMany({
      where: store.eq(store.schema.scans.organisationId, organisationId),
      orderBy: [store.desc(store.schema.scans.createdAt)],
      limit,
    });

    return scansResult.map((scan) => ({
      scanId: scan.id,
      status: (scan.status === 'cancelled' ? 'failed' : scan.status) as ScanStatus,
      findings: [],
      scanners: (scan.metadata?.['scanners'] as ScannerReport[] | undefined) ?? [],
      startedAt: scan.startedAt ?? scan.createdAt ?? new Date(),
      completedAt: scan.completedAt ?? undefined,
      error: scan.error ?? undefined,
      durationMs: scan.durationMs ?? undefined,
    }));
  }
}

// Backward-compatible alias
export { ArnikoOrchestrator as ScanOrchestrator };
