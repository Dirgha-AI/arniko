/**
 * CoverageBench v0 — the shapes the corpus, the runs and the matrix share.
 *
 * The corpus is data (`benchmark/coveragebench/scenarios.json`), so a scenario
 * can be read and reviewed without reading the harness. The harness owns the
 * checks; the corpus owns what each scenario expects.
 */

export const COVERAGEBENCH_SCHEMA = 'arniko.coveragebench/1';

/** How a stand-in scanner binary behaves in one scenario. */
export const SHIM_KINDS = [
  'clean',
  'clean-no-files',
  'crash-exit',
  'crash-signal',
  'timeout',
  'corrupt-version',
  'report-errors',
] as const;
export type ShimKind = (typeof SHIM_KINDS)[number];

export interface ScannerExpectation {
  status: 'completed' | 'skipped' | 'failed';
  skipReason?: string | null;
  failureKind?: string | null;
  version?: string | null;
  reasonIncludes?: string[];
}

export interface AnalysisExpectation {
  seen: number;
  indexed: number;
  reasons: string[];
  lineIncludes?: string[];
}

export interface ScenarioExpectation {
  exitCode: number;
  scanStatus: 'completed' | 'failed';
  nothingCompleted: boolean;
  scanners: Record<string, ScannerExpectation>;
  coverage: { requested: number; completed: number; skipped: number; failed: number };
  coverageLine: string;
  scanErrorIncludes?: string[];
  stderrIncludes?: string[];
  stderrExcludes?: string[];
  findings: number;
  analysis: AnalysisExpectation;
  /** The headline sentence, or null when the run must print none. */
  headline: string | null;
  gateIncludes: string[];
}

export interface TableExpectation {
  exitCode: number;
  includes: string[];
  excludes: string[];
}

export interface Scenario {
  id: string;
  title: string;
  description: string;
  repo: string;
  tools: string[];
  shims: Record<string, ShimKind>;
  timeoutMs?: number;
  expect: ScenarioExpectation;
  table?: TableExpectation;
}

export interface ScenarioCorpus {
  schema: string;
  description: string;
  scenarios: Scenario[];
}

/** The parts of the contract document the checks read. */
export interface ContractDocumentLike {
  scan: { status: string; error: string | null };
  scanners: Array<{
    id: string;
    version: string | null;
    status: string;
    skipReason: string | null;
    failureKind: string | null;
    reason: string | null;
    findings: number;
  }>;
  coverage: {
    requested: number;
    completed: number;
    skipped: number;
    failed: number;
    skippedScanners: string[];
    failedScanners: string[];
    complete?: boolean;
    analysis: {
      seen: number;
      indexed: number;
      notAnalysed: Array<{ reason: string; files: string[]; count: number }>;
      graph?: { status: string; reason: string | null };
    } | null;
  };
  findings: unknown[];
  summary: { total: number };
}

export interface RunCapture {
  format: 'json' | 'table';
  exitCode: number | null;
  stdout: string;
  stderr: string;
  durationMs: number;
  document: ContractDocumentLike | null;
  parseError?: string;
}

export type CheckStatus = 'pass' | 'fail' | 'n/a';

export interface CheckResult {
  id: string;
  title: string;
  status: CheckStatus;
  detail: string;
}

export interface ScenarioResult {
  id: string;
  title: string;
  description: string;
  repo: string;
  tools: string[];
  shims: Record<string, ShimKind>;
  json: RunCapture;
  table?: RunCapture;
  actual: {
    exitCode: number | null;
    scanStatus: string | null;
    scanError: string | null;
    coverageLine: string | null;
  };
  checks: CheckResult[];
  pass: boolean;
}

export interface CrossCheckResult {
  id: string;
  title: string;
  status: 'pass' | 'fail' | 'n/a';
  detail: string;
}

export interface CoverageBenchResult {
  schema: string;
  generatedAt: string;
  engineVersion: string;
  commit: string | null;
  corpusDigest: string;
  scenarios: ScenarioResult[];
  crossChecks: CrossCheckResult[];
  summary: {
    scenarios: number;
    checks: number;
    passed: number;
    failed: number;
    verdict: 'pass' | 'fail';
  };
}
