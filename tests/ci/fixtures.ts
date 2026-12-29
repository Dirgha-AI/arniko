/**
 * Fixtures for the pull-request check.
 *
 * Documents are built through the normaliser, not hand-written, so a test that
 * says "this finding is exploitable" is asking the same code a scan asks. The
 * reachability provider answers per file, which is what lets one document hold
 * an exploitable finding and an unreachable one at once.
 */

import { normaliseScan, type ContractFindingInput } from '../../src/contract/normalise.js';
import type { ContractDocument, FindingState, Severity } from '../../src/contract/types.js';
import { JudgementProtocol } from '../../src/judge/protocol.js';
import type { ReachabilityProvider, ReachabilityResult } from '../../src/judge/types.js';
import type { ScannerReport } from '../../src/types/index.js';
import { censusFiles } from '../../src/ci/census.js';
import { diffDocuments } from '../../src/ci/diff.js';
import { evaluateGate, parseFailOn } from '../../src/ci/gate.js';
import type { CiResult, DiffEnvironment, GateScope } from '../../src/ci/types.js';

export interface FindingSpec {
  scanner?: string;
  rule?: string | null;
  title?: string;
  severity?: Severity;
  /** The state this finding should reach. Defaults to `present`. */
  state?: FindingState;
  file?: string | null;
  line?: number | null;
  excerpt?: string;
  /** The prose that becomes `message`, when a test needs two findings that share
   *  a title but not a message. Defaults to a sentence derived from the title. */
  description?: string;
  remediation?: string | null;
}

export interface DocumentSpec {
  findings: FindingSpec[];
  scanners: ScannerReport[];
  status?: ContractDocument['scan']['status'];
  error?: string | null;
  scanId?: string;
}

const PATH: ReachabilityResult = {
  status: 'analysed',
  analysisId: 'analysis-ci-1',
  reachable: true,
  sinkConfirmed: true,
  path: [
    { qualifiedName: 'handle', file: 'src/api.ts', line: 4, inference: 'static', bindingId: null },
    { qualifiedName: 'query', file: 'src/db.ts', line: 12, inference: 'static', bindingId: null },
  ],
};

const NO_PATH: ReachabilityResult = {
  status: 'analysed',
  analysisId: 'analysis-ci-2',
  reachable: false,
  sinkConfirmed: false,
  path: [],
};

const INCONCLUSIVE: ReachabilityResult = {
  status: 'inconclusive',
  analysisId: 'analysis-ci-3',
  reason: 'dynamic_dispatch',
};

const UNAVAILABLE: ReachabilityResult = { status: 'unavailable', reason: 'graph_analysis_unavailable' };

function resultFor(state: FindingState): ReachabilityResult {
  switch (state) {
    case 'reachable':
      return PATH;
    case 'unreachable':
      return NO_PATH;
    case 'unknown':
      return INCONCLUSIVE;
    default:
      return UNAVAILABLE;
  }
}

/** A provider whose answer depends on the file the finding is in. */
function providerFor(specs: FindingSpec[]): ReachabilityProvider {
  return {
    id: 'graph-ci-test',
    version: '1.0.0',
    async probe(query) {
      // The line first, so two findings in one file can hold different states
      // the way two real findings at two sinks do.
      const spec =
        specs.find((candidate) => candidate.file === query.file && (candidate.line ?? 12) === query.line) ??
        specs.find((candidate) => candidate.file === query.file);
      return resultFor(spec?.state ?? 'present');
    },
  };
}

function toInput(spec: FindingSpec, index: number): ContractFindingInput {
  const title = spec.title ?? `finding ${index + 1}`;
  const input: ContractFindingInput = {
    tool: spec.scanner ?? 'opengrep',
    severity: spec.severity ?? 'high',
    title,
    description: spec.description ?? `${title} description`,
    message: `${title}: ${spec.description ?? `${title} description`}`,
    ...(spec.file === null ? {} : { file: spec.file ?? 'src/db.ts' }),
    ...(spec.line === null ? {} : { line: spec.line ?? 12 }),
    ...(spec.rule ? { ruleId: spec.rule } : {}),
    ...(spec.excerpt ? { evidence: spec.excerpt } : {}),
    ...(spec.remediation ? { remediation: spec.remediation } : {}),
  };
  if (spec.state === 'exploitable') {
    input.proof = { kind: 'executable_proof', ref: 'poc:replay-1' };
  }
  if (spec.state === 'not_applicable') {
    input.exclusion = { kind: 'exclusion_rule', ref: 'policy:fixtures-excluded' };
  }
  return input;
}

export async function documentFor(spec: DocumentSpec): Promise<ContractDocument> {
  return normaliseScan(
    {
      scanId: spec.scanId ?? 'ci-fixture',
      status: spec.status ?? 'completed',
      target: 'fixture',
      findings: spec.findings.map(toInput),
      scanners: spec.scanners,
      startedAt: new Date('2026-11-24T09:00:00.000Z'),
      completedAt: new Date('2026-11-24T09:00:05.000Z'),
      durationMs: 5000,
      error: spec.error ?? null,
      engineVersion: '0.2.0',
    },
    new JudgementProtocol({ reachability: providerFor(spec.findings) })
  );
}

export const COMPLETED: ScannerReport[] = [
  { tool: 'opengrep', status: 'completed', durationMs: 900, findings: 1 },
  { tool: 'betterleaks', status: 'completed', durationMs: 200, findings: 0 },
];

/** A head run where the secret scanner never ran. */
export const SECRETS_SKIPPED: ScannerReport[] = [
  { tool: 'opengrep', status: 'completed', durationMs: 900, findings: 1 },
  { tool: 'betterleaks', status: 'skipped', durationMs: 0, findings: 0, reason: 'betterleaks: not found on PATH' },
];

/** A head run where nothing ran at all. */
export const NOTHING_RAN: ScannerReport[] = [
  { tool: 'opengrep', status: 'skipped', durationMs: 0, findings: 0, reason: 'opengrep: not found on PATH' },
  { tool: 'betterleaks', status: 'skipped', durationMs: 0, findings: 0, reason: 'betterleaks: not found on PATH' },
];

/** The one finding most tests build on: a SQL injection at src/db.ts:12. */
export const SQLI: FindingSpec = {
  scanner: 'opengrep',
  rule: 'js.lang.security.sqli',
  title: 'SQL injection',
  severity: 'critical',
  state: 'present',
  file: 'src/db.ts',
  line: 12,
};

/** A whole check result, assembled the way `runCi` assembles one, without git. */
export async function ciResultFor(options: {
  base: DocumentSpec;
  head: DocumentSpec;
  /** The head tree. Defaults to every file the two documents name. */
  paths?: string[];
  /** Files the change touched. Defaults to the head files a completed scanner read. */
  changed?: string[];
  failOn?: string;
  scope?: GateScope;
  env?: Partial<DiffEnvironment>;
  rulesSource?: string | null;
  report?: CiResult['report'];
  /** What the comparison could not cover, when a case is about that block. */
  notCompared?: Partial<CiResult['notCompared']>;
  execution?: CiResult['execution'];
}): Promise<CiResult> {
  const base = await documentFor(options.base);
  const head = await documentFor(options.head);
  const files =
    options.paths ??
    [...new Set([...base.findings, ...head.findings].map((finding) => finding.location?.file ?? ''))].filter(
      (file) => file !== '',
    );
  const completedIn = (document: typeof head): Set<string> =>
    new Set(document.scanners.filter((scanner) => scanner.status === 'completed').map((scanner) => scanner.id));

  const census = censusFiles({ paths: files, completed: completedIn(head) });
  const baseCensus = censusFiles({ paths: files, completed: completedIn(base) });
  const fileSet = new Set(files);
  const statusIn = (document: typeof head) => (id: string) => {
    const scanner = document.scanners.find((entry) => entry.id === id);
    return scanner ? { status: scanner.status, reason: scanner.reason } : { status: 'absent' as const, reason: null };
  };

  // The defaults describe a base run that read everything and completed every
  // scanner, so a finding the base did not report is introduced. A test that
  // wants the other answer overrides the base-side predicate it cares about.
  const environment: DiffEnvironment = {
    fileExists: (path) => fileSet.has(path),
    fileAnalysed: (path, scanner) => census.readers(path).has(scanner),
    scannerAtHead: statusIn(head),
    fileExistsAtBase: (path) => fileSet.has(path),
    fileUnpackedAtBase: () => true,
    fileAnalysedAtBase: (path, scanner) => baseCensus.readers(path).has(scanner),
    scannerAtBase: statusIn(base),
    ...options.env,
  };

  const touched = options.changed ?? files.filter((path) => census.readers(path).size > 0);
  const unreadAtBase = touched.filter((path) => baseCensus.readers(path).size === 0);
  const changed = {
    total: touched.length,
    unread: touched.filter((path) => census.readers(path).size === 0),
    unreadAtBase,
    unreadEverywhere: touched.filter(
      (path) => census.readers(path).size === 0 && baseCensus.readers(path).size === 0,
    ),
  };

  const diff = diffDocuments(base, head, environment);
  const failOn = parseFailOn(options.failOn ?? 'reachable:critical');
  const scope = options.scope ?? 'diff';
  const execution = options.execution ?? { errors: [] };
  const gate = evaluateGate({ base, head, diff, failOn, scope, changed, execution });

  return {
    base: { kind: 'commit', label: 'origin/main', id: 'a'.repeat(40), document: base },
    head: { kind: 'commit', label: 'HEAD', id: 'b'.repeat(40), document: head },
    diff,
    census,
    baseCensus,
    comparable: files.filter(
      (path) => census.readers(path).size > 0 && baseCensus.readers(path).size > 0,
    ).length,
    changed,
    execution,
    notCompared: {
      baseUnread: [],
      headUnread: changed.unread,
      unreadBoth: changed.unreadEverywhere,
      notScannable: [],
      removed: 0,
      added: 0,
      scannersOnlyAtBase: [],
      scannersOnlyAtHead: [],
      ...options.notCompared,
    },
    gate,
    rules: [],
    rulesSource: options.rulesSource ?? null,
    scope,
    ciInvocation: null,
    report: options.report ?? 'full',
    failOn,
  };
}
