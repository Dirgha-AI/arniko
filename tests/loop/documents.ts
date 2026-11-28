/**
 * Contract documents for the loop tests, built the way a scan builds them.
 *
 * The state of each finding comes from the same resolver a scan uses — a
 * reachability provider for the analysed states, an executable proof for
 * `exploitable`, an excluding rule for `not_applicable` — so a document here is a
 * valid `arniko.findings/2` document rather than a shape that happens to compile.
 * The provider answers by `file:line`, which is what lets one document hold a
 * reachable finding next to an unreachable one.
 */

import { normaliseScan, type ContractFindingInput, type ContractInput } from '../../src/contract/normalise.js';
import type { ContractDocument, FindingState } from '../../src/contract/types.js';
import { JudgementProtocol } from '../../src/judge/protocol.js';
import type { ReachabilityProvider, ReachabilityResult } from '../../src/judge/types.js';
import type { ScannerReport } from '../../src/types/index.js';
import { INCONCLUSIVE, REACHABLE, UNREACHABLE, evidenceFor } from '../contract/fixtures.js';

export interface FindingSpec {
  file: string;
  line?: number;
  state: FindingState;
  scanner?: string;
  rule?: string;
  title?: string;
  message?: string;
  cwe?: string;
  severity?: 'critical' | 'high' | 'medium' | 'low' | 'info';
}

export interface DocumentOptions {
  scanId?: string;
  completedAt?: string;
  scanners?: ScannerReport[];
  target?: string;
  /**
   * Prefix every finding's file with this path, the way a scanner given an
   * absolute root reports one. Two documents scanned from different checkout
   * directories then hold the same weakness under two absolute paths, which is
   * what a CI matrix produces.
   */
  root?: string;
  /** Register the deterministic judge, which is what a scan with a graph does. */
  judge?: boolean;
}

const RESULT_FOR: Record<FindingState, ReachabilityResult> = {
  reachable: REACHABLE,
  exploitable: REACHABLE,
  unreachable: UNREACHABLE,
  unknown: INCONCLUSIVE,
  present: { status: 'unavailable', reason: 'graph_not_opened' },
  not_applicable: { status: 'unavailable', reason: 'graph_not_opened' },
};

/** Answers by location, and refuses everything it was not told about. */
function located(spec: FindingSpec, root: string | undefined): string {
  if (!root) return spec.file;
  return `${root.replace(/\/$/, '')}/${spec.file}`;
}

function providerFor(specs: FindingSpec[], root: string | undefined): ReachabilityProvider {
  const byLocation = new Map(specs.map((spec) => [`${located(spec, root)}:${spec.line ?? 1}`, RESULT_FOR[spec.state]]));
  return {
    id: 'loop-test-graph',
    version: '1',
    async probe(query) {
      if (!query.file || query.line === null) return { status: 'inconclusive', analysisId: 'loop-test', reason: 'no_location' };
      return byLocation.get(`${query.file}:${query.line}`) ?? INCONCLUSIVE;
    },
  };
}

function inputFor(spec: FindingSpec, root: string | undefined): ContractFindingInput {
  const scanner = spec.scanner ?? 'opengrep';
  const title = spec.title ?? 'Command injection';
  const message = spec.message ?? `${title}: a request value reaches a shell`;
  return {
    tool: scanner,
    severity: spec.severity ?? 'high',
    title,
    message,
    description: message,
    file: located(spec, root),
    line: spec.line ?? 1,
    ruleId: spec.rule ?? 'js.lang.security.detect-child-process',
    cwe: spec.cwe ?? 'CWE-78',
    ...evidenceFor(spec.state),
  } as ContractFindingInput;
}

function scannersFor(specs: FindingSpec[], options: DocumentOptions): ScannerReport[] {
  if (options.scanners) return options.scanners;
  const ids = [...new Set(specs.map((spec) => spec.scanner ?? 'opengrep'))].sort();
  return ids.map((tool) => ({
    tool,
    status: 'completed' as const,
    durationMs: 10,
    findings: specs.filter((spec) => (spec.scanner ?? 'opengrep') === tool).length,
  }));
}

export async function documentFrom(specs: FindingSpec[], options: DocumentOptions = {}): Promise<ContractDocument> {
  const input: ContractInput = {
    scanId: options.scanId ?? 'scan-loop-test',
    status: 'completed',
    target: options.target ?? options.root ?? 'fixture',
    findings: specs.map((spec) => inputFor(spec, options.root)),
    scanners: scannersFor(specs, options),
    startedAt: new Date('2026-11-01T00:00:00.000Z'),
    completedAt: new Date(options.completedAt ?? '2026-11-02T00:00:00.000Z'),
    durationMs: 1000,
    engineVersion: '0.2.0',
  };
  const protocol = options.judge === false
    ? new JudgementProtocol({ reachability: providerUnavailable() })
    : new JudgementProtocol({ reachability: providerFor(specs, options.root) });
  return normaliseScan(input, protocol);
}

function providerUnavailable(): ReachabilityProvider {
  return {
    id: 'loop-test-none',
    version: '1',
    async probe() {
      return { status: 'unavailable', reason: 'no_graph' };
    },
  };
}
