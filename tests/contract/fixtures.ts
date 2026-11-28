/**
 * Shared fixtures for the contract tests.
 *
 * The helper builds a real document through the normaliser rather than
 * hand-writing one, so the tests exercise the same code path a scan does. The
 * hand-written literal in `schema-types.test.ts` is the one place a document is
 * checked against the TypeScript types at compile time.
 */

import { normaliseScan, type ContractFindingInput, type ContractInput } from '../../src/contract/normalise.js';
import type { ContractDocument, FindingState } from '../../src/contract/types.js';
import { JudgementProtocol } from '../../src/judge/protocol.js';
import { recordBinding, type Binder } from '../../src/judge/binder.js';
import type {
  Judge,
  JudgeInput,
  JudgeVerdict,
  ReachabilityProvider,
  ReachabilityResult,
} from '../../src/judge/types.js';
import type { ScannerReport } from '../../src/types/index.js';

export const SCANNERS: ScannerReport[] = [
  { tool: 'opengrep', status: 'completed', durationMs: 1200, findings: 2 },
  { tool: 'betterleaks', status: 'completed', durationMs: 300, findings: 1 },
  { tool: 'trivy', status: 'skipped', durationMs: 0, findings: 0, reason: 'trivy: not found on PATH' },
  { tool: 'bandit', status: 'failed', durationMs: 900, findings: 0, reason: 'bandit exited with status 2' },
];

export const FINDINGS: ContractFindingInput[] = [
  {
    tool: 'opengrep',
    severity: 'high',
    title: 'SQL injection',
    description: 'User input concatenated into a query',
    message: 'SQL injection: User input concatenated into a query',
    file: 'src/db.ts',
    line: 12,
    ruleId: 'python.lang.security.audit.sqli',
    cwe: 'CWE-89',
    remediation: 'Parameterise the query.',
  },
  {
    tool: 'opengrep',
    severity: 'low',
    title: 'weak hash',
    description: 'md5 used',
    message: 'weak hash: md5 used',
    file: 'src/hash.ts',
    line: 4,
    ruleId: 'python.lang.security.audit.weak-hash',
    cwe: 'CWE-328',
  },
  {
    tool: 'betterleaks',
    severity: 'critical',
    title: 'AWS access key',
    description: 'A key is committed in plaintext',
    message: 'AWS access key: A key is committed in plaintext',
    file: 'app/billing.env',
    line: 3,
    evidence: 'AWS_ACCESS_KEY_ID=AKIA' + 'IOSFODNN7EXAMPLE',
  },
];

export function baseInput(overrides: Partial<ContractInput> = {}): ContractInput {
  return {
    scanId: 'scan-fixture-1',
    status: 'completed',
    target: 'tests/fixtures/scan',
    findings: FINDINGS,
    scanners: SCANNERS,
    startedAt: new Date('2026-11-24T10:00:00.000Z'),
    completedAt: new Date('2026-11-24T10:00:02.000Z'),
    durationMs: 2000,
    engineVersion: '0.2.0',
    ...overrides,
  };
}

/** A provider that answers every probe with the same result. */
export function providerReturning(result: ReachabilityResult): ReachabilityProvider {
  return {
    id: 'graph-test',
    version: '9.9.9',
    async probe() {
      return result;
    },
  };
}

export const REACHABLE: ReachabilityResult = {
  status: 'analysed',
  analysisId: 'analysis-1',
  reachable: true,
  sinkConfirmed: true,
  path: [
    { qualifiedName: 'handle_request', file: 'src/api.ts', line: 10, inference: 'static', bindingId: null },
    { qualifiedName: 'build_query', file: 'src/db.ts', line: 12, inference: 'static', bindingId: null },
  ],
};

/**
 * A route with one edge a binder proposed: five `createColumn` methods on five
 * dialect helpers, and a model that named the postgres one.
 */
export const INFERRED_SITE = {
  file: 'src/dialect/postgres.ts',
  line: 18,
  qualifiedName: 'PostgresDialect.createColumn',
  calleeName: 'createColumn',
};

export const INFERRED_CANDIDATES = [
  { qualifiedName: 'PostgresDialect.createColumn', file: 'src/dialect/postgres.ts', line: 18 },
  { qualifiedName: 'MysqlDialect.createColumn', file: 'src/dialect/mysql.ts', line: 21 },
  { qualifiedName: 'SqliteDialect.createColumn', file: 'src/dialect/sqlite.ts', line: 16 },
];

export const BINDING = recordBinding(
  INFERRED_SITE,
  INFERRED_CANDIDATES,
  INFERRED_CANDIDATES[0] as (typeof INFERRED_CANDIDATES)[number],
  fakeBinder('binder-1'),
);

export const INFERRED: ReachabilityResult = {
  status: 'analysed',
  analysisId: 'analysis-4',
  reachable: true,
  sinkConfirmed: true,
  path: [
    { qualifiedName: 'handle_request', file: 'src/api.ts', line: 10, inference: 'static', bindingId: null },
    {
      qualifiedName: 'PostgresDialect.createColumn',
      file: 'src/dialect/postgres.ts',
      line: 18,
      inference: 'inferred',
      bindingId: BINDING.id,
    },
    { qualifiedName: 'build_query', file: 'src/db.ts', line: 12, inference: 'static', bindingId: null },
  ],
};

export const UNREACHABLE: ReachabilityResult = {
  status: 'analysed',
  analysisId: 'analysis-2',
  reachable: false,
  sinkConfirmed: false,
  path: [],
};

export const INCONCLUSIVE: ReachabilityResult = {
  status: 'inconclusive',
  analysisId: 'analysis-3',
  reason: 'dynamic_dispatch',
};

/** The deterministic evidence that a state needs, so a fixture can reach it. */
export function evidenceFor(state: FindingState): Partial<ContractFindingInput> {
  if (state === 'exploitable') {
    return { proof: { kind: 'executable_proof', ref: 'poc:replay-7' } };
  }
  if (state === 'not_applicable') {
    return { exclusion: { kind: 'exclusion_rule', ref: 'policy:exclude-test-fixtures' } };
  }
  return {};
}

export function providerForState(state: FindingState): ReachabilityProvider {
  switch (state) {
    case 'unreachable':
      return providerReturning(UNREACHABLE);
    case 'reachable':
      return providerReturning(REACHABLE);
    case 'unknown':
      return providerReturning(INCONCLUSIVE);
    default:
      return providerReturning({ status: 'unavailable', reason: 'graph_analysis_unavailable' });
  }
}

/** One document whose single finding sits in `state`. */
export async function documentForState(state: FindingState): Promise<ContractDocument> {
  const protocol = new JudgementProtocol({ reachability: providerForState(state) });
  return normaliseScan(
    baseInput({
      findings: [{ ...(FINDINGS[0] as ContractFindingInput), ...evidenceFor(state) }],
      scanners: [SCANNERS[0] as ScannerReport],
    }),
    protocol,
  );
}

/** A binder that names one candidate. It never returns a verdict. */
export function fakeBinder(id: string): Binder {
  return {
    id,
    version: `fake-${id}`,
    promptHash: `sha256:${'c'.repeat(64)}`,
    async bind(_site, candidates) {
      return candidates[0] ?? null;
    },
  };
}

/** A model judge that answers the same way every time. */
export function fakeJudge(id: string, verdict: JudgeVerdict): Judge {
  return {
    id,
    kind: 'model',
    version: `fake-${id}`,
    promptHash: `sha256:${'a'.repeat(64)}`,
    async judge(_input: JudgeInput): Promise<JudgeVerdict> {
      return verdict;
    },
  };
}

export const CITES_FILE: JudgeVerdict['evidence'] = [{ kind: 'file_line', ref: 'src/db.ts:12' }];

/** Two judge sets that disagree with each other, for the model-swap test. */
export const JUDGE_SET_A: Judge[] = [
  fakeJudge('model-a1', { verdict: 'reachable', confidence: 'high', evidence: CITES_FILE }),
  fakeJudge('model-a2', { verdict: 'present', confidence: 'medium', evidence: CITES_FILE }),
];

export const JUDGE_SET_B: Judge[] = [
  fakeJudge('model-b1', { verdict: 'exploitable', confidence: 'high', evidence: CITES_FILE }),
  fakeJudge('model-b2', { verdict: 'present', confidence: 'low', evidence: [] }),
  fakeJudge('model-b3', { verdict: 'unreachable', confidence: 'low', evidence: CITES_FILE }),
];
