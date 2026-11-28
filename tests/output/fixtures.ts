/**
 * The document every output format is tested against.
 *
 * Built through the normaliser rather than hand-written, so a format is always
 * projecting a document the product could actually produce. The findings are
 * chosen to put one in each state the formats have to render differently, and
 * one in each exclusion kind, so a golden file that loses a section loses it
 * visibly.
 *
 * Timestamps and identifiers are fixed: a golden file that changes because the
 * clock moved is not a test.
 */

import { normaliseScan, type ContractFindingInput, type ContractInput } from '../../src/contract/normalise.js';
import type { ContractDocument, FindingSuppression } from '../../src/contract/types.js';
import { applySuppressions, type SuppressOptions } from '../../src/contract/suppress.js';
import { parseBaseline } from '../../src/contract/baseline.js';
import { readVexDocument } from '../../src/vex/consume.js';
import { JudgementProtocol } from '../../src/judge/protocol.js';
import type { ReachabilityProvider, ReachabilityResult } from '../../src/judge/types.js';
import type { ScannerReport } from '../../src/types/index.js';
import { REACHABLE, UNREACHABLE, INCONCLUSIVE } from '../contract/fixtures.js';

export const SCAN_ID = 'scan-output-fixture';

export const SCANNERS: ScannerReport[] = [
  { tool: 'opengrep', status: 'completed', durationMs: 1200, findings: 3 },
  { tool: 'betterleaks', status: 'completed', durationMs: 300, findings: 1 },
  { tool: 'trivy', status: 'completed', durationMs: 800, findings: 1 },
  { tool: 'semgrep', status: 'skipped', durationMs: 0, findings: 0, reason: 'semgrep: not found on PATH' },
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
    tool: 'betterleaks',
    severity: 'critical',
    title: 'AWS access key',
    description: 'A key is committed in plaintext',
    message: 'AWS access key: A key is committed in plaintext',
    file: 'app/billing.env',
    line: 3,
    ruleId: 'aws-access-key',
    cwe: 'CWE-798',
    evidence: 'AWS_ACCESS_KEY_ID=[redacted]',
  },
  {
    tool: 'trivy',
    severity: 'medium',
    title: 'Vulnerable dependency',
    description: 'lodash 4.17.15 is affected by CVE-2021-23337',
    message: 'Vulnerable dependency: lodash 4.17.15 is affected by CVE-2021-23337',
    file: 'pnpm-lock.yaml',
    line: 42,
    ruleId: 'CVE-2021-23337',
    remediation: 'Upgrade lodash to 4.17.21 or later.',
  },
  {
    tool: 'opengrep',
    severity: 'low',
    title: 'Weak hash',
    description: 'md5 is used to hash a password',
    message: 'Weak hash: md5 is used to hash a password',
    file: 'src/hash.ts',
    line: 4,
    ruleId: 'python.lang.security.audit.weak-hash',
    cwe: 'CWE-328',
  },
  {
    tool: 'opengrep',
    severity: 'medium',
    title: 'Path traversal',
    description: 'A request parameter reaches readFile',
    message: 'Path traversal: A request parameter reaches readFile',
    file: 'src/files.ts',
    line: 20,
    ruleId: 'javascript.lang.security.audit.path-traversal',
    cwe: 'CWE-22',
  },
  {
    tool: 'opengrep',
    severity: 'low',
    title: 'Hard-coded password',
    description: 'A test fixture uses a fixed password',
    message: 'Hard-coded password: A test fixture uses a fixed password',
    file: 'src/inline.ts',
    line: 6,
    ruleId: 'javascript.lang.security.audit.hardcoded-password',
    cwe: 'CWE-259',
  },
];

/** A provider that answers by file, so one document holds four different states. */
export const MIXED_PROVIDER: ReachabilityProvider = {
  id: 'graph-test',
  version: '9.9.9',
  async probe(query): Promise<ReachabilityResult> {
    if (query.file === 'src/db.ts') return REACHABLE;
    if (query.file === 'src/hash.ts') return UNREACHABLE;
    if (query.file === 'src/files.ts') return REACHABLE;
    if (query.file === 'app/billing.env') return INCONCLUSIVE;
    return { status: 'unavailable', reason: 'graph_analysis_unavailable' };
  },
};

/** 2026-11-24T10:00:00Z, so every rendered timestamp is fixed. */
export const NOW = new Date('2026-11-24T10:00:00.000Z');

export const FIXED_INPUT: ContractInput = {
  scanId: SCAN_ID,
  status: 'completed',
  target: '/srv/app',
  findings: FINDINGS,
  scanners: SCANNERS,
  startedAt: new Date('2026-11-24T09:59:58.000Z'),
  completedAt: new Date('2026-11-24T10:00:00.000Z'),
  durationMs: 2000,
  engineVersion: '0.2.0',
};

/** The document as the normaliser writes it: nothing excluded. */
export async function rawDocument(): Promise<ContractDocument> {
  return normaliseScan(FIXED_INPUT, new JudgementProtocol({ reachability: MIXED_PROVIDER }));
}

export const BASELINE_TEXT = `${JSON.stringify(
  {
    schema: 'arniko.baseline/1',
    target: '/srv/app',
    createdAt: '2026-11-20T09:00:00.000Z',
    entries: [
      {
        id: 'fnd_0000000000000001',
        scanner: 'opengrep',
        rule: 'javascript.lang.security.audit.path-traversal',
        file: 'src/files.ts',
        line: 20,
        title: 'Path traversal',
        reason: 'the parameter is validated by the router before it reaches readFile',
        acceptedBy: 'salik',
        acceptedAt: '2026-11-20T09:00:00.000Z',
        expires: '2027-02-01T00:00:00.000Z',
      },
      {
        id: 'fnd_0000000000000002',
        scanner: 'opengrep',
        rule: 'java.lang.security.audit.xss',
        file: 'src/view.java',
        line: 9,
        title: 'Cross-site scripting',
        reason: 'expired on purpose, so the ledger shows an entry that came back',
        acceptedBy: 'salik',
        acceptedAt: '2026-01-01T00:00:00.000Z',
        expires: '2026-06-01T00:00:00.000Z',
      },
      {
        id: 'fnd_0000000000000003',
        scanner: 'opengrep',
        rule: 'javascript.lang.security.audit.prototype-pollution',
        file: 'src/merge.ts',
        line: 5,
        title: 'Prototype pollution',
        reason: '',
        acceptedBy: null,
        acceptedAt: '2026-11-20T09:00:00.000Z',
        expires: null,
      },
    ],
  },
  null,
  2,
)}\n`;

export const VEX_TEXT = `${JSON.stringify(
  {
    '@context': 'https://openvex.dev/ns/v0.2.0',
    '@id': 'https://supplier.example/vex/lodash-2021.json',
    author: 'supplier.example',
    timestamp: '2026-11-10T00:00:00.000Z',
    version: 1,
    statements: [
      {
        vulnerability: { name: 'CVE-2021-23337' },
        products: [{ identifiers: { purl: 'pkg:npm/%40dirgha/arniko@0.2.0' } }],
        status: 'not_affected',
        justification: 'vulnerable_code_not_in_execute_path',
        impact_statement: 'The affected template helper is not imported by this product.',
        timestamp: '2026-11-10T00:00:00.000Z',
      },
    ],
  },
  null,
  2,
)}\n`;

/** The source the inline directive lives in, read through the injected reader. */
export const INLINE_SOURCE: Record<string, string> = {
  '/srv/app/src/inline.ts': [
    'export function login() {',
    '  const user = process.env.USER;',
    '  return authenticate(user);',
    '}',
    '// arniko:ignore-next-line -- the fixture password never leaves the test',
    "const password = 'test-only-password';",
    "const password = 'test-only-password';",
    'export const done = true;',
  ].join('\n'),
};

/** The reasons the golden files show, in the order the ledger records them. */
export const SUPPRESS_OPTIONS: SuppressOptions = {
  baseline: { baseline: parseBaseline(BASELINE_TEXT, 'accepted.json'), path: 'accepted.json' },
  inline: {
    target: '/srv/app',
    read: (path) => INLINE_SOURCE[path] ?? null,
  },
  vex: [{ path: 'lodash.vex.json', reading: readVexDocument(VEX_TEXT, 'lodash.vex.json') }],
  product: 'pkg:npm/%40dirgha/arniko@0.2.0',
  now: NOW,
};

/** The document with a baseline, an inline comment and a VEX document applied. */
export async function suppressedDocument(): Promise<ContractDocument> {
  return applySuppressions(await rawDocument(), SUPPRESS_OPTIONS);
}

/** One suppression record, for a test that needs a hand-held example. */
export const EXAMPLE_SUPPRESSION: FindingSuppression = {
  kind: 'baseline',
  source: 'accepted.json#0',
  reason: 'accepted for the pilot',
  acceptedBy: 'salik',
  recordedAt: '2026-11-20T09:00:00.000Z',
  expires: null,
};
