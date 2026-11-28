/**
 * The schema and the TypeScript types describe the same document.
 *
 * The literal below is typed as `ContractDocument`, so `tsc` rejects it if it
 * stops matching the types; the same value is then validated with ajv against
 * `schema/findings-2.schema.json`, so the schema rejects it if it stops
 * matching the schema. A change to one half that the other does not follow
 * fails this file.
 */

import { describe, expect, it } from 'vitest';
import { contractIssues } from '../../src/contract/validate.js';
import {
  CITATION_KINDS,
  CONFIDENCES,
  CONTRACT_SCHEMA_URI,
  CONTRACT_VERSION,
  DISCARD_REASONS,
  FAILURE_KINDS,
  FINDING_STATES,
  JUDGEMENT_RULES,
  SCANNER_STATUSES,
  SEVERITIES,
  SKIP_REASONS,
  type ContractDocument,
  type ReachableFinding,
} from '../../src/contract/types.js';
import { documentForState } from './fixtures.js';

const HASH = `sha256:${'0'.repeat(64)}`;

const JUDGED: ReachableFinding = {
  id: 'fnd_0123456789abcdef',
  scanner: 'opengrep',
  rule: 'python.lang.security.audit.sqli',
  severity: 'high',
  title: 'SQL injection',
  message: 'SQL injection: User input concatenated into a query',
  state: 'reachable',
  suppression: null,
  stateSupport: { kind: 'graph_path', ref: 'analysis-1' },
  location: { file: 'src/db.ts', line: 12, column: null },
  path: {
    hops: [
      {
        qualifiedName: 'handle_request',
        file: 'src/api.ts',
        line: 10,
        column: null,
        inference: 'static',
        bindingId: null,
      },
      {
        qualifiedName: 'build_query',
        file: 'src/db.ts',
        line: 12,
        column: null,
        inference: 'static',
        bindingId: null,
      },
    ],
    sinkConfirmed: true,
    inferredEdges: 0,
  },
  excerpt: null,
  remediation: 'Parameterise the query.',
  cwe: 'CWE-89',
  owasp: null,
  category: null,
  ruleSource: {
    id: 'arniko-core',
    origin: 'first-party',
    licence: 'Apache-2.0 OR MPL-2.0',
    redistributable: true,
    commercialUse: true,
    ref: 'rules/first-party',
  },
  judgement: {
    verdict: 'reachable',
    confidence: 'medium',
    rule: 'graph_reachable',
    evidence: [
      { kind: 'graph_analysis', ref: 'analysis-1' },
      { kind: 'file_line', ref: 'src/api.ts:10' },
    ],
    model: { agreement: 'none', verdict: null, dissent: [] },
    disagreement: null,
    judges: [
      {
        id: 'J0',
        kind: 'deterministic',
        version: 'graph-test-9.9.9',
        promptHash: HASH,
        responseHash: HASH,
        verdict: 'reachable',
        confidence: 'medium',
        evidence: [{ kind: 'graph_analysis', ref: 'analysis-1' }],
        discarded: false,
        discardedReason: null,
      },
    ],
  },
};

const LITERAL: ContractDocument = {
  $schema: CONTRACT_SCHEMA_URI,
  schema: CONTRACT_VERSION,
  engine: {
    name: 'arniko',
    version: '0.2.0',
    contract: CONTRACT_VERSION,
    judges: [{ id: 'J0', kind: 'deterministic', version: 'graph-test-9.9.9', promptHash: HASH }],
    binders: [],
  },
  scan: {
    id: 'scan-fixture-1',
    status: 'completed',
    target: { kind: 'path', value: 'tests/fixtures/scan' },
    startedAt: '2026-11-24T10:00:00.000Z',
    completedAt: '2026-11-24T10:00:02.000Z',
    durationMs: 2000,
    error: null,
  },
  scanners: [
    {
      id: 'opengrep',
      version: '1.50.0',
      status: 'completed',
      skipReason: null,
      failureKind: null,
      reason: null,
      durationMs: 1200,
      findings: 1,
    },
    {
      id: 'trivy',
      version: null,
      status: 'skipped',
      skipReason: 'binary_missing',
      failureKind: null,
      reason: 'trivy: not found on PATH',
      durationMs: null,
      findings: 0,
    },
  ],
  coverage: {
    requested: 2,
    completed: 1,
    skipped: 1,
    failed: 0,
    skippedScanners: ['trivy'],
    failedScanners: [],
    notLocated: 1,
    // The file census: two source files seen, one read, one in a language the
    // graph has no grammar for. The two add up to `seen`.
    analysis: {
      seen: 2,
      indexed: 1,
      notAnalysed: [{ reason: 'language_not_modelled', files: ['firmware/motor_link.c'], count: 1 }],
      graph: { status: 'ready', reason: null },
    },
  },
  summary: { critical: 0, high: 1, medium: 0, low: 0, info: 0, total: 1 },
  states: { exploitable: 0, reachable: 1, present: 0, unreachable: 0, not_applicable: 0, unknown: 0 },
  suppressions: { total: 0, baseline: 0, inline: 0, vex: 0, sources: [], ignored: [] },
  bindings: [],
  ruleSets: {
    packs: [
      {
        id: 'arniko-core-python',
        version: '1.2.0',
        source: 'arniko-core',
        licence: 'Apache-2.0 OR MPL-2.0',
        redistributable: true,
        rules: 6,
        digest: `sha256:${'a'.repeat(64)}`,
        locator: 'rules/first-party/python.yml',
      },
    ],
    excluded: [],
  },
  findings: [JUDGED],
};

const MUTATIONS: Array<{ name: string; mutate: (document: ContractDocument) => void }> = [
  {
    name: 'a reachable finding without a path',
    mutate: (document) => {
      const finding = document.findings[0] as ReachableFinding;
      (finding as { path: unknown }).path = null;
    },
  },
  {
    name: 'a reachable finding supported by scanner output',
    mutate: (document) => {
      const finding = document.findings[0] as ReachableFinding;
      (finding.stateSupport as { kind: string }).kind = 'scanner_output';
    },
  },
  {
    name: 'an exploitable finding without executable proof',
    mutate: (document) => {
      const finding = document.findings[0] as unknown as Record<string, unknown>;
      finding['state'] = 'exploitable';
      finding['stateSupport'] = { kind: 'graph_path', ref: 'analysis-1' };
    },
  },
  {
    name: 'an unknown finding with no reason',
    mutate: (document) => {
      const finding = document.findings[0] as unknown as Record<string, unknown>;
      finding['state'] = 'unknown';
      finding['stateSupport'] = { kind: 'unanalysed', ref: '' };
    },
  },
  {
    name: 'a skipped scanner with no skip reason',
    mutate: (document) => {
      const scanner = document.scanners[1] as unknown as Record<string, unknown>;
      scanner['skipReason'] = null;
    },
  },
  {
    name: 'a summary that does not count the findings',
    mutate: (document) => {
      document.summary.total = 7;
    },
  },
];

describe('arniko.findings/2: schema and types', () => {
  it('accepts a document written to the TypeScript types', () => {
    expect(contractIssues(LITERAL)).toEqual([]);
  });

  it('accepts every document the normaliser produces, one per state', async () => {
    for (const state of FINDING_STATES) {
      const document = await documentForState(state);
      expect(contractIssues(document), state).toEqual([]);
      expect(document.states[state], state).toBe(1);
      expect(document.findings[0]?.state, state).toBe(state);
      expect(document.findings[0]?.judgement.verdict, state).toBe(state);
    }
  });

  it('rejects each way a state could be claimed without its evidence', () => {
    for (const mutation of MUTATIONS) {
      const document = structuredClone(LITERAL);
      mutation.mutate(document);
      expect(contractIssues(document), mutation.name).not.toEqual([]);
    }
  });

  it('accepts a container image target with the digest it resolved to', async () => {
    const document = await documentForState('present');
    document.scan.target = { kind: 'image', value: 'alpine:3.19', digest: HASH };
    expect(contractIssues(document)).toEqual([]);

    // The digest is part of what makes an image result reproducible; a kind the
    // contract does not define is still a document it refuses.
    const unrecognised = structuredClone(document);
    unrecognised.scan.target = { kind: 'vm' as never, value: 'x' };
    expect(contractIssues(unrecognised)).not.toEqual([]);
  });

  it('keeps every enum in the schema and in the types identical', async () => {
    const { readFileSync } = await import('node:fs');
    const schema = JSON.parse(
      readFileSync(new URL('../../schema/findings-2.schema.json', import.meta.url), 'utf8'),
    ) as Record<string, unknown>;

    const defs = schema['$defs'] as Record<string, Record<string, unknown>>;
    const props = (name: string) => defs[name]?.['properties'] as Record<string, Record<string, unknown>>;
    const enumOf = (value: Record<string, unknown> | undefined): unknown => value?.['enum'];
    const nonNull = (values: unknown): unknown =>
      Array.isArray(values) ? values.filter((value) => value !== null) : values;
    const oneOfEnum = (value: Record<string, unknown> | undefined): unknown =>
      nonNull(enumOf((value?.['oneOf'] as Record<string, unknown>[] | undefined)?.[0]));

    expect(defs['state']?.['enum']).toEqual([...FINDING_STATES]);
    expect(defs['severity']?.['enum']).toEqual([...SEVERITIES]);
    expect(defs['confidence']?.['enum']).toEqual([...CONFIDENCES]);
    expect(enumOf((defs['citation']?.['properties'] as Record<string, Record<string, unknown>>)?.['kind'])).toEqual([
      ...CITATION_KINDS,
    ]);
    expect(enumOf(props('scanner')['status'])).toEqual([...SCANNER_STATUSES]);
    expect(oneOfEnum(props('scanner')['skipReason'])).toEqual([...SKIP_REASONS]);
    expect(oneOfEnum(props('scanner')['failureKind'])).toEqual([...FAILURE_KINDS]);
    expect(nonNull(enumOf(props('judgeRecord')['discardedReason']))).toEqual([...DISCARD_REASONS]);
    expect(enumOf(props('judgement')['rule'])).toEqual([...JUDGEMENT_RULES]);
    expect(props('modelOpinion')['agreement']?.['enum']).toEqual([
      'none',
      'unanimous',
      'majority',
      'lowered',
      'capped',
      'tie',
    ]);

    expect(schema['$id']).toBe(CONTRACT_SCHEMA_URI);
    expect(schema['$schema']).toBe('https://json-schema.org/draft/2020-12/schema');
  });

  it('names the same contract version in the schema and in the document', () => {
    expect(LITERAL.schema).toBe('arniko.findings/2');
    expect(LITERAL.$schema).toBe(CONTRACT_SCHEMA_URI);
  });
});
