/**
 * SARIF import, and the roundtrip that proves it kept what it read.
 *
 * Six documents in the shapes real producers write: a rules index with
 * `ruleIndex`, a code-scanning severity score, a package vulnerability whose
 * PURL is only in its message, a rule default level with a fix, a suppression,
 * and Arniko's own fingerprint. Each is imported, exported and imported again;
 * the counts, ids, locations and severities must be identical, because a
 * history built from a lossy import cannot be diffed honestly.
 */

import { describe, expect, it } from 'vitest';
import { importSarif, importSarifDocument, exportSarif, SarifImportError } from '../../src/aggregate/sarif.js';
import type { AggregateRun } from '../../src/aggregate/types.js';

const AT = '2026-12-19T00:00:00.000Z';

const codeScanning = {
  version: '2.1.0',
  runs: [
    {
      tool: {
        driver: {
          name: 'code-scanning-producer',
          version: '2.3.1',
          informationUri: 'https://example.invalid/scanner',
          rules: [
            {
              id: 'js/sql-injection',
              name: 'SqlInjection',
              shortDescription: { text: 'SQL injection' },
              defaultConfiguration: { level: 'error' },
              properties: { tags: ['security'], 'security-severity': '8.8' },
            },
          ],
        },
      },
      results: [
        {
          ruleId: 'js/sql-injection',
          ruleIndex: 0,
          level: 'error',
          message: { text: 'Database query built from user input' },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: 'src/db.js', uriBaseId: '%SRCROOT%' },
                region: { startLine: 42, startColumn: 5 },
              },
            },
          ],
          partialFingerprints: { primaryLocationLineHash: 'abc123' },
          properties: { 'security-severity': '8.8' },
        },
      ],
      invocations: [{ executionSuccessful: true }],
    },
  ],
};

const staticAnalysis = {
  version: '2.1.0',
  runs: [
    {
      tool: {
        driver: {
          name: 'static-analysis-producer',
          version: '1.9.0',
          rules: [
            {
              id: 'python.lang.security.audit.dangerous-subprocess',
              shortDescription: { text: 'Dangerous subprocess call' },
            },
          ],
        },
      },
      results: [
        {
          ruleIndex: 0,
          level: 'warning',
          message: { markdown: 'User input reaches `subprocess.call`.' },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: 'app/main.py' },
                region: { startLine: 10 },
              },
            },
          ],
        },
      ],
    },
  ],
};

const packageVulnerability = {
  version: '2.1.0',
  runs: [
    {
      tool: { driver: { name: 'package-producer', version: '0.74.0' } },
      results: [
        {
          ruleId: 'CVE-2024-1111',
          level: 'error',
          message: { text: 'lodash 4.17.20 has a prototype pollution flaw (pkg:npm/lodash@4.17.20)' },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: 'package-lock.json' },
                region: { startLine: 1200 },
              },
            },
          ],
        },
      ],
      invocations: [{ executionSuccessful: true }],
    },
  ],
};

const withFixAndRuleDefault = {
  version: '2.1.0',
  runs: [
    {
      tool: {
        driver: {
          name: 'lint-producer',
          version: '1.9.4',
          rules: [{ id: 'B101', shortDescription: { text: 'Use of assert detected' }, defaultConfiguration: { level: 'note' } }],
        },
      },
      results: [
        {
          ruleId: 'B101',
          message: { text: 'Use of assert detected. The enclosed code is removed with -O.' },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: 'tests/test_app.py' },
                region: { startLine: 7, startColumn: 4 },
              },
            },
          ],
          fixes: [{ description: { text: 'Replace the assert with an explicit check.' } }],
        },
      ],
    },
  ],
};

const withSuppression = {
  version: '2.1.0',
  runs: [
    {
      tool: { driver: { name: 'iac-producer', version: '3.2.0' } },
      results: [
        {
          ruleId: 'CKV_AWS_20',
          level: 'warning',
          message: { text: 'S3 bucket is public' },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: 'infra/main.tf' },
                region: { startLine: 3 },
              },
            },
          ],
          suppressions: [{ kind: 'inSource', justification: 'accepted for the public docs bucket' }],
        },
      ],
    },
  ],
};

const arnikoProjection = {
  version: '2.1.0',
  runs: [
    {
      tool: { driver: { name: 'arniko', version: '0.2.1', rules: [{ id: 'CWE-89', shortDescription: { text: 'SQL injection' } }] } },
      results: [
        {
          ruleId: 'CWE-89',
          level: 'error',
          message: { text: 'SQL injection: user input reaches a query' },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: 'src/users.ts' },
                region: { startLine: 12 },
              },
            },
          ],
          fingerprints: { 'arniko/v1': 'Zm9v', 'arniko/finding/2': 'fnd_0123456789abcdef' },
          properties: { 'arniko/severity': 'critical', 'arniko/state': 'reachable' },
        },
      ],
      invocations: [{ executionSuccessful: true }],
    },
  ],
};

const FIXTURES: Array<{ name: string; document: unknown; findings: number }> = [
  { name: 'code scanning', document: codeScanning, findings: 1 },
  { name: 'static analysis', document: staticAnalysis, findings: 1 },
  { name: 'package vulnerability', document: packageVulnerability, findings: 1 },
  { name: 'lint with a fix', document: withFixAndRuleDefault, findings: 1 },
  { name: 'iac with a suppression', document: withSuppression, findings: 1 },
  { name: 'arniko projection', document: arnikoProjection, findings: 1 },
];

/** The fields the roundtrip must preserve, finding by finding. */
function comparable(run: AggregateRun) {
  return run.findings.map((finding) => ({
    id: finding.id,
    ruleId: finding.ruleId,
    severity: finding.severity,
    level: finding.level,
    location: finding.location,
    suppressed: finding.suppressed,
  }));
}

describe('importing SARIF from different producers', () => {
  it('reads at least five producers, each a different shape', () => {
    expect(FIXTURES.length).toBeGreaterThanOrEqual(5);
    const names = FIXTURES.map((fixture) => {
      const { run } = importSarif(JSON.stringify(fixture.document), { runId: 'run_1', createdAt: AT });
      expect(run.findings).toHaveLength(fixture.findings);
      return run.producers[0]?.name;
    });
    expect(new Set(names).size).toBe(names.length);
  });

  it('keeps the fields each producer actually wrote', () => {
    const code = importSarif(JSON.stringify(codeScanning), { runId: 'run_1', createdAt: AT }).run.findings[0]!;
    // The score is more specific than the level, so it wins.
    expect(code.severity).toBe('high');
    expect(code.level).toBe('error');
    expect(code.location).toEqual({ file: 'src/db.js', line: 42, column: 5 });
    expect(code.fingerprints.primaryLocationLineHash).toBe('abc123');

    const pkg = importSarif(JSON.stringify(packageVulnerability), { runId: 'run_1', createdAt: AT }).run.findings[0]!;
    expect(pkg.package).toBe('pkg:npm/lodash@4.17.20');
    expect(pkg.ruleId).toBe('CVE-2024-1111');

    const lint = importSarif(JSON.stringify(withFixAndRuleDefault), { runId: 'run_1', createdAt: AT }).run.findings[0]!;
    // No level on the result: the rule's default is `note`, which is low.
    expect(lint.level).toBe('note');
    expect(lint.severity).toBe('low');
    expect(lint.fix).toBe('Replace the assert with an explicit check.');

    const iac = importSarif(JSON.stringify(withSuppression), { runId: 'run_1', createdAt: AT }).run.findings[0]!;
    expect(iac.suppressed).toBe(true);
    expect(iac.suppressions[0]).toMatchObject({ kind: 'sarif', justification: 'accepted for the public docs bucket' });

    const own = importSarif(JSON.stringify(arnikoProjection), { runId: 'run_1', createdAt: AT }).run.findings[0]!;
    expect(own.id).toBe('fnd_0123456789abcdef');
    expect(own.severity).toBe('critical');
  });

  it('resolves a rule id from ruleIndex when the result omits it', () => {
    const { run } = importSarif(JSON.stringify(staticAnalysis), { runId: 'run_1', createdAt: AT });
    expect(run.findings[0]!.ruleId).toBe('python.lang.security.audit.dangerous-subprocess');
  });

  it('gives two identical results two ids rather than one', () => {
    const twice = {
      version: '2.1.0',
      runs: [
        {
          tool: { driver: { name: 'p' } },
          results: [
            { ruleId: 'R', message: { text: 'same' }, locations: [{ physicalLocation: { artifactLocation: { uri: 'a.js' }, region: { startLine: 1 } } }] },
            { ruleId: 'R', message: { text: 'same' }, locations: [{ physicalLocation: { artifactLocation: { uri: 'a.js' }, region: { startLine: 1 } } }] },
          ],
        },
      ],
    };
    const { run } = importSarif(JSON.stringify(twice), { runId: 'run_1', createdAt: AT });
    expect(run.findings).toHaveLength(2);
    expect(new Set(run.findings.map((finding) => finding.id)).size).toBe(2);
  });
});

describe('the roundtrip', () => {
  for (const fixture of FIXTURES) {
    it(`export then import preserves ${fixture.name}: counts, ids, locations, severities`, () => {
      const first = importSarif(JSON.stringify(fixture.document), { runId: 'run_roundtrip', createdAt: AT });
      const exported = exportSarif(first.run);
      const second = importSarif(JSON.stringify(exported), { runId: 'run_roundtrip', createdAt: AT });

      expect(second.run.findings).toHaveLength(first.run.findings.length);
      expect(second.run.summary).toEqual(first.run.summary);
      expect(comparable(second.run)).toEqual(comparable(first.run));
      // A re-import of our own export must not invent an issue.
      expect(second.issues).toEqual([]);
    });
  }

  it('keeps a VEX suppression as VEX through the roundtrip', () => {
    const source = {
      version: '2.1.0',
      runs: [
        {
          tool: { driver: { name: 'p' } },
          results: [
            {
              ruleId: 'CVE-2024-1234',
              level: 'error',
              message: { text: 'vulnerable package' },
              suppressions: [{ kind: 'external', justification: 'not affected' }],
            },
          ],
        },
      ],
    };
    const first = importSarif(JSON.stringify(source), { runId: 'run_vex', createdAt: AT });
    const withVex: AggregateRun = {
      ...first.run,
      findings: first.run.findings.map((finding) => ({
        ...finding,
        suppressions: [
          {
            kind: 'vex' as const,
            source: 'vex:doc/0',
            status: 'not_affected',
            justification: 'code_not_reachable',
            vulnerabilityId: 'CVE-2024-1234',
            product: 'pkg:npm/x@1',
            recordedAt: AT,
          },
        ],
        suppressed: true,
      })),
    };
    const second = importSarif(JSON.stringify(exportSarif(withVex)), { runId: 'run_vex', createdAt: AT });
    expect(second.run.findings[0]!.suppressions[0]).toMatchObject({
      kind: 'vex',
      status: 'not_affected',
      vulnerabilityId: 'CVE-2024-1234',
      product: 'pkg:npm/x@1',
    });
  });
});

describe('what the reader refuses or names', () => {
  it('refuses a document with no runs instead of returning an empty run', () => {
    expect(() => importSarifDocument({ version: '2.1.0', runs: [] })).toThrow(SarifImportError);
    expect(() => importSarifDocument({})).toThrow(/no runs/);
    expect(() => importSarif('not json')).toThrow(/not JSON/);
  });

  it('names a missing producer, level and rule id rather than filling them silently', () => {
    const { run, issues } = importSarifDocument({
      version: '2.1.0',
      runs: [{ results: [{ message: { text: 'anonymous' } }] }],
    });
    expect(run.findings).toHaveLength(1);
    expect(run.findings[0]!.ruleId).toBe('unknown');
    expect(run.findings[0]!.level).toBe('warning');
    expect(issues.join('\n')).toMatch(/tool\.driver\.name/);
    expect(issues.join('\n')).toMatch(/names no rule id/);
    expect(issues.join('\n')).toMatch(/SARIF's default "warning"/);
  });

  it('says when the version is not the one it was written for', () => {
    const { issues } = importSarifDocument({
      version: '2.0.0',
      runs: [{ tool: { driver: { name: 'p' } }, results: [] }],
    });
    expect(issues.join('\n')).toMatch(/SARIF 2\.0\.0/);
  });

  it('records an unsuccessful invocation as incompleteness, not as an empty result', () => {
    const { run } = importSarifDocument({
      version: '2.1.0',
      runs: [
        {
          tool: { driver: { name: 'p' } },
          results: [],
          invocations: [
            {
              executionSuccessful: false,
              toolExecutionNotifications: [{ level: 'error', message: { text: 'the scanner crashed' } }],
            },
          ],
        },
      ],
    });
    expect(run.complete).toBe(false);
    expect(run.incompleteness.join('\n')).toMatch(/executionSuccessful: false/);
    expect(run.incompleteness.join('\n')).toMatch(/the scanner crashed/);
  });
});
