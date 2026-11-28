/**
 * The document says which rule packs produced its detections, and at what
 * version.
 *
 * A finding's provenance answers a licence question: may we ship these rules. It
 * names the registry entry — `arniko-core` — which in this repository is three
 * packs, so it cannot answer the question a published detection rate raises:
 * which rules, at which version, produced this number. Without that, two runs of
 * the same command over the same corpus differ and nothing in either document
 * says why, which is what happened when `arniko.path-traversal.python` lived in
 * two packs at once: 17 rules loaded one way, 16 the other, 38 findings apart.
 *
 * The packs come from the scanner report, because only the adapter that ran them
 * knows what it loaded. A caller holding nothing but scanner results still gets
 * the record, and a scan where no scanner applies rules records an empty list —
 * `null` and "unknown" are answers this contract does not give.
 */

import { describe, expect, it } from 'vitest';
import { normaliseScan } from '../../src/contract/normalise.js';
import { ruleSetsLine } from '../../src/contract/present.js';
import { contractIssues } from '../../src/contract/validate.js';
import type { RulePackRecord, ScannerReport } from '../../src/types/index.js';

const PYTHON: RulePackRecord = {
  id: 'arniko-core-python',
  version: '1.2.0',
  source: 'arniko-core',
  licence: 'Apache-2.0 OR MPL-2.0',
  redistributable: true,
  rules: 6,
  digest: `sha256:${'a'.repeat(64)}`,
  locator: '/opt/arniko/rules/first-party/python.yml',
};

const WEB: RulePackRecord = {
  ...PYTHON,
  id: 'arniko-python-web',
  version: '1.1.0',
  source: 'arniko-python-web',
  rules: 10,
  digest: `sha256:${'b'.repeat(64)}`,
  locator: '/opt/arniko/rules/python-web/python-web.yml',
};

function documentWith(scanners: ScannerReport[]) {
  return normaliseScan({
    scanId: 'scan-rule-sets',
    status: 'completed',
    target: '/tmp/tree',
    findings: [],
    scanners,
    engineVersion: '0.3.0',
  });
}

describe('the rule sets a document records', () => {
  it('name every pack the run applied, with the version it declared', async () => {
    const document = await documentWith([
      { tool: 'opengrep', status: 'completed', durationMs: 900, findings: 13, ruleSets: { packs: [WEB, PYTHON], excluded: [] } },
    ]);

    expect(document.ruleSets?.packs.map((pack) => `${pack.id} ${pack.version}`)).toEqual([
      'arniko-core-python 1.2.0',
      'arniko-python-web 1.1.0',
    ]);
    expect(contractIssues(document)).toEqual([]);
  });

  it('print as one line a reader can cite, with counts and refusals', async () => {
    const document = await documentWith([
      {
        tool: 'opengrep',
        status: 'completed',
        durationMs: 900,
        findings: 0,
        ruleSets: {
          packs: [PYTHON, WEB],
          excluded: [
            {
              id: 'semgrep-secrets',
              reason: 'Semgrep `p/secrets` is licensed under LGPL-2.1-only; it does not run until the operator accepts its terms.',
            },
          ],
        },
      },
    ]);

    expect(ruleSetsLine(document)).toBe(
      'Rules: arniko-core-python 1.2.0 (6 rules), arniko-python-web 1.1.0 (10 rules) loaded, each applying to its own language. ' +
        'Not run: semgrep-secrets (Semgrep `p/secrets` is licensed under LGPL-2.1-only; it does not run until the operator accepts its terms.).',
    );
  });

  it('record an empty list, not an omission, when no rule set ran', async () => {
    const document = await documentWith([{ tool: 'trivy', status: 'completed', durationMs: 40, findings: 7 }]);

    expect(document.ruleSets).toEqual({ packs: [], excluded: [] });
    expect(ruleSetsLine(document)).toBe('');
    expect(contractIssues(document)).toEqual([]);
  });

  it('record a refusal even when no pack ran, so a scan that could not run says why', async () => {
    const document = await documentWith([
      {
        tool: 'opengrep',
        status: 'skipped',
        durationMs: 3,
        findings: 0,
        reason: 'opengrep has no rule source it may run',
        ruleSets: {
          packs: [],
          excluded: [{ id: 'semgrep-secrets', reason: 'Semgrep `p/secrets` is licensed under LGPL-2.1-only.' }],
        },
      },
    ]);

    expect(document.ruleSets?.excluded.map((entry) => entry.id)).toEqual(['semgrep-secrets']);
    expect(ruleSetsLine(document)).toBe('Rules: no rule pack ran. Not run: semgrep-secrets (Semgrep `p/secrets` is licensed under LGPL-2.1-only.).');
  });

  it('leave a document written before this field valid, and never read its absence as no rules', async () => {
    const document = await documentWith([{ tool: 'trivy', status: 'completed', durationMs: 40, findings: 7 }]);
    const older = { ...document } as Record<string, unknown>;
    delete older['ruleSets'];

    expect(contractIssues(older)).toEqual([]);
    expect(ruleSetsLine(older as unknown as typeof document)).toBe('');
  });

  it('count a pack twice as one pack, not as more detection', async () => {
    const document = await documentWith([
      { tool: 'opengrep', status: 'completed', durationMs: 900, findings: 5, ruleSets: { packs: [PYTHON], excluded: [] } },
      { tool: 'opengrep', status: 'completed', durationMs: 900, findings: 5, ruleSets: { packs: [PYTHON], excluded: [] } },
    ]);

    expect(document.ruleSets?.packs).toHaveLength(1);
  });
});
