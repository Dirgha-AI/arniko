/**
 * Suppression: what is excluded, why, and what was refused.
 *
 * These are the tests that hold the product's loudest rule: a count never shrinks
 * without a sentence explaining where the findings went. Every case below either
 * excludes a finding with a record on it or records why it could not, and the
 * document's own validator is asked to agree.
 */

import { describe, expect, it } from 'vitest';
import { contractIssues } from '../../src/contract/validate.js';
import { parseBaseline, serializeBaseline, writeBaseline, BaselineError } from '../../src/contract/baseline.js';
import { applySuppressions } from '../../src/contract/suppress.js';
import { inlineSuppressions, parseDirective } from '../../src/contract/inline.js';
import { coverageLine } from '../../src/contract/present.js';
import { evaluateScanGate } from '../../src/gates.js';
import { readVexDocument, VexDocumentError } from '../../src/vex/consume.js';
import type { ContractDocument, ContractFinding, Suppressions } from '../../src/contract/types.js';
import { rawDocument, BASELINE_TEXT, VEX_TEXT, INLINE_SOURCE, NOW } from '../output/fixtures.js';

/** The document's accounting, with the absence treated as a failure of its own. */
function blockOf(document: ContractDocument): Suppressions {
  if (!document.suppressions) throw new Error('the document carries no suppression accounting');
  return document.suppressions;
}

const PRODUCT = 'pkg:npm/%40dirgha/arniko@0.2.0';

function baseline(text = BASELINE_TEXT, path = 'accepted.json'): { baseline: ReturnType<typeof parseBaseline>; path: string } {
  return { baseline: parseBaseline(text, path), path };
}

function findingWith(document: ContractDocument, file: string): ContractFinding {
  const found = document.findings.find((finding) => finding.location?.file === file);
  if (!found) throw new Error(`no finding in ${file}`);
  return found;
}

const VEX = [{ path: 'lodash.vex.json', reading: readVexDocument(VEX_TEXT, 'lodash.vex.json') }];

/** A supplier statement about the path-traversal finding, for the refusal cases below. */
const REFUTING_SQLI = JSON.stringify({
  '@context': 'https://openvex.dev/ns/v0.2.0',
  '@id': 'https://supplier.example/vex/path.json',
  author: 'supplier.example',
  timestamp: '2026-11-10T00:00:00.000Z',
  version: 1,
  statements: [{ vulnerability: { name: 'CWE-89' }, status: 'not_affected' }],
});

describe('a baseline entry a person accepted', () => {
  it('excludes the finding it matches and records the reason, the author and the date', async () => {
    const document = applySuppressions(await rawDocument(), { baseline: baseline() });
    const suppressed = findingWith(document, 'src/files.ts');

    expect(suppressed.suppression).toEqual({
      kind: 'baseline',
      source: 'accepted.json#0',
      reason: 'the parameter is validated by the router before it reaches readFile',
      acceptedBy: 'salik',
      recordedAt: '2026-11-20T09:00:00.000Z',
      expires: '2027-02-01T00:00:00.000Z',
    });
    expect(blockOf(document)).toMatchObject({ total: 1, baseline: 1, inline: 0, vex: 0 });
    expect(contractIssues(document)).toEqual([]);
  });

  it('still matches after the finding moves to another line', async () => {
    const entry = {
      schema: 'arniko.baseline/1',
      entries: [
        {
          scanner: 'opengrep',
          rule: 'javascript.lang.security.audit.path-traversal',
          file: 'src/files.ts',
          line: 999,
          title: 'Path traversal',
          reason: 'validated upstream',
          acceptedAt: '2026-11-20T09:00:00.000Z',
        },
      ],
    };
    const document = applySuppressions(await rawDocument(), {
      baseline: { baseline: parseBaseline(JSON.stringify(entry), 'moved.json'), path: 'moved.json' },
    });
    // The entry named line 999 and the finding is on line 20: matching on the
    // line would have quietly un-suppressed it the first time the file changed.
    expect(findingWith(document, 'src/files.ts').suppression?.reason).toBe('validated upstream');
  });

  it('refuses an entry whose expiry has passed, and says so', async () => {
    const document = applySuppressions(await rawDocument(), { baseline: baseline(), now: NOW });
    const ignored = blockOf(document).ignored.find((entry) => entry.source === 'accepted.json#1');
    expect(ignored?.reason).toContain('expired on 2026-06-01');
    expect(blockOf(document).baseline).toBe(1);
  });

  it('refuses an entry with no reason, because an acceptance without one is not a record', async () => {
    const document = applySuppressions(await rawDocument(), { baseline: baseline(), now: NOW });
    const ignored = blockOf(document).ignored.find((entry) => entry.source === 'accepted.json#2');
    expect(ignored?.reason).toContain('no reason recorded');
  });

  it('names an entry that covers no finding in this run', async () => {
    const entry = JSON.stringify({
      schema: 'arniko.baseline/1',
      entries: [
        {
          scanner: 'opengrep',
          rule: 'gone',
          file: 'src/deleted.ts',
          title: 'A finding that is no longer there',
          reason: 'accepted in 2024',
          acceptedAt: '2026-01-01T00:00:00.000Z',
        },
      ],
    });
    const document = applySuppressions(await rawDocument(), {
      baseline: { baseline: parseBaseline(entry, 'stale.json'), path: 'stale.json' },
    });
    expect(blockOf(document).total).toBe(0);
    expect(blockOf(document).ignored[0]?.reason).toContain('no finding in this scan matches');
  });

  it('rejects a file that is not a baseline, naming the field', () => {
    expect(() => parseBaseline('{"schema":"arniko.baseline/2","entries":[]}', 'wrong.json')).toThrow(BaselineError);
    expect(() => parseBaseline('{"schema":"arniko.baseline/1","entries":[{"scanner":"x"}]}', 'thin.json')).toThrow(
      /entries\/0\/title: required/,
    );
    expect(() => parseBaseline('not json', 'broken.json')).toThrow(/not JSON/);
  });
});

describe('an arniko:ignore comment', () => {
  it('reads the reason from the directive and the two forms', () => {
    expect(parseDirective('// arniko:ignore -- a fixture')).toEqual({ applies: 'self', reason: 'a fixture' });
    expect(parseDirective('  # arniko:ignore-next-line -- not reachable')).toEqual({
      applies: 'next',
      reason: 'not reachable',
    });
    expect(parseDirective('const url = "http://example/arniko:ignore"')).toBeNull();
    expect(parseDirective('// nothing to see')).toBeNull();
  });

  it('excludes the finding on the next line and records the comment as its source', async () => {
    const document = applySuppressions(await rawDocument(), {
      inline: { target: '/srv/app', read: (path) => INLINE_SOURCE[path] ?? null },
      now: NOW,
    });
    const suppressed = findingWith(document, 'src/inline.ts');
    expect(suppressed.suppression).toMatchObject({
      kind: 'inline',
      source: 'src/inline.ts:5',
      reason: 'the fixture password never leaves the test',
    });
    expect(contractIssues(document)).toEqual([]);
  });

  it('refuses a directive with no reason, and the finding comes back', async () => {
    const source = ['a', 'b', 'c', 'd', '// arniko:ignore-next-line', "const password = 'x';"].join('\n');
    const outcome = inlineSuppressions(await rawDocument(), {
      target: '/srv/app',
      read: (path) => (path.endsWith('src/inline.ts') ? source : null),
    });
    expect(outcome.matched).toHaveLength(0);
    expect(outcome.refused[0]?.reason).toContain('no reason after --');
  });

  it('is not read from a line it cannot read', async () => {
    const outcome = inlineSuppressions(await rawDocument(), { target: '/srv/app', read: () => null });
    expect(outcome.matched).toHaveLength(0);
    expect(outcome.refused).toHaveLength(0);
  });
});

describe('a VEX document', () => {
  it('refutes a finding the scanner reported and the graph did not analyse', async () => {
    const document = applySuppressions(await rawDocument(), { vex: VEX, product: PRODUCT, now: NOW });
    const refuted = findingWith(document, 'pnpm-lock.yaml');

    expect(refuted.state).toBe('not_applicable');
    expect(refuted.stateSupport).toEqual({
      kind: 'exclusion_rule',
      ref: 'openvex:https://supplier.example/vex/lodash-2021.json/0',
    });
    expect(refuted.path).toBeNull();
    expect(refuted.judgement.rule).toBe('exclusion_rule');
    expect(refuted.judgement.verdict).toBe('not_applicable');
    expect(refuted.suppression?.reason).toContain('vulnerable_code_not_in_execute_path');
    // The judges that ran are kept: the state changed, the history did not.
    expect(refuted.judgement.judges.length).toBeGreaterThan(0);
    expect(contractIssues(document)).toEqual([]);
  });

  it('does not overturn a recorded path, and reports the disagreement', async () => {
    const statement = {
      '@context': 'https://openvex.dev/ns/v0.2.0',
      '@id': 'https://supplier.example/vex/sqli.json',
      author: 'supplier.example',
      timestamp: '2026-11-10T00:00:00.000Z',
      version: 1,
      statements: [
        {
          vulnerability: { name: 'CWE-89' },
          status: 'not_affected',
          justification: 'vulnerable_code_not_in_execute_path',
        },
      ],
    };
    const document = applySuppressions(await rawDocument(), {
      vex: [{ path: 'sqli.json', reading: readVexDocument(JSON.stringify(statement), 'sqli.json') }],
      now: NOW,
    });
    const sqlInjection = findingWith(document, 'src/db.ts');

    expect(sqlInjection.state).toBe('reachable');
    expect(sqlInjection.suppression).toBeNull();
    const conflict = blockOf(document).ignored.find((entry) => entry.findingId === sqlInjection.id);
    expect(conflict?.reason).toContain('recorded path or proof is stronger evidence');
  });

  it('does not apply a statement about another product', async () => {
    const document = applySuppressions(await rawDocument(), { vex: VEX, product: 'pkg:npm/other@1.0.0', now: NOW });
    expect(findingWith(document, 'pnpm-lock.yaml').suppression).toBeNull();
    expect(blockOf(document).ignored.some((entry) => entry.reason.includes('and not pkg:npm/other@1.0.0'))).toBe(true);
  });

  it('applies a statement that names no product', async () => {
    const statement = {
      '@context': 'https://openvex.dev/ns/v0.2.0',
      '@id': 'https://supplier.example/vex/no-products.json',
      author: 'supplier.example',
      timestamp: '2026-11-10T00:00:00.000Z',
      version: 1,
      statements: [{ vulnerability: { name: 'CVE-2021-23337' }, status: 'not_affected', justification: 'component_not_present' }],
    };
    const document = applySuppressions(await rawDocument(), {
      vex: [{ path: 'none.json', reading: readVexDocument(JSON.stringify(statement), 'none.json') }],
      now: NOW,
    });
    expect(findingWith(document, 'pnpm-lock.yaml').state).toBe('not_applicable');
  });

  it('reads a CycloneDX BOM and an Arniko attestation too', () => {
    const cyclonedx = readVexDocument(
      JSON.stringify({
        bomFormat: 'CycloneDX',
        serialNumber: 'urn:uuid:1234',
        components: [{ 'bom-ref': 'lodash', purl: 'pkg:npm/lodash@4.17.15' }],
        vulnerabilities: [
          {
            id: 'CVE-2021-23337',
            affects: [{ ref: 'lodash' }],
            analysis: { state: 'not_affected', justification: 'code_not_reachable', detail: 'template helper unused' },
          },
        ],
      }),
      'bom.json',
    );
    expect(cyclonedx.format).toBe('cyclonedx');
    expect(cyclonedx.statements[0]?.products).toEqual(['pkg:npm/lodash@4.17.15']);

    const arniko = readVexDocument(
      JSON.stringify({
        csaf_version: '2.0',
        project_name: 'arniko',
        project_version: '0.2.0',
        vex_statements: [
          { vulnerability_id: 'CVE-2021-23337', status: 'not_affected', justification: 'code_not_reachable', product_purl: 'pkg:npm/arniko@0.2.0' },
        ],
      }),
      'attestation.json',
    );
    expect(arniko.format).toBe('arniko-csaf');
    expect(arniko.statements[0]?.justification).toBe('code_not_reachable');
  });

  it('records a refusal when the statement covers a finding that is already excluded', async () => {
    const document = applySuppressions(await rawDocument(), {
      baseline: baseline(),
      vex: [{ path: 'ours.json', reading: readVexDocument(REFUTING_SQLI.replace('CWE-89', 'CWE-22'), 'ours.json') }],
      now: NOW,
    });
    const refused = blockOf(document).ignored.find((entry) => entry.reason.includes('already excluded by'));
    expect(refused?.findingId).toBe(findingWith(document, 'src/files.ts').id);
    // And nothing claims the statement matched no finding: it matched one.
    expect(blockOf(document).ignored.some((entry) => entry.reason.includes('no finding in this run reports'))).toBe(
      false,
    );
  });

  it('records a refusal, not a silence, when the state already carries its own analysis', async () => {
    const statement = {
      '@context': 'https://openvex.dev/ns/v0.2.0',
      '@id': 'https://supplier.example/vex/weak-hash.json',
      author: 'supplier.example',
      timestamp: '2026-11-10T00:00:00.000Z',
      version: 1,
      statements: [{ vulnerability: { name: 'CWE-328' }, status: 'not_affected' }],
    };
    const document = applySuppressions(await rawDocument(), {
      vex: [{ path: 'weak.json', reading: readVexDocument(JSON.stringify(statement), 'weak.json') }],
      now: NOW,
    });
    const unreachable = findingWith(document, 'src/hash.ts');
    const note = blockOf(document).ignored.find((entry) => entry.findingId === unreachable.id);
    expect(note?.reason).toContain('already reaches the same conclusion: unreachable');
    expect(blockOf(document).ignored.some((entry) => entry.reason.includes('no finding in this run reports'))).toBe(
      false,
    );
  });

  it('dates a VEX exclusion by the statement, not by the scan', async () => {
    const document = applySuppressions(await rawDocument(), { vex: VEX, product: PRODUCT, now: NOW });
    // VEX_TEXT's statement is stamped 2026-11-10; the scan ran on 2026-11-24.
    expect(findingWith(document, 'pnpm-lock.yaml').suppression?.recordedAt).toBe('2026-11-10T00:00:00.000Z');
  });

  it('says once, per document, how many statements excluded nothing', async () => {
    const statements = Array.from({ length: 40 }, (_value, index) => ({
      vulnerability: { name: `CVE-2020-${1000 + index}` },
      status: 'not_affected',
      justification: 'vulnerable_code_not_in_execute_path',
    }));
    const text = JSON.stringify({
      '@context': 'https://openvex.dev/ns/v0.2.0',
      '@id': 'https://supplier.example/vex/many.json',
      author: 'supplier.example',
      timestamp: '2026-11-10T00:00:00.000Z',
      version: 1,
      statements,
    });
    const document = applySuppressions(await rawDocument(), {
      vex: [{ path: 'many.json', reading: readVexDocument(text, 'many.json') }],
      now: NOW,
    });
    const vexIgnored = blockOf(document).ignored.filter((entry) => entry.kind === 'vex');
    expect(vexIgnored).toHaveLength(1);
    expect(vexIgnored[0]?.reason).toContain('40 of 40 statements');
  });

  it('refuses a CSAF 2.0 advisory rather than applying it to the wrong product', () => {
    const advisory = JSON.stringify({ csaf_version: '2.0', document: { category: 'csaf_vex' }, vulnerabilities: [] });
    expect(() => readVexDocument(advisory, 'advisory.json')).toThrow(VexDocumentError);
    expect(() => readVexDocument(advisory, 'advisory.json')).toThrow(/product_tree/);
    expect(() => readVexDocument('{}', 'empty.json')).toThrow(/no OpenVEX/);
  });

  it('refuses a document that carries no statements, rather than reading it as empty', () => {
    const empty = JSON.stringify({
      '@context': 'https://openvex.dev/ns/v0.2.0',
      '@id': 'https://supplier.example/vex/nothing.json',
      author: 'supplier.example',
      timestamp: '2026-11-10T00:00:00.000Z',
      version: 1,
      statements: [],
    });
    expect(() => readVexDocument(empty, 'nothing.json')).toThrow(/carries no statements/);
  });
});

describe('the document after every source is applied', () => {
  it('counts what it excluded and keeps every finding in the array', async () => {
    const raw = await rawDocument();
    const document = applySuppressions(raw, {
      baseline: baseline(),
      inline: { target: '/srv/app', read: (path) => INLINE_SOURCE[path] ?? null },
      vex: VEX,
      product: PRODUCT,
      now: NOW,
    });

    expect(document.findings).toHaveLength(raw.findings.length);
    expect(blockOf(document)).toMatchObject({ total: 3, baseline: 1, inline: 1, vex: 1 });
    expect(blockOf(document).sources.map((source) => source.kind).sort()).toEqual(['baseline', 'vex']);
    expect(contractIssues(document)).toEqual([]);
  });

  it('names the exclusions in the coverage line, so the count cannot shrink quietly', async () => {
    const document = applySuppressions(await rawDocument(), {
      baseline: baseline(),
      inline: { target: '/srv/app', read: (path) => INLINE_SOURCE[path] ?? null },
      vex: VEX,
      product: PRODUCT,
      now: NOW,
    });
    const line = coverageLine(document);
    // Each mechanism carries its own count and its own verb: what a person
    // accepted, what a supplier refuted, and what a policy rule removed are three
    // different claims, and a pooled number would erase the difference.
    expect(line).toContain(
      'Excluded from the actionable set: 1 accepted by a baseline (accepted.json); 1 accepted by a comment in the source; 1 refuted by a VEX document (lodash.vex.json).',
    );
    expect(line).toContain('2 exclusion rules were not applied');
    // No pooled total anywhere in the line: 3 findings is the sum, and a reader
    // who needs it can add, but the line never offers it as one decision.
    expect(line).not.toContain('3 findings');
  });

  it('attributes a finding the engine removed to the rule that removed it', async () => {
    // The engine's decision and a person's decision are both exclusions and they
    // are not the same claim. A document whose policy dropped findings names the
    // rule beside them, in its own clause, with no total that mixes the two.
    const document = await rawDocument();
    document.policy = {
      rules: [
        { ruleId: 'pack-v1/generated-code', action: 'suppress', matched: 2 },
        { ruleId: 'pack-v1/test-fixtures', action: 'escalate', matched: 1 },
      ],
      suppressed: 2,
      escalated: 1,
    };
    const line = coverageLine(document);
    expect(line).toContain('2 removed by a policy rule (pack-v1/generated-code)');
    expect(line).not.toContain('pack-v1/test-fixtures');
  });

  it('does not mutate the document it was given', async () => {
    const raw = await rawDocument();
    const before = JSON.stringify(raw);
    applySuppressions(raw, { baseline: baseline(), now: NOW });
    expect(JSON.stringify(raw)).toBe(before);
  });
});

describe('writing a baseline', () => {
  it('records a reason and a date on every entry, and excludes them on the next run', async () => {
    const raw = await rawDocument();
    const written = writeBaseline(raw, { reason: 'accepted for the pilot, tracked in JIRA-12', now: NOW });

    // The finding the graph proved unreachable is not written: nobody is being
    // asked to fix it, so nobody is being asked to accept it either.
    const actionable = raw.findings.filter(
      (finding) => finding.suppression === null && finding.state !== 'unreachable' && finding.state !== 'not_applicable',
    );
    expect(written.entries).toHaveLength(actionable.length);
    expect(written.entries.some((entry) => entry.file === 'src/hash.ts')).toBe(false);
    for (const entry of written.entries) {
      expect(entry.reason).toBe('accepted for the pilot, tracked in JIRA-12');
      expect(entry.acceptedAt).toBe(NOW.toISOString());
    }

    const reparsed = parseBaseline(serializeBaseline(written), 'pilot.json');
    const document = applySuppressions(raw, { baseline: { baseline: reparsed, path: 'pilot.json' }, now: NOW });

    // Everything the run found is now accepted, so the gate has nothing to fail on.
    expect(blockOf(document).total).toBe(written.entries.length);
    expect(evaluateScanGate(document, { kind: 'severity', severity: 'info' }).tripped).toBe(false);
    expect(contractIssues(document)).toEqual([]);
  });

  it('leaves a finding a previous baseline already covered alone', async () => {
    const document = applySuppressions(await rawDocument(), { baseline: baseline(), now: NOW });
    const written = writeBaseline(document, { reason: 'second pass', now: NOW });
    expect(written.entries.some((entry) => entry.file === 'src/files.ts')).toBe(false);
  });
});
