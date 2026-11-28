/**
 * VEX out: the six states as statements, and the refusal to write a document that
 * asserts nothing.
 *
 * The mapping is the product's claim to an auditor, so each state is asserted
 * separately. A state that lands in the wrong status is the difference between
 * telling a customer "not affected" and telling them "affected".
 */

import { describe, expect, it } from 'vitest';
import { EmptyVexError, OPENVEX_CONTEXT, serializeVexDocument, vexFromContract } from '../../src/vex/emit.js';
import { readVexDocument } from '../../src/vex/consume.js';
import { applySuppressions } from '../../src/contract/suppress.js';
import { normaliseScan, type ContractFindingInput } from '../../src/contract/normalise.js';
import { JudgementProtocol } from '../../src/judge/protocol.js';
import { REACHABLE, UNREACHABLE, INCONCLUSIVE, providerReturning, baseInput, evidenceFor } from '../contract/fixtures.js';
import { NOW, VEX_TEXT } from '../output/fixtures.js';

const PRODUCT = { purl: 'pkg:npm/%40dirgha/arniko@0.2.0' };

/** One finding in a named state, as the normaliser produces it. */
async function forState(state: 'exploitable' | 'reachable' | 'present' | 'unknown' | 'unreachable' | 'not_applicable') {
  const provider =
    state === 'reachable'
      ? providerReturning(REACHABLE)
      : state === 'unreachable'
        ? providerReturning(UNREACHABLE)
        : state === 'unknown'
          ? providerReturning(INCONCLUSIVE)
          : providerReturning({ status: 'unavailable', reason: 'graph_analysis_unavailable' });
  const finding: ContractFindingInput = {
    tool: 'opengrep',
    severity: 'high',
    title: 'SQL injection',
    description: 'User input concatenated into a query',
    message: 'SQL injection: User input concatenated into a query',
    file: 'src/db.ts',
    line: 12,
    ruleId: 'CVE-2021-44228',
    cwe: 'CWE-89',
    ...evidenceFor(state),
  };
  return normaliseScan(baseInput({ findings: [finding] }), new JudgementProtocol({ reachability: provider }));
}

describe('the six states, as an auditor reads them', () => {
  it('says affected for exploitable, reachable and present', async () => {
    for (const state of ['exploitable', 'reachable', 'present'] as const) {
      const vex = vexFromContract(await forState(state), { product: PRODUCT, now: NOW });
      expect(vex.statements[0]?.status, state).toBe('affected');
      // The schema requires the next step for an affected statement, and so does
      // a reader holding the document: "affected" with no action is a dead end.
      expect(vex.statements[0]?.action_statement, state).toBeTruthy();
    }
  });

  it('says under_investigation for unknown, with the reason recorded', async () => {
    const vex = vexFromContract(await forState('unknown'), { product: PRODUCT, now: NOW });
    expect(vex.statements[0]?.status).toBe('under_investigation');
    expect(vex.statements[0]?.impact_statement).toContain('Not analysed:');
  });

  it('says not_affected for unreachable, with the justification that permits it', async () => {
    const vex = vexFromContract(await forState('unreachable'), { product: PRODUCT, now: NOW });
    expect(vex.statements[0]?.status).toBe('not_affected');
    expect(vex.statements[0]?.justification).toBe('vulnerable_code_not_in_execute_path');
    expect(vex.statements[0]?.impact_statement).toContain('completed and excluded every route');
  });

  it('says not_affected for an excluded finding and names the rule', async () => {
    const vex = vexFromContract(await forState('not_applicable'), { product: PRODUCT, now: NOW });
    expect(vex.statements[0]?.status).toBe('not_affected');
    expect(vex.statements[0]?.impact_statement).toContain('policy:exclude-test-fixtures');
  });

  it('carries the CVE as the vulnerability name and the CWE as an alias', async () => {
    const document = await forState('reachable');
    const vex = vexFromContract(document, { product: PRODUCT, now: NOW });
    expect(vex.statements[0]?.vulnerability.name).toBe('CVE-2021-44228');
    expect(vex.statements[0]?.vulnerability.aliases).toEqual(['CWE-89']);
  });
});

describe('the document', () => {
  it('names the product, the context and the engine that wrote it', async () => {
    const vex = vexFromContract(await forState('reachable'), {
      product: { purl: 'pkg:npm/x@1.0.0' },
      documentId: 'https://acme.example/vex/scan-1',
      now: NOW,
    });
    expect(vex['@context']).toBe(OPENVEX_CONTEXT);
    expect(vex['@id']).toBe('https://acme.example/vex/scan-1');
    expect(vex.author).toBe('arniko');
    expect(vex.timestamp).toBe(NOW.toISOString());
    expect(vex.tooling).toContain('arniko');
    expect(vex.statements[0]?.products).toEqual([{ identifiers: { purl: 'pkg:npm/x@1.0.0' } }]);
  });

  it('falls back to a file IRI when no PURL exists, rather than inventing a package', async () => {
    const vex = vexFromContract(await forState('present'), { product: { id: 'file:///srv/app' }, now: NOW });
    expect(vex.statements[0]?.products).toEqual([{ '@id': 'file:///srv/app' }]);
  });

  it('refuses to write a document with no statements', async () => {
    const empty = { ...(await forState('present')), findings: [] };
    expect(() => vexFromContract(empty as never, { product: PRODUCT })).toThrow(EmptyVexError);
  });

  it('round-trips through the reader Arniko itself consumes', async () => {
    const document = applySuppressions(await forState('unreachable'), {});
    const text = serializeVexDocument(vexFromContract(document, { product: PRODUCT, now: NOW }));
    const reading = readVexDocument(text, 'ours.vex.json');
    expect(reading.format).toBe('openvex');
    expect(reading.issues).toEqual([]);
    expect(reading.statements[0]?.status).toBe('not_affected');
    expect(reading.statements[0]?.vulnerabilityIds).toEqual(['CVE-2021-44228', 'CWE-89']);
  });

  it('publishes the exclusion an accepted finding carries, rather than a bare affected', async () => {
    const raw = await forState('reachable');
    const withBaseline = applySuppressions(raw, {
      baseline: {
        baseline: {
          schema: 'arniko.baseline/1',
          target: null,
          createdAt: NOW.toISOString(),
          entries: [
            {
              id: null,
              scanner: 'opengrep',
              rule: 'CVE-2021-44228',
              file: 'src/db.ts',
              line: 12,
              title: 'SQL injection',
              reason: 'accepted while the route is rewritten',
              acceptedBy: 'salik',
              acceptedAt: '2026-11-20T00:00:00.000Z',
              expires: '2027-01-01T00:00:00.000Z',
            },
          ],
        },
        path: 'accepted.json',
      },
      now: NOW,
    });
    const vex = vexFromContract(withBaseline, { product: PRODUCT, now: NOW });
    expect(vex.statements[0]?.status).toBe('affected');
    expect(vex.statements[0]?.status_notes).toContain('accepted.json');
    expect(vex.statements[0]?.status_notes).toContain('accepted while the route is rewritten');
    // The note is about the exclusion and nothing else, and it says when the
    // exclusion stops: a consumer reading the statement later needs both.
    const note = vex.statements[0]?.status_notes ?? '';
    expect(note).toContain('expires 2027-01-01');
    expect(note).not.toContain('src/db.ts');
  });

  it('keeps the exclusion note on a statement that also has a location', async () => {
    // An under-investigation statement used to take the location note after the
    // exclusion note, so the document named a file where it had been about to
    // say the team had accepted the finding. The exclusion is the assertion an
    // auditor acts on, so it is the one that survives.
    const withBaseline = applySuppressions(await forState('unknown'), {
      baseline: {
        baseline: {
          schema: 'arniko.baseline/1',
          target: null,
          createdAt: NOW.toISOString(),
          entries: [
            {
              id: null,
              scanner: 'opengrep',
              rule: 'CVE-2021-44228',
              file: 'src/db.ts',
              line: 12,
              title: 'SQL injection',
              reason: 'accepted while the engine has no answer',
              acceptedBy: 'salik',
              acceptedAt: '2026-11-20T00:00:00.000Z',
              expires: null,
            },
          ],
        },
        path: 'accepted.json',
      },
      now: NOW,
    });
    const vex = vexFromContract(withBaseline, { product: PRODUCT, now: NOW });
    expect(vex.statements[0]?.status).toBe('under_investigation');
    expect(vex.statements[0]?.status_notes).toContain('Excluded by baseline accepted.json');
    expect(vex.statements[0]?.status_notes).not.toContain('src/db.ts');
  });

  it('writes a statement for every finding, including the ones a supplier refuted', async () => {
    const document = applySuppressions(await forState('present'), {
      vex: [{ path: 'supplier.json', reading: readVexDocument(VEX_TEXT, 'supplier.json') }],
      product: PRODUCT.purl,
      now: NOW,
    });
    const vex = vexFromContract(document, { product: PRODUCT, now: NOW });
    expect(vex.statements).toHaveLength(document.findings.length);
  });
});
