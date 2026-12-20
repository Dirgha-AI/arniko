/**
 * VEX in the aggregate: a refutation marks a finding and never removes it.
 *
 * The two document shapes a supplier actually sends are read through
 * `src/vex/consume.ts`; what is tested here is what the statement does to a run,
 * and the one thing it must never do: make a finding disappear from the count.
 */

import { describe, expect, it } from 'vitest';
import { readVexDocument } from '../../src/vex/consume.js';
import { applyVex, type VexInput } from '../../src/aggregate/vex.js';
import { makeFinding, makeRun } from './fixtures.js';

const NOW = new Date('2026-12-19T00:00:00.000Z');

const OPENVEX = JSON.stringify({
  '@context': 'https://openvex.dev/ns/v0.2.0',
  '@id': 'https://supplier.invalid/vex/1',
  author: 'Supplier',
  timestamp: '2026-12-01T00:00:00Z',
  statements: [
    {
      vulnerability: { name: 'CVE-2024-1234' },
      products: [{ '@id': 'pkg:npm/left-pad@1.0.0' }],
      status: 'not_affected',
      justification: 'code_not_reachable',
      impact_statement: 'The vulnerable function is never called.',
    },
    {
      vulnerability: { name: 'CWE-79' },
      status: 'not_affected',
      justification: 'code_not_reachable',
    },
    {
      vulnerability: { name: 'CVE-2024-9999' },
      status: 'not_affected',
      justification: 'code_not_reachable',
    },
    {
      vulnerability: { name: 'CVE-2024-2222' },
      status: 'fixed',
      action_statement: 'Upgraded in the next release.',
    },
  ],
});

const CYCLONEDX = JSON.stringify({
  bomFormat: 'CycloneDX',
  specVersion: '1.5',
  serialNumber: 'urn:uuid:00000000-0000-0000-0000-000000000000',
  components: [{ 'bom-ref': 'pkg:npm/left-pad@1.0.0', purl: 'pkg:npm/left-pad@1.0.0' }],
  vulnerabilities: [
    {
      id: 'CVE-2024-1234',
      affects: [{ ref: 'pkg:npm/left-pad@1.0.0' }],
      analysis: {
        state: 'not_affected',
        justification: 'code_not_reachable',
        detail: 'Not called from any entry point.',
        timestamp: '2026-12-02T00:00:00Z',
      },
    },
  ],
});

function input(path: string, text: string): VexInput {
  return { path, reading: readVexDocument(text, path) };
}

function sampleRun() {
  return makeRun('run_1', [
    makeFinding({
      id: 'agg_0000000000000001',
      ruleId: 'CVE-2024-1234',
      title: 'Prototype pollution',
      message: 'lodash is vulnerable',
      package: 'pkg:npm/left-pad@1.0.0',
      severity: 'high',
    }),
    makeFinding({
      id: 'agg_0000000000000002',
      ruleId: 'CVE-2024-1234',
      title: 'Prototype pollution',
      message: 'another package, same advisory',
      package: 'pkg:npm/other@2.0.0',
      severity: 'high',
    }),
    makeFinding({
      id: 'agg_0000000000000003',
      ruleId: 'CWE-79',
      title: 'Cross-site scripting',
      message: 'user input reaches HTML',
      package: null,
      severity: 'medium',
    }),
  ]);
}

describe('applying VEX to a run', () => {
  it('suppresses by vulnerability and product, and keeps every finding', () => {
    const run = sampleRun();
    const { run: after, accounting } = applyVex(run, [input('supplier.openvex.json', OPENVEX)], { now: NOW });

    expect(after.findings).toHaveLength(3);
    expect(after.summary).toMatchObject({ total: 3, suppressed: 2, actionable: 1 });

    const first = after.findings.find((finding) => finding.id === 'agg_0000000000000001')!;
    expect(first.suppressed).toBe(true);
    expect(first.suppressions[0]).toMatchObject({
      kind: 'vex',
      status: 'not_affected',
      vulnerabilityId: 'CVE-2024-1234',
      product: 'pkg:npm/left-pad@1.0.0',
      justification: 'code_not_reachable',
      recordedAt: '2026-12-01T00:00:00.000Z',
    });

    // The statement names a product the finding is not in, so it excludes nothing.
    const second = after.findings.find((finding) => finding.id === 'agg_0000000000000002')!;
    expect(second.suppressed).toBe(false);

    // A statement that names no product restricts nothing.
    const third = after.findings.find((finding) => finding.id === 'agg_0000000000000003')!;
    expect(third.suppressed).toBe(true);

    expect(accounting.documents[0]).toMatchObject({ statements: 4, matched: 2, suppressed: 2, ignored: 1 });
    expect(accounting.ignored.some((entry) => entry.reason.includes('names a product'))).toBe(true);
    expect(accounting.ignored.some((entry) => entry.reason.includes('CVE-2024-9999 excluded nothing') || entry.reason.includes('excluded nothing'))).toBe(true);
  });

  it('does not modify the input run', () => {
    const run = sampleRun();
    applyVex(run, [input('supplier.openvex.json', OPENVEX)], { now: NOW });
    expect(run.findings.every((finding) => !finding.suppressed)).toBe(true);
    expect(run.summary.suppressed).toBe(0);
  });

  it('reads a CycloneDX VEX document through the same statement shape', () => {
    const { run: after, accounting } = applyVex(sampleRun(), [input('supplier.cdx.json', CYCLONEDX)], { now: NOW });
    expect(after.summary.suppressed).toBe(1);
    const suppressed = after.findings.find((finding) => finding.suppressed)!;
    expect(suppressed.id).toBe('agg_0000000000000001');
    expect(suppressed.suppressions[0]).toMatchObject({
      product: 'pkg:npm/left-pad@1.0.0',
      justification: 'code_not_reachable',
      recordedAt: '2026-12-02T00:00:00.000Z',
    });
    expect(accounting.withoutJustification).toBe(0);
  });

  it('does not let `fixed` or `affected` suppress anything', () => {
    const fixed = JSON.stringify({
      '@context': 'openvex.dev',
      statements: [{ vulnerability: { name: 'CVE-2024-1234' }, status: 'fixed', action_statement: 'upgraded' }],
    });
    const { run: after } = applyVex(sampleRun(), [input('fixed.json', fixed)], { now: NOW });
    expect(after.summary.suppressed).toBe(0);
    expect(after.findings.every((finding) => !finding.suppressed)).toBe(true);
  });

  it('matches a statement product against --vex-product when the finding has no package', () => {
    const statement = JSON.stringify({
      '@context': 'openvex.dev',
      statements: [
        { vulnerability: { name: 'CWE-79' }, products: [{ '@id': 'pkg:npm/product-x@1' }], status: 'not_affected', justification: 'code_not_reachable' },
      ],
    });
    const run = makeRun('run_1', [makeFinding({ id: 'agg_1', ruleId: 'CWE-79', package: null })]);

    const without = applyVex(run, [input('vex.json', statement)], { now: NOW });
    expect(without.run.summary.suppressed).toBe(0);
    expect(without.accounting.ignored[0]?.reason).toMatch(/no --vex-product/);

    const withProduct = applyVex(run, [input('vex.json', statement)], { now: NOW, product: 'pkg:npm/product-x@1' });
    expect(withProduct.run.summary.suppressed).toBe(1);
  });

  it('counts a suppression without a justification rather than pretending it had one', () => {
    const bare = JSON.stringify({
      '@context': 'openvex.dev',
      statements: [{ vulnerability: { name: 'CVE-2024-1234' }, status: 'not_affected' }],
    });
    const { run: after, accounting } = applyVex(sampleRun(), [input('bare.json', bare)], { now: NOW });
    expect(after.summary.suppressed).toBe(2);
    expect(accounting.withoutJustification).toBe(2);
  });
});
