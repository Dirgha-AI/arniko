import { describe, expect, it } from 'vitest';
import { sarifFromContract } from '../../src/contract/sarif.js';
import type { SarifDocument, SarifResult } from '../../src/contract/sarif.js';
import { contractFixture, sarifFixture } from './fixtures.js';

function resultForTitle(sarif: SarifDocument, title: string): SarifResult {
  const result = sarif.runs[0]?.results.find((entry) => entry.message.text.startsWith(`${title}:`));
  expect(result, `no result for ${title}`).toBeDefined();
  return result as SarifResult;
}

describe('SARIF suppressions', () => {
  const sarif = sarifFixture('suppressed');

  it('projects baseline, inline, VEX and policy suppressions with justification and properties', () => {
    const baseline = resultForTitle(sarif, 'Path traversal');
    expect(baseline.suppressions).toEqual([
      {
        kind: 'external',
        justification:
          'accepted.json#0 on 2026-11-20T09:00:00.000Z: the parameter is validated by the router before it reaches readFile',
        properties: {
          'arniko/suppressionKind': 'external',
          'arniko/suppressionSource': 'accepted.json#0',
          'arniko/suppressionExpires': '2027-02-01T00:00:00.000Z',
        },
      },
    ]);

    const inline = resultForTitle(sarif, 'Hard-coded password');
    expect(inline.suppressions).toEqual([
      {
        kind: 'inSource',
        justification:
          'src/inline.ts:5 on 2026-11-24T10:00:00.000Z: the fixture password never leaves the test',
        properties: {
          'arniko/suppressionKind': 'inSource',
          'arniko/suppressionSource': 'src/inline.ts:5',
          'arniko/suppressionExpires': null,
        },
      },
    ]);

    const vex = resultForTitle(sarif, 'Vulnerable dependency');
    expect(vex.suppressions?.[0]?.kind).toBe('external');
    expect(vex.suppressions?.[0]?.justification).toContain('not_affected');
    expect(vex.suppressions?.[0]?.justification).toContain('vulnerable_code_not_in_execute_path');
    expect(vex.suppressions?.[0]?.properties).toMatchObject({
      'arniko/suppressionKind': 'external',
      'arniko/suppressionSource': 'openvex:https://supplier.example/vex/lodash-2021.json/0',
      'arniko/suppressionExpires': null,
    });

    const policy = resultForTitle(sarif, 'Excluded generated code');
    expect(policy.suppressions).toEqual([
      {
        kind: 'external',
        justification: 'excluded by policy:exclude-generated',
        properties: {
          'arniko/suppressionKind': 'external',
          'arniko/suppressionSource': 'policy:exclude-generated',
          'arniko/suppressionExpires': null,
        },
      },
    ]);
  });

  it('never suppresses unreachable or unknown findings', () => {
    const unreachable = resultForTitle(sarif, 'Unreachable weak hash');
    expect(unreachable.properties?.['arniko/state']).toBe('unreachable');
    expect(unreachable.suppressions).toBeUndefined();

    const unknown = resultForTitle(sarif, 'Unknown path traversal');
    expect(unknown.properties?.['arniko/state']).toBe('unknown');
    expect(unknown.suppressions).toBeUndefined();
  });

  it('emits no suppressions at all when the mode is none', () => {
    const document = contractFixture('suppressed');
    const none = sarifFromContract(document, { suppressions: 'none', toolVersion: '0.2.1' });
    for (const result of none.runs[0]?.results ?? []) {
      expect(result.suppressions).toBeUndefined();
    }
    expect(JSON.stringify(none)).not.toContain('"suppressions"');
    // The state still travels so the finding stays visible and explainable.
    expect(resultForTitle(none, 'Excluded generated code').properties?.['arniko/state']).toBe('not_applicable');
  });

  it('uses only the SARIF suppression kinds the schema allows', () => {
    for (const result of sarif.runs[0]?.results ?? []) {
      for (const suppression of result.suppressions ?? []) {
        expect(['inSource', 'external']).toContain(suppression.kind);
        expect((suppression.justification ?? '').length).toBeGreaterThan(0);
        expect(suppression.properties).toHaveProperty('arniko/suppressionKind');
        expect(suppression.properties).toHaveProperty('arniko/suppressionSource');
        expect(suppression.properties).toHaveProperty('arniko/suppressionExpires');
      }
    }
  });
});
