/**
 * CycloneDX `analysis.state` names on the VEX status vocabulary (SAL-241).
 *
 * `statusOf` only knew the OpenVEX names, so every valid CycloneDX assertion
 * (`in_triage`, `exploitable`, `false_positive`, `resolved`) was silently
 * dropped as unrecognised.
 */

import { describe, expect, it } from 'vitest';
import { readVexDocument } from '../../src/vex/consume.js';

function cyclonedx(state: string): string {
  return JSON.stringify({
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    components: [{ 'bom-ref': 'pkg:npm/left-pad@1.0.0', purl: 'pkg:npm/left-pad@1.0.0' }],
    vulnerabilities: [
      {
        id: 'CVE-2024-1234',
        affects: [{ ref: 'pkg:npm/left-pad@1.0.0' }],
        analysis: { state },
      },
    ],
  });
}

describe('CycloneDX analysis.state mapping', () => {
  it.each([
    ['in_triage', 'under_investigation'],
    ['exploitable', 'affected'],
    ['false_positive', 'not_affected'],
    ['resolved', 'fixed'],
  ] as const)('maps %s to %s', (state, expected) => {
    const reading = readVexDocument(cyclonedx(state));
    expect(reading.statements).toHaveLength(1);
    expect(reading.statements[0]?.status).toBe(expected);
  });

  it('still refuses a state it does not know', () => {
    expect(() => readVexDocument(cyclonedx('maybe_later'))).toThrow(/analysis state/);
  });
});
