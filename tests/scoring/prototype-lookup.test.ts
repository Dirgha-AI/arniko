/**
 * Prototype-chain keys are not band names (SAL-241).
 *
 * A band table is a plain object, so `bands['constructor']` and `bands['toString']`
 * resolve to inherited functions. Spread into a factor they produced
 * `{value: undefined}` and a NaN score; in `severityFromLabel` they returned the
 * `Object` constructor instead of `'unknown'`.
 */

import { describe, expect, it } from 'vitest';
import {
  BASE_BANDS,
  REACHABILITY_BANDS,
  UNKNOWN_FACTOR,
  findingRisk,
  fixedReachability,
  resolveFactor,
} from '../../src/scoring/index.js';
import { severityFromLabel, severityFromSarifLevel } from '../../src/triage/index.js';

describe('prototype-chain keys in lookup tables', () => {
  it('severity labels and SARIF levels refuse inherited keys', () => {
    expect(severityFromLabel('constructor')).toBe('unknown');
    expect(severityFromLabel('toString')).toBe('unknown');
    expect(severityFromLabel('__proto__')).toBe('unknown');
    expect(severityFromSarifLevel('constructor')).toBe('unknown');
  });

  it('resolveFactor ignores an inherited band name and assumes the unknown factor', () => {
    const factor = resolveFactor('constructor', REACHABILITY_BANDS);
    expect(factor.value).toBe(UNKNOWN_FACTOR);
    expect(factor.provenance).toBe('assumed');
  });

  it('a declared base named after an inherited key falls back to the finding severity', () => {
    const risk = findingRisk({
      tool: 'semgrep',
      severity: 'high',
      title: 't',
      metadata: { risk: { base: 'constructor' } },
    });
    expect(risk.base.value).toBe(BASE_BANDS.high);
    expect(Number.isFinite(risk.score)).toBe(true);
  });

  it('a provider verdict named after an inherited key uses the unknown reachability band', () => {
    const risk = findingRisk(
      { tool: 'semgrep', severity: 'medium', title: 't' },
      { reachability: fixedReachability({ state: 'toString' as never, evidence: 'e' }) }
    );
    expect(risk.reachability.value).toBe(UNKNOWN_FACTOR);
    expect(Number.isFinite(risk.score)).toBe(true);
  });
});
