/**
 * Run builders shared by the aggregate tests.
 *
 * A finding is a whole record, so a test that only cares about one field would
 * otherwise write fifteen lines of boilerplate and drift from the type. The
 * defaults are deliberately boring; every test overrides what it is about.
 */

import { summarise, type AggregateFinding, type AggregateRun } from '../../src/aggregate/types.js';

let counter = 0;

export function makeFinding(overrides: Partial<AggregateFinding> = {}): AggregateFinding {
  counter += 1;
  const base: AggregateFinding = {
    id: `agg_${counter.toString(16).padStart(16, '0')}`,
    ruleId: 'CWE-79',
    title: 'Cross-site scripting',
    message: 'user input reaches HTML',
    severity: 'medium',
    level: 'warning',
    location: { file: 'src/app.ts', line: 10, column: null },
    package: null,
    fix: null,
    fingerprints: {},
    suppressions: [],
    suppressed: false,
  };
  const merged = { ...base, ...overrides };
  return { ...merged, suppressed: overrides.suppressed ?? merged.suppressions.length > 0 };
}

export function makeRun(
  id: string,
  findings: AggregateFinding[],
  overrides: Partial<AggregateRun> = {},
): AggregateRun {
  const merged: AggregateRun = {
    id,
    createdAt: '2026-12-19T00:00:00.000Z',
    format: 'sarif',
    source: null,
    producers: [{ name: 'scanner', version: '1', informationUri: null }],
    complete: true,
    incompleteness: [],
    findings,
    summary: summarise(findings),
    ...overrides,
  };
  return { ...merged, summary: summarise(merged.findings) };
}
