/**
 * Decomposable risk: the formula, the provenance of every factor, the SLA
 * classes and the scan aggregate.
 *
 * What the model promises: risk is base × reachability × exposure ×
 * exploitability × asset value; every factor says whether its value was
 * measured, configured or assumed; an unmeasured factor is 0.5 and never 0; a
 * medium finding in dead code ranks below a medium finding on an internet-facing
 * endpoint; the class is reported beside the severity; and the scan aggregate
 * rises with both severity and count. These tests fail if any of that stops
 * being true.
 */

import { describe, it, expect } from 'vitest';
import {
  BASE_BANDS,
  FACTOR_FLOOR,
  SLA_POLICY,
  UNKNOWN_FACTOR,
  classify,
  findingRisk,
  fixedReachability,
  rankFindings,
  scoreScan,
  slaDeadline,
  trendSince,
  type FindingRisk,
} from '../../src/scoring/index.js';

const contextFactors = (risk: FindingRisk) => [
  risk.reachability,
  risk.exposure,
  risk.exploitability,
  risk.assetValue,
];

describe('the formula', () => {
  // base × reachability × exposure × exploitability × asset value, to two
  // decimal places, for the cases a reader would check by hand.
  const cases: Array<{
    name: string;
    severity: string;
    context: Record<string, unknown>;
    score: number;
    sla: string;
  }> = [
    {
      name: 'nothing known at all',
      severity: 'critical',
      context: {},
      score: 0.59,
      sla: 'P2',
    },
    {
      name: 'exploited in production on the internet',
      severity: 'critical',
      context: { state: 'exploitable', exposure: 'internet', exploitability: 'kev', assetValue: 'production' },
      score: 9.5,
      sla: 'P0',
    },
    {
      name: 'reachable, internet-facing, staging',
      severity: 'high',
      context: { state: 'reachable', exposure: 'internet', assetValue: 'staging' },
      score: 1.2,
      sla: 'P1',
    },
    {
      name: 'reachable inside the network',
      severity: 'medium',
      context: { state: 'reachable', exposure: 'internal' },
      score: 0.44,
      sla: 'P2',
    },
    {
      name: 'code nothing can reach',
      severity: 'critical',
      context: { state: 'unreachable', exposure: 'unexposed' },
      score: 0.02,
      sla: 'P4',
    },
  ];

  for (const testCase of cases) {
    it(`scores ${testCase.name} at ${testCase.score} and ${testCase.sla}`, () => {
      const risk = findingRisk({ severity: testCase.severity, metadata: { risk: testCase.context } });

      expect(risk.score).toBe(testCase.score);
      expect(risk.sla).toBe(testCase.sla);
    });
  }

  it('multiplies decimal values and rounds to two places', () => {
    const risk = findingRisk({
      severity: 'low',
      metadata: { risk: { base: 4.2, reachability: 0.65, exposure: 0.7, exploitability: 0.3, assetValue: 0.4 } },
    });

    expect(risk.score).toBe(Math.round(4.2 * 0.65 * 0.7 * 0.3 * 0.4 * 100) / 100);
  });
});

describe('provenance', () => {
  it('marks every unmeasured factor as assumed at the 0.5 midpoint', () => {
    const risk = findingRisk({ severity: 'critical' });

    expect(risk.uncertain).toBe(true);
    for (const factor of contextFactors(risk)) {
      expect(factor.value).toBe(UNKNOWN_FACTOR);
      expect(factor.provenance).toBe('assumed');
      expect(factor.source).toBe('unknown');
    }
  });

  it('marks a declared band as the measurement behind it, with that measurement as evidence', () => {
    const risk = findingRisk({
      severity: 'high',
      metadata: {
        risk: {
          reachability: 'reachable',
          exposure: 'internet',
          exploitability: 'kev',
          assetValue: 'production',
        },
      },
    });

    expect(risk.reachability).toMatchObject({ value: 0.8, provenance: 'measured', source: 'graph' });
    expect(risk.exposure).toMatchObject({ value: 1.0, provenance: 'measured', source: 'deployment' });
    expect(risk.exploitability).toMatchObject({ value: 1.0, provenance: 'measured', source: 'kev' });
    expect(risk.assetValue).toMatchObject({ value: 1.0, provenance: 'configured', source: 'asset-inventory' });
    expect(risk.uncertain).toBe(false);
  });

  it('marks a base score the adapter measured as measured', () => {
    expect(findingRisk({ severity: 'critical' }).base).toMatchObject({
      value: BASE_BANDS.critical,
      provenance: 'measured',
      source: 'adapter-severity',
    });
    expect(findingRisk({ severity: 'critical', cvss: { v3Score: 9.8 } }).base).toMatchObject({
      value: 9.8,
      provenance: 'measured',
      source: 'cvss',
    });
    expect(findingRisk({ severity: 'critical', metadata: { cvssScore: 7.2 } }).base.value).toBe(7.2);
  });

  it('marks a bare number a caller declared as configured', () => {
    const risk = findingRisk({ severity: 'high', metadata: { risk: { exposure: 0.7 } } });

    expect(risk.exposure).toMatchObject({ value: 0.7, provenance: 'configured', source: 'operator' });
  });

  it('carries evidence a caller supplies for why a factor holds its value', () => {
    const risk = findingRisk({
      severity: 'high',
      metadata: { risk: { exposure: 'internet', evidence: { exposure: 'docker-compose.yml publishes 3000' } } },
    });

    expect(risk.exposure.evidence).toBe('docker-compose.yml publishes 3000');
  });

  it('names the reachability provider that answered', () => {
    const risk = findingRisk({ severity: 'high' });

    expect(risk.reachability.provenance).toBe('assumed');
    expect(risk.reachability.evidence).toContain('no reachability provider is configured');
  });

  it('lights up when a reachability provider answers', () => {
    const reachability = fixedReachability({ state: 'reachable', evidence: 'graph path a→b→sink' });
    const risk = findingRisk({ severity: 'high', file: '/repo/src/a.ts' }, { reachability });

    expect(risk.reachability).toMatchObject({ value: 0.8, provenance: 'measured', source: 'graph' });
    expect(risk.reachability.evidence).toBe('graph path a→b→sink');
    expect(risk.uncertain).toBe(true);
  });

  it('treats an uninterpretable band as assumed rather than inventing a value', () => {
    const risk = findingRisk({ severity: 'high', metadata: { risk: { exposure: 'the-internet-probably' } } });

    expect(risk.exposure).toMatchObject({ value: UNKNOWN_FACTOR, provenance: 'assumed' });
  });

  it('never lets a factor reach zero, whichever way it is declared', () => {
    const risk = findingRisk({
      severity: 'critical',
      metadata: { risk: { reachability: 'unreachable', exposure: 0, assetValue: -4 } },
    });

    for (const factor of contextFactors(risk)) {
      expect(factor.value).toBeGreaterThan(0);
    }
    expect(risk.reachability.value).toBe(FACTOR_FLOOR);
    expect(risk.exposure.value).toBe(FACTOR_FLOOR);
    expect(risk.assetValue.value).toBe(FACTOR_FLOOR);
    expect(risk.score).toBeGreaterThan(0);
  });

  it('reads KEV and EPSS from adapter metadata', () => {
    expect(findingRisk({ severity: 'high', metadata: { kev: true } }).exploitability).toMatchObject({
      value: 1.0,
      source: 'kev',
      provenance: 'measured',
    });
    expect(findingRisk({ severity: 'high', metadata: { epss: 0.42 } }).exploitability.source).toBe('epss');
    expect(findingRisk({ severity: 'high', metadata: { epss: 0.01 } }).exploitability.provenance).toBe('assumed');
  });
});

describe('SLA classes', () => {
  const sla = (severity: string, context: Record<string, unknown>) =>
    findingRisk({ severity, metadata: { risk: context } }).sla;

  it('puts an exploitable internet-facing production finding in P0', () => {
    expect(sla('critical', { state: 'exploitable', exposure: 'internet', assetValue: 'production' })).toBe('P0');
  });

  it('puts a reachable internet-facing finding in P1, staging or not', () => {
    expect(sla('high', { state: 'reachable', exposure: 'internet' })).toBe('P1');
    expect(sla('high', { state: 'reachable', exposure: 'internet', assetValue: 'staging' })).toBe('P1');
  });

  it('puts a reachable internal finding, or a present high one, in P2', () => {
    expect(sla('high', { state: 'reachable', exposure: 'internal' })).toBe('P2');
    expect(sla('high', { state: 'present' })).toBe('P2');
  });

  it('puts a present medium finding in P3', () => {
    expect(sla('medium', { state: 'present' })).toBe('P3');
  });

  it('tracks an unreachable finding, or one with no deployment, without a deadline', () => {
    expect(sla('critical', { state: 'unreachable', exposure: 'internet' })).toBe('P4');
    expect(sla('critical', { state: 'reachable', exposure: 'unexposed' })).toBe('P4');
  });

  it('tracks an informational finding rather than scheduling it', () => {
    expect(sla('info', { state: 'reachable', exposure: 'internet' })).toBe('P4');
  });

  it('excludes a finding the stack rules out, and does not score it as risk', () => {
    const risk = findingRisk({ severity: 'critical', metadata: { risk: { state: 'not_applicable' } } });

    expect(risk.sla).toBe('excluded');
    expect(risk.score).toBe(0);
  });

  it('walks the class boundaries in both directions', () => {
    // Only exposure separates P1 from P2 below the P0 line.
    expect(classify(9, 1.0, 1.0, 0.4, 'exploitable')).toBe('P1');
    expect(classify(9, 1.0, 0.7, 1.0, 'exploitable')).toBe('P2');
    // A high base is what moves a present finding from P3 to P2.
    expect(classify(7, 0.4, 0.5, 0.5, 'present')).toBe('P2');
    expect(classify(6.9, 0.4, 0.5, 0.5, 'present')).toBe('P3');
    // No deployment found outranks a high base.
    expect(classify(9.5, 1.0, 0.1, 1.0, 'exploitable')).toBe('P4');
  });

  it('publishes triage and remediation windows per class', () => {
    expect(SLA_POLICY.P0).toMatchObject({ triageHours: 4, fixHours: 168 });
    expect(SLA_POLICY.P1).toMatchObject({ triageHours: 24, fixHours: 720 });
    expect(SLA_POLICY.P2).toMatchObject({ triageHours: 120, fixHours: 2160 });
    expect(SLA_POLICY.P3).toMatchObject({ triageHours: 720, fixHours: 4320 });
    expect(SLA_POLICY.P4).toMatchObject({ triageHours: null, fixHours: null });
    expect(SLA_POLICY.excluded).toMatchObject({ triageHours: null, fixHours: null });
  });

  it('turns a class into a deadline, or null where there is none', () => {
    const from = new Date('2026-01-01T00:00:00.000Z');

    expect(slaDeadline('P0', from)?.toISOString()).toBe('2026-01-01T04:00:00.000Z');
    expect(slaDeadline('P1', from, 'fix')?.toISOString()).toBe('2026-01-31T00:00:00.000Z');
    expect(slaDeadline('P4', from)).toBeNull();
    expect(slaDeadline('excluded', from, 'fix')).toBeNull();
  });
});

describe('scoreScan', () => {
  it('reports zero, no level and no class for a clean scan', () => {
    expect(scoreScan([])).toEqual({
      score: 0,
      level: 'none',
      counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      sla: 'none',
      bySla: { P0: 0, P1: 0, P2: 0, P3: 0, P4: 0, excluded: 0 },
    });
  });

  it('rises with count as well as severity', () => {
    const one = scoreScan([{ severity: 'critical' }]);
    const two = scoreScan([{ severity: 'critical' }, { severity: 'critical' }]);

    expect(one.score).toBe(6);
    expect(two.score).toBe(11);
    expect(two.score).toBeGreaterThan(one.score);
  });

  it('scores a fully measured finding far above an unknown one', () => {
    const measured = scoreScan([
      {
        severity: 'critical',
        metadata: {
          risk: {
            state: 'exploitable',
            exposure: 'internet',
            exploitability: 'kev',
            assetValue: 'production',
          },
        },
      },
    ]);
    const unknown = scoreScan([{ severity: 'critical' }]);

    expect(measured.score).toBe(95);
    expect(measured.score).toBeGreaterThan(unknown.score);
  });

  it('counts every severity and class it was given, and reports the worst class', () => {
    const result = scoreScan([
      { severity: 'critical', metadata: { risk: { state: 'exploitable', exposure: 'internet', assetValue: 'production' } } },
      { severity: 'medium', metadata: { risk: { state: 'present' } } },
      { severity: 'info' },
      { severity: 'low', metadata: { risk: { state: 'not_applicable' } } },
    ]);

    expect(result.counts).toEqual({ critical: 1, high: 0, medium: 1, low: 1, info: 1 });
    expect(result.bySla).toEqual({ P0: 1, P1: 0, P2: 0, P3: 1, P4: 1, excluded: 1 });
    expect(result.sla).toBe('P0');
    expect(result.level).toBe('critical');
  });

  it('leaves an excluded finding out of the score but not out of the counts', () => {
    const excludedOnly = scoreScan([
      { severity: 'critical', metadata: { risk: { state: 'not_applicable' } } },
      { severity: 'critical', metadata: { risk: { state: 'not_applicable' } } },
    ]);

    expect(excludedOnly.score).toBe(0);
    expect(excludedOnly.sla).toBe('none');
    expect(excludedOnly.bySla.excluded).toBe(2);
  });

  it('treats a finding an exclusion rule removed as excluded risk', () => {
    const excludedOnly = scoreScan([
      { severity: 'high', exclusion: { kind: 'exclusion_rule', ref: 'dev-dependency' } },
      { severity: 'high', state: 'not_applicable' },
    ]);

    expect(excludedOnly.score).toBe(0);
    expect(excludedOnly.sla).toBe('none');
    expect(excludedOnly.bySla.excluded).toBe(2);
  });

  it('applies scan-level context to every finding', () => {
    const finding = { severity: 'critical' as const };
    const without = scoreScan([finding]);
    const withAsset = scoreScan([finding], { assetValue: 'production' });

    expect(withAsset.score).toBeGreaterThan(without.score);
  });
});

describe('rankFindings', () => {
  it('orders by decomposed risk, not by the severity label', () => {
    const ranked = rankFindings([
      {
        severity: 'medium',
        title: 'dead code',
        tool: 'opengrep',
        metadata: { risk: { state: 'unreachable', exposure: 'unexposed', assetValue: 'scratch' } },
      },
      {
        severity: 'medium',
        title: 'exposed service',
        tool: 'opengrep',
        metadata: { risk: { state: 'reachable', exposure: 'internet', assetValue: 'production' } },
      },
    ]);

    expect(ranked.map((finding) => finding.title)).toEqual(['exposed service', 'dead code']);
  });

  it('breaks ties deterministically by severity, tool, file, line, then title', () => {
    const ranked = rankFindings([
      { severity: 'high', tool: 'trivy', title: 'b', file: '/b', line: 2 },
      { severity: 'high', tool: 'opengrep', title: 'a', file: '/a', line: 9 },
      { severity: 'high', tool: 'trivy', title: 'a', file: '/a', line: 1 },
      { severity: 'high', tool: 'trivy', title: 'a', file: '/a', line: 1 },
    ]);

    expect(ranked.map((finding) => `${finding.tool}:${finding.file}:${finding.line}`)).toEqual([
      'opengrep:/a:9',
      'trivy:/a:1',
      'trivy:/a:1',
      'trivy:/b:2',
    ]);
  });

  it('separates a critical from a high when their context is the same', () => {
    const ranked = rankFindings([
      { severity: 'high', title: 'a' },
      { severity: 'critical', title: 'b' },
      { severity: 'low', title: 'c' },
    ]);

    expect(ranked.map((finding) => finding.severity)).toEqual(['critical', 'high', 'low']);
  });

  it('does not mutate the array it was given', () => {
    const input = [{ severity: 'low', title: 'b' }, { severity: 'critical', title: 'a' }];

    const ranked = rankFindings(input);

    expect(ranked[0]?.title).toBe('a');
    expect(input[0]?.title).toBe('b');
  });
});

describe('trendSince', () => {
  it('has no trend without a previous score', () => {
    expect(trendSince(null, 40)).toBe('stable');
  });

  it('ignores movements of five points or less', () => {
    expect(trendSince(40, 35)).toBe('stable');
    expect(trendSince(40, 45)).toBe('stable');
  });

  it('names a real movement', () => {
    expect(trendSince(40, 30)).toBe('improving');
    expect(trendSince(40, 50)).toBe('worsening');
  });
});
