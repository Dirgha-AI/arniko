import { describe, it, expect } from 'vitest';
import { normaliseSeverity, severityRank, skippedResult, failedResult } from '../../src/scanners/contract.js';

describe('normaliseSeverity', () => {
  it('lowercases the upper-case labels a scanner may emit', () => {
    expect(normaliseSeverity('CRITICAL')).toBe('critical');
    expect(normaliseSeverity('High')).toBe('high');
    expect(normaliseSeverity('MEDIUM')).toBe('medium');
  });

  it('maps opengrep-style and grype-style labels onto the five-level scale', () => {
    expect(normaliseSeverity('ERROR')).toBe('high');
    expect(normaliseSeverity('WARNING')).toBe('medium');
    expect(normaliseSeverity('informational')).toBe('info');
    expect(normaliseSeverity('Negligible')).toBe('low');
    expect(normaliseSeverity('Unknown')).toBe('info');
  });

  it('maps a CVSS score to a level', () => {
    expect(normaliseSeverity(9.8)).toBe('critical');
    expect(normaliseSeverity(7.5)).toBe('high');
    expect(normaliseSeverity(5)).toBe('medium');
    expect(normaliseSeverity(2)).toBe('low');
  });

  it('treats anything unrecognised as info rather than inventing severity', () => {
    expect(normaliseSeverity(undefined)).toBe('info');
    expect(normaliseSeverity('')).toBe('info');
    expect(normaliseSeverity('purple')).toBe('info');
  });
});

describe('severityRank', () => {
  it('orders critical above high above medium above low above info', () => {
    expect(severityRank('critical')).toBeGreaterThan(severityRank('high'));
    expect(severityRank('high')).toBeGreaterThan(severityRank('medium'));
    expect(severityRank('medium')).toBeGreaterThan(severityRank('low'));
    expect(severityRank('low')).toBeGreaterThan(severityRank('info'));
  });
});

describe('scanner result helpers', () => {
  const target = { type: 'codebase' as const, identifier: '/tmp/target' };

  it('a skipped result carries a reason and no findings', () => {
    const result = skippedResult('trivy', target, new Date(), 'trivy CLI not found');
    expect(result.status).toBe('skipped');
    expect(result.findings).toEqual([]);
    expect(result.reason).toBe('trivy CLI not found');
  });

  it('a failed result carries an error and no findings', () => {
    const result = failedResult('bandit', target, new Date(), 'bandit exited with code 2');
    expect(result.status).toBe('failed');
    expect(result.findings).toEqual([]);
    expect(result.reason).toBe('bandit exited with code 2');
  });
});
