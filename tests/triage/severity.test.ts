/**
 * Severity: one canonical answer per finding, with the evidence kept.
 *
 * The cases are the dialects the adapters actually emit, plus the two that
 * matter most: a CVSS vector wins over a word, and an unrecognised word is
 * `unknown` rather than a quiet `info`.
 */

import { describe, expect, it } from 'vitest';
import {
  assessSeverity,
  canonicalSeverityRank,
  severityForScanModel,
  severityFromLabel,
  severityFromSarifLevel,
  severityFromScore,
} from '../../src/triage/index.js';

describe('severity labels', () => {
  it('maps the synonyms the adapters emit', () => {
    expect(severityFromLabel('CRITICAL')).toBe('critical');
    expect(severityFromLabel('blocker')).toBe('critical');
    expect(severityFromLabel('High')).toBe('high');
    expect(severityFromLabel('ERROR')).toBe('high');
    expect(severityFromLabel('moderate')).toBe('medium');
    expect(severityFromLabel('Negligible')).toBe('low');
    expect(severityFromLabel('informational')).toBe('info');
  });

  it('keeps unknown unknown', () => {
    expect(severityFromLabel('Unknown')).toBe('unknown');
    expect(severityFromLabel('purple')).toBe('unknown');
    expect(severityFromLabel(undefined)).toBe('unknown');
    expect(severityFromLabel('')).toBe('unknown');
  });

  it('maps SARIF levels, and refuses a level it does not know', () => {
    expect(severityFromSarifLevel('error')).toBe('high');
    expect(severityFromSarifLevel('warning')).toBe('medium');
    expect(severityFromSarifLevel('note')).toBe('low');
    expect(severityFromSarifLevel('none')).toBe('info');
    expect(severityFromSarifLevel('fatal')).toBe('unknown');
  });

  it('maps scores on the CVSS bands and refuses numbers that are not scores', () => {
    expect(severityFromScore(9.8)).toBe('critical');
    expect(severityFromScore(7)).toBe('high');
    expect(severityFromScore(4)).toBe('medium');
    expect(severityFromScore(0.1)).toBe('low');
    expect(severityFromScore(0)).toBe('info');
    expect(severityFromScore(-1)).toBe('unknown');
    expect(severityFromScore(11)).toBe('unknown');
    expect(severityFromScore(Number.NaN)).toBe('unknown');
  });
});

describe('one assessment per finding', () => {
  it('prefers a CVSS vector over everything else and keeps the original', () => {
    const assessment = assessSeverity({
      cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
      severity: 'low',
      level: 'note',
    });
    expect(assessment.severity).toBe('critical');
    expect(assessment.source).toBe('cvss');
    expect(assessment.cvss?.baseScore).toBe(9.8);
    expect(assessment.original).toBe('low');
  });

  it('reads a v4 vector from the object the adapter carries', () => {
    const assessment = assessSeverity({
      cvss: { v4Vector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N' },
      severity: 'medium',
    });
    expect(assessment.severity).toBe('critical');
    expect(assessment.cvss?.version).toBe('4.0');
  });

  it('falls back to a numeric score, then a SARIF level, then a label', () => {
    expect(assessSeverity({ cvss: { v3Score: 5.5 }, severity: 'critical' })).toMatchObject({
      severity: 'medium',
      source: 'score',
    });
    expect(assessSeverity({ severity: 'whatever', level: 'warning' })).toMatchObject({
      severity: 'medium',
      source: 'sarif-level',
    });
    expect(assessSeverity({ severity: 'high' })).toMatchObject({ severity: 'high', source: 'label' });
    expect(assessSeverity({})).toMatchObject({ severity: 'unknown', source: 'unknown', original: null });
  });

  it('projects unknown onto the five-level model without losing it', () => {
    expect(severityForScanModel('Unknown')).toBe('info');
    expect(severityForScanModel('purple')).toBe('info');
    expect(severityForScanModel('critical')).toBe('critical');
    expect(severityForScanModel(9.8)).toBe('critical');
    expect(severityForScanModel('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N')).toBe('critical');
  });

  it('orders the canonical scale with unknown below info', () => {
    expect(canonicalSeverityRank('critical')).toBeGreaterThan(canonicalSeverityRank('high'));
    expect(canonicalSeverityRank('high')).toBeGreaterThan(canonicalSeverityRank('medium'));
    expect(canonicalSeverityRank('medium')).toBeGreaterThan(canonicalSeverityRank('low'));
    expect(canonicalSeverityRank('low')).toBeGreaterThan(canonicalSeverityRank('info'));
    expect(canonicalSeverityRank('info')).toBeGreaterThan(canonicalSeverityRank('unknown'));
  });
});
