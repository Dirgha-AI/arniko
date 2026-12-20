/**
 * The ignore file: glob rules with a reason and an expiry.
 *
 * An ignore is an exclusion somebody signed, so these tests hold it to three
 * things: it matches what it says it matches, an excluded finding is still
 * counted, and an expired rule excludes nothing.
 */

import { describe, expect, it } from 'vitest';
import { IgnoreFileError, matchIgnores, parseIgnore } from '../../src/policy/ignore.js';
import { documentOf, finding } from './helpers.js';

const NOW = new Date('2026-12-19T12:00:00Z');

function ignoreFile(rules: unknown[]): string {
  return JSON.stringify({ schema: 'arniko.ignore/1', rules });
}

describe('reading an ignore file', () => {
  it('reads a rule with every field, and defaults the id from its index', () => {
    const ignore = parseIgnore(
      ignoreFile([
        { reason: 'fixtures', path: 'tests/**', severity: 'LOW', cve: 'cve-2021-44228' },
        { id: 'named', reason: 'vendor', path: 'vendor/**', expires: '2027-01-01T00:00:00Z' },
      ]),
      'ignore.json'
    );
    expect(ignore.rules[0]).toMatchObject({
      id: 'ignore#0',
      reason: 'fixtures',
      path: 'tests/**',
      severity: 'low',
      cve: 'CVE-2021-44228',
    });
    expect(ignore.rules[1]?.id).toBe('named');
  });

  it('refuses a rule with no reason: an exclusion has a reason or it is not one', () => {
    expect(() => parseIgnore(ignoreFile([{ path: 'tests/**' }]), 'ignore.json')).toThrow(IgnoreFileError);
    expect(() => parseIgnore(ignoreFile([{ path: 'tests/**' }]), 'ignore.json')).toThrow(/reason: required/);
  });

  it('refuses an expiry it cannot read, rather than never expiring', () => {
    expect(() => parseIgnore(ignoreFile([{ reason: 'x', expires: 'someday' }]), 'ignore.json')).toThrow(
      /expires: "someday" is not a date/
    );
  });

  it('refuses the wrong schema, an unknown field and a broken glob', () => {
    expect(() => parseIgnore('{"schema":"nope","rules":[]}', 'ignore.json')).toThrow(/schema: expected/);
    expect(() => parseIgnore(ignoreFile([{ reason: 'x', typo: true }]), 'ignore.json')).toThrow(/typo: unknown field/);
    expect(() => parseIgnore(ignoreFile([{ reason: 'x', path: 'tests/{a' }]), 'ignore.json')).toThrow(/unclosed/);
  });

  it('refuses a body that is not JSON', () => {
    expect(() => parseIgnore('not json', 'ignore.json')).toThrow(/not JSON/);
  });
});

describe('matching ignores', () => {
  it('matches a path glob, a rule wildcard and a scanner, and needs every condition present', () => {
    const ignore = parseIgnore(
      ignoreFile([{ reason: 'fixtures', path: 'tests/fixtures/**', rule: 'CWE-79*', scanner: 'arniko-secrets' }])
    );
    const hit = finding({ scanner: 'arniko-secrets', rule: 'CWE-798', file: 'tests/fixtures/key.ts' });
    const wrongDir = finding({ scanner: 'arniko-secrets', rule: 'CWE-798', file: 'src/key.ts' });
    const wrongRule = finding({ scanner: 'arniko-secrets', rule: 'CWE-89', file: 'tests/fixtures/key.ts' });
    const wrongScanner = finding({ scanner: 'trivy', rule: 'CWE-798', file: 'tests/fixtures/key.ts' });

    const outcome = matchIgnores(documentOf([hit, wrongDir, wrongRule, wrongScanner]), ignore, 'ignore.json', NOW);
    expect(outcome.applied.map((match) => match.finding.id)).toEqual([hit.id]);
  });

  it('keeps an excluded finding in the report and counts it, rather than dropping it', () => {
    const ignore = parseIgnore(ignoreFile([{ reason: 'fixtures', path: 'tests/**' }]));
    const excluded = finding({ file: 'tests/a.ts' });
    const outcome = matchIgnores(documentOf([excluded]), ignore, 'ignore.json', NOW);
    expect(outcome.applied).toHaveLength(1);
    expect(outcome.applied[0]?.finding).toBe(excluded);
    expect(outcome.applied[0]?.rule.reason).toBe('fixtures');
    expect(outcome.applied[0]?.source).toBe('ignore.json#0');
  });

  it('does not exclude a finding an earlier source already excluded', () => {
    const ignore = parseIgnore(ignoreFile([{ reason: 'fixtures', path: 'tests/**' }]));
    const suppressed = finding({
      file: 'tests/a.ts',
      suppression: {
        kind: 'baseline',
        source: 'baseline.json#0',
        reason: 'accepted',
        acceptedBy: null,
        recordedAt: NOW.toISOString(),
        expires: null,
      },
    });
    const outcome = matchIgnores(documentOf([suppressed]), ignore, 'ignore.json', NOW);
    expect(outcome.applied).toHaveLength(0);
    // The finding was already excluded, so the rule excludes nothing today and
    // is reported as such rather than as an exclusion that happened.
    expect(outcome.unmatched).toHaveLength(1);
  });

  it('re-activates a finding whose rule has expired, and says which rule expired', () => {
    const ignore = parseIgnore(
      ignoreFile([{ id: 'short-lived', reason: 'until the fix lands', path: 'tests/**', expires: '2026-12-01T00:00:00Z' }])
    );
    const findingInScope = finding({ file: 'tests/a.ts' });
    const outcome = matchIgnores(documentOf([findingInScope]), ignore, 'ignore.json', NOW);
    expect(outcome.applied).toHaveLength(0);
    expect(outcome.expired).toHaveLength(1);
    expect(outcome.expired[0]?.rule.id).toBe('short-lived');
    expect(outcome.expired[0]?.expires).toBe('2026-12-01T00:00:00Z');
  });

  it('lets a live rule exclude when an earlier rule for the same finding expired', () => {
    const ignore = parseIgnore(
      ignoreFile([
        { id: 'old', reason: 'expired', path: 'tests/**', expires: '2026-12-01T00:00:00Z' },
        { id: 'new', reason: 'still valid', path: 'tests/**' },
      ])
    );
    const outcome = matchIgnores(documentOf([finding({ file: 'tests/a.ts' })]), ignore, 'ignore.json', NOW);
    expect(outcome.applied).toHaveLength(1);
    expect(outcome.applied[0]?.rule.id).toBe('new');
    expect(outcome.expired.map((match) => match.rule.id)).toEqual(['old']);
  });

  it('reports a rule that excludes nothing', () => {
    const ignore = parseIgnore(ignoreFile([{ id: 'dead', reason: 'no match', path: 'nowhere/**' }]));
    const outcome = matchIgnores(documentOf([finding({ file: 'src/a.ts' })]), ignore, 'ignore.json', NOW);
    expect(outcome.unmatched).toEqual(['ignore.json#0 (dead) excludes nothing in this scan']);
  });
});
