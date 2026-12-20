/**
 * Fingerprints and ids: what identifies a finding, and what must not.
 *
 * The properties that matter are the ones a rerun depends on: the same finding
 * keeps its id when messages change or the report is reordered, and a secret
 * never appears in a key.
 */

import { describe, expect, it } from 'vitest';
import {
  assignStableIds,
  classifyFinding,
  fingerprintFinding,
  normalisePath,
  normaliseRule,
  secretDigest,
  stableFindingId,
} from '../../src/triage/index.js';
import { finding } from './fixtures.js';

describe('classifying a finding', () => {
  it('reads the tool, the category and the metadata', () => {
    expect(classifyFinding(finding({ tool: 'gitleaks', title: 'a' }))).toBe('secret');
    expect(classifyFinding(finding({ tool: 'trufflehog', title: 'a' }))).toBe('secret');
    expect(classifyFinding(finding({ tool: 'trivy', title: 'a' }))).toBe('vulnerability');
    expect(classifyFinding(finding({ tool: 'grype', title: 'a' }))).toBe('vulnerability');
    expect(classifyFinding(finding({ tool: 'opengrep', title: 'a' }))).toBe('sast');
    expect(classifyFinding(finding({ tool: 'bandit', title: 'a' }))).toBe('sast');
    expect(classifyFinding(finding({ tool: 'checkov', title: 'a' }))).toBe('iac');
    expect(classifyFinding(finding({ tool: 'syft', title: 'a' }))).toBe('sbom');
    expect(classifyFinding(finding({ tool: 'arniko-iac', title: 'a' }))).toBe('iac');
    expect(classifyFinding(finding({ tool: 'custom', title: 'a', category: 'secret' }))).toBe('secret');
    expect(classifyFinding(finding({ tool: 'custom', title: 'a', category: 'misconfiguration' }))).toBe('iac');
    expect(classifyFinding(finding({ tool: 'custom', title: 'a', metadata: { cve: 'CVE-2020-1' } }))).toBe('vulnerability');
    expect(classifyFinding(finding({ tool: 'custom', title: 'a' }))).toBe('other');
  });
});

describe('normalising the parts', () => {
  it('makes a path relative to the scan root and POSIX everywhere', () => {
    expect(normalisePath('./src/./app.ts')).toBe('src/app.ts');
    expect(normalisePath('src//app.ts')).toBe('src/app.ts');
    expect(normalisePath('src\\app.ts')).toBe('src/app.ts');
    expect(normalisePath('/home/dev/repo/src/app.ts', '/home/dev/repo')).toBe('src/app.ts');
    expect(normalisePath('/home/dev/repo/src/app.ts', '/home/dev/repo/')).toBe('src/app.ts');
    expect(normalisePath('/tmp/other/src/app.ts', '/home/dev/repo')).toBe('/tmp/other/src/app.ts');
  });

  it('puts advisory and weakness ids in one case', () => {
    expect(normaliseRule('cve-2020-8203')).toBe('CVE-2020-8203');
    expect(normaliseRule('CVE_2020_8203')).toBe('CVE-2020-8203');
    expect(normaliseRule('cwe-89')).toBe('CWE-89');
    expect(normaliseRule('ghsa-jf85-cpcp-j695')).toBe('GHSA-JF85-CPCP-J695');
    expect(normaliseRule('CKV_AWS_20')).toBe('CKV_AWS_20');
  });
});

describe('secrets', () => {
  it('digests a value and never returns it', () => {
    const withValue = finding({ tool: 'gitleaks', title: 'key', metadata: { secret: 'AKIAIOSFODNN7EXAMPLE' } });
    const digest = secretDigest(withValue);
    expect(digest).toMatch(/^[0-9a-f]{64}$/);
    expect(digest).not.toContain('AKIAIOSFODNN7EXAMPLE');
    expect(JSON.stringify(fingerprintFinding(withValue))).not.toContain('AKIAIOSFODNN7EXAMPLE');
  });

  it('gives the same secret the same digest and different secrets different ones', () => {
    const one = finding({ tool: 'gitleaks', title: 'key', metadata: { secret: 'secret-one' } });
    const oneAgain = finding({ tool: 'trufflehog', title: 'other title', metadata: { secret: 'secret-one' } });
    const two = finding({ tool: 'gitleaks', title: 'key', metadata: { secret: 'secret-two' } });
    expect(secretDigest(one)).toBe(secretDigest(oneAgain));
    expect(secretDigest(one)).not.toBe(secretDigest(two));
  });

  it('prefers an adapter-supplied hash over the redacted text', () => {
    const hashed = finding({ tool: 'gitleaks', title: 'key', evidence: 'AKIA…MPLE', metadata: { secretHash: 'sha256:abcd' } });
    const other = finding({ tool: 'gitleaks', title: 'key', evidence: 'different text', metadata: { secretHash: 'sha256:abcd' } });
    expect(secretDigest(hashed)).toBe(secretDigest(other));
  });
});

describe('identity', () => {
  const base = finding({
    tool: 'opengrep', title: 'SQL injection', ruleId: 'r.sqli',
    file: 'src/db.ts', line: 10, cwe: 'CWE-89', evidence: 'execute(q)',
  });

  it('does not depend on the message or the input order', () => {
    expect(stableFindingId({ ...base, message: 'one wording' })).toBe(stableFindingId({ ...base, message: 'another wording' }));
  });

  it('does depend on the rule, the file and the line', () => {
    const id = stableFindingId(base);
    expect(stableFindingId({ ...base, ruleId: 'r.other' })).not.toBe(id);
    expect(stableFindingId({ ...base, file: 'src/other.ts' })).not.toBe(id);
    expect(stableFindingId({ ...base, line: 11 })).not.toBe(id);
  });

  it('is the same for a checkout at another root', () => {
    const absolute = { ...base, file: '/home/dev/repo/src/db.ts' };
    const relative = { ...base, file: 'src/db.ts' };
    expect(fingerprintFinding(absolute, { root: '/home/dev/repo' }).key).toBe(fingerprintFinding(relative).key);
    expect(fingerprintFinding({ ...base, file: '/tmp/x/repo/src/db.ts' }, { root: '/tmp/x/repo' }).key).toBe(
      fingerprintFinding(relative).key,
    );
  });
});

describe('id assignment', () => {
  const shared = finding({
    tool: 'opengrep', title: 'same identity', ruleId: 'r.one',
    file: 'src/a.ts', line: 1, evidence: 'snippet',
  });
  const entries = [
    { ...shared, message: 'first' },
    { ...shared, message: 'second' },
    { ...shared, message: 'third' },
  ];

  it('disambiguates findings with one identity by content, not by position', () => {
    const ids = assignStableIds(entries);
    const reversed = assignStableIds([...entries].reverse());
    const byMessage = new Map(entries.map((entry, index) => [entry.message, ids[index]]));
    const byMessageReversed = new Map([...entries].reverse().map((entry, index) => [entry.message, reversed[index]]));
    expect(byMessageReversed).toEqual(byMessage);
    expect(new Set(ids).size).toBe(3);
  });

  it('gives truly identical findings the same multiset of ids in any order', () => {
    const identical = [shared, shared, shared];
    const ids = assignStableIds(identical);
    const reversed = assignStableIds([...identical].reverse());
    expect([...ids].sort()).toEqual([...reversed].sort());
    expect(new Set(ids).size).toBe(3);
  });
});
