/**
 * Version ordering, per ecosystem.
 *
 * These are the assertions a wrong comparator fails: a prerelease that sorts
 * above its release, a Go range written without the `v` prefix, a PEP 440
 * developmental release that string-comparison puts in the wrong place. Every
 * case here is a real spelling from the advisory fixtures or a registry.
 */

import { describe, expect, it } from 'vitest';
import { compareVersions, isComparable, versionsEqual, VersionParseError } from '../../src/dependencies/versions/index.js';
import { scoreCvssV3, severityFromScore } from '../../src/dependencies/database/cvss.js';

describe('semver ordering', () => {
  it('orders numeric release parts, not strings', () => {
    expect(compareVersions('npm', '4.17.9', '4.17.15')).toBe(-1);
    expect(compareVersions('npm', '10.0.0', '9.9.9')).toBe(1);
    expect(compareVersions('npm', '4.17.15', '4.17.15')).toBe(0);
  });

  it('treats a prerelease as lower than its release', () => {
    expect(compareVersions('npm', '1.2.3-rc.1', '1.2.3')).toBe(-1);
    expect(compareVersions('npm', '1.2.3', '1.2.3-rc.1')).toBe(1);
    expect(compareVersions('npm', '1.2.3-alpha', '1.2.3-beta')).toBe(-1);
    expect(compareVersions('npm', '1.2.3-alpha.2', '1.2.3-alpha.10')).toBe(-1);
  });

  it('accepts the lenient spellings a registry or advisory actually writes', () => {
    expect(compareVersions('npm', 'v1.2.3', '1.2.3')).toBe(0);
    expect(compareVersions('npm', '1.2', '1.2.0')).toBe(0);
    expect(compareVersions('npm', '1', '1.0.0')).toBe(0);
    expect(compareVersions('npm', '1.2.3+build.5', '1.2.3')).toBe(0);
  });

  it('orders Go module versions, including the v prefix a range may omit', () => {
    expect(compareVersions('Go', 'v0.3.0', 'v0.3.7')).toBe(-1);
    expect(compareVersions('Go', 'v0.3.0', '0.3.7')).toBe(-1);
    expect(compareVersions('Go', 'v2.0.0+incompatible', 'v1.9.9')).toBe(1);
    expect(compareVersions('Go', 'v0.0.0-20200101000000-abcdef123456', 'v0.0.0-20200201000000-abcdef123456')).toBe(-1);
  });
});

describe('PEP 440 ordering', () => {
  const ordered = [
    '1.0.dev1',
    '1.0a1',
    '1.0a2',
    '1.0b1',
    '1.0rc1',
    '1.0',
    '1.0.post1',
    '1.1',
  ];

  it('sorts the release family in PEP 440 order', () => {
    for (let index = 1; index < ordered.length; index += 1) {
      const left = ordered[index - 1] as string;
      const right = ordered[index] as string;
      expect(compareVersions('PyPI', left, right), `${left} < ${right}`).toBe(-1);
    }
  });

  it('pads an unequal-length release with zeros', () => {
    expect(compareVersions('PyPI', '1.0', '1.0.0')).toBe(0);
    expect(compareVersions('PyPI', '1.0', '1.0.1')).toBe(-1);
  });

  it('honours the epoch above every release', () => {
    expect(compareVersions('PyPI', '1!1.0', '2.0')).toBe(1);
    expect(compareVersions('PyPI', '1!1.0', '1!1.0')).toBe(0);
  });

  it('sorts a local version above its public form', () => {
    expect(compareVersions('PyPI', '1.0+ubuntu.1', '1.0')).toBe(1);
    expect(compareVersions('PyPI', '1.0+ubuntu.1', '1.0+ubuntu.2')).toBe(-1);
  });

  it('matches the versions the advisory fixtures use', () => {
    expect(compareVersions('PyPI', '2.19.0', '2.32.4')).toBe(-1);
    expect(versionsEqual('PyPI', '2.19', '2.19.0')).toBe(true);
  });
});

describe('the fallback chain', () => {
  it('compares a version the ecosystem format rejects by trying the others', () => {
    // A PEP 440 string reached through the semver-first path still compares.
    expect(compareVersions('npm', '1.0rc1', '1.0')).toBe(-1);
  });

  it('reports both sides and every attempt when nothing can read them', () => {
    expect(() => compareVersions('npm', 'not-a-version', '4.17.15')).toThrow(VersionParseError);
    try {
      compareVersions('npm', 'not-a-version', '4.17.15');
    } catch (error) {
      expect((error as VersionParseError).attempts).toEqual(['semver', 'pep440', 'golang', 'maven', 'rubygems', 'composer']);
      expect((error as Error).message).toContain('not-a-version');
    }
  });

  it('answers whether a value is comparable at all', () => {
    expect(isComparable('npm', '4.17.15')).toBe(true);
    expect(isComparable('npm', 'release-candidate')).toBe(false);
  });
});

describe('CVSS v3.1 base score', () => {
  it('reproduces the specification’s worked example', () => {
    // CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H is 9.8 in the specification.
    const result = scoreCvssV3('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H');
    expect(result?.score).toBe(9.8);
    expect(severityFromScore(result?.score ?? 0)).toBe('critical');
  });

  it('scores a scope-changed vector with the changed formula', () => {
    // CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N is 6.4.
    expect(scoreCvssV3('CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N')?.score).toBe(6.4);
  });

  it('returns zero for a vector with no impact', () => {
    expect(scoreCvssV3('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N')?.score).toBe(0);
  });

  it('refuses a vector it cannot parse rather than guessing a score', () => {
    expect(scoreCvssV3('CVSS:3.1/AV:Z/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')).toBeNull();
    expect(scoreCvssV3('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N')).toBeNull();
  });
});
