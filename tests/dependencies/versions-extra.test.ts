/**
 * Version ordering for the three ecosystems added with the default install:
 * Maven (`ComparableVersion`), RubyGems (`Gem::Version`) and Composer.
 *
 * Each comparator is exercised on the spellings OSV's own ranges use — Maven's
 * `-M1`, `-rc-1`, `Alpha1`, `Final` and `RELEASE`; RubyGems' `1.0.rc1` and
 * `1.0.a10`; Composer's `v` prefix, four-part releases and stability suffixes —
 * because a comparator that refuses them leaves the package unchecked and one
 * that orders them wrongly answers "not affected".
 */

import { describe, expect, it } from 'vitest';
import { compareVersions, isComparable, versionsEqual } from '../../src/dependencies/versions/index.js';
import { compareParsedMaven, parseMaven } from '../../src/dependencies/versions/maven.js';
import { compareParsedGemVersion, parseGemVersion } from '../../src/dependencies/versions/rubygems.js';
import { compareParsedComposerVersion, parseComposerVersion } from '../../src/dependencies/versions/composer.js';
import { normaliseName, purlFor } from '../../src/dependencies/ecosystems.js';

function orderMaven(left: string, right: string): number {
  const a = parseMaven(left);
  const b = parseMaven(right);
  if (!a || !b) throw new Error(`unparseable Maven version: ${left} / ${right}`);
  return compareParsedMaven(a, b);
}

function orderGem(left: string, right: string): number {
  const a = parseGemVersion(left);
  const b = parseGemVersion(right);
  if (!a || !b) throw new Error(`unparseable gem version: ${left} / ${right}`);
  return compareParsedGemVersion(a, b);
}

function orderComposer(left: string, right: string): number {
  const a = parseComposerVersion(left);
  const b = parseComposerVersion(right);
  if (!a || !b) throw new Error(`unparseable Composer version: ${left} / ${right}`);
  return compareParsedComposerVersion(a, b);
}

describe('Maven version ordering', () => {
  it('treats 1.0 and 1.0.0 as the same release', () => {
    expect(orderMaven('1.0', '1.0.0')).toBe(0);
    expect(orderMaven('1.0.0.Final', '1.0.0')).toBe(0);
    expect(orderMaven('1.0.0.RELEASE', '1.0.0')).toBe(0);
    expect(orderMaven('1.0-cr1', '1.0-rc1')).toBe(0);
  });

  it('sorts qualifiers below the release and sp above it', () => {
    expect(orderMaven('1.0-SNAPSHOT', '1.0')).toBe(-1);
    expect(orderMaven('1.0-rc-1', '1.0')).toBe(-1);
    expect(orderMaven('1.0-sp', '1.0')).toBe(1);
    expect(orderMaven('1.0-alpha1', '1.0-beta1')).toBe(-1);
    expect(orderMaven('1.0-beta1', '1.0-rc1')).toBe(-1);
    expect(orderMaven('1.0-rc1', '1.0')).toBe(-1);
    expect(orderMaven('1.0-incubating', '1.0')).toBe(1);
  });

  it('orders the versions the Maven advisory fixtures use', () => {
    expect(orderMaven('2.0-alpha1', '2.14.1')).toBe(-1);
    expect(orderMaven('2.14.1', '2.25.4')).toBe(-1);
    expect(orderMaven('2.25.4', '2.14.1')).toBe(1);
    expect(compareVersions('Maven', '2.14.1', '2.25.4')).toBe(-1);
    expect(compareVersions('Maven', '2.14.1', '2.14.1')).toBe(0);
  });

  it('refuses a string that is not a Maven version', () => {
    expect(parseMaven('not-a-version')).toBeNull();
    expect(parseMaven('release-candidate')).toBeNull();
    expect(parseMaven('')).toBeNull();
    expect(isComparable('Maven', 'not-a-version')).toBe(false);
  });
});

describe('RubyGems version ordering', () => {
  it('treats trailing zero segments as equal and a prerelease as lower', () => {
    expect(orderGem('1.0', '1.0.0')).toBe(0);
    expect(orderGem('1.0.rc1', '1.0')).toBe(-1);
    expect(orderGem('1.2.3.pre1', '1.2.3')).toBe(-1);
    expect(orderGem('1.0.0.beta1', '1.0.0')).toBe(-1);
  });

  it('compares numeric segments as numbers, not strings', () => {
    expect(orderGem('1.0.a10', '1.0.a2')).toBe(1);
    expect(orderGem('1.0.a2', '1.0.a10')).toBe(-1);
  });

  it('orders the versions the RubyGems advisory fixtures use', () => {
    expect(orderGem('3.0.8', '3.0.9.1')).toBe(-1);
    expect(compareVersions('RubyGems', '3.0.8', '3.0.9.1')).toBe(-1);
    expect(compareVersions('RubyGems', '3.0.9.1', '3.0.9.1')).toBe(0);
  });

  it('refuses a string that is not a gem version', () => {
    expect(parseGemVersion('not-a-version')).toBeNull();
    expect(parseGemVersion('v1.0')).toBeNull();
    expect(parseGemVersion('')).toBeNull();
    expect(isComparable('RubyGems', 'not-a-version')).toBe(false);
  });
});

describe('Composer version ordering', () => {
  it('normalises a v prefix and a short release to four parts', () => {
    expect(orderComposer('v1.2.3', '1.2.3.0')).toBe(0);
    expect(orderComposer('1.2.3', '1.2.3.0')).toBe(0);
  });

  it('sorts stability suffixes in Composer order', () => {
    expect(orderComposer('1.0.0-dev', '1.0.0-alpha1')).toBe(-1);
    expect(orderComposer('1.0.0-alpha1', '1.0.0-beta1')).toBe(-1);
    expect(orderComposer('1.0.0-beta1', '1.0.0-RC1')).toBe(-1);
    expect(orderComposer('1.0.0-RC1', '1.0.0')).toBe(-1);
    expect(orderComposer('1.0.0-p1', '1.0.0')).toBe(1);
  });

  it('orders the versions the Packagist advisory fixtures use', () => {
    expect(orderComposer('6.5.7', '6.5.8')).toBe(-1);
    expect(compareVersions('Packagist', '6.5.7', '6.5.8')).toBe(-1);
    expect(compareVersions('Packagist', '6.5.8', '6.5.8')).toBe(0);
  });

  it('parses stability suffixes with more than one number', () => {
    expect(parseComposerVersion('v7.0.0_rc6.1')).not.toBeNull();
    expect(parseComposerVersion('0.1.0-beta.7.1')).not.toBeNull();
    expect(orderComposer('7.0.0_rc6', 'v7.0.0_rc6.1')).toBe(-1);
    expect(orderComposer('v7.0.0_rc6.1', '7.0.0')).toBe(-1);
    expect(orderComposer('0.1.0-beta.7', '0.1.0-beta.7.1')).toBe(-1);
    expect(orderComposer('0.1.0-beta.7.1', '0.1.0-beta.8')).toBe(-1);
  });

  it('refuses a branch alias rather than guessing at it', () => {
    expect(parseComposerVersion('dev-main')).toBeNull();
    expect(parseComposerVersion('1.x-dev')).toBeNull();
    expect(parseComposerVersion('not-a-version')).toBeNull();
    expect(isComparable('Packagist', 'dev-main')).toBe(false);
  });
});

describe('ecosystem identity for the new ecosystems', () => {
  it('normalises names the way each registry compares them', () => {
    expect(normaliseName('RubyGems', 'Rack')).toBe('rack');
    expect(normaliseName('Packagist', 'GuzzleHttp/Guzzle')).toBe('guzzlehttp/guzzle');
    expect(normaliseName('Maven', 'org.apache.logging.log4j:log4j-core')).toBe(
      'org.apache.logging.log4j:log4j-core',
    );
    expect(normaliseName('crates.io', 'small_vec')).toBe('small-vec');
    expect(normaliseName('PyPI', 'zope.interface')).toBe('zope-interface');
  });

  it('builds a purl for each new ecosystem', () => {
    expect(purlFor('Maven', 'org.apache.logging.log4j:log4j-core', '2.14.1')).toBe(
      'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1',
    );
    expect(purlFor('RubyGems', 'rack', '3.0.8')).toBe('pkg:gem/rack@3.0.8');
    expect(purlFor('Packagist', 'guzzlehttp/guzzle', '6.5.7')).toBe('pkg:composer/guzzlehttp/guzzle@6.5.7');
  });

  it('compares versions equal across the fallback chain', () => {
    expect(versionsEqual('Maven', '1.0', '1.0.0')).toBe(true);
    expect(versionsEqual('RubyGems', '1.0', '1.0.0')).toBe(true);
    expect(versionsEqual('Packagist', 'v1.2.3', '1.2.3')).toBe(true);
  });
});
