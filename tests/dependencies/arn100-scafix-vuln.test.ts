/**
 * SANC-406 — vulnerable boundaries for Maven, Packagist and RubyGems.
 *
 * The fixture advisory records state exact ranges:
 *   Maven     org.apache.logging.log4j:log4j-core  [2.0-alpha1, 2.25.4) and [3.0.0-alpha1, 3.0.0-beta3]
 *   Packagist guzzlehttp/guzzle                    [0, 6.5.8) and [7.0.0, 7.4.5)
 *   RubyGems  rack                                 [3.0.0, 3.0.9.1) and [0.4, 2.2.8.1)
 *
 * Each tree sits one step inside a boundary: the version just below a fixed
 * release, and the inclusive `last_affected` version. A matcher that rounds,
 * ignores the lower bound or treats `last_affected` as exclusive fails here.
 * The withdrawn advisory for zod 4.6.5 must produce no active finding.
 */

import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { scanDependencies } from '../../src/dependencies/scan.js';
import { buildFixtureDatabase } from './helpers.js';

const fixtures = fileURLToPath(new URL('../fixtures/dependencies/arn100-scafix', import.meta.url));
const FRESH = '2026-11-20T00:00:00.000Z';
const NOW = new Date('2026-11-24T00:00:00.000Z');

interface VulnCase {
  dir: string;
  ecosystem: 'Maven' | 'Packagist' | 'RubyGems';
  name: string;
  version: string;
  id: string;
  advisoryId: string;
  fixedIn: string[];
}

const CASES: VulnCase[] = [
  {
    dir: 'vuln/maven-2.25.3',
    ecosystem: 'Maven',
    name: 'org.apache.logging.log4j:log4j-core',
    version: '2.25.3',
    id: 'CVE-2026-34480',
    advisoryId: 'GHSA-3pxv-7cmr-fjr4',
    fixedIn: ['2.25.4'],
  },
  {
    dir: 'vuln/maven-3.0.0-beta3',
    ecosystem: 'Maven',
    name: 'org.apache.logging.log4j:log4j-core',
    version: '3.0.0-beta3',
    id: 'CVE-2026-34480',
    advisoryId: 'GHSA-3pxv-7cmr-fjr4',
    fixedIn: [],
  },
  {
    dir: 'vuln/packagist-6.5.7',
    ecosystem: 'Packagist',
    name: 'guzzlehttp/guzzle',
    version: '6.5.7',
    id: 'CVE-2022-31090',
    advisoryId: 'GHSA-25mq-v84q-4j7r',
    fixedIn: ['6.5.8'],
  },
  {
    dir: 'vuln/packagist-7.4.4',
    ecosystem: 'Packagist',
    name: 'guzzlehttp/guzzle',
    version: '7.4.4',
    id: 'CVE-2022-31090',
    advisoryId: 'GHSA-25mq-v84q-4j7r',
    fixedIn: ['7.4.5'],
  },
  {
    dir: 'vuln/rubygems-3.0.9',
    ecosystem: 'RubyGems',
    name: 'rack',
    version: '3.0.9',
    id: 'CVE-2024-25126',
    advisoryId: 'GHSA-22f2-v57c-j9cx',
    fixedIn: ['3.0.9.1'],
  },
  {
    dir: 'vuln/rubygems-2.2.8',
    ecosystem: 'RubyGems',
    name: 'rack',
    version: '2.2.8',
    id: 'CVE-2024-25126',
    advisoryId: 'GHSA-22f2-v57c-j9cx',
    fixedIn: ['2.2.8.1'],
  },
];

describe('SANC-406 vulnerable boundaries: Maven, Packagist, RubyGems', () => {
  let root: string;
  let database: string;

  beforeAll(async () => {
    root = await mkdtemp(join(tmpdir(), 'arniko-scafix-vuln-'));
    database = join(root, 'advisories.sqlite');
    await buildFixtureDatabase({ output: database, readAt: FRESH });
  });

  afterAll(async () => {
    await rm(root, { recursive: true, force: true });
  });

  for (const testCase of CASES) {
    it(`matches ${testCase.ecosystem} ${testCase.name}@${testCase.version} to ${testCase.id}`, async () => {
      const result = await scanDependencies({
        projectPath: join(fixtures, testCase.dir),
        databasePath: database,
        now: NOW,
      });

      expect(result.coverage.checked).toBe(1);
      expect(result.coverage.unchecked).toBe(0);
      expect(result.coverage.complete).toBe(true);
      expect(result.findings).toHaveLength(1);

      const finding = result.findings[0];
      expect(finding?.id).toBe(testCase.id);
      expect(finding?.advisoryIds).toContain(testCase.advisoryId);
      expect(finding?.package).toMatchObject({
        ecosystem: testCase.ecosystem,
        name: testCase.name,
        version: testCase.version,
      });
      expect(finding?.fixedIn).toEqual(testCase.fixedIn);
      expect(finding?.severitySource).toBe('source_label');
    });
  }

  it('reports no active finding for the withdrawn zod advisory at an affected version', async () => {
    const result = await scanDependencies({
      projectPath: join(fixtures, 'safe/zod-withdrawn'),
      databasePath: database,
      now: NOW,
      ecosystems: ['npm'],
    });

    expect(result.findings).toEqual([]);
    expect(result.resolutions).toHaveLength(1);
    expect(result.resolutions[0]?.package).toMatchObject({ ecosystem: 'npm', name: 'zod', version: '4.6.5' });
    expect(result.resolutions[0]?.outcome).toEqual({ kind: 'clean' });
    expect(result.coverage).toMatchObject({ checked: 1, matched: 0, clean: 1, unchecked: 0, complete: true });
  });
});
