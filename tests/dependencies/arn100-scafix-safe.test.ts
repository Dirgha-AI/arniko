/**
 * SANC-406 — fixed and safe boundaries for Maven, Packagist and RubyGems.
 *
 * Each tree pins the exact version the fixture advisory names as fixed, or the
 * first version above an inclusive `last_affected` bound. A clean result is
 * only accepted with `coverage.complete: true`, so the absence of a finding is
 * evidence the fresh database answered rather than silence.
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

const SAFE_CASES = [
  { dir: 'safe/maven-2.25.4', ecosystem: 'Maven', name: 'org.apache.logging.log4j:log4j-core', version: '2.25.4' },
  { dir: 'safe/maven-3.0.0-beta4', ecosystem: 'Maven', name: 'org.apache.logging.log4j:log4j-core', version: '3.0.0-beta4' },
  { dir: 'safe/packagist-6.5.8', ecosystem: 'Packagist', name: 'guzzlehttp/guzzle', version: '6.5.8' },
  { dir: 'safe/packagist-7.4.5', ecosystem: 'Packagist', name: 'guzzlehttp/guzzle', version: '7.4.5' },
  { dir: 'safe/rubygems-3.0.9.1', ecosystem: 'RubyGems', name: 'rack', version: '3.0.9.1' },
  { dir: 'safe/rubygems-2.2.8.1', ecosystem: 'RubyGems', name: 'rack', version: '2.2.8.1' },
] as const;

describe('SANC-406 fixed and safe boundaries: Maven, Packagist, RubyGems', () => {
  let root: string;
  let database: string;

  beforeAll(async () => {
    root = await mkdtemp(join(tmpdir(), 'arniko-scafix-safe-'));
    database = join(root, 'advisories.sqlite');
    await buildFixtureDatabase({ output: database, readAt: FRESH });
  });

  afterAll(async () => {
    await rm(root, { recursive: true, force: true });
  });

  for (const testCase of SAFE_CASES) {
    it(`reports ${testCase.ecosystem} ${testCase.name}@${testCase.version} clean`, async () => {
      const result = await scanDependencies({
        projectPath: join(fixtures, testCase.dir),
        databasePath: database,
        now: NOW,
      });

      expect(result.findings).toEqual([]);
      expect(result.resolutions).toHaveLength(1);
      expect(result.resolutions[0]?.package).toMatchObject({
        ecosystem: testCase.ecosystem,
        name: testCase.name,
        version: testCase.version,
      });
      expect(result.resolutions[0]?.outcome).toEqual({ kind: 'clean' });
      expect(result.coverage).toMatchObject({ checked: 1, matched: 0, clean: 1, unchecked: 0, complete: true });
    });
  }
});
