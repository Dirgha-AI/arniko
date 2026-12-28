/**
 * SANC-406 — unknown controls for Maven, Packagist and RubyGems.
 *
 * Two ways a package must arrive as `unknown` rather than clean:
 *   - the advisory range cannot be ordered (a GIT range names commits);
 *   - no advisory database is available for the ecosystem.
 * The contract path is checked too: an unchecked package is `unknown` with an
 * `unanalysed` citation, never `present` and never absent.
 */

import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { scanDependencies } from '../../src/dependencies/scan.js';
import { uncheckedFindings } from '../../src/dependencies/findings.js';
import { DependencyScanner } from '../../src/scanners/dependencies.js';
import { contractForScan } from '../../src/exporters/sarif.js';
import { contractIssues } from '../../src/contract/validate.js';
import { buildFixtureDatabase } from './helpers.js';

const fixtures = fileURLToPath(new URL('../fixtures/dependencies/arn100-scafix', import.meta.url));
const FRESH = '2026-11-20T00:00:00.000Z';
const NOW = new Date('2026-11-24T00:00:00.000Z');

describe('SANC-406 unknown controls: Maven, Packagist, RubyGems', () => {
  let root: string;
  let database: string;

  beforeAll(async () => {
    root = await mkdtemp(join(tmpdir(), 'arniko-scafix-unknown-'));
    database = join(root, 'advisories.sqlite');
    await buildFixtureDatabase({ output: database, readAt: FRESH });
  });

  afterAll(async () => {
    await rm(root, { recursive: true, force: true });
  });

  it('reports a Maven package with an unsupported GIT range as unknown, not clean', async () => {
    const result = await scanDependencies({
      projectPath: join(fixtures, 'unknown/maven-git-range'),
      databasePath: database,
      now: NOW,
    });

    expect(result.findings).toEqual([]);
    expect(result.resolutions).toHaveLength(1);
    expect(result.resolutions[0]?.package).toMatchObject({
      ecosystem: 'Maven',
      name: 'org.example:git-ranged',
      version: '1.0.0',
    });
    expect(result.resolutions[0]?.outcome).toMatchObject({
      kind: 'unchecked',
      reason: 'advisory_range_unsupported',
    });
    expect(result.coverage).toMatchObject({ checked: 0, unchecked: 1, complete: false });

    const unknown = uncheckedFindings(result);
    expect(unknown).toHaveLength(1);
    expect(unknown[0]?.ruleId).toBe('advisory_range_unsupported');
    expect(unknown[0]?.unanalysed).toEqual({
      kind: 'unanalysed',
      ref: 'advisory_range_unsupported:Maven',
    });
    expect(unknown[0]?.metadata?.['state']).toBe('unknown');
  });

  for (const testCase of [
    { dir: 'unknown/packagist', ecosystem: 'Packagist', name: 'guzzlehttp/guzzle', version: '6.5.7' },
    { dir: 'unknown/rubygems', ecosystem: 'RubyGems', name: 'rack', version: '3.0.8' },
  ] as const) {
    it(`reports ${testCase.ecosystem} as unknown when no advisory database is available`, async () => {
      const result = await scanDependencies({
        projectPath: join(fixtures, testCase.dir),
        databasePath: null,
        now: NOW,
      });

      expect(result.findings).toEqual([]);
      expect(result.resolutions).toHaveLength(1);
      expect(result.resolutions[0]?.package).toMatchObject({
        ecosystem: testCase.ecosystem,
        name: testCase.name,
        version: testCase.version,
      });
      expect(result.resolutions[0]?.outcome).toMatchObject({
        kind: 'unchecked',
        reason: 'no_advisory_database',
      });
      expect(result.coverage).toMatchObject({ checked: 0, unchecked: 1, complete: false });

      const unknown = uncheckedFindings(result);
      expect(unknown).toHaveLength(1);
      expect(unknown[0]?.unanalysed).toEqual({
        kind: 'unanalysed',
        ref: `no_advisory_database:${testCase.ecosystem}`,
      });
      expect(unknown[0]?.metadata?.['state']).toBe('unknown');
    });
  }

  it('carries the unknown state through the findings/2 contract', async () => {
    const scanner = new DependencyScanner({ databasePath: null });
    const result = await scanner.run({
      type: 'codebase',
      identifier: join(fixtures, 'unknown/packagist'),
    });

    expect(result.status).toBe('failed');
    const document = contractForScan(result);
    expect(contractIssues(document)).toEqual([]);
    expect(document.findings.length).toBeGreaterThan(0);
    for (const finding of document.findings) {
      expect(finding.scanner).toBe('dependencies');
      expect(finding.state).toBe('unknown');
      expect(finding.stateSupport.kind).toBe('unanalysed');
    }
    expect(document.states.unknown).toBe(document.findings.length);
    expect(document.states.present).toBe(0);
  });
});
