/**
 * SANC-406 — dependency findings through the findings/2 contract.
 *
 * The scanner adapter and the contract are two layers; this file drives the
 * real adapter and the real contract builder together and checks what a
 * consumer receives: the advisory id as `rule`, `present` for a matched
 * advisory, `unknown` with an `unanalysed` citation for a package that was not
 * checked, and `not_applicable` with the `dev-dependency` exclusion for a
 * development-only finding.
 */

import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { DependencyScanner } from '../../src/scanners/dependencies.js';
import { excludeDevDependencyFindings } from '../../src/dependencies/findings.js';
import { contractForScan } from '../../src/exporters/sarif.js';
import { contractIssues } from '../../src/contract/validate.js';
import { buildFixtureDatabase } from './helpers.js';

const fixtures = fileURLToPath(new URL('../fixtures/dependencies', import.meta.url));
const tree = join(fixtures, 'tree');
const treeExtra = join(fixtures, 'tree-extra');
const FRESH = '2026-11-20T00:00:00.000Z';

describe('SANC-406 dependency findings in the findings/2 contract', () => {
  let root: string;
  let database: string;

  beforeAll(async () => {
    root = await mkdtemp(join(tmpdir(), 'arniko-scafix-contract-'));
    database = join(root, 'advisories.sqlite');
    await buildFixtureDatabase({ output: database, readAt: FRESH });
  });

  afterAll(async () => {
    await rm(root, { recursive: true, force: true });
  });

  it('files matched advisories as present with the advisory id as the rule', async () => {
    const scanner = new DependencyScanner({ databasePath: database });
    const result = await scanner.run({ type: 'codebase', identifier: treeExtra });
    expect(result.status).toBe('completed');

    const document = contractForScan(result);
    expect(contractIssues(document)).toEqual([]);
    expect(document.schema).toBe('arniko.findings/2');
    expect(document.scanners).toHaveLength(1);
    expect(document.scanners[0]).toMatchObject({ id: 'dependencies', status: 'completed' });

    const maven = document.findings.find((finding) => finding.rule === 'CVE-2026-34480');
    expect(maven).toMatchObject({
      scanner: 'dependencies',
      state: 'present',
      stateSupport: { kind: 'scanner_output' },
      category: 'dependency_vulnerability',
      location: { file: 'pom.xml' },
    });
    expect(maven?.fixes?.[0]).toMatchObject({ fixedVersion: '2.25.4' });

    const rubygems = document.findings.find((finding) => finding.rule === 'CVE-2024-25126');
    expect(rubygems).toMatchObject({
      scanner: 'dependencies',
      state: 'present',
      location: { file: 'Gemfile.lock' },
    });
    expect(rubygems?.fixes?.[0]).toMatchObject({ fixedVersion: '3.0.9.1' });

    const packagist = document.findings.find((finding) => finding.rule === 'CVE-2022-31090');
    expect(packagist).toMatchObject({
      scanner: 'dependencies',
      state: 'present',
      location: { file: 'composer.lock' },
    });
    expect(packagist?.fixes?.[0]).toMatchObject({ fixedVersion: '6.5.8' });

    const npm = document.findings.find((finding) => finding.rule === 'CVE-2020-8203');
    expect(npm).toMatchObject({ scanner: 'dependencies', state: 'present' });
  });

  it('files unchecked and unresolved packages as unknown with an unanalysed citation', async () => {
    const scanner = new DependencyScanner({ databasePath: database });
    const result = await scanner.run({ type: 'codebase', identifier: tree });
    const document = contractForScan(result);
    expect(contractIssues(document)).toEqual([]);

    const unknown = document.findings.filter((finding) => finding.state === 'unknown');
    expect(unknown.length).toBeGreaterThan(0);
    for (const finding of unknown) {
      expect(finding.stateSupport.kind).toBe('unanalysed');
      expect(finding.scanner).toBe('dependencies');
    }
    expect(document.states.unknown).toBe(unknown.length);
  });

  it('files a development-only finding as not_applicable with the dev-dependency exclusion', async () => {
    const scanner = new DependencyScanner({ databasePath: database });
    const result = await scanner.run({ type: 'codebase', identifier: treeExtra });
    const excluded = excludeDevDependencyFindings(result.findings);
    const document = contractForScan({ ...result, findings: excluded });
    expect(contractIssues(document)).toEqual([]);

    const dev = document.findings.find((finding) => finding.title.includes('lodash.pick'));
    expect(dev).toMatchObject({
      scanner: 'dependencies',
      state: 'not_applicable',
      stateSupport: { kind: 'exclusion_rule', ref: 'dev-dependency' },
    });
    expect(document.states.not_applicable).toBeGreaterThanOrEqual(1);

    const runtime = document.findings.find(
      (finding) => finding.rule === 'CVE-2020-8203' && finding.title.includes('lodash@'),
    );
    expect(runtime?.state).toBe('present');
  });
});
