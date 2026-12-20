/**
 * Fix suggestions: fixed-version resolution, upgrade paths, remediation data,
 * reachability-aware priority, and the contract/SARIF roundtrip.
 *
 * The suggestions are data only. These tests pin that no suggestion executes
 * anything, that a missing fix is reported honestly, and that the same input
 * always yields the same suggestion and ordering.
 */

import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  attachFixSuggestions,
  prioritiseFindings,
  renderRemediation,
  resolveFindingFix,
  resolveFixedVersion,
  satisfiesRange,
} from '../../src/dependencies/fixes.js';
import { updateAdvisoryDatabase } from '../../src/dependencies/database/update.js';
import { scanDependencies } from '../../src/dependencies/scan.js';
import { DependencyScanner } from '../../src/scanners/dependencies.js';
import { contractForScan } from '../../src/exporters/sarif.js';
import { contractIssues } from '../../src/contract/validate.js';
import { fixesFromSarif, fixesFromSarifResult, sarifFromContract } from '../../src/contract/sarif.js';
import { textFromContract } from '../../src/exporters/text.js';
import type { DependencyFinding } from '../../src/dependencies/types.js';
import { pinReadDate } from './helpers.js';

const fixtureRoot = fileURLToPath(new URL('../fixtures/dependencies/fix-suggestions', import.meta.url));
const tree = join(fixtureRoot, 'tree');
/**
 * The draft-04 schema compiler is CommonJS with no bundled types for the
 * draft-04 plugin, and this project compiles tests with Node16 resolution and
 * no `esModuleInterop`. Loading it the way Node resolves it keeps the import
 * honest instead of pretending a type exists (the same pattern as
 * `tests/output/schema-validation.test.ts`).
 */
const require = createRequire(import.meta.url);
const Ajv04 = require('ajv-draft-04') as new (options?: object) => {
  compile: (schema: object) => ((value: unknown) => boolean) & { errors?: unknown[] | null };
};
const osv = join(fixtureRoot, 'osv', 'npm');
const FRESH = new Date('2026-12-01T00:00:00.000Z');
const NOW = new Date('2026-12-20T00:00:00.000Z');

function finding(overrides: Partial<DependencyFinding> = {}): DependencyFinding {
  return {
    id: 'CVE-2026-9999',
    advisoryIds: ['GHSA-test'],
    aliases: ['CVE-2026-9999'],
    summary: 'Test advisory',
    severity: 'high',
    severitySource: 'source_label',
    severityBasis: 'high',
    package: { ecosystem: 'npm', name: 'demo-pkg', version: '1.2.0', purl: 'pkg:npm/demo-pkg@1.2.0' },
    matchedRanges: [
      {
        type: 'ECOSYSTEM',
        range: null,
        introduced: '1.0.0',
        fixed: ['1.2.3'],
        lastAffected: null,
      },
    ],
    fixedIn: ['1.2.3'],
    references: [],
    published: null,
    modified: null,
    scope: 'runtime',
    origin: { file: 'package-lock.json', locator: 'node_modules/demo-pkg' },
    direct: true,
    declaredRange: '^1.0.0',
    ...overrides,
  };
}

describe('semver range checks', () => {
  it('checks caret, tilde, comparators, wildcards, hyphens and OR ranges', () => {
    expect(satisfiesRange('npm', '4.17.19', '^4.17.0')).toBe(true);
    expect(satisfiesRange('npm', '5.0.0', '^4.17.0')).toBe(false);
    expect(satisfiesRange('npm', '4.16.9', '^4.17.0')).toBe(false);
    expect(satisfiesRange('npm', '1.2.9', '~1.2.3')).toBe(true);
    expect(satisfiesRange('npm', '1.3.0', '~1.2.3')).toBe(false);
    expect(satisfiesRange('npm', '1.9.0', '>=1.2.3 <2.0.0')).toBe(true);
    expect(satisfiesRange('npm', '2.0.0', '>=1.2.3 <2.0.0')).toBe(false);
    expect(satisfiesRange('npm', '1.4.0', '1.x')).toBe(true);
    expect(satisfiesRange('npm', '2.0.0', '1.x')).toBe(false);
    expect(satisfiesRange('npm', '2.3.4', '1.2.3 - 2.3.4')).toBe(true);
    expect(satisfiesRange('npm', '2.3.5', '1.2.3 - 2.3.4')).toBe(false);
    expect(satisfiesRange('npm', '1.2.3', '^1.0.0 || ^2.0.0')).toBe(true);
    expect(satisfiesRange('npm', '2.1.0', '^1.0.0 || ^2.0.0')).toBe(true);
    expect(satisfiesRange('PyPI', '1.4.9', '~=1.4.2')).toBe(true);
    expect(satisfiesRange('PyPI', '1.5.0', '~=1.4.2')).toBe(false);
    expect(satisfiesRange('npm', '1.0.0', 'not a range at all')).toBe(false);
  });
});

describe('fixed-version resolution matrix', () => {
  it('picks the minimum fixed version above the installed one in version order', () => {
    const one = finding({ fixedIn: ['4.18.1', '4.17.19'], matchedRanges: [] });
    expect(resolveFixedVersion(one)).toBe('4.17.19');

    const versionOrder = finding({
      package: { ecosystem: 'npm', name: 'demo-pkg', version: '1.1.0', purl: 'pkg:npm/demo-pkg@1.1.0' },
      fixedIn: ['1.10.0', '1.9.0'],
      matchedRanges: [],
    });
    expect(resolveFixedVersion(versionOrder)).toBe('1.9.0');
  });

  it('returns null when the advisory records no fix or only a version at/below the install', () => {
    expect(resolveFixedVersion(finding({ fixedIn: [], matchedRanges: [] }))).toBeNull();
    expect(resolveFixedVersion(finding({ fixedIn: ['1.2.0', '1.0.0'], matchedRanges: [] }))).toBeNull();
  });
});

describe('remediation templates', () => {
  it('renders one deterministic sentence per finding class', () => {
    const base = {
      packageName: 'demo-pkg',
      installedVersion: '1.2.0',
      fixedVersion: '1.2.3',
      firstPatched: '1.2.3',
      declaredRange: '^1.0.0',
      acceptanceReference: 'accept-risk:pkg:npm/demo-pkg@1.2.0:CVE-2026-9999',
    };
    expect(renderRemediation({ ...base, remediationClass: 'upgrade' })).toBe(
      'Upgrade demo-pkg from 1.2.0 to 1.2.3 or later (first patched: 1.2.3).',
    );
    expect(renderRemediation({ ...base, remediationClass: 'upgrade', devOnly: true })).toContain(
      'Development-only dependency',
    );
    expect(renderRemediation({ ...base, remediationClass: 'pin', declaredRange: '^1.0.0', fixedVersion: '2.0.0' })).toBe(
      'Declared range ^1.0.0 for demo-pkg does not admit 2.0.0; update the range and pin demo-pkg to 2.0.0 or later.',
    );
    expect(renderRemediation({ ...base, remediationClass: 'remove', fixedVersion: null })).toBe(
      'Remove the development-only dependency demo-pkg@1.2.0; no fixed version is available in the advisory data.',
    );
    expect(renderRemediation({ ...base, remediationClass: 'boundary_note', fixedVersion: null })).toBe(
      'No fixed version is available in the advisory data for demo-pkg@1.2.0; treat the dependency boundary as vulnerable and track the advisory for a patched release.',
    );
    expect(renderRemediation({ ...base, remediationClass: 'accept_with_justification' })).toBe(
      'Accept demo-pkg@1.2.0 only with a written justification recorded against accept-risk:pkg:npm/demo-pkg@1.2.0:CVE-2026-9999.',
    );
  });

  it('produces byte-identical text for repeated calls', () => {
    const input = {
      remediationClass: 'upgrade' as const,
      packageName: 'demo-pkg',
      installedVersion: '1.2.0',
      fixedVersion: '1.2.3',
      firstPatched: '1.2.3',
      declaredRange: '^1.0.0',
      acceptanceReference: 'accept-risk:pkg:npm/demo-pkg@1.2.0:CVE-2026-9999',
    };
    expect(renderRemediation(input)).toBe(renderRemediation(input));
  });
});

describe('upgrade paths and prioritisation', () => {
  it('chains current -> intermediate -> fixed and checks the declared range on every hop', () => {
    const fix = resolveFindingFix(
      finding({ fixedIn: ['1.2.3'], declaredRange: '^1.2.0' }),
      { availableVersions: { 'npm:demo-pkg': ['1.2.0', '1.2.1', '1.2.2', '1.2.3', '1.3.0'] } },
    );
    expect(fix.remediationClass).toBe('upgrade');
    expect(fix.fixedVersion).toBe('1.2.3');
    expect(fix.firstPatched).toBe('1.2.3');
    expect(fix.upgradePath).toEqual([
      { from: '1.2.0', to: '1.2.1', delta: 'patch', satisfiesDeclaredRange: true },
      { from: '1.2.1', to: '1.2.2', delta: 'patch', satisfiesDeclaredRange: true },
      { from: '1.2.2', to: '1.2.3', delta: 'patch', satisfiesDeclaredRange: true },
    ]);
    expect(fix.satisfiesDeclaredRange).toBe(true);
  });

  it('uses a pin when the fixed version falls outside the declared range', () => {
    const fix = resolveFindingFix(
      finding({ fixedIn: ['2.0.0'], matchedRanges: [{ type: 'ECOSYSTEM', range: null, introduced: '1.0.0', fixed: ['2.0.0'], lastAffected: null }], declaredRange: '^1.2.0' }),
      { availableVersions: { 'npm:demo-pkg': ['1.2.0', '1.9.0', '2.0.0'] } },
    );
    expect(fix.remediationClass).toBe('pin');
    expect(fix.fixedVersion).toBe('2.0.0');
    expect(fix.satisfiesDeclaredRange).toBe(false);
    expect(fix.upgradePath.map((step) => `${step.from}->${step.to}:${step.satisfiesDeclaredRange}`)).toEqual([
      '1.2.0->1.9.0:true',
      '1.9.0->2.0.0:false',
    ]);
    expect(fix.remediation).toContain('does not admit 2.0.0');
  });

  it('marks development-only dependencies distinctly and states no-fix honestly', () => {
    const dev = resolveFindingFix(
      finding({
        fixedIn: [],
        matchedRanges: [],
        scope: 'development',
        direct: true,
      }),
    );
    expect(dev.remediationClass).toBe('remove');
    expect(dev.devOnly).toBe(true);
    expect(dev.scope).toBe('development');
    expect(dev.fixedVersion).toBeNull();
    expect(dev.firstPatched).toBeNull();
    expect(dev.upgradePath).toEqual([]);
    expect(dev.remediation).toMatch(/no fixed version is available in the advisory data/i);

    const runtime = resolveFindingFix(finding({ fixedIn: [], matchedRanges: [], scope: 'runtime' }));
    expect(runtime.remediationClass).toBe('boundary_note');
    expect(runtime.devOnly).toBe(false);
    expect(runtime.remediation).toContain('No fixed version is available in the advisory data');
  });

  it('sorts suggestions on exploitable findings first through the risk model, before present and unreachable', () => {
    const present = finding({
      id: 'CVE-2026-1001',
      reachability: 'present',
      package: { ecosystem: 'npm', name: 'present-pkg', version: '1.0.0', purl: 'pkg:npm/present-pkg@1.0.0' },
    });
    const unreachable = finding({
      id: 'CVE-2026-1002',
      reachability: 'unreachable',
      package: { ecosystem: 'npm', name: 'unreachable-pkg', version: '1.0.0', purl: 'pkg:npm/unreachable-pkg@1.0.0' },
    });
    const exploitable = finding({
      id: 'CVE-2026-1003',
      reachability: 'exploitable',
      package: { ecosystem: 'npm', name: 'exploitable-pkg', version: '1.0.0', purl: 'pkg:npm/exploitable-pkg@1.0.0' },
    });
    const ordered = prioritiseFindings(attachFixSuggestions([present, unreachable, exploitable]));
    expect(ordered.map((entry) => entry.package.name)).toEqual([
      'exploitable-pkg',
      'present-pkg',
      'unreachable-pkg',
    ]);
    expect(ordered[0]?.fix?.priority?.reachability).toBe('exploitable');
    expect(ordered[0]?.fix?.priority?.score).toBeGreaterThan(ordered[1]?.fix?.priority?.score ?? 0);
  });

  it('keeps a development-only suggestion behind an equally risky runtime one', () => {
    const runtime = finding({
      id: 'CVE-2026-1004',
      severity: 'high',
      scope: 'runtime',
      package: { ecosystem: 'npm', name: 'runtime-pkg', version: '1.0.0', purl: 'pkg:npm/runtime-pkg@1.0.0' },
    });
    const development = finding({
      id: 'CVE-2026-1005',
      severity: 'high',
      scope: 'development',
      package: { ecosystem: 'npm', name: 'dev-pkg', version: '1.0.0', purl: 'pkg:npm/dev-pkg@1.0.0' },
    });
    const ordered = attachFixSuggestions([development, runtime]);
    expect(ordered.map((entry) => entry.package.name)).toEqual(['runtime-pkg', 'dev-pkg']);
    expect(ordered[1]?.fix?.devOnly).toBe(true);
  });
});

describe('the fixture advisory database', () => {
  let root: string;
  let database: string;

  beforeAll(async () => {
    root = await mkdtemp(join(tmpdir(), 'arniko-fixes-'));
    database = join(root, 'advisories.sqlite');
    await updateAdvisoryDatabase({ output: database, fromPaths: { npm: osv } });
    pinReadDate(database, FRESH.toISOString());
  });

  afterAll(async () => {
    await rm(root, { recursive: true, force: true });
  });

  it('attaches fixed versions, upgrade paths and honest no-fix data from the real scan path', async () => {
    const result = await scanDependencies({
      projectPath: tree,
      databasePath: database,
      now: NOW,
      ecosystems: ['npm'],
      upgradeCatalog: {
        'npm:lodash': ['4.17.15', '4.17.17', '4.17.19'],
        'npm:ranged-pkg': ['1.4.0', '1.9.0', '2.0.0'],
      },
    });
    const byName = new Map(result.findings.map((entry) => [entry.package.name, entry]));

    const lodash = byName.get('lodash');
    expect(lodash?.fix?.fixedVersion).toBe('4.17.19');
    expect(lodash?.fix?.firstPatched).toBe('4.17.19');
    expect(lodash?.fix?.remediationClass).toBe('upgrade');
    expect(lodash?.fix?.scope).toBe('runtime');
    expect(lodash?.fix?.devOnly).toBe(false);
    expect(lodash?.fix?.direct).toBe(true);
    expect(lodash?.fix?.declaredRange).toBe('^4.17.0');
    expect(lodash?.fix?.satisfiesDeclaredRange).toBe(true);
    expect(lodash?.fix?.upgradePath).toEqual([
      { from: '4.17.15', to: '4.17.17', delta: 'patch', satisfiesDeclaredRange: true },
      { from: '4.17.17', to: '4.17.19', delta: 'patch', satisfiesDeclaredRange: true },
    ]);
    expect(lodash?.fix?.remediation).toBe(
      'Upgrade lodash from 4.17.15 to 4.17.19 or later (first patched: 4.17.19).',
    );

    const ranged = byName.get('ranged-pkg');
    expect(ranged?.fix?.fixedVersion).toBe('2.0.0');
    expect(ranged?.fix?.remediationClass).toBe('pin');
    expect(ranged?.fix?.satisfiesDeclaredRange).toBe(false);
    expect(ranged?.fix?.upgradePath.at(-1)?.satisfiesDeclaredRange).toBe(false);

    const nofix = byName.get('nofix-pkg');
    expect(nofix?.fix?.fixedVersion).toBeNull();
    expect(nofix?.fix?.firstPatched).toBeNull();
    expect(nofix?.fix?.upgradePath).toEqual([]);
    expect(nofix?.fix?.remediationClass).toBe('boundary_note');
    expect(nofix?.fix?.remediation).toContain('No fixed version is available in the advisory data');

    const devNoFix = byName.get('dev-nofix');
    expect(devNoFix?.fix?.scope).toBe('development');
    expect(devNoFix?.fix?.devOnly).toBe(true);
    expect(devNoFix?.fix?.fixedVersion).toBeNull();
    expect(devNoFix?.fix?.remediationClass).toBe('remove');
    expect(devNoFix?.fix?.remediation).toContain('Remove the development-only dependency');

    const devFixable = byName.get('dev-fixable');
    expect(devFixable?.fix?.fixedVersion).toBe('1.1.0');
    expect(devFixable?.fix?.devOnly).toBe(true);
    expect(devFixable?.fix?.scope).toBe('development');
    expect(devFixable?.fix?.remediation).toContain('Development-only dependency');
  });

  it('roundtrips fix data through the contract, the text report and SARIF', async () => {
    const scanner = new DependencyScanner({
      databasePath: database,
      upgradeCatalog: { 'npm:lodash': ['4.17.15', '4.17.17', '4.17.19'] },
    });
    const result = await scanner.run({ type: 'codebase', identifier: tree });
    const document = contractForScan(result);
    expect(contractIssues(document)).toEqual([]);

    const lodashDoc = document.findings.find((entry) => entry.rule?.includes('CVE-2026-0001'));
    expect(lodashDoc?.fixes?.[0]).toMatchObject({
      fixedVersion: '4.17.19',
      firstPatched: '4.17.19',
      remediationClass: 'upgrade',
      scope: 'runtime',
    });
    expect(lodashDoc?.remediation).toContain('Upgrade lodash from 4.17.15 to 4.17.19');

    const text = textFromContract(document);
    expect(text).toContain('Upgrade lodash from 4.17.15 to 4.17.19 or later');
    expect(text).toContain('No fixed version is available in the advisory data');

    const sarif = JSON.parse(JSON.stringify(sarifFromContract(document)));
    const schema = JSON.parse(
      await readFile(fileURLToPath(new URL('../../schema/external/sarif-2.1.0.schema.json', import.meta.url)), 'utf8'),
    );
    const validate = new Ajv04({ strict: false, allErrors: true }).compile(schema);
    expect(validate(sarif), JSON.stringify(validate.errors?.slice(0, 3))).toBe(true);

    const byFinding = fixesFromSarif(sarif);
    for (const entry of document.findings) {
      if (!entry.fixes || entry.fixes.length === 0) continue;
      expect(byFinding.get(entry.id)).toEqual(entry.fixes);
    }
    const lodashResult = sarif.runs[0].results.find(
      (entry: { fingerprints?: Record<string, string> }) => entry.fingerprints?.['arniko/finding/2'] === lodashDoc?.id,
    );
    expect(fixesFromSarifResult(lodashResult)).toEqual(lodashDoc?.fixes);
    expect(lodashResult.fixes[0].description.text).toBe(lodashDoc?.fixes?.[0]?.remediation);
    expect(lodashResult.fixes[0].properties['arniko/fix'].upgradePath).toEqual(lodashDoc?.fixes?.[0]?.upgradePath);
  });
});
