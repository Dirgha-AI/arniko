/**
 * Every check in the pack against its own three fixtures.
 *
 * A check is data, and data that reads the wrong path passes on everything. The
 * only way to know a check reads the attribute it names is to hand it a resource
 * that violates it and see it fail, then hand it the compliant twin and see it
 * pass. Both directions matter: a check that fails on everything is as wrong as
 * one that passes on everything, and neither is caught by the pack's own
 * validation.
 *
 * The third case is absence, because a provider default is often the
 * vulnerability. AWS leaves a Kinesis stream unencrypted when `encryption_type`
 * is omitted, so a check that reads only the explicit value passes on the
 * resource it was written to catch. The fixture directory says which way absence
 * falls: `absent.*` is a case that must fail, `absent-safe.*` is a case where the
 * default is the secure value and must pass. Whichever it is, the check states
 * it, so silence is never a pass by inattention.
 *
 * Layout, one directory per check id under `tests/fixtures/iac/pack/<framework>/`:
 *
 *     ARNIKO_TF_S3_PUBLIC_ACL/vulnerable.tf   must fail
 *     ARNIKO_TF_S3_PUBLIC_ACL/safe.tf         must pass
 *     ARNIKO_TF_S3_PUBLIC_ACL/absent.tf       must fail: the default is insecure
 *     ARNIKO_K8S_HOST_PORT/absent-safe.yaml   must pass: the default is secure
 *
 * Each case file holds exactly one resource the check judges, so a failing case
 * has one result and one reason. A fixture that quietly held two would let a
 * check pass the case for the wrong resource.
 *
 * `ARNIKO_IAC_FIXTURE_FRAMEWORK=terraform` runs one framework, which is how a
 * pack file is tested while it is being written.
 */

import { readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { loadChecks } from '../../src/iac/checks.js';
import { iacPackDirectory } from '../../src/iac/index.js';
import type { CheckDefinition } from '../../src/iac/policy.js';
import { scanIac } from '../../src/iac/scan.js';
import { IAC_FRAMEWORKS, type IacFramework } from '../../src/iac/types.js';

const PACK = loadChecks(iacPackDirectory());
const FIXTURE_ROOT = fileURLToPath(new URL('../fixtures/iac/pack', import.meta.url));

/** The categories a check may carry, which are Checkov's own taxonomy. */
const CATEGORIES = new Set([
  'BACKUP_AND_RECOVERY',
  'ENCRYPTION',
  'GENERAL_SECURITY',
  'IAM',
  'LOGGING',
  'NETWORKING',
  'SECRETS',
  'SUPPLY_CHAIN',
]);

interface Case {
  stem: string;
  expected: 'failed' | 'passed';
  /** What the fixture is asserting, so a failure reads as a sentence. */
  meaning: string;
}

const CASES: Case[] = [
  { stem: 'vulnerable', expected: 'failed', meaning: 'the resource the check was written to catch' },
  { stem: 'safe', expected: 'passed', meaning: 'the compliant twin of that resource' },
  { stem: 'absent', expected: 'failed', meaning: 'the attribute omitted where the default is insecure' },
  { stem: 'absent-safe', expected: 'passed', meaning: 'the attribute omitted where the default is secure' },
];

function checksOf(framework: IacFramework): CheckDefinition[] {
  return PACK.checks.filter((check) => check.framework === framework);
}

function fixtureDirectories(framework: IacFramework): string[] {
  const directory = join(FIXTURE_ROOT, framework);
  try {
    if (!statSync(directory).isDirectory()) return [];
  } catch {
    return [];
  }
  return readdirSync(directory)
    .filter((entry) => statSync(join(directory, entry)).isDirectory())
    .sort();
}

/** Case files in a check's directory, keyed by the stem before the extension. */
function caseFiles(directory: string): Map<string, string> {
  const files = new Map<string, string>();
  for (const entry of readdirSync(directory).sort()) {
    if (!statSync(join(directory, entry)).isFile()) continue;
    const stem = entry.includes('.') ? entry.slice(0, entry.lastIndexOf('.')) : entry;
    // A second file with the same stem would make the case ambiguous, and
    // whichever one the scan read first would decide the outcome.
    expect(files.has(stem), `${directory} holds two files for the ${stem} case`).toBe(false);
    files.set(stem, entry);
  }
  return files;
}

/** The one result the single-resource fixture produces for this check. */
function judge(check: CheckDefinition, file: string) {
  const scan = scanIac({ target: file, checks: { checks: [check], files: [] } });
  expect(scan.graph.unreadable, `${file} did not parse`).toEqual([]);
  expect(scan.graph.excluded.map((entry) => entry.reason), `${file} declared no resource for the check`).toEqual([]);
  return scan.results;
}

/**
 * The evidence a failure may quote: the attribute paths a definition reads, and
 * for a connection the resource types it looks for. A failure that quotes
 * neither came from something the check did not name.
 */
function evidenceIn(definition: CheckDefinition['definition']): string[] {
  if ('and' in definition) return definition.and.flatMap(evidenceIn);
  if ('or' in definition) return definition.or.flatMap(evidenceIn);
  if ('not' in definition) return evidenceIn(definition.not);
  if (definition.cond_type === 'connection') return definition.connected_resource_types;
  if (definition.cond_type === 'filter') return ['resource_type'];
  return [definition.attribute];
}

const ONLY = process.env.ARNIKO_IAC_FIXTURE_FRAMEWORK;
const FRAMEWORKS = IAC_FRAMEWORKS.filter((framework) => !ONLY || framework === ONLY);

describe('the pack states its own taxonomy', () => {
  it('puts every check in a category Checkov defines', () => {
    const unknown = PACK.checks.filter((check) => !CATEGORIES.has(check.category));
    expect(unknown.map((check) => `${check.id}: ${check.category}`)).toEqual([]);
  });

  it('claims each Checkov check once per framework', () => {
    // One Checkov id covers one rule in one framework. `CKV_AWS_20` is the S3
    // public-ACL rule in both the Terraform and the CloudFormation pack, so the
    // pair is the thing that must not repeat.
    const claimed = new Map<string, string[]>();
    for (const check of PACK.checks) {
      if (!check.checkov) continue;
      const key = `${check.framework}:${check.checkov}`;
      claimed.set(key, [...(claimed.get(key) ?? []), check.id]);
    }
    const doubled = [...claimed.entries()].filter(([, ids]) => ids.length > 1);
    expect(doubled.map(([key, ids]) => `${key}: ${ids.join(', ')}`)).toEqual([]);
  });

  it('holds no two checks that judge the same condition', () => {
    // Two ids over one condition is a copy that never got edited. Both fire on
    // the same fixture, so the count goes up and the coverage does not.
    const seen = new Map<string, string[]>();
    for (const check of PACK.checks) {
      const key = `${check.framework}|${JSON.stringify(check.resource_types)}|${JSON.stringify(check.definition)}`;
      seen.set(key, [...(seen.get(key) ?? []), check.id]);
    }
    const repeated = [...seen.values()].filter((ids) => ids.length > 1);
    expect(repeated.map((ids) => ids.join(' = '))).toEqual([]);
  });
});

for (const framework of FRAMEWORKS) {
  describe(`${framework}: every check against its fixtures`, () => {
    const checks = checksOf(framework);
    const directories = fixtureDirectories(framework);

    it(`holds a fixture directory for every one of its ${checks.length} checks`, () => {
      const missing = checks.filter((check) => !directories.includes(check.id)).map((check) => check.id);
      expect(missing).toEqual([]);
    });

    it('holds no fixture directory for a check the pack does not ship', () => {
      const ids = new Set(checks.map((check) => check.id));
      const orphans = directories.filter((directory) => !ids.has(directory));
      expect(orphans).toEqual([]);
    });

    it('holds only the four case files a fixture directory may hold', () => {
      const unexpected: string[] = [];
      for (const directory of directories) {
        const stems = [...caseFiles(join(FIXTURE_ROOT, framework, directory)).keys()];
        for (const stem of stems) {
          if (!CASES.some((entry) => entry.stem === stem)) {
            unexpected.push(`${framework}/${directory}/${stem}`);
          }
        }
      }
      expect(unexpected).toEqual([]);
    });

    it.each(checks.map((check) => [check.id, check] as const))(
      '%s fails on its violation, passes on its twin, and answers its absence case',
      (id, check) => {
        const directory = join(FIXTURE_ROOT, framework, id);
        const files = caseFiles(directory);
        const present = CASES.filter((entry) => files.has(entry.stem));
        // `absent` and `absent-safe` are the same question with opposite answers,
        // and a check states one of them.
        const absence = present.filter((entry) => entry.stem.startsWith('absent'));
        expect(absence.length, `${id} needs exactly one of absent.* or absent-safe.*`).toBe(1);
        expect(present.map((entry) => entry.stem).sort(), `${id} is missing a case`).toEqual(
          ['safe', 'vulnerable', absence[0]?.stem ?? 'absent'].sort(),
        );

        for (const entry of present) {
          const results = judge(check, join(directory, files.get(entry.stem) ?? ''));
          expect(results.length, `${id} judged ${results.length} resources in the ${entry.stem} case`).toBe(1);
          const result = results[0];
          expect(result?.status, `${id} on the ${entry.stem} case (${entry.meaning}): ${result?.reason ?? 'no reason'}`).toBe(
            entry.expected,
          );
          if (entry.expected === 'failed') {
            // A connection leaf reports the edges it looked for rather than an
            // attribute, so an empty `evaluatedKeys` is not a defect on its own;
            // the reason check below is what refuses a failure with no evidence.
            expect(result?.reason, `${id} failed with no reason`).toBeTruthy();
          }
          if (entry.expected === 'failed' && entry.stem !== 'absent') {
            // The same evidence requirement as the absence case: a failure has
            // to name an attribute the check declares, not something else the
            // fixture happened to contain.
            const evidence = evidenceIn(check.definition);
            expect(evidence.some((path) => result?.reason?.includes(path)), `${id} failed without naming ${evidence.join(' or ')}`).toBe(true);
          }
          if (entry.stem === 'absent') {
            // The failure has to come from an attribute the check declares. A
            // check that failed here on something else read the fixture, not the
            // resource's default, and would say nothing about the default.
            const evidence = evidenceIn(check.definition);
            expect(evidence.length, `${id} names nothing it reads`).toBeGreaterThan(0);
            expect(evidence.some((path) => result?.reason?.includes(path))).toBe(true);
          }
        }
      },
    );
  });
}
