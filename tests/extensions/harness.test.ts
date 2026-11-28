/**
 * The harness itself, tested against broken checks.
 *
 * A conformance tool that reports success on a check that never fires is worse
 * than no tool at all, so every case here hands the harness something wrong and
 * requires a failure. One case hands it something right and requires a pass.
 */

import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { runHarness } from '../../src/extensions/harness.js';
import { loadCheckSet } from '../../src/extensions/runner.js';
import { PUBLIC_ACL_PACK, WILDCARD_DOCUMENT } from './fixtures.js';

const temporary: string[] = [];

async function bundle(files: Readonly<Record<string, string>>): Promise<string> {
  const directory = await mkdtemp(path.join(tmpdir(), 'arniko-harness-'));
  temporary.push(directory);
  for (const [name, content] of Object.entries(files)) await writeFile(path.join(directory, name), content, 'utf8');
  return directory;
}

afterEach(async () => {
  await Promise.all(temporary.splice(0).map((directory) => rm(directory, { recursive: true, force: true })));
});

describe('a check that proves itself', () => {
  it('passes when it fires on the vulnerable fixture and stays quiet on the clean one', async () => {
    const directory = await bundle({ 'no-wildcard.check.yaml': WILDCARD_DOCUMENT });
    const report = await runHarness(await loadCheckSet(directory));

    expect(report.passed).toBe(true);
    expect(report.failures).toBe(0);
    expect(report.examples).toHaveLength(2);
    expect(report.examples.map((example) => example.kind)).toEqual(['vulnerable', 'clean']);
  });
});

describe('an infrastructure check', () => {
  it('passes when its pack fires on the public bucket and stays quiet on the private one', async () => {
    const directory = await bundle({ 'buckets.iac.yaml': PUBLIC_ACL_PACK });
    const report = await runHarness(await loadCheckSet(directory));

    expect(report.passed).toBe(true);
    expect(report.examples.map((example) => example.check)).toEqual([
      'ACME_PUBLIC_BUCKET_ACL',
      'ACME_PUBLIC_BUCKET_ACL',
    ]);
  });

  it('fails when a pack check never fires on its vulnerable fixture', async () => {
    const directory = await bundle({
      'buckets.iac.yaml': PUBLIC_ACL_PACK.replace('operator: not_equals\n      value: public-read', 'operator: exists'),
    });
    const report = await runHarness(await loadCheckSet(directory));

    expect(report.passed).toBe(false);
    expect(report.examples[0]?.problems.join(' ')).toContain('reported nothing');
  });
});

describe('a check that does not', () => {
  it('fails when the pattern does not match the vulnerable fixture', async () => {
    const directory = await bundle({
      'no-wildcard.check.yaml': WILDCARD_DOCUMENT.replace('Action\\s*=\\s*"\\*"', 'Bucket\\s*=\\s*"public"'),
    });
    const report = await runHarness(await loadCheckSet(directory));

    expect(report.passed).toBe(false);
    const vulnerable = report.examples.find((example) => example.kind === 'vulnerable');
    expect(vulnerable?.ok).toBe(false);
    expect(vulnerable?.problems.join(' ')).toContain('reported nothing');
  });

  it('fails when the check fires on the clean fixture too', async () => {
    const directory = await bundle({
      'no-wildcard.check.yaml': WILDCARD_DOCUMENT.replace('Action\\s*=\\s*"\\*"', 'Action'),
    });
    const report = await runHarness(await loadCheckSet(directory));

    expect(report.passed).toBe(false);
    const clean = report.examples.find((example) => example.kind === 'clean');
    expect(clean?.ok).toBe(false);
    expect(clean?.problems.join(' ')).toContain('does not expect');
  });

  it('fails when the finding lands on the wrong line', async () => {
    const directory = await bundle({
      'no-wildcard.check.yaml': WILDCARD_DOCUMENT.replace('        line: 4', '        line: 2'),
    });
    const report = await runHarness(await loadCheckSet(directory));

    expect(report.passed).toBe(false);
    expect(report.examples[0]?.problems.join(' ')).toContain('main.tf:2');
  });

  it('fails a clean example whose fixture the check only partly read', async () => {
    const withUndecided = PUBLIC_ACL_PACK.replace(
      '    name: private-acl\n    files:\n      main.tf: |\n        resource "aws_s3_bucket" "logs" {\n          bucket = "logs"\n          acl    = "private"\n        }',
      '    name: private-acl\n    files:\n      main.tf: |\n        resource "aws_s3_bucket" "logs" {\n          acl    = "private"\n        }\n        resource "aws_s3_bucket" "other" {\n          acl    = var.acl\n        }'
    );
    const directory = await bundle({ 'buckets.iac.yaml': withUndecided });
    const report = await runHarness(await loadCheckSet(directory));

    expect(report.passed).toBe(false);
    const clean = report.examples.find((example) => example.kind === 'clean');
    expect(clean?.problems.join(' ')).toContain('unresolved');
  });

  it('fails a clean example that left a matched file unread', async () => {
    const withBrokenFile = PUBLIC_ACL_PACK.replace(
      '    name: private-acl\n    files:\n      main.tf: |\n        resource "aws_s3_bucket" "logs" {\n          bucket = "logs"\n          acl    = "private"\n        }',
      '    name: private-acl\n    files:\n      main.tf: |\n        resource "aws_s3_bucket" "logs" {\n          acl    = "private"\n        }\n      broken.tf: |\n        resource "aws_s3_bucket" {'
    );
    const directory = await bundle({ 'buckets.iac.yaml': withBrokenFile });
    const report = await runHarness(await loadCheckSet(directory));

    expect(report.passed).toBe(false);
    const clean = report.examples.find((example) => example.kind === 'clean');
    expect(clean?.problems.join(' ')).toContain('broken.tf');
  });

  it('fails a check that has examples but none of them vulnerable', async () => {
    const withoutVulnerable = WILDCARD_DOCUMENT.slice(0, WILDCARD_DOCUMENT.indexOf('examples:')) +
      'examples:\n' + WILDCARD_DOCUMENT.slice(WILDCARD_DOCUMENT.indexOf('  - name: named-actions'));
    const directory = await bundle({ 'no-wildcard.check.yaml': `${withoutVulnerable.trimEnd()}\n` });
    const report = await runHarness(await loadCheckSet(directory));

    expect(report.passed).toBe(false);
    expect(report.conformance[0]?.problems.join(' ')).toContain('no vulnerable example');
  });

  it('fails a check with no examples at all', async () => {
    const withoutExamples = WILDCARD_DOCUMENT.slice(0, WILDCARD_DOCUMENT.indexOf('examples:'));
    const directory = await bundle({ 'no-wildcard.check.yaml': withoutExamples });
    const report = await runHarness(await loadCheckSet(directory));

    expect(report.passed).toBe(false);
    expect(report.conformance[0]?.problems.join(' ')).toContain('no examples');
  });

  it('fails a plugin that answers clean without reading the fixture', async () => {
    const directory = await bundle({
      'quiet.check.mjs': `
        export default {
          id: 'acme/quiet',
          name: 'A check that never looks',
          severity: 'high',
          sdk: '^1.0.0',
          run: async () => undefined,
          examples: [
            {
              name: 'vulnerable',
              files: { 'src/a.ts': 'danger();' },
              expect: [{ file: 'src/a.ts', line: 1 }],
            },
            {
              name: 'clean',
              files: { 'src/a.ts': 'safe();' },
              expect: [],
            },
          ],
        };
      `,
    });
    const report = await runHarness(await loadCheckSet(directory));

    expect(report.passed).toBe(false);
    expect(report.examples.map((example) => example.ok)).toEqual([false, false]);
    expect(report.examples[1]?.problems.join(' ')).toContain('did not complete');
  });

  it('fails a bundle with a document that does not validate', async () => {
    const directory = await bundle({
      'no-wildcard.check.yaml': WILDCARD_DOCUMENT,
      'broken.check.yaml': 'version: arniko.check/1\nid: acme/broken\n',
    });
    const report = await runHarness(await loadCheckSet(directory));

    expect(report.passed).toBe(false);
    expect(report.issues.length).toBeGreaterThan(0);
    expect(report.failures).toBeGreaterThan(0);
  });

  it('fails a bundle that holds no check at all', async () => {
    const directory = await bundle({ 'README.md': '# nothing here\n' });
    const report = await runHarness(await loadCheckSet(directory));

    expect(report.passed).toBe(false);
    expect(report.issues[0]?.message).toContain('no check files found');
  });
});
