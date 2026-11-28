/**
 * Loading and running a bundle as one unit.
 *
 * A bundle is all-or-nothing: a document that does not validate stops the run,
 * because checks that ran while another was skipped would let a scan report a
 * policy as applied when part of it never loaded.
 */

import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { CheckSetError, isCheckFile, loadCheckSet, runCheckSet } from '../../src/extensions/runner.js';
import { PUBLIC_ACL_PACK, VULNERABLE_TF, WILDCARD_DOCUMENT } from './fixtures.js';

const temporary: string[] = [];

async function bundle(files: Readonly<Record<string, string>>): Promise<string> {
  const directory = await mkdtemp(path.join(tmpdir(), 'arniko-runner-'));
  temporary.push(directory);
  for (const [name, content] of Object.entries(files)) {
    const target = path.join(directory, name);
    await mkdir(path.dirname(target), { recursive: true });
    await writeFile(target, content, 'utf8');
  }
  return directory;
}

afterEach(async () => {
  await Promise.all(temporary.splice(0).map((directory) => rm(directory, { recursive: true, force: true })));
});

describe('loadCheckSet', () => {
  it('loads documents and plugins together', async () => {
    const directory = await bundle({
      'no-wildcard.check.yaml': WILDCARD_DOCUMENT,
      'buckets.iac.yaml': PUBLIC_ACL_PACK,
      'extra.check.mjs': `export default { id: 'acme/extra', name: 'Extra', severity: 'low', sdk: '^1.0.0', run: async () => undefined };`,
      'notes.yaml': 'not a check\n',
    });
    const set = await loadCheckSet(directory);

    expect(set.declarative.map((check) => check.id)).toEqual(['acme/no-wildcard-action']);
    expect(set.iac.flatMap((file) => file.checks.map((check) => check.id))).toEqual(['ACME_PUBLIC_BUCKET_ACL']);
    expect(set.plugins.map((plugin) => plugin.id)).toEqual(['acme/extra']);
    expect(set.sources).toHaveLength(3);
  });

  it('refuses two checks with one id', async () => {
    const directory = await bundle({
      'a.check.yaml': WILDCARD_DOCUMENT,
      'b.check.yaml': WILDCARD_DOCUMENT.replace('policy grants a wildcard action', 'a second copy'),
    });
    const set = await loadCheckSet(directory);

    expect(set.issues.some((issue) => issue.message.includes('already declared'))).toBe(true);
  });

  it('refuses a plugin that cannot be imported', async () => {
    const directory = await bundle({ 'broken.check.mjs': 'throw new Error("nope");\n' });
    const set = await loadCheckSet(directory);
    expect(set.issues[0]?.message).toContain('could not be imported');
  });

  it('reports a directory with no checks in it', async () => {
    const directory = await bundle({ 'main.tf': VULNERABLE_TF });
    const set = await loadCheckSet(directory);
    expect(set.issues[0]?.message).toContain('no check files found');
  });

  it('throws for a path that does not exist', async () => {
    await expect(loadCheckSet(path.join(tmpdir(), 'arniko-missing-directory'))).rejects.toBeInstanceOf(CheckSetError);
  });

  it('recognises the file names a bundle may hold', () => {
    expect(isCheckFile('no-wildcard.check.yaml')).toBe(true);
    expect(isCheckFile('custom.check.mjs')).toBe(true);
    expect(isCheckFile('rules.yaml')).toBe(false);
  });
});

describe('runCheckSet', () => {
  it('runs every check and reports what each found and read', async () => {
    const set = await loadCheckSet(await bundle({ 'no-wildcard.check.yaml': WILDCARD_DOCUMENT }));
    const target = await bundle({ 'main.tf': VULNERABLE_TF });
    const run = await runCheckSet(set, target);

    expect(run.status).toBe('completed');
    expect(run.findings).toHaveLength(1);
    expect(run.checks[0]?.examined.files).toBe(1);
    expect(run.examined.files).toBe(1);
  });

  it('does not run a set that did not validate, and says why', async () => {
    const set = await loadCheckSet(
      await bundle({ 'no-wildcard.check.yaml': WILDCARD_DOCUMENT, 'broken.check.yaml': 'id: acme/broken\n' })
    );
    const target = await bundle({ 'main.tf': VULNERABLE_TF });
    const run = await runCheckSet(set, target);

    expect(run.status).toBe('failed');
    expect(run.findings).toEqual([]);
    expect(run.checks).toEqual([]);
    expect(run.reason).toContain('broken.check.yaml');
  });

  it('refuses a bundle whose infrastructure pack does not validate', async () => {
    const set = await loadCheckSet(
      await bundle({
        'no-wildcard.check.yaml': WILDCARD_DOCUMENT,
        'buckets.iac.yaml': PUBLIC_ACL_PACK.replace('framework: terraform', 'framework: not-a-framework'),
      })
    );
    const target = await bundle({ 'main.tf': VULNERABLE_TF });
    const run = await runCheckSet(set, target);

    expect(run.status).toBe('failed');
    expect(run.reason).toContain('buckets.iac.yaml');
    expect(run.checks).toEqual([]);
  });

  it('runs a customer infrastructure pack over a vulnerable tree', async () => {
    const set = await loadCheckSet(await bundle({ 'buckets.iac.yaml': PUBLIC_ACL_PACK }));
    const target = await bundle({ 'main.tf': 'resource "aws_s3_bucket" "logs" {\n  acl = "public-read"\n}\n' });
    const run = await runCheckSet(set, target);

    expect(run.status).toBe('completed');
    expect(run.findings).toHaveLength(1);
    expect(run.findings[0]?.ruleId).toBe('ACME_PUBLIC_BUCKET_ACL');
    expect(run.findings[0]?.location).toEqual({ file: 'main.tf', line: 1 });
  });

  it('reports a run where every check had nothing to read as skipped', async () => {
    const set = await loadCheckSet(await bundle({ 'no-wildcard.check.yaml': WILDCARD_DOCUMENT }));
    const target = await bundle({ 'app.py': 'print("hi")\n' });
    const run = await runCheckSet(set, target);

    expect(run.status).toBe('skipped');
    expect(run.reason).toContain('acme/no-wildcard-action');
    expect(run.findings).toEqual([]);
  });
});
