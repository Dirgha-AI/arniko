/**
 * `arniko check` as a user runs it.
 *
 * Exit codes carry the promise: lint fails on a document this build cannot read,
 * and test fails on a check that does not fire. The last case spawns the CLI
 * itself, because the dispatch line is the part unit tests cannot reach.
 */

import { spawnSync } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import { commands } from '../../src/extensions/cli.js';
import { VULNERABLE_TF, WILDCARD_DOCUMENT } from './fixtures.js';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));
const temporary: string[] = [];

async function bundle(files: Readonly<Record<string, string>>): Promise<string> {
  const directory = await mkdtemp(path.join(tmpdir(), 'arniko-cli-'));
  temporary.push(directory);
  for (const [name, content] of Object.entries(files)) await writeFile(path.join(directory, name), content, 'utf8');
  return directory;
}

afterEach(async () => {
  await Promise.all(temporary.splice(0).map((directory) => rm(directory, { recursive: true, force: true })));
});

describe('arniko check', () => {
  it('lints a valid bundle with exit code 0', async () => {
    const directory = await bundle({ 'no-wildcard.check.yaml': WILDCARD_DOCUMENT });
    expect(await commands.lint([directory], {})).toBe(0);
  });

  it('lints a bundle whose version this build does not read with exit code 1', async () => {
    const directory = await bundle({
      'future.check.yaml': WILDCARD_DOCUMENT.replace('arniko.check/1', 'arniko.check/9'),
    });
    expect(await commands.lint([directory], {})).toBe(1);
  });

  it('passes a check that fires on its vulnerable fixture', async () => {
    const directory = await bundle({ 'no-wildcard.check.yaml': WILDCARD_DOCUMENT });
    expect(await commands.test([directory], {})).toBe(0);
  });

  it('fails a check that does not fire on its vulnerable fixture', async () => {
    const directory = await bundle({
      'no-wildcard.check.yaml': WILDCARD_DOCUMENT.replace('Action\\s*=\\s*"\\*"', 'MissingPattern'),
    });
    expect(await commands.test([directory], {})).toBe(1);
  });

  it('lists the checks a bundle holds', async () => {
    const directory = await bundle({ 'no-wildcard.check.yaml': WILDCARD_DOCUMENT });
    expect(await commands.list([directory], {})).toBe(0);
  });

  it('runs a bundle against a tree and reports what it found', async () => {
    const bundle_ = await bundle({ 'no-wildcard.check.yaml': WILDCARD_DOCUMENT });
    const target = await bundle({ 'main.tf': VULNERABLE_TF });
    expect(await commands.run([bundle_], { target })).toBe(0);
  });

  it('exits 1 when the bundle cannot be read', async () => {
    expect(await commands.lint([path.join(tmpdir(), 'arniko-not-here')], {})).toBe(1);
  });
});

describe('the dispatch line', () => {
  it('answers `arniko check test` from the CLI itself', async () => {
    const directory = await bundle({ 'no-wildcard.check.yaml': WILDCARD_DOCUMENT });
    const result = spawnSync(process.execPath, [path.join(repoRoot, 'node_modules', 'tsx', 'dist', 'cli.mjs'), 'src/cli.ts', 'check', 'test', directory], {
      cwd: repoRoot,
      encoding: 'utf8',
      env: { ...process.env, ARNIKO_DATABASE_URL: '', ARNIKO_LOG_LEVEL: 'error' },
    });

    expect(result.stderr).not.toMatch(/Unknown command/);
    expect(result.stdout).toContain('example(s) passed');
    expect(result.status).toBe(0);
  }, 60_000);
});
