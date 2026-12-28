/**
 * `arniko deps` as an operator runs it.
 *
 * The exit codes are the contract: 0 means everything was checked and nothing
 * failed the threshold, 1 means something did, and 2 means part of the tree was
 * not checked. Collapsing 2 into 0 is how a CI job goes green on a repository
 * nobody actually examined.
 */

import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));
const tsx = join(repoRoot, 'node_modules', '.bin', 'tsx');
const cli = join(repoRoot, 'src', 'cli.ts');
const fixtures = join(repoRoot, 'tests', 'fixtures', 'dependencies');

interface Run {
  status: number | null;
  document: string;
  output: string;
}

function runDeps(args: string[]): Run {
  return runDepsWithEnv(args, process.env);
}

function runDepsWithEnv(args: string[], env: NodeJS.ProcessEnv): Run {
  const result = spawnSync(tsx, [cli, 'deps', ...args], { cwd: repoRoot, encoding: 'utf8', env });
  return {
    status: result.status,
    document: result.stdout ?? '',
    output: `${result.stdout ?? ''}${result.stderr ?? ''}`,
  };
}

let database = '';

describe('arniko deps', () => {
  let root: string;
  let cleanProject: string;

  beforeAll(async () => {
    root = await mkdtemp(join(tmpdir(), 'arniko-deps-cli-'));
    database = join(root, 'advisories.sqlite');
    cleanProject = join(root, 'clean');
    await writeFile(
      `${cleanProject}-placeholder`,
      '',
    ).catch(() => undefined);
    const { mkdir } = await import('node:fs/promises');
    await mkdir(cleanProject, { recursive: true });
    await writeFile(
      join(cleanProject, 'package-lock.json'),
      JSON.stringify({
        name: 'clean',
        version: '1.0.0',
        lockfileVersion: 3,
        packages: { 'node_modules/minimist': { version: '1.2.8' } },
      }),
    );

    const update = runDeps([
      'update',
      '--db',
      database,
      '--ecosystem',
      'npm',
      '--from',
      `npm=${join(fixtures, 'osv', 'npm')}`,
      '--offline',
      '--format',
      'json',
    ]);
    expect(update.status, update.output).toBe(0);
  });

  afterAll(async () => {
    await rm(root, { recursive: true, force: true });
  });

  it('updates from a local source and records the read date', () => {
    const result = runDeps([
      'update',
      '--db',
      join(root, 'second.sqlite'),
      '--ecosystem',
      'npm',
      '--from',
      `npm=${join(fixtures, 'osv', 'npm')}`,
      '--offline',
    ]);
    expect(result.status, result.output).toBe(0);
    expect(result.output).toContain('read 20');
  });

  it('exits 0 when everything was checked and nothing failed the threshold', () => {
    const result = runDeps(['scan', '--db', database, '--target', cleanProject, '--ecosystem', 'npm']);
    expect(result.status, result.output).toBe(0);
    expect(result.output).toContain('coverage complete');
  });

  it('exits 1 when a finding is at or above the failure threshold', () => {
    const result = runDeps(['scan', '--db', database, '--target', join(fixtures, 'tree')]);
    expect(result.status, result.output).toBe(1);
    expect(result.output).toContain('dependency findings');
    expect(result.output).toContain('fix lodash@4.17.15');
    expect(result.output).toContain('Accept with justification');
  });

  it('resolves an exact pin in package.json when no lockfile is present', async () => {
    const root = await mkdtemp(join(tmpdir(), 'arniko-deps-pin-'));
    try {
      await writeFile(
        join(root, 'package.json'),
        JSON.stringify({ name: 'pin', version: '1.0.0', dependencies: { lodash: '4.17.15' } }),
      );
      const result = runDeps(['scan', '--db', database, '--target', root, '--ecosystem', 'npm']);
      expect(result.status, result.output).toBe(1);
      expect(result.output).toContain('lodash');
      expect(result.output).toContain('4.17.15');
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('exits 2 when part of the tree was not checked', () => {
    const result = runDeps([
      'scan',
      '--db',
      join(root, 'does-not-exist.sqlite'),
      '--target',
      join(fixtures, 'tree'),
    ]);
    expect(result.status, result.output).toBe(2);
    expect(result.output).toContain('coverage incomplete');
    expect(result.output).toContain('the absence of a finding is not evidence');
  });

  it('says which declarations it could not resolve', () => {
    const result = runDeps(['scan', '--db', database, '--target', join(fixtures, 'tree'), '--format', 'json']);
    const parsed = JSON.parse(result.document.slice(result.document.indexOf('{'))) as {
      unresolved: Array<{ reason: string; declaration: string }>;
    };
    expect(parsed.unresolved.some((entry) => entry.declaration === 'urllib3>=1.26')).toBe(true);
  });

  it('keeps a development-only finding in the JSON as excluded evidence', () => {
    const treeExtra = join(fixtures, 'tree-extra');
    const defaultRun = runDeps([
      'scan',
      '--db',
      database,
      '--target',
      treeExtra,
      '--ecosystem',
      'npm',
      '--format',
      'json',
    ]);
    const parsed = JSON.parse(defaultRun.document.slice(defaultRun.document.indexOf('{'))) as {
      findings: Array<{ package: { name: string }; exclusion?: { kind: string; ref: string } }>;
    };
    const pick = parsed.findings.find((finding) => finding.package.name === 'lodash.pick');
    expect(pick?.exclusion).toEqual({ kind: 'exclusion_rule', ref: 'dev-dependency' });
    const lodash = parsed.findings.find((finding) => finding.package.name === 'lodash');
    expect(lodash?.exclusion).toBeUndefined();
    expect(defaultRun.status, defaultRun.output).toBe(1);

    const table = runDeps(['scan', '--db', database, '--target', treeExtra, '--ecosystem', 'npm']);
    expect(table.output).toContain('Dev dependencies: 1 finding excluded');

    const included = runDeps([
      'scan',
      '--db',
      database,
      '--target',
      treeExtra,
      '--ecosystem',
      'npm',
      '--format',
      'json',
      '--include-dev',
    ]);
    const parsedIncluded = JSON.parse(included.document.slice(included.document.indexOf('{'))) as typeof parsed;
    expect(parsedIncluded.findings.find((finding) => finding.package.name === 'lodash.pick')?.exclusion).toBeUndefined();
  });

  it('writes the default database path and repairs an incompatible file there', async () => {
    const home = await mkdtemp(join(tmpdir(), 'arniko-deps-home-'));
    try {
      const env: NodeJS.ProcessEnv = { ...process.env, HOME: home };
      delete env['ARNIKO_ADVISORY_DB'];
      const { mkdir } = await import('node:fs/promises');
      await mkdir(join(home, '.arniko'), { recursive: true });
      const updated = join(home, '.arniko', 'advisories.sqlite');
      const { DatabaseSync } = createRequire(import.meta.url)('node:sqlite') as {
        DatabaseSync: new (path: string) => { exec(sql: string): void; close(): void };
      };
      const handle = new DatabaseSync(updated);
      handle.exec("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT); INSERT INTO meta VALUES ('schema_version', '3');");
      handle.close();

      const before = runDepsWithEnv(['scan', '--target', cleanProject, '--ecosystem', 'npm'], env);
      expect(before.status, before.output).toBe(2);
      expect(before.output).toContain('schema');

      const update = runDepsWithEnv(
        ['update', '--ecosystem', 'npm', '--from', `npm=${join(fixtures, 'osv', 'npm')}`, '--offline'],
        env,
      );
      expect(update.status, update.output).toBe(0);
      expect(update.output).toContain(updated);

      const after = runDepsWithEnv(['scan', '--target', cleanProject, '--ecosystem', 'npm'], env);
      expect(after.status, after.output).toBe(0);
      expect(after.output).toContain('coverage complete');
    } finally {
      await rm(home, { recursive: true, force: true });
    }
  });

  it('prints usage rather than guessing when no subcommand is given', () => {
    const result = runDeps([]);
    expect(result.status).toBe(1);
    expect(result.output).toContain('deps <update|scan>');
  });
});

describe('arniko deps scan, on a tree it could not enumerate', () => {
  it('exits 2 for a manifest with no lockfile and only a range, and says nothing was checked', async () => {
    const root = await mkdtemp(join(tmpdir(), 'arniko-deps-nolock-'));
    try {
      await writeFile(
        join(root, 'package.json'),
        JSON.stringify({ name: 'nolock', version: '1.0.0', dependencies: { lodash: '^4.17.15' } }),
      );
      const result = runDeps(['scan', '--db', database, '--target', root, '--ecosystem', 'npm']);
      expect(result.status, result.output).toBe(2);
      expect(result.output).toContain('no dependency was resolved');
      expect(result.output).toContain('coverage incomplete');
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('refuses an option it does not know before it reads a manifest', () => {
    const result = runDeps(['scan', '--db', database, '--failon', 'high']);
    expect(result.status, result.output).toBe(2);
    expect(result.output).toContain('Unknown option: --failon');
    expect(result.output).toContain('arniko deps --help');
  });

  it('prints its own usage for --help instead of the top-level one', () => {
    const result = runDeps(['scan', '--help']);
    expect(result.status, result.output).toBe(0);
    expect(result.output).toContain('arniko deps <update|scan>');
  });

  it('refuses a misspelled --fail-on instead of quietly gating at high', () => {
    const result = runDeps([
      'scan',
      '--db',
      database,
      '--target',
      join(fixtures, 'tree'),
      '--fail-on',
      'meduim',
    ]);
    expect(result.status).toBe(1);
    expect(result.output).toContain('Unknown --fail-on value "meduim"');
  });
});

describe('arniko deps update, scoped locally', () => {
  it('builds only the ecosystems it was given, without reaching for the rest', () => {
    const result = runDeps([
      'update',
      '--db',
      join(tmpdir(), `arniko-deps-local-${process.pid}.sqlite`),
      '--from',
      `npm=${join(fixtures, 'osv', 'npm')}`,
      '--offline',
      '--format',
      'json',
    ]);
    expect(result.status, result.output).toBe(0);
    const summary = JSON.parse(result.document.slice(result.document.indexOf('{'))) as {
      ecosystems: Array<{ ecosystem: string }>;
    };
    // One ecosystem named locally means one ecosystem built. Anything else would
    // have downloaded the other three archives.
    expect(summary.ecosystems.map((entry) => entry.ecosystem)).toEqual(['npm']);
  });
});
