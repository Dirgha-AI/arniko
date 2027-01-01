/**
 * The pool from the command line, end to end.
 *
 * One case per command proves the whole path a person actually walks: build
 * candidates, publish them signed, verify the bundle, query it, and get a non-zero
 * exit code when a record is refused or a bundle has been altered.
 */

import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';

const REPO_ROOT = join(import.meta.dirname, '..', '..');
const SEED = 'a-cli-test-seed-that-is-long-enough';

const dirs: string[] = [];
function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), 'arniko-pool-cli-'));
  dirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

interface Run {
  status: number;
  stdout: string;
  stderr: string;
}

function run(args: string[]): Run {
  try {
    const stdout = execFileSync('npx', ['tsx', 'src/cli.ts', ...args], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      timeout: 180_000,
      env: { ...process.env, ARNIKO_POOL_SEED: SEED, ARNIKO_FEED_CACHE: join(scratch(), 'feeds') },
    });
    return { status: 0, stdout, stderr: '' };
  } catch (error) {
    const failure = error as { status?: number; stdout?: string; stderr?: string };
    return { status: failure.status ?? 1, stdout: failure.stdout ?? '', stderr: failure.stderr ?? '' };
  }
}

describe('arniko pool', () => {
  it('walks sample, publish, verify and query as one flow', () => {
    const dir = scratch();
    const candidates = join(dir, 'candidates');
    const bundle = join(dir, 'bundle');

    const sample = run(['pool', 'sample', '--out', candidates]);
    expect(sample.status).toBe(0);
    expect(readdirSync(candidates).filter((name) => name.endsWith('.json'))).toHaveLength(3);

    const published = run(['pool', 'publish', '--from', candidates, '--out', bundle, '--json']);
    expect(published.status).toBe(0);
    const outcome = JSON.parse(published.stdout) as {
      published: string[];
      refused: unknown[];
      cost: { eurPerRecordCompute: number; eurPerRecordReview: number };
      manifest: { signature: { key: string } };
    };
    expect(outcome.published).toHaveLength(3);
    expect(outcome.refused).toEqual([]);
    expect(outcome.cost.eurPerRecordCompute).toBeGreaterThan(0);
    expect(outcome.cost.eurPerRecordReview).toBeCloseTo(9.23, 2);

    // An unpinned signature is sound arithmetic and no evidence of authorship, so
    // verification fails until the reader names the key it trusts.
    const unpinned = run(['pool', 'verify', '--dir', bundle]);
    expect(unpinned.status).toBe(1);
    expect(unpinned.stdout).toMatch(/no issuer key was pinned/);

    const verified = run(['pool', 'verify', '--dir', bundle, '--key', outcome.manifest.signature.key, '--json']);
    expect(verified.status).toBe(0);
    expect(JSON.parse(verified.stdout).ok).toBe(true);

    const queried = run(['pool', 'query', '--dir', bundle, '--cve', 'CVE-2021-44228', '--json']);
    expect(queried.status).toBe(0);
    const result = JSON.parse(queried.stdout) as { items: Array<{ vulnerability: string; state: string }> };
    expect(result.items[0]?.vulnerability).toBe('CVE-2021-44228');
    expect(result.items[0]?.state).toBe('present');
  });

  it('exits 1 when a candidate is refused, and says why', () => {
    const dir = scratch();
    const candidates = join(dir, 'candidates');
    run(['pool', 'sample', '--out', candidates]);
    const [first] = readdirSync(candidates).sort();
    const path = join(candidates, first as string);
    const item = JSON.parse(readFileSync(path, 'utf8'));
    item.licence = { spdx: 'CC-BY-NC-ND-4.0', redistributable: false, notice: null };
    writeFileSync(path, JSON.stringify(item));

    const published = run(['pool', 'publish', '--from', candidates, '--out', join(dir, 'bundle')]);
    expect(published.status).toBe(1);
    expect(published.stdout).toMatch(/refused/);
    expect(published.stdout).toMatch(/is not redistributable/);
  });

  it('exits 1 when a published bundle has been altered', () => {
    const dir = scratch();
    const candidates = join(dir, 'candidates');
    const bundle = join(dir, 'bundle');
    run(['pool', 'sample', '--out', candidates]);
    run(['pool', 'publish', '--from', candidates, '--out', bundle]);

    const [first] = readdirSync(join(bundle, 'items')).sort();
    const path = join(bundle, 'items', first as string);
    const item = JSON.parse(readFileSync(path, 'utf8'));
    item.proof.assertion = 'what the issuer never signed';
    writeFileSync(path, JSON.stringify(item));

    const key = (JSON.parse(readFileSync(join(bundle, 'manifest.json'), 'utf8')) as { signature: { key: string } }).signature.key;
    const verified = run(['pool', 'verify', '--dir', bundle, '--key', key]);
    expect(verified.status).toBe(1);
    expect(verified.stdout).toMatch(/NOT verified/);
  });

  it('refuses to sign without a seed rather than falling back to a default identity', () => {
    const dir = scratch();
    const candidates = join(dir, 'candidates');
    run(['pool', 'sample', '--out', candidates]);
    let status = 0;
    let stderr = '';
    try {
      execFileSync('npx', ['tsx', 'src/cli.ts', 'pool', 'publish', '--from', candidates, '--out', join(dir, 'bundle')], {
        cwd: REPO_ROOT,
        encoding: 'utf8',
        timeout: 180_000,
        env: { ...process.env, ARNIKO_POOL_SEED: '', ARNIKO_POOL_SEED_FILE: '' },
      });
    } catch (error) {
      const failure = error as { status?: number; stderr?: string };
      status = failure.status ?? 1;
      stderr = failure.stderr ?? '';
    }
    expect(status).toBe(2);
    expect(stderr).toMatch(/no signing seed/);
  });

  it('rejects an unknown pool subcommand instead of printing help', () => {
    const dir = scratch();
    const candidates = join(dir, 'candidates');
    const bundle = join(dir, 'bundle');
    run(['pool', 'sample', '--out', candidates]);
    run(['pool', 'publish', '--from', candidates, '--out', bundle]);

    const mistyped = run(['pool', 'qurey', '--dir', bundle]);
    expect(mistyped.status).toBe(2);
    expect(mistyped.stdout).not.toMatch(/USAGE:/);
    expect(mistyped.stderr).toMatch(/Unknown pool subcommand: qurey\. Use one of: publish, verify, query, cost, sample\./);
    expect(mistyped.stderr).toMatch(/arniko pool --help/);
  });

  it('rejects an unknown pool option and a missing option value', () => {
    const dir = scratch();
    const candidates = join(dir, 'candidates');
    const bundle = join(dir, 'bundle');
    run(['pool', 'sample', '--out', candidates]);
    run(['pool', 'publish', '--from', candidates, '--out', bundle]);

    const unknownFlag = run(['pool', 'query', '--dir', bundle, '--formt', 'json']);
    expect(unknownFlag.status).toBe(2);
    expect(unknownFlag.stdout).toBe('');
    expect(unknownFlag.stderr).toMatch(/Unknown option for arniko pool: --formt/);

    const missingValue = run(['pool', 'query', '--dir']);
    expect(missingValue.status).toBe(2);
    expect(missingValue.stderr).toMatch(/Option --dir needs a value/);
  });

  it('still prints help for a bare invocation or an explicit help flag', () => {
    const bare = run(['pool']);
    expect(bare.status).toBe(0);
    expect(bare.stdout).toMatch(/USAGE:/);
    expect(run(['pool', 'query', '--help']).status).toBe(0);
    expect(run(['pool', '--help']).stdout).toMatch(/USAGE:/);
  });

  it('measures admission cost over the sample set', () => {
    const measured = run(['pool', 'cost', '--records', '3', '--json']);
    expect(measured.status).toBe(0);
    const body = JSON.parse(measured.stdout) as { measurement: { cpuMsPerRecord: number; eurPerRecordCompute: number }; summary: { eurPerRecordReview: number } };
    expect(body.measurement.cpuMsPerRecord).toBeGreaterThan(0);
    expect(body.summary.eurPerRecordReview).toBeCloseTo(9.23, 2);
  });
});
