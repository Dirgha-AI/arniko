/**
 * `arniko feeds` from the command line.
 *
 * The command is what a cron job runs, so its exit code is part of its contract: a
 * refresh that did not get a feed has to fail, and a status that cannot find one has
 * to say so rather than printing nothing and exiting 0.
 */

import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';

const REPO_ROOT = join(import.meta.dirname, '..', '..');
const FIXTURES = join(REPO_ROOT, 'tests', 'fixtures', 'feeds');

const dirs: string[] = [];
function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), 'arniko-feeds-cli-'));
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
    const stdout = execFileSync('npx', ['tsx', 'src/cli.ts', ...args], { cwd: REPO_ROOT, encoding: 'utf8', timeout: 180_000 });
    return { status: 0, stdout, stderr: '' };
  } catch (error) {
    const failure = error as { status?: number; stdout?: string; stderr?: string };
    return { status: failure.status ?? 1, stdout: failure.stdout ?? '', stderr: failure.stderr ?? '' };
  }
}

describe('arniko feeds', () => {
  it('refreshes from fixtures and reports each feed current', () => {
    const cache = join(scratch(), 'feeds');
    const refreshed = run(['feeds', 'refresh', '--fixtures', FIXTURES, '--cache', cache, '--cve', 'CVE-2021-44228', '--json']);
    expect(refreshed.status).toBe(0);
    const outcome = JSON.parse(refreshed.stdout) as { feeds: Record<string, { state: string }>; failed: boolean };
    expect(outcome.failed).toBe(false);
    expect(outcome.feeds['kev']?.state).toBe('current');
    expect(outcome.feeds['epss']?.state).toBe('current');
    expect(outcome.feeds['nvd']?.state).toBe('current');
  });

  it('then reports what it holds, and exits 0', () => {
    const cache = join(scratch(), 'feeds');
    run(['feeds', 'refresh', '--fixtures', FIXTURES, '--cache', cache]);
    const status = run(['feeds', 'status', '--cache', cache, '--json']);
    expect(status.status).toBe(0);
    const body = JSON.parse(status.stdout) as { feeds: Array<{ id: string; state: string; reason: string }> };
    expect(body.feeds.find((feed) => feed.id === 'kev')?.state).toBe('current');
    expect(body.feeds.find((feed) => feed.id === 'kev')?.reason).toMatch(/fixture/);
  });

  it('exits 1 on an install that never refreshed, and says what to run', () => {
    const status = run(['feeds', 'status', '--cache', join(scratch(), 'nothing')]);
    expect(status.status).toBe(1);
    expect(status.stdout).toMatch(/arniko feeds refresh/);
    expect(status.stdout).toMatch(/unknown/);
  });

  it('exits 1 when a feed could not be read', () => {
    const refreshed = run(['feeds', 'refresh', '--fixtures', join(FIXTURES, 'absent'), '--cache', join(scratch(), 'feeds')]);
    expect(refreshed.status).toBe(1);
    expect(refreshed.stdout).toMatch(/did not end up current/);
  });

  it('prints help and exits 0', () => {
    const help = run(['feeds', '--help']);
    expect(help.status).toBe(0);
    expect(help.stdout).toMatch(/the CISA KEV, FIRST EPSS and NVD snapshot/);
  });

  it('rejects an unknown action instead of running status', () => {
    const failed = run(['feeds', 'refres', '--cache', join(scratch(), 'feeds')]);
    expect(failed.status).toBe(2);
    expect(failed.stderr).toMatch(/unknown action refres/);
    expect(failed.stderr).toMatch(/arniko feeds --help/);
    expect(failed.stdout).toBe('');
  });

  it('rejects an unknown option instead of silently dropping it', () => {
    const failed = run(['feeds', 'status', '--formt', 'json', '--cache', join(scratch(), 'feeds')]);
    expect(failed.status).toBe(2);
    expect(failed.stderr).toMatch(/unknown option --formt/);
    expect(failed.stdout).toBe('');
  });

  it('rejects a value option with no value', () => {
    const failed = run(['feeds', 'status', '--cache']);
    expect(failed.status).toBe(2);
    expect(failed.stderr).toMatch(/--cache needs a value/);
  });

  it('rejects an invalid numeric option instead of using the default', () => {
    const failed = run(['feeds', 'status', '--nvd-spacing', 'soon', '--cache', join(scratch(), 'feeds')]);
    expect(failed.status).toBe(2);
    expect(failed.stderr).toMatch(/--nvd-spacing expects a number of seconds/);
  });

  it('rejects two actions on one command line', () => {
    const failed = run(['feeds', 'status', 'refresh']);
    expect(failed.status).toBe(2);
    expect(failed.stderr).toMatch(/feeds takes one action/);
  });

  it('exits 1 when a cached feed snapshot is stale, matching its documented exit contract', () => {
    const cache = join(scratch(), 'feeds');
    const refreshed = run(['feeds', 'refresh', '--fixtures', FIXTURES, '--cache', cache]);
    expect(refreshed.status).toBe(0);
    const manifestPath = join(cache, 'manifest.json');
    const manifest = JSON.parse(readFileSync(manifestPath, 'utf8')) as {
      feeds: Record<string, { readAt?: string }>;
    };
    if (manifest.feeds['kev']) {
      manifest.feeds['kev'].readAt = '2020-01-01T00:00:00.000Z';
    }
    writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));
    const status = run(['feeds', 'status', '--cache', cache, '--json']);
    expect(status.status).toBe(1);
    const body = JSON.parse(status.stdout) as { feeds: Array<{ id: string; state: string }> };
    expect(body.feeds.find((feed) => feed.id === 'kev')?.state).toBe('stale');
  });
});
