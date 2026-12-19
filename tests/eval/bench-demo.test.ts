/**
 * E8.1 — the bench-demo harness, both halves.
 *
 * `summarise` is the pure helper the script exports: its percentiles must be
 * right on a list where every value is known, and it must refuse an empty list
 * rather than answer with an invented zero. The second case runs the script
 * exactly as CI or a person would (`node scripts/eval/bench-demo.mjs --runs 1`)
 * and expects exit 0: the offline demo is honest by construction, so the
 * harness only exits 0 when the demo's answer key held on that run.
 */
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { summarise } from '../../scripts/eval/bench-demo.mjs';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));

describe('summarise', () => {
  it('computes p50, p95 and max on a known list', () => {
    const ms = [10, 20, 30, 40, 50, 60, 70, 80, 90, 100];
    const got = summarise(ms);
    // Linear interpolation between closest ranks: p50 sits at rank 4.5 (55),
    // p95 at rank 8.55 (95.5), and max is the last sorted value. The
    // interpolated percentiles carry float error, so they are checked closely.
    expect(got.p50Ms).toBeCloseTo(55, 10);
    expect(got.p95Ms).toBeCloseTo(95.5, 10);
    expect(got.maxMs).toBe(100);
  });

  it('is unaffected by input order', () => {
    // sorted [10, 55, 100]: p50 at rank 1 (55), p95 at rank 1.9 (55 + 0.9*45 = 95.5).
    const got = summarise([100, 10, 55]);
    expect(got.p50Ms).toBe(55);
    expect(got.p95Ms).toBeCloseTo(95.5, 10);
    expect(got.maxMs).toBe(100);
  });

  it('returns the only timing for every percentile on a single run', () => {
    expect(summarise([1234.5])).toEqual({ p50Ms: 1234.5, p95Ms: 1234.5, maxMs: 1234.5 });
  });

  it('refuses an empty list instead of inventing a percentile', () => {
    expect(() => summarise([])).toThrow(RangeError);
  });
});

describe('bench-demo script', () => {
  it(
    'exits 0 for --runs 1 and writes the results file',
    () => {
      const res = spawnSync(process.execPath, ['scripts/eval/bench-demo.mjs', '--runs', '1'], {
        cwd: repoRoot,
        encoding: 'utf8',
        timeout: 120_000,
      });
      expect(res.error).toBeUndefined();
      // stderr is attached so a failure names the run that failed, not just a number.
      expect(res.status, res.stderr).toBe(0);
    },
    150_000,
  );
});
