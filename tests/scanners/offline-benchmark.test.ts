/**
 * The offline benchmark harness on its pinned synthetic corpus.
 *
 * Three properties are asserted: the corpus pin is current, the per-class
 * counts match the committed result (with the SAST class allowed to be reported
 * not-run when opengrep is absent), and a second run produces the same bytes.
 * The network is blocked during the run with a throwing fetch and dead proxies;
 * the in-process scanners must finish without touching it.
 */

import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  OFFLINE_CORPUS_ROOT,
  OFFLINE_RESULT_SCHEMA,
  loadOfflineCorpus,
  offlineCorpusDigest,
  renderOfflineReport,
  runOfflineBenchmark,
  type OfflineBenchmarkResult,
} from '../../src/benchmark/offline.js';

const REPO = fileURLToPath(new URL('../..', import.meta.url));
const COMMITTED = JSON.parse(readFileSync(join(REPO, 'benchmark', 'offline-results.json'), 'utf8')) as OfflineBenchmarkResult;

const HAS_OPENGREP = (() => {
  const run = spawnSync('opengrep', ['--version'], { encoding: 'utf8' });
  return !run.error && run.status === 0;
})();

afterEach(() => {
  vi.restoreAllMocks();
});

describe('the offline corpus is pinned', () => {
  it('matches its manifest pin and loads its labelled cases', () => {
    const corpus = loadOfflineCorpus();
    expect(corpus.manifest.schema).toBe('arniko.offline-corpus/1');
    expect(corpus.digest).toBe(corpus.manifest.pinned);
    expect(offlineCorpusDigest()).toBe(corpus.manifest.pinned);
    expect(corpus.digest).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(corpus.cases.length).toBe(18);
    expect(corpus.manifest.limitations.length).toBeGreaterThanOrEqual(5);
    const classes = new Set(corpus.cases.map((entry) => entry.class));
    expect([...classes].sort()).toEqual(['dependencies', 'iac', 'sast', 'secrets']);
    for (const entry of corpus.cases) {
      if (entry.expectRuleIds.length > 0) {
        expect(entry.trees.vulnerable, entry.id).toBeTruthy();
        expect(entry.trees.safe, entry.id).toBeTruthy();
      } else {
        expect(entry.trees.negative, entry.id).toBeTruthy();
      }
    }
    // Every case has at least one expected rule id or is explicitly negative.
    expect(corpus.cases.filter((entry) => entry.expectRuleIds.length === 0).length).toBe(4);
  });

  it('refuses a corpus whose files changed without re-pinning', () => {
    const corpus = loadOfflineCorpus();
    const manifest = JSON.parse(readFileSync(join(REPO, OFFLINE_CORPUS_ROOT, 'manifest.json'), 'utf8')) as { pinned: string };
    expect(manifest.pinned).toBe(corpus.manifest.pinned);
    expect(corpus.digest).not.toBe('sha256:' + '0'.repeat(64));
  });
});

describe('the offline benchmark result', () => {
  it(
    'scores every class with explicit counts and matches the committed result',
    async () => {
      const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async () => {
        throw new Error('network is forbidden in the offline benchmark');
      });
      const saved = { http: process.env.HTTP_PROXY, https: process.env.HTTPS_PROXY };
      process.env.HTTP_PROXY = 'http://127.0.0.1:9';
      process.env.HTTPS_PROXY = 'http://127.0.0.1:9';
      try {
        const result = await runOfflineBenchmark();
        expect(fetchSpy).not.toHaveBeenCalled();
        expect(result.schema).toBe(OFFLINE_RESULT_SCHEMA);
        expect(result.network).toEqual({ mode: 'offline', secretValidation: 'off' });
        expect(result.corpus.digest).toBe(COMMITTED.corpus.digest);
        expect(result.corpus.cases).toBe(18);
        expect(result.limitations).toEqual(COMMITTED.limitations);

        for (const klass of ['secrets', 'iac', 'dependencies'] as const) {
          const live = result.classes.find((entry) => entry.class === klass);
          const committed = COMMITTED.classes.find((entry) => entry.class === klass);
          expect(live?.status).toBe('ran');
          expect(live).toEqual(committed);
          expect(live?.recall).toBe(1);
          expect(live?.precision).toBe(1);
          expect(live?.falsePositives).toBe(0);
        }
        const sast = result.classes.find((entry) => entry.class === 'sast');
        if (HAS_OPENGREP) {
          expect(sast?.status).toBe('ran');
          expect(sast).toEqual(COMMITTED.classes.find((entry) => entry.class === 'sast'));
          expect(sast?.caught).toBe(sast?.expected);
        } else {
          expect(sast?.status).toBe('not_run');
          expect(sast?.recall).toBeNull();
          expect(sast?.precision).toBeNull();
          expect(sast?.reason).toContain('opengrep');
        }

        // Every finding the in-process scanners produced carries a stable fingerprint.
        for (const entry of result.classes) {
          if (entry.class === 'sast') continue;
          for (const item of entry.cases) {
            for (const tree of item.trees) {
              for (const finding of tree.findings) {
                expect(finding.fingerprint, `${entry.class}/${item.id}`).toMatch(/^sha256:[0-9a-f]{64}$/);
              }
            }
          }
        }
        expect(renderOfflineReport(result)).toBe(readFileSync(join(REPO, 'docs', 'offline-benchmark.md'), 'utf8'));
      } finally {
        if (saved.http === undefined) delete process.env.HTTP_PROXY;
        else process.env.HTTP_PROXY = saved.http;
        if (saved.https === undefined) delete process.env.HTTPS_PROXY;
        else process.env.HTTPS_PROXY = saved.https;
      }
    },
    120_000,
  );

  it(
    'produces identical bytes on a second run',
    async () => {
      const first = await runOfflineBenchmark();
      const second = await runOfflineBenchmark();
      expect(JSON.stringify(second)).toBe(JSON.stringify(first));
      for (const entry of first.classes) {
        expect(entry.caught + entry.missed).toBe(entry.expected);
        expect(entry.findings).toBeGreaterThanOrEqual(entry.truePositives + entry.falsePositives);
      }
    },
    120_000,
  );
});
