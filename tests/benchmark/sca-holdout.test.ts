/**
 * SANC-406 — the SCA holdout record and its precision arithmetic.
 *
 * Pins the one sampled world (250 findings, 250 unique stable keys), the
 * stable-key digest the acceptance review computed, the label counts, the
 * unweighted precision with its Wilson 95% interval, and the committed
 * `precision.json` against a fresh run of the script.
 */

import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));
const holdout = join(repoRoot, 'benchmark', 'sca-holdout');
const script = join(holdout, 'scripts', 'compute-precision.mjs');

interface SampleItem {
  item_id: string;
  repo_id: string;
  ecosystem: string;
  package: string;
  version: string;
  id: string;
  file: string;
}

interface Label {
  item_id: string;
  label: string;
}

function stableKey(item: SampleItem): string {
  return [item.repo_id, item.ecosystem, item.package, item.version, item.id, item.file].join('\t');
}

function wilson(k: number, n: number, z = 1.959963984540054) {
  const p = k / n;
  const denom = 1 + (z * z) / n;
  const center = (p + (z * z) / (2 * n)) / denom;
  const half = (z * Math.sqrt((p * (1 - p)) / n + (z * z) / (4 * n * n))) / denom;
  return { p, lo: Math.max(0, center - half), hi: Math.min(1, center + half), n, k };
}

describe('SANC-406 SCA holdout record', () => {
  let sample: SampleItem[];
  let labels: Label[];
  let root: string;

  beforeAll(async () => {
    sample = (await readFile(join(holdout, 'sample.jsonl'), 'utf8'))
      .trim()
      .split('\n')
      .map((line) => JSON.parse(line) as SampleItem);
    labels = (await readFile(join(holdout, 'labels.jsonl'), 'utf8'))
      .trim()
      .split('\n')
      .map((line) => JSON.parse(line) as Label);
    root = await mkdtemp(join(tmpdir(), 'arniko-sca-holdout-'));
  });

  afterAll(async () => {
    await rm(root, { recursive: true, force: true });
  });

  it('is one sampled world: 250 findings with 250 unique stable keys', () => {
    expect(sample).toHaveLength(250);
    expect(labels).toHaveLength(250);
    const keys = sample.map(stableKey);
    expect(new Set(keys).size).toBe(250);
    const digest = createHash('sha256').update([...keys].sort().join('\n')).digest('hex');
    expect(digest).toBe('417c6729553dd0463ef4019490091d3c76cc02fe11b8ef74fd60048cd4d892e2');
    expect(new Set(labels.map((label) => label.item_id))).toEqual(new Set(sample.map((item) => item.item_id)));
  });

  it('pins the label counts and the Wilson interval on the unweighted sample', () => {
    const tp = labels.filter((label) => label.label === 'true_positive').length;
    const fp = labels.filter((label) => label.label === 'false_positive').length;
    const abstain = labels.filter((label) => label.label === 'abstain').length;
    expect({ tp, fp, abstain }).toEqual({ tp: 209, fp: 35, abstain: 6 });

    const precision = wilson(tp, tp + fp);
    expect(precision.p).toBeCloseTo(209 / 244, 12);
    expect(precision.lo).toBeCloseTo(0.807042941247203, 9);
    expect(precision.hi).toBeCloseTo(0.8950187752547315, 9);

    const inclusive = wilson(tp, tp + fp + abstain);
    expect(inclusive.p).toBeCloseTo(209 / 250, 12);
    expect(inclusive.lo).toBeCloseTo(0.7850819159453526, 9);
    expect(inclusive.hi).toBeCloseTo(0.8767485067937086, 9);
  });

  it('recomputes precision.json byte-for-byte from the committed sample and labels', async () => {
    const out = join(root, 'precision.json');
    const run = spawnSync(process.execPath, [script, '--out', out], { cwd: repoRoot, encoding: 'utf8' });
    expect(run.status, `${run.stdout}${run.stderr}`).toBe(0);
    const fresh = await readFile(out, 'utf8');
    const committed = await readFile(join(holdout, 'precision.json'), 'utf8');
    expect(fresh).toBe(committed);

    const parsed = JSON.parse(committed) as {
      sample_n: number;
      counts: { tp: number; fp: number; abstain: number; total: number };
      precision: { p: number; lo: number; hi: number; n: number; k: number };
      abstain_inclusive: { p: number; n: number; k: number };
      stable_key_digest: string;
    };
    expect(parsed.sample_n).toBe(250);
    expect(parsed.counts).toEqual({ tp: 209, fp: 35, abstain: 6, total: 250 });
    expect(parsed.precision).toMatchObject({ n: 244, k: 209 });
    expect(parsed.precision.p).toBeCloseTo(0.8565573770491803, 12);
    expect(parsed.precision.lo).toBeCloseTo(0.807042941247203, 9);
    expect(parsed.precision.hi).toBeCloseTo(0.8950187752547315, 9);
    expect(parsed.abstain_inclusive).toMatchObject({ n: 250, k: 209 });
    expect(parsed.abstain_inclusive.p).toBeCloseTo(0.836, 12);
    expect(parsed.stable_key_digest).toBe('417c6729553dd0463ef4019490091d3c76cc02fe11b8ef74fd60048cd4d892e2');
  });

  it('commits the labelling dossiers and the pinned corpus revisions', async () => {
    const dossiers = (await readFile(join(holdout, 'dossiers.jsonl'), 'utf8'))
      .trim()
      .split('\n')
      .map((line) => JSON.parse(line) as { item_id: string; error?: string; context?: Record<string, unknown> });
    expect(dossiers).toHaveLength(250);
    expect(new Set(dossiers.map((dossier) => dossier.item_id))).toEqual(new Set(sample.map((item) => item.item_id)));
    const withContext = dossiers.filter((dossier) => dossier.context);
    expect(withContext).toHaveLength(249);
    for (const dossier of withContext) {
      expect(Object.keys(dossier.context ?? {})).toEqual(
        expect.arrayContaining(['top_level', 'manifest_files', 'lockfile_dir_manifest', 'readme_head']),
      );
    }
    const failed = dossiers.filter((dossier) => dossier.error);
    expect(failed.map((dossier) => dossier.item_id)).toEqual(['SANC384-05007']);
    expect(failed[0]?.error).not.toContain('/data/');

    const corpus = (await readFile(join(holdout, 'corpus.jsonl'), 'utf8'))
      .trim()
      .split('\n')
      .map((line) => JSON.parse(line) as { repo_id: string; full_name: string; commit: string });
    expect(corpus).toHaveLength(249);
    expect(new Set(corpus.map((entry) => entry.repo_id)).size).toBe(249);
    for (const entry of corpus) expect(entry.commit).toMatch(/^[0-9a-f]{40}$/);
    const corpusIds = new Set(corpus.map((entry) => entry.repo_id));
    for (const item of sample) expect(corpusIds.has(item.repo_id)).toBe(true);
  });

  it('computes the design-weighted estimate from the committed corpus counts', async () => {
    const population = JSON.parse(await readFile(join(holdout, 'population.json'), 'utf8')) as {
      total: number;
      by_ecosystem: Record<string, number>;
    };
    expect(population.total).toBe(8275);
    expect(Object.values(population.by_ecosystem).reduce((sum, n) => sum + n, 0)).toBe(population.total);

    const parsed = JSON.parse(await readFile(join(holdout, 'precision.json'), 'utf8')) as {
      design_weighted: {
        population_total: number;
        tp_est: number;
        fp_est: number;
        abstain_est: number;
        precision: number;
        interval: null;
      };
    };
    expect(parsed.design_weighted.population_total).toBe(8275);
    expect(parsed.design_weighted.tp_est).toBeCloseTo(6927, 6);
    expect(parsed.design_weighted.fp_est).toBeCloseTo(1141.9444444444443, 6);
    expect(parsed.design_weighted.abstain_est).toBeCloseTo(206.05555555555554, 6);
    expect(parsed.design_weighted.precision).toBeCloseTo(0.8584766009597841, 12);
    expect(parsed.design_weighted.interval).toBeNull();
  });
});
