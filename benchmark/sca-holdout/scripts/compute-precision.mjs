import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { join } from 'node:path';

const ROOT = fileURLToPath(new URL('..', import.meta.url));

/**
 * The stable identity of one dependency finding:
 * (repo_id, ecosystem, package, version, id, file). The ordinal `item_id` is a
 * row number in one draw and is never used as identity.
 */
export function stableKey(item) {
  return [item.repo_id, item.ecosystem, item.package, item.version, item.id, item.file].join('\t');
}

export function stableKeyDigest(sample) {
  const keys = sample.map(stableKey).sort();
  return createHash('sha256').update(keys.join('\n')).digest('hex');
}

/** Wilson score interval for a binomial proportion (z = 1.959963984540054 for 95%). */
export function wilson(k, n, z = 1.959963984540054) {
  if (n === 0) return { p: null, lo: null, hi: null, n: 0, k: 0 };
  const p = k / n;
  const denom = 1 + (z * z) / n;
  const center = (p + (z * z) / (2 * n)) / denom;
  const half = (z * Math.sqrt((p * (1 - p)) / n + (z * z) / (4 * n * n))) / denom;
  return { p, lo: Math.max(0, center - half), hi: Math.min(1, center + half), n, k };
}

function countsOf(records) {
  const tp = records.filter((r) => r.label === 'true_positive').length;
  const fp = records.filter((r) => r.label === 'false_positive').length;
  const abstain = records.filter((r) => r.label === 'abstain').length;
  return { tp, fp, abstain, total: records.length };
}

export function computePrecision(sample, labels) {
  const byId = new Map(sample.map((item) => [item.item_id, item]));
  const seen = new Set();
  const errors = [];
  for (const label of labels) {
    if (!byId.has(label.item_id)) errors.push(`label for unknown item_id ${label.item_id}`);
    if (seen.has(label.item_id)) errors.push(`duplicate label for ${label.item_id}`);
    seen.add(label.item_id);
    if (!['true_positive', 'false_positive', 'abstain'].includes(label.label)) {
      errors.push(`bad label ${label.label} for ${label.item_id}`);
    }
  }
  for (const item of sample) if (!seen.has(item.item_id)) errors.push(`missing label for ${item.item_id}`);
  const keys = sample.map(stableKey);
  if (new Set(keys).size !== keys.length) errors.push('stable keys are not unique');
  if (errors.length > 0) throw new Error(`invalid sample/labels:\n- ${errors.join('\n- ')}`);

  const counts = countsOf(labels);
  const decided = counts.tp + counts.fp;
  const byEcosystem = {};
  for (const label of labels) {
    const item = byId.get(label.item_id);
    const bucket = (byEcosystem[item.ecosystem] ??= { tp: 0, fp: 0, abstain: 0, total: 0 });
    bucket.total += 1;
    if (label.label === 'true_positive') bucket.tp += 1;
    else if (label.label === 'false_positive') bucket.fp += 1;
    else bucket.abstain += 1;
  }

  return {
    schema: 'arniko.sca-holdout/1',
    method: {
      unit: 'one finding, stable key (repo_id, ecosystem, package, version, id, file)',
      precision: 'TP / (TP + FP); abstain excluded from the denominator',
      interval: 'Wilson score 95% (z = 1.959963984540054) on the unweighted labelled sample',
      abstain_inclusive: 'TP / (TP + FP + abstain), Wilson score 95%',
      weighting: 'none; the design-weighted estimate is reported separately and carries no binomial interval',
    },
    sample_n: sample.length,
    stable_key_digest: stableKeyDigest(sample),
    counts,
    precision: wilson(counts.tp, decided),
    abstain_inclusive: wilson(counts.tp, counts.total),
    by_ecosystem: Object.fromEntries(
      Object.entries(byEcosystem)
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([ecosystem, bucket]) => [
          ecosystem,
          { ...bucket, precision: wilson(bucket.tp, bucket.tp + bucket.fp) },
        ]),
    ),
  };
}

function main() {
  const args = {};
  for (let i = 2; i < process.argv.length; i += 2) args[process.argv[i].replace(/^--/, '')] = process.argv[i + 1];
  const samplePath = args.sample ?? join(ROOT, 'sample.jsonl');
  const labelsPath = args.labels ?? join(ROOT, 'labels.jsonl');
  const outPath = args.out ?? join(ROOT, 'precision.json');
  const sample = readFileSync(samplePath, 'utf8').trim().split('\n').filter(Boolean).map((l) => JSON.parse(l));
  const labels = readFileSync(labelsPath, 'utf8').trim().split('\n').filter(Boolean).map((l) => JSON.parse(l));
  const result = computePrecision(sample, labels);
  writeFileSync(outPath, `${JSON.stringify(result, null, 2)}\n`);
  console.log(
    JSON.stringify(
      {
        sample_n: result.sample_n,
        counts: result.counts,
        precision: result.precision,
        abstain_inclusive: result.abstain_inclusive,
        stable_key_digest: result.stable_key_digest,
      },
      null,
      2,
    ),
  );
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main();
