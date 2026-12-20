#!/usr/bin/env node
/**
 * Run the offline built-in scanner benchmark on the pinned synthetic corpus.
 *
 *   node --import tsx scripts/offline-benchmark.ts \
 *     --json benchmark/offline-results.json \
 *     --report docs/offline-benchmark.md
 *
 *   node --import tsx scripts/offline-benchmark.ts --pin
 *
 * `--pin` recomputes the corpus digest and writes it into
 * `benchmark/offline-corpus/manifest.json`. Run it only when a corpus change is
 * intentional and reviewed.
 */

import { readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  OFFLINE_CORPUS_ROOT,
  offlineCorpusDigest,
  renderOfflineReport,
  runOfflineBenchmark,
} from '../src/benchmark/offline.js';

const REPO = fileURLToPath(new URL('..', import.meta.url));
const args = process.argv.slice(2);
function flagValue(name: string): string | null {
  const at = args.indexOf(name);
  return at >= 0 ? (args[at + 1] ?? null) : null;
}

if (args.includes('--pin')) {
  const manifestPath = join(REPO, OFFLINE_CORPUS_ROOT, 'manifest.json');
  const manifest = JSON.parse(readFileSync(manifestPath, 'utf8')) as Record<string, unknown>;
  manifest['pinned'] = offlineCorpusDigest();
  writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);
  console.log(`pinned ${OFFLINE_CORPUS_ROOT} at ${String(manifest['pinned'])}`);
  process.exit(0);
}

const result = await runOfflineBenchmark();
const jsonPath = flagValue('--json');
const reportPath = flagValue('--report');
if (jsonPath) {
  writeFileSync(resolve(REPO, jsonPath), `${JSON.stringify(result, null, 2)}\n`);
  console.log(`wrote ${jsonPath}`);
}
if (reportPath) {
  writeFileSync(resolve(REPO, reportPath), renderOfflineReport(result));
  console.log(`wrote ${reportPath}`);
}
if (!jsonPath && !reportPath) {
  console.log(renderOfflineReport(result));
}
for (const entry of result.classes) {
  if (entry.status !== 'ran') console.error(`${entry.class}: not run (${entry.reason ?? 'unknown reason'})`);
}
