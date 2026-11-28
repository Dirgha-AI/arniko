#!/usr/bin/env node
/**
 * Scores an opengrep result set against OWASP Benchmark Java's own labels.
 *
 * The corpus ships `expectedresults-1.2.csv`, one row per case: the test name,
 * the class, whether it is really vulnerable, and the CWE. This turns a scan's
 * JSON into the two numbers the benchmark reports — true-positive rate and
 * false-positive rate — and the per-class breakdown that says where the recall
 * is missing.
 *
 * A case counts as detected when a finding on its file names the case's CWE.
 * Opengrep reports every CWE a rule declares, so a rule tagged CWE-327 and
 * CWE-328 can score in both of those classes; it never scores in a class it
 * does not name. That is why the per-class rows can sum to more detections than
 * there are findings.
 *
 *   node scripts/java-recall.mjs <results.json> <corpus-root>
 *
 * `corpus-root` is the BenchmarkJava checkout that holds expectedresults-1.2.csv.
 */

import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const [resultsPath, corpusRoot] = process.argv.slice(2);
if (!resultsPath || !corpusRoot) {
  console.error('usage: node scripts/java-recall.mjs <results.json> <corpus-root>');
  process.exit(2);
}

const csv = readFileSync(join(corpusRoot, 'expectedresults-1.2.csv'), 'utf8');
const labels = new Map();
for (const line of csv.split('\n')) {
  if (line === '' || line.startsWith('#')) continue;
  const [name, klass, vulnerable, cwe] = line.split(',');
  if (!name || !klass || cwe === undefined) continue;
  labels.set(name.trim(), { klass: klass.trim(), cwe: `CWE-${cwe.trim()}`, vulnerable: vulnerable.trim() === 'true' });
}

const parsed = JSON.parse(readFileSync(resultsPath, 'utf8'));
/** case name -> every CWE a finding on that case's file declared. */
const declared = new Map();
for (const result of parsed.results ?? []) {
  const match = /(BenchmarkTest\d+)\.java/.exec(result.path ?? '');
  if (match === null) continue;
  const cwes = result.extra?.metadata?.cwe ?? [];
  const set = declared.get(match[1]) ?? new Set();
  for (const cwe of cwes) set.add(String(cwe).toUpperCase().startsWith('CWE-') ? String(cwe) : `CWE-${cwe}`);
  declared.set(match[1], set);
}

const byClass = new Map();
let tp = 0;
let fn = 0;
let fp = 0;
let tn = 0;

for (const [name, label] of labels) {
  const hit = declared.get(name)?.has(label.cwe) === true;
  const row = byClass.get(label.klass) ?? { positives: 0, tp: 0, negatives: 0, fp: 0 };
  if (label.vulnerable) {
    row.positives += 1;
    if (hit) {
      row.tp += 1;
      tp += 1;
    } else fn += 1;
  } else {
    row.negatives += 1;
    if (hit) {
      row.fp += 1;
      fp += 1;
    } else tn += 1;
  }
  byClass.set(label.klass, row);
}

const pct = (part, whole) => (whole === 0 ? 0 : (100 * part) / whole);

console.log(`${'class'.padEnd(16)}${'pos'.padStart(6)}${'TP'.padStart(6)}${'TPR'.padStart(8)}${'neg'.padStart(6)}${'FP'.padStart(6)}${'FPR'.padStart(8)}`);
for (const [klass, row] of [...byClass].sort((a, b) => b[1].positives - a[1].positives)) {
  console.log(
    `${klass.padEnd(16)}${String(row.positives).padStart(6)}${String(row.tp).padStart(6)}${pct(row.tp, row.positives).toFixed(1).padStart(7)}%${String(row.negatives).padStart(6)}${String(row.fp).padStart(6)}${pct(row.fp, row.negatives).toFixed(1).padStart(7)}%`
  );
}
console.log(`\ncases ${labels.size}  positives ${tp + fn}  negatives ${fp + tn}`);
console.log(`TP ${tp}  FN ${fn}  FP ${fp}  TN ${tn}`);
console.log(`TPR ${pct(tp, tp + fn).toFixed(1)}%  FPR ${pct(fp, fp + tn).toFixed(1)}%  score ${(pct(tp, tp + fn) - pct(fp, fp + tn)).toFixed(1)}`);
