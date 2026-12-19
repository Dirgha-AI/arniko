/**
 * CVSS parsing and base scoring, v3.0/v3.1 and v4.0.
 *
 * The scanners report whatever the upstream feed carried: a vector, a score, or
 * a word. A vector is the only one of those that is self-describing, and the
 * base score is a closed formula over it, so it is computed here offline rather
 * than trusted from whichever tool printed it.
 *
 * v3 is the specification's own arithmetic (CVSS v3.1 §7.1). v4 is the
 * specification's MacroVector method: six equivalence classes select a lookup
 * entry, and the severity distance inside that class moves the score down in
 * tenths. The lookup table is the specification's normative table, reproduced
 * as data; the algorithm is implemented here from the prose.
 *
 * A vector that does not parse returns null. A number that is not in 0..10 is
 * not a score, and refusing it is better than reporting a severity nobody can
 * defend.
 */

import { createHash } from 'node:crypto';
import type { CanonicalSeverity, CvssResult } from './types.js';

const CVSS_V3_PREFIX = /^CVSS:3\.[01]$/i;
const CVSS_V4_PREFIX = /^CVSS:4\.0$/i;

/** Parses a vector into its metrics, or null when a metric is malformed. */
function parseMetrics(vector: string): { prefix: string; metrics: Map<string, string> } | null {
  const parts = vector.trim().split('/');
  const prefix = parts[0] ?? '';
  if (!CVSS_V3_PREFIX.test(prefix) && !CVSS_V4_PREFIX.test(prefix)) return null;
  const metrics = new Map<string, string>();
  for (const part of parts.slice(1)) {
    const [key, value] = part.split(':');
    if (!key || !value) return null;
    const normalised = key.toUpperCase();
    // A repeated metric is ambiguous; the first one is not obviously the one
    // the writer meant, so the vector is refused rather than half-read.
    if (metrics.has(normalised)) return null;
    metrics.set(normalised, value.toUpperCase());
  }
  return { prefix: prefix.toUpperCase(), metrics };
}

/** The qualitative rating the CVSS specification assigns to a base score. */
export function cvssRating(score: number): CvssResult['rating'] {
  if (score <= 0) return 'none';
  if (score < 4) return 'low';
  if (score < 7) return 'medium';
  if (score < 9) return 'high';
  return 'critical';
}

/** Arniko's canonical severity from a CVSS base score; 0 is `info`, not a threat. */
export function severityFromCvssScore(score: number): CanonicalSeverity {
  const rating = cvssRating(score);
  return rating === 'none' ? 'info' : rating;
}

// ─── CVSS v3.0 / v3.1 ─────────────────────────────────────────────────────────

const V3_AV: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
const V3_AC: Record<string, number> = { L: 0.77, H: 0.44 };
const V3_PR_UNCHANGED: Record<string, number> = { N: 0.85, L: 0.62, H: 0.27 };
const V3_PR_CHANGED: Record<string, number> = { N: 0.85, L: 0.68, H: 0.5 };
const V3_UI: Record<string, number> = { N: 0.85, R: 0.62 };
const V3_CIA: Record<string, number> = { H: 0.56, L: 0.22, N: 0 };

const V3_REQUIRED = ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A'] as const;
const V3_ALLOWED: Record<string, readonly string[]> = {
  AV: ['N', 'A', 'L', 'P'],
  AC: ['L', 'H'],
  PR: ['N', 'L', 'H'],
  UI: ['N', 'R'],
  S: ['U', 'C'],
  C: ['H', 'L', 'N'],
  I: ['H', 'L', 'N'],
  A: ['H', 'L', 'N'],
};

/** The specification's round-up: the smallest one-decimal number that is not less. */
function roundUp(value: number): number {
  const integer = Math.round(value * 100000);
  if (integer % 10000 === 0) return integer / 100000;
  return (Math.floor(integer / 10000) + 1) / 10;
}

/** CVSS v3.0/v3.1 base score, or null when the vector is not a valid v3 base. */
export function scoreCvssV3(vector: string): number | null {
  const parsed = parseMetrics(vector);
  if (!parsed || !CVSS_V3_PREFIX.test(parsed.prefix)) return null;
  const m = parsed.metrics;
  for (const metric of V3_REQUIRED) {
    const value = m.get(metric);
    if (!value || !V3_ALLOWED[metric]?.includes(value)) return null;
  }

  const scope = m.get('S');
  const av = V3_AV[m.get('AV') ?? ''];
  const ac = V3_AC[m.get('AC') ?? ''];
  const pr = (scope === 'C' ? V3_PR_CHANGED : V3_PR_UNCHANGED)[m.get('PR') ?? ''];
  const ui = V3_UI[m.get('UI') ?? ''];
  const c = V3_CIA[m.get('C') ?? ''];
  const i = V3_CIA[m.get('I') ?? ''];
  const a = V3_CIA[m.get('A') ?? ''];
  if (av === undefined || ac === undefined || pr === undefined || ui === undefined) return null;
  if (c === undefined || i === undefined || a === undefined) return null;

  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = scope === 'C' ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 : 6.42 * iss;
  if (impact <= 0) return 0;
  const exploitability = 8.22 * av * ac * pr * ui;
  return scope === 'C' ? roundUp(Math.min(1.08 * (impact + exploitability), 10)) : roundUp(Math.min(impact + exploitability, 10));
}

// ─── CVSS v4.0 ───────────────────────────────────────────────────────────────

const V4_BASE_METRICS = ['AV', 'AC', 'AT', 'PR', 'UI', 'VC', 'VI', 'VA', 'SC', 'SI', 'SA'] as const;
const V4_ALLOWED: Record<string, readonly string[]> = {
  AV: ['N', 'A', 'L', 'P'],
  AC: ['L', 'H'],
  AT: ['N', 'P'],
  PR: ['N', 'L', 'H'],
  UI: ['N', 'P', 'A'],
  VC: ['H', 'L', 'N'],
  VI: ['H', 'L', 'N'],
  VA: ['H', 'L', 'N'],
  SC: ['H', 'L', 'N'],
  SI: ['H', 'L', 'N'],
  SA: ['H', 'L', 'N'],
  E: ['X', 'A', 'P', 'U'],
  CR: ['X', 'H', 'M', 'L'],
  IR: ['X', 'H', 'M', 'L'],
  AR: ['X', 'H', 'M', 'L'],
};

/**
 * Level values for v4, as the specification's severity-distance table gives
 * them: 0 is the most severe value of each metric and each tenth is one step.
 */
const V4_LEVELS: Record<string, Record<string, number>> = {
  AV: { N: 0, A: 0.1, L: 0.2, P: 0.3 },
  PR: { N: 0, L: 0.1, H: 0.2 },
  UI: { N: 0, P: 0.1, A: 0.2 },
  AC: { L: 0, H: 0.1 },
  AT: { N: 0, P: 0.1 },
  VC: { H: 0, L: 0.1, N: 0.2 },
  VI: { H: 0, L: 0.1, N: 0.2 },
  VA: { H: 0, L: 0.1, N: 0.2 },
  SC: { H: 0.1, L: 0.2, N: 0.3 },
  SI: { S: 0, H: 0.1, L: 0.2, N: 0.3 },
  SA: { S: 0, H: 0.1, L: 0.2, N: 0.3 },
  CR: { H: 0, M: 0.1, L: 0.2 },
  IR: { H: 0, M: 0.1, L: 0.2 },
  AR: { H: 0, M: 0.1, L: 0.2 },
  E: { A: 0, P: 0.1, U: 0.2 },
};

/**
 * The highest-severity vector inside each equivalence class, for the metrics
 * that class covers. Base scoring has no environmental or threat input, so the
 * defaults the specification gives (E:A, CR/IR/AR:H) are what is compared.
 */
const EQ1_MAXES: Record<number, Array<Record<string, string>>> = {
  0: [{ AV: 'N', PR: 'N', UI: 'N' }],
  1: [
    { AV: 'A', PR: 'N', UI: 'N' },
    { AV: 'N', PR: 'L', UI: 'N' },
    { AV: 'N', PR: 'N', UI: 'P' },
  ],
  2: [
    { AV: 'P', PR: 'N', UI: 'N' },
    { AV: 'A', PR: 'L', UI: 'P' },
  ],
};

const EQ2_MAXES: Record<number, Array<Record<string, string>>> = {
  0: [{ AC: 'L', AT: 'N' }],
  1: [
    { AC: 'H', AT: 'N' },
    { AC: 'L', AT: 'P' },
  ],
};

const EQ3EQ6_MAXES: Record<number, Record<number, Array<Record<string, string>>>> = {
  0: {
    0: [{ VC: 'H', VI: 'H', VA: 'H', CR: 'H', IR: 'H', AR: 'H' }],
    1: [
      { VC: 'H', VI: 'H', VA: 'L', CR: 'M', IR: 'M', AR: 'H' },
      { VC: 'H', VI: 'H', VA: 'H', CR: 'M', IR: 'M', AR: 'M' },
    ],
  },
  1: {
    0: [
      { VC: 'L', VI: 'H', VA: 'H', CR: 'H', IR: 'H', AR: 'H' },
      { VC: 'H', VI: 'L', VA: 'H', CR: 'H', IR: 'H', AR: 'H' },
    ],
    1: [
      { VC: 'L', VI: 'H', VA: 'L', CR: 'H', IR: 'M', AR: 'H' },
      { VC: 'L', VI: 'H', VA: 'H', CR: 'H', IR: 'M', AR: 'M' },
      { VC: 'H', VI: 'L', VA: 'H', CR: 'M', IR: 'H', AR: 'M' },
      { VC: 'H', VI: 'L', VA: 'L', CR: 'M', IR: 'H', AR: 'H' },
      { VC: 'L', VI: 'L', VA: 'H', CR: 'H', IR: 'H', AR: 'M' },
    ],
  },
  2: {
    1: [{ VC: 'L', VI: 'L', VA: 'L', CR: 'H', IR: 'H', AR: 'H' }],
  },
};

const EQ4_MAXES: Record<number, Array<Record<string, string>>> = {
  0: [{ SC: 'H', SI: 'S', SA: 'S' }],
  1: [{ SC: 'H', SI: 'H', SA: 'H' }],
  2: [{ SC: 'L', SI: 'L', SA: 'L' }],
};

/**
 * The depth of each equivalence class, in tenths (+1), from the specification's
 * severity-distance table. The scoring distance divides by it.
 */
const EQ1_DEPTH: Record<number, number> = { 0: 1, 1: 4, 2: 5 };
const EQ2_DEPTH: Record<number, number> = { 0: 1, 1: 2 };
const EQ3EQ6_DEPTH: Record<number, Record<number, number>> = {
  0: { 0: 7, 1: 6 },
  1: { 0: 8, 1: 8 },
  2: { 1: 10 },
};
const EQ4_DEPTH: Record<number, number> = { 0: 6, 1: 5, 2: 4 };

/** The normative MacroVector lookup table from the CVSS v4.0 specification. */
const V4_LOOKUP: Record<string, number> = {
  '100000': 9.8,
  '100001': 9.5,
  '100010': 9.4,
  '100011': 8.7,
  '100020': 9.1,
  '100021': 8.1,
  '100100': 9.4,
  '100101': 8.9,
  '100110': 8.6,
  '100111': 7.4,
  '100120': 7.7,
  '100121': 6.4,
  '100200': 8.7,
  '100201': 7.5,
  '100210': 7.4,
  '100211': 6.3,
  '100220': 6.3,
  '100221': 4.9,
  '101000': 9.4,
  '101001': 8.9,
  '101010': 8.8,
  '101011': 7.7,
  '101020': 7.6,
  '101021': 6.7,
  '101100': 8.6,
  '101101': 7.6,
  '101110': 7.4,
  '101111': 5.8,
  '101120': 5.9,
  '101121': 5,
  '101200': 7.2,
  '101201': 5.7,
  '101210': 5.7,
  '101211': 5.2,
  '101220': 5.2,
  '101221': 2.5,
  '102001': 8.3,
  '102011': 7,
  '102021': 5.4,
  '102101': 6.5,
  '102111': 5.8,
  '102121': 2.6,
  '102201': 5.3,
  '102211': 2.1,
  '102221': 1.3,
  '110000': 9.5,
  '110001': 9,
  '110010': 8.8,
  '110011': 7.6,
  '110020': 7.6,
  '110021': 7,
  '110100': 9,
  '110101': 7.7,
  '110110': 7.5,
  '110111': 6.2,
  '110120': 6.1,
  '110121': 5.3,
  '110200': 7.7,
  '110201': 6.6,
  '110210': 6.8,
  '110211': 5.9,
  '110220': 5.2,
  '110221': 3,
  '111000': 8.9,
  '111001': 7.8,
  '111010': 7.6,
  '111011': 6.7,
  '111020': 6.2,
  '111021': 5.8,
  '111100': 7.4,
  '111101': 5.9,
  '111110': 5.7,
  '111111': 5.7,
  '111120': 4.7,
  '111121': 2.3,
  '111200': 6.1,
  '111201': 5.2,
  '111210': 5.7,
  '111211': 2.9,
  '111220': 2.4,
  '111221': 1.6,
  '112001': 7.1,
  '112011': 5.9,
  '112021': 3,
  '112101': 5.8,
  '112111': 2.6,
  '112121': 1.5,
  '112201': 2.3,
  '112211': 1.3,
  '112221': 0.6,
  '200000': 9.3,
  '200001': 8.7,
  '200010': 8.6,
  '200011': 7.2,
  '200020': 7.5,
  '200021': 5.8,
  '200100': 8.6,
  '200101': 7.4,
  '200110': 7.4,
  '200111': 6.1,
  '200120': 5.6,
  '200121': 3.4,
  '200200': 7,
  '200201': 5.4,
  '200210': 5.2,
  '200211': 4,
  '200220': 4,
  '200221': 2.2,
  '201000': 8.5,
  '201001': 7.5,
  '201010': 7.4,
  '201011': 5.5,
  '201020': 6.2,
  '201021': 5.1,
  '201100': 7.2,
  '201101': 5.7,
  '201110': 5.5,
  '201111': 4.1,
  '201120': 4.6,
  '201121': 1.9,
  '201200': 5.3,
  '201201': 3.6,
  '201210': 3.4,
  '201211': 1.9,
  '201220': 1.9,
  '201221': 0.8,
  '202001': 6.4,
  '202011': 5.1,
  '202021': 2,
  '202101': 4.7,
  '202111': 2.1,
  '202121': 1.1,
  '202201': 2.4,
  '202211': 0.9,
  '202221': 0.4,
  '210000': 8.8,
  '210001': 7.5,
  '210010': 7.3,
  '210011': 5.3,
  '210020': 6,
  '210021': 5,
  '210100': 7.3,
  '210101': 5.5,
  '210110': 5.9,
  '210111': 4,
  '210120': 4.1,
  '210121': 2,
  '210200': 5.4,
  '210201': 4.3,
  '210210': 4.5,
  '210211': 2.2,
  '210220': 2,
  '210221': 1.1,
  '211000': 7.5,
  '211001': 5.5,
  '211010': 5.8,
  '211011': 4.5,
  '211020': 4,
  '211021': 2.1,
  '211100': 6.1,
  '211101': 5.1,
  '211110': 4.8,
  '211111': 1.8,
  '211120': 2,
  '211121': 0.9,
  '211200': 4.6,
  '211201': 1.8,
  '211210': 1.7,
  '211211': 0.7,
  '211220': 0.8,
  '211221': 0.2,
  '212001': 5.3,
  '212011': 2.4,
  '212021': 1.4,
  '212101': 2.4,
  '212111': 1.2,
  '212121': 0.5,
  '212201': 1,
  '212211': 0.3,
  '212221': 0.1,
  '000000': 10,
  '000001': 9.9,
  '000010': 9.8,
  '000011': 9.5,
  '000020': 9.5,
  '000021': 9.2,
  '000100': 10,
  '000101': 9.6,
  '000110': 9.3,
  '000111': 8.7,
  '000120': 9.1,
  '000121': 8.1,
  '000200': 9.3,
  '000201': 9,
  '000210': 8.9,
  '000211': 8,
  '000220': 8.1,
  '000221': 6.8,
  '001000': 9.8,
  '001001': 9.5,
  '001010': 9.5,
  '001011': 9.2,
  '001020': 9,
  '001021': 8.4,
  '001100': 9.3,
  '001101': 9.2,
  '001110': 8.9,
  '001111': 8.1,
  '001120': 8.1,
  '001121': 6.5,
  '001200': 8.8,
  '001201': 8,
  '001210': 7.8,
  '001211': 7,
  '001220': 6.9,
  '001221': 4.8,
  '002001': 9.2,
  '002011': 8.2,
  '002021': 7.2,
  '002101': 7.9,
  '002111': 6.9,
  '002121': 5,
  '002201': 6.9,
  '002211': 5.5,
  '002221': 2.7,
  '010000': 9.9,
  '010001': 9.7,
  '010010': 9.5,
  '010011': 9.2,
  '010020': 9.2,
  '010021': 8.5,
  '010100': 9.5,
  '010101': 9.1,
  '010110': 9,
  '010111': 8.3,
  '010120': 8.4,
  '010121': 7.1,
  '010200': 9.2,
  '010201': 8.1,
  '010210': 8.2,
  '010211': 7.1,
  '010220': 7.2,
  '010221': 5.3,
  '011000': 9.5,
  '011001': 9.3,
  '011010': 9.2,
  '011011': 8.5,
  '011020': 8.5,
  '011021': 7.3,
  '011100': 9.2,
  '011101': 8.2,
  '011110': 8,
  '011111': 7.2,
  '011120': 7,
  '011121': 5.9,
  '011200': 8.4,
  '011201': 7,
  '011210': 7.1,
  '011211': 5.2,
  '011220': 5,
  '011221': 3,
  '012001': 8.6,
  '012011': 7.5,
  '012021': 5.2,
  '012101': 7.1,
  '012111': 5.2,
  '012121': 2.9,
  '012201': 6.3,
  '012211': 2.9,
  '012221': 1.7,
};

/** The metric value in effect, with the specification's defaults for a base vector. */
function v4Value(metrics: Map<string, string>, metric: string): string {
  const given = metrics.get(metric);
  if (given && given !== 'X') return given;
  if (metric === 'E') return 'A';
  if (metric === 'CR' || metric === 'IR' || metric === 'AR') return 'H';
  if (metric === 'MSI') return metrics.get('SI') ?? 'N';
  if (metric === 'MSA') return metrics.get('SA') ?? 'N';
  return given ?? '';
}

/** The six equivalence classes, as the specification defines them. */
function v4EquivalenceClasses(metrics: Map<string, string>): [number, number, number, number, number, number] {
  const v = (metric: string) => v4Value(metrics, metric);

  const av = v('AV');
  const pr = v('PR');
  const ui = v('UI');
  let eq1: number;
  if (av === 'N' && pr === 'N' && ui === 'N') eq1 = 0;
  else if ((av === 'N' || pr === 'N' || ui === 'N') && av !== 'P') eq1 = 1;
  else eq1 = 2;

  const eq2 = v('AC') === 'L' && v('AT') === 'N' ? 0 : 1;

  const vc = v('VC');
  const vi = v('VI');
  const va = v('VA');
  const eq3 = vc === 'H' && vi === 'H' ? 0 : vc === 'H' || vi === 'H' || va === 'H' ? 1 : 2;

  const msi = v('MSI');
  const msa = v('MSA');
  const sc = v('SC');
  const si = v('SI');
  const sa = v('SA');
  const eq4 = msi === 'S' || msa === 'S' ? 0 : sc === 'H' || si === 'H' || sa === 'H' ? 1 : 2;

  const e = v('E');
  const eq5 = e === 'A' ? 0 : e === 'P' ? 1 : 2;

  const cr = v('CR');
  const ir = v('IR');
  const ar = v('AR');
  const eq6 = (cr === 'H' && vc === 'H') || (ir === 'H' && vi === 'H') || (ar === 'H' && va === 'H') ? 0 : 1;

  return [eq1, eq2, eq3, eq4, eq5, eq6];
}

/** One tenth-step of distance for every metric a max vector names, summed. */
function v4Distance(metrics: Map<string, string>, max: Record<string, string>): number {
  let total = 0;
  for (const [metric, maxValue] of Object.entries(max)) {
    const selected = v4Value(metrics, metric);
    const levels = V4_LEVELS[metric];
    if (!levels) continue;
    const selectedLevel = levels[selected];
    const maxLevel = levels[maxValue];
    if (selectedLevel === undefined || maxLevel === undefined) return Number.NaN;
    total += selectedLevel - maxLevel;
  }
  return total;
}

/** The first max vector a selected vector fits under, as the specification orders them. */
function v4MaxesFor<T extends Record<string, string>>(
  metrics: Map<string, string>,
  maxes: Array<T>,
): { max: T; distance: number } {
  for (const max of maxes) {
    const distance = v4Distance(metrics, max);
    if (!Number.isNaN(distance) && distance >= 0) return { max, distance };
  }
  return { max: maxes[0] as T, distance: 0 };
}

function v4Lookup(key: string): number {
  return V4_LOOKUP[key] ?? Number.NaN;
}

/** CVSS v4.0 base score, or null when the vector is not a valid v4 base. */
export function scoreCvssV4(vector: string): number | null {
  const parsed = parseMetrics(vector);
  if (!parsed || !CVSS_V4_PREFIX.test(parsed.prefix)) return null;
  const metrics = parsed.metrics;
  for (const metric of V4_BASE_METRICS) {
    const value = metrics.get(metric);
    if (!value || !V4_ALLOWED[metric]?.includes(value)) return null;
  }
  for (const [metric, value] of metrics) {
    if (!V4_ALLOWED[metric]?.includes(value)) return null;
  }

  // A vector with no impact on any system has no score to interpolate.
  if (['VC', 'VI', 'VA', 'SC', 'SI', 'SA'].every((metric) => metrics.get(metric) === 'N')) return 0;

  const [eq1, eq2, eq3, eq4, eq5, eq6] = v4EquivalenceClasses(metrics);
  const macroVector = `${eq1}${eq2}${eq3}${eq4}${eq5}${eq6}`;
  const value = v4Lookup(macroVector);
  if (Number.isNaN(value)) return null;

  const { distance: distanceEq1 } = v4MaxesFor(metrics, EQ1_MAXES[eq1] ?? []);
  const { distance: distanceEq2 } = v4MaxesFor(metrics, EQ2_MAXES[eq2] ?? []);
  const { distance: distanceEq3Eq6 } = v4MaxesFor(metrics, EQ3EQ6_MAXES[eq3]?.[eq6] ?? []);
  const { distance: distanceEq4 } = v4MaxesFor(metrics, EQ4_MAXES[eq4] ?? []);
  const distanceEq5 = 0;

  // The next lower MacroVector is the neighbour the specification walks to.
  const next = (index: number, delta: number): string => {
    const digits = [eq1, eq2, eq3, eq4, eq5, eq6];
    digits[index] = (digits[index] ?? 0) + delta;
    return digits.join('');
  };
  const scoreEq1 = v4Lookup(next(0, 1));
  const scoreEq2 = v4Lookup(next(1, 1));

  let scoreEq3Eq6: number;
  if (eq3 === 0 && eq6 === 0) {
    const left = v4Lookup(`${eq1}${eq2}${eq3}${eq4}${eq5}${eq6 + 1}`);
    const right = v4Lookup(`${eq1}${eq2}${eq3 + 1}${eq4}${eq5}${eq6}`);
    scoreEq3Eq6 = left > right ? left : right;
  } else if (eq3 === 1 && eq6 === 0) {
    scoreEq3Eq6 = v4Lookup(`${eq1}${eq2}${eq3}${eq4}${eq5}${eq6 + 1}`);
  } else {
    scoreEq3Eq6 = v4Lookup(`${eq1}${eq2}${eq3 + 1}${eq4}${eq5}${eq6 + 1}`);
  }
  const scoreEq4 = v4Lookup(next(3, 1));
  const scoreEq5 = v4Lookup(next(4, 1));

  const available = [value - scoreEq1, value - scoreEq2, value - scoreEq3Eq6, value - scoreEq4, value - scoreEq5];
  const distances = [distanceEq1, distanceEq2, distanceEq3Eq6, distanceEq4, distanceEq5];
  const depths = [EQ1_DEPTH[eq1] ?? 1, EQ2_DEPTH[eq2] ?? 1, EQ3EQ6_DEPTH[eq3]?.[eq6] ?? 1, EQ4_DEPTH[eq4] ?? 1, 1];

  let existing = 0;
  let normalised = 0;
  for (const [index, availableDistance] of available.entries()) {
    if (Number.isNaN(availableDistance)) continue;
    existing += 1;
    const depth = (depths[index] ?? 1) * 0.1;
    const distance = distances[index] ?? 0;
    normalised += availableDistance * (depth === 0 ? 0 : distance / depth);
  }

  const mean = existing === 0 ? 0 : normalised / existing;
  const score = Math.min(10, Math.max(0, value - mean));
  return Math.round(score * 10) / 10;
}

// ─── One entry point ─────────────────────────────────────────────────────────

/** Parses any supported vector and returns its base score and rating. */
export function parseCvss(vector: string): CvssResult | null {
  if (typeof vector !== 'string' || !vector.trim()) return null;
  const parsed = parseMetrics(vector);
  if (!parsed) return null;
  const trimmed = vector.trim();
  const metrics = Object.fromEntries(parsed.metrics);
  if (CVSS_V3_PREFIX.test(parsed.prefix)) {
    const baseScore = scoreCvssV3(trimmed);
    if (baseScore === null) return null;
    return {
      version: parsed.prefix.endsWith('3.0') ? '3.0' : '3.1',
      vector: trimmed,
      metrics,
      baseScore,
      rating: cvssRating(baseScore),
    };
  }
  if (CVSS_V4_PREFIX.test(parsed.prefix)) {
    const baseScore = scoreCvssV4(trimmed);
    if (baseScore === null) return null;
    return { version: '4.0', vector: trimmed, metrics, baseScore, rating: cvssRating(baseScore) };
  }
  return null;
}

/** A short digest of a vector, for identity keys that must not carry it whole. */
export function cvssDigest(result: CvssResult): string {
  return createHash('sha256').update(`${result.version}/${result.vector}`, 'utf8').digest('hex').slice(0, 16);
}
