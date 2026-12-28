#!/usr/bin/env node
/**
 * Recompute the known-19 redacted ledger from the pinned public sources.
 *
 *   node --import tsx scripts/secrets-known19.ts --cache <dir> \
 *     --out benchmark/secrets-known19/ledger.json
 *
 *   node --import tsx scripts/secrets-known19.ts --cache <dir> --fetch
 *
 * The 19 rows are the sampled external true positives from the SANC-385
 * landmark. `source.json` holds only public repository metadata and the
 * sampled line number; the source files are fetched at the pinned commits into
 * `--cache` (one file per row, named `<item_id>-<basename>`) and scanned with
 * the shipped credential pack. The ledger records, per row, the rule id the
 * engine reports, whether the finding lands on the sampled line (`exact`),
 * anywhere in the file (`file_hit`) and whether a reported match covers the
 * sampled line's value (`value_covered`), plus the adjudication from
 * `adjudications.json`. No secret literal, matched substring, excerpt or
 * context line is written to the ledger.
 */

import { createHash } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { basename, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
import { compilePack, type CompiledPack } from '../src/secrets/pack.js';
import { detectText } from '../src/secrets/detect.js';

const REPO = fileURLToPath(new URL('..', import.meta.url));
const KNOWN19 = join(REPO, 'benchmark', 'secrets-known19');
const PACK_PATH = join(REPO, 'rules', 'secrets', 'arniko-secrets.yml');

export const FORBIDDEN_KEYS = [
  'secret',
  'match',
  'matched',
  'excerpt',
  'context',
  'value',
  'raw',
  'literal',
  'credential',
  'token',
  'password',
] as const;

export type AdjudicationLabel = 'true_positive' | 'false_positive' | 'contested';

export interface SourceRow {
  index: number;
  item_id: string;
  repo: string;
  commit: string;
  subtype: string;
  path: string;
  line: number;
  secret_features: {
    literal_len: number;
    entropy: number;
    has_placeholder_kw: boolean;
    is_short: boolean;
  };
}

export interface AdjudicationRow {
  index: number;
  item_id: string;
  adjudication: AdjudicationLabel;
  reason: string;
  note: string;
}

export interface Measurement {
  ruleId: string | null;
  exact: boolean;
  file_hit: boolean;
  value_covered: boolean;
  suppressed_at_line: string[];
  file_rules: string[];
  file_lines: number[];
}

export interface LedgerRow extends Measurement {
  index: number;
  item_id: string;
  repo: string;
  commit: string;
  path: string;
  line: number;
  subtype: string;
  location: string;
  unique_location: boolean;
  adjudication: AdjudicationLabel;
  reason: string;
  note: string;
}

export interface LedgerSummary {
  landmark: string;
  rows: number;
  unique_item_ids: number;
  unique_locations: number;
  sorted_item_ids_sha256: string;
  source_metadata_sha256: string;
  counts: { exact: number; file_hit: number; value_covered: number };
  adjudication: Record<string, number>;
  subtypes: Record<string, number>;
  forbidden_keys: string[];
  redaction: string;
}

export interface Ledger {
  schema: string;
  summary: LedgerSummary;
  rows: LedgerRow[];
}

export function locationKey(row: { repo: string; path: string; line: number }): string {
  return `${row.repo}:${row.path}:${row.line}`;
}

export function digestItemIds(ids: string[]): string {
  return createHash('sha256').update([...ids].sort().join('\n')).digest('hex');
}

export function canonicalSourceRow(row: SourceRow): SourceRow {
  return {
    index: row.index,
    item_id: row.item_id,
    repo: row.repo,
    commit: row.commit,
    subtype: row.subtype,
    path: row.path,
    line: row.line,
    secret_features: {
      literal_len: row.secret_features.literal_len,
      entropy: row.secret_features.entropy,
      has_placeholder_kw: row.secret_features.has_placeholder_kw,
      is_short: row.secret_features.is_short,
    },
  };
}

export function sourceMetadataDigest(rows: SourceRow[]): string {
  return createHash('sha256')
    .update(JSON.stringify(rows.map(canonicalSourceRow)))
    .digest('hex');
}

/**
 * Whether a reported match covers the sampled line's value: the matched text
 * contains the trimmed line or the line contains the matched text. A short
 * matched value inside a long line counts only when the line itself is the
 * value, so a generic word on the line cannot claim coverage.
 */
export function coversLine(matched: string | undefined, lineText: string): boolean {
  const mt = (matched ?? '').trim();
  const lt = lineText.trim();
  if (mt === '' || lt === '') return false;
  return lt.includes(mt) || mt.includes(lt);
}

export function measureText(text: string, path: string, line: number, pack: CompiledPack): Measurement {
  const result = detectText(text, path, pack);
  const clean = result.filter((entry) => entry.suppressed === null);
  const atLine = clean.filter((entry) => entry.match.line === line);
  const lines = text.split('\n');
  const lineText = lines[line - 1] ?? '';
  const covering = clean.filter((entry) => coversLine(entry.match.matched, lineText));
  const suppressedAtLine = result
    .filter((entry) => entry.match.line === line && entry.suppressed !== null)
    .map((entry) => entry.suppressed!.id);
  return {
    ruleId: atLine[0]?.match.rule.id ?? covering[0]?.match.rule.id ?? null,
    exact: atLine.length > 0,
    file_hit: clean.length > 0,
    value_covered: covering.length > 0,
    suppressed_at_line: [...new Set(suppressedAtLine)].sort(),
    file_rules: [...new Set(clean.map((entry) => entry.match.rule.id))].sort(),
    file_lines: [...new Set(clean.map((entry) => entry.match.line))].sort((a, b) => a - b),
  };
}

export function buildLedger(
  source: SourceRow[],
  adjudications: AdjudicationRow[],
  measurements: Measurement[]
): Ledger {
  if (source.length !== adjudications.length || source.length !== measurements.length) {
    throw new Error(
      `known-19 inputs disagree: source=${source.length} adjudications=${adjudications.length} measurements=${measurements.length}`
    );
  }
  const locations = new Map<string, number>();
  for (const row of source) {
    const key = locationKey(row);
    locations.set(key, (locations.get(key) ?? 0) + 1);
  }
  const rows: LedgerRow[] = source.map((row, index) => {
    const adjudication = adjudications[index]!;
    const measurement = measurements[index]!;
    if (adjudication.item_id !== row.item_id || adjudication.index !== row.index) {
      throw new Error(`adjudication ${adjudication.index} does not match source row ${row.index}`);
    }
    const location = locationKey(row);
    return {
      index: row.index,
      item_id: row.item_id,
      repo: row.repo,
      commit: row.commit,
      path: row.path,
      line: row.line,
      subtype: row.subtype,
      ...measurement,
      location,
      unique_location: locations.get(location) === 1,
      adjudication: adjudication.adjudication,
      reason: adjudication.reason,
      note: adjudication.note,
    };
  });
  const count = (predicate: (row: LedgerRow) => boolean): number => rows.filter(predicate).length;
  const tally = (values: string[]): Record<string, number> => {
    const out: Record<string, number> = {};
    for (const value of values) out[value] = (out[value] ?? 0) + 1;
    return out;
  };
  const summary: LedgerSummary = {
    landmark: 'LM-SECRETS-19',
    rows: rows.length,
    unique_item_ids: new Set(rows.map((row) => row.item_id)).size,
    unique_locations: locations.size,
    sorted_item_ids_sha256: digestItemIds(rows.map((row) => row.item_id)),
    source_metadata_sha256: sourceMetadataDigest(source),
    counts: {
      exact: count((row) => row.exact),
      file_hit: count((row) => row.file_hit),
      value_covered: count((row) => row.value_covered),
    },
    adjudication: tally(rows.map((row) => row.adjudication)),
    subtypes: tally(rows.map((row) => row.subtype)),
    forbidden_keys: [...FORBIDDEN_KEYS],
    redaction:
      'No secret literal, matched substring, source excerpt or raw context is retained. Each row carries only public repository metadata, the rule id, the measured exact/file/value outcome and the adjudication.',
  };
  return { schema: 'arniko.secrets-known19.ledger/1', summary, rows };
}

/** Every object key in a JSON value that is on the forbidden list, with its path. */
export function forbiddenKeyPaths(value: unknown, forbidden: readonly string[] = FORBIDDEN_KEYS, at = '$'): string[] {
  const found: string[] = [];
  if (Array.isArray(value)) {
    value.forEach((entry, index) => found.push(...forbiddenKeyPaths(entry, forbidden, `${at}[${index}]`)));
    return found;
  }
  if (value !== null && typeof value === 'object') {
    for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
      if (forbidden.includes(key)) found.push(`${at}.${key}`);
      found.push(...forbiddenKeyPaths(entry, forbidden, `${at}.${key}`));
    }
  }
  return found;
}

/** Structural and redaction checks the ledger must pass; an empty list is a pass. */
export function validateLedger(ledger: Ledger, source: SourceRow[], adjudications: AdjudicationRow[]): string[] {
  const problems: string[] = [];
  if (ledger.rows.length !== source.length) problems.push(`ledger has ${ledger.rows.length} rows, source has ${source.length}`);
  if (ledger.rows.length !== adjudications.length) {
    problems.push(`ledger has ${ledger.rows.length} rows, adjudications has ${adjudications.length}`);
  }
  const expected = buildLedger(source, adjudications, ledger.rows.map((row) => ({
    ruleId: row.ruleId,
    exact: row.exact,
    file_hit: row.file_hit,
    value_covered: row.value_covered,
    suppressed_at_line: row.suppressed_at_line,
    file_rules: row.file_rules,
    file_lines: row.file_lines,
  })));
  if (JSON.stringify(expected.summary) !== JSON.stringify(ledger.summary)) {
    problems.push('summary does not recompute from the rows and source metadata');
  }
  for (const row of ledger.rows) {
    if (row.adjudication !== 'true_positive' && row.adjudication !== 'false_positive' && row.adjudication !== 'contested') {
      problems.push(`row ${row.index} has an unknown adjudication ${String(row.adjudication)}`);
    }
    if (row.reason.trim() === '') problems.push(`row ${row.index} has no reason`);
    if (row.exact && row.ruleId === null) problems.push(`row ${row.index} is exact but names no rule id`);
    if (row.exact && !row.file_hit) problems.push(`row ${row.index} is exact but not a file hit`);
    if (row.value_covered && !row.file_hit) problems.push(`row ${row.index} is value-covered but not a file hit`);
  }
  const leaked = forbiddenKeyPaths(ledger);
  if (leaked.length > 0) problems.push(`ledger carries forbidden keys: ${leaked.join(', ')}`);
  return problems;
}

function flagValue(args: string[], name: string): string | null {
  const at = args.indexOf(name);
  return at >= 0 ? (args[at + 1] ?? null) : null;
}

function fetchRow(row: SourceRow, cache: string): string {
  const file = join(cache, `${row.item_id}-${basename(row.path)}`);
  if (existsSync(file)) return file;
  const url = `https://raw.githubusercontent.com/${row.repo}/${row.commit}/${row.path}`;
  execFileSync('curl', ['-sS', '-L', '--max-time', '120', '-o', file, url], { stdio: 'pipe' });
  return file;
}

function main(): void {
  const args = process.argv.slice(2);
  const cache = flagValue(args, '--cache');
  const out = flagValue(args, '--out') ?? join(KNOWN19, 'ledger.json');
  const fetch = args.includes('--fetch');
  const source = (JSON.parse(readFileSync(join(KNOWN19, 'source.json'), 'utf8')) as { rows: SourceRow[] }).rows;
  const adjudications = (JSON.parse(readFileSync(join(KNOWN19, 'adjudications.json'), 'utf8')) as { rows: AdjudicationRow[] }).rows;
  if (args.includes('--check')) {
    const ledger = JSON.parse(readFileSync(resolve(REPO, out), 'utf8')) as Ledger;
    const problems = validateLedger(ledger, source, adjudications);
    if (problems.length > 0) {
      for (const problem of problems) console.error(`known-19: ${problem}`);
      process.exit(1);
    }
    console.log(`known-19 ledger ok: ${ledger.rows.length} rows, ${ledger.summary.unique_locations} unique locations`);
    return;
  }
  if (cache === null) {
    console.error('usage: node --import tsx scripts/secrets-known19.ts --cache <dir> [--fetch] [--out <file>]');
    process.exit(2);
  }
  const pack = compilePack(readFileSync(PACK_PATH, 'utf8'));
  const measurements = source.map((row) => {
    const file = fetch ? fetchRow(row, cache) : join(cache, `${row.item_id}-${basename(row.path)}`);
    if (!existsSync(file)) throw new Error(`missing cached source for ${row.item_id}: ${file} (pass --fetch)`);
    return measureText(readFileSync(file, 'utf8'), row.path, row.line, pack);
  });
  const ledger = buildLedger(source, adjudications, measurements);
  const problems = validateLedger(ledger, source, adjudications);
  if (problems.length > 0) {
    for (const problem of problems) console.error(`known-19: ${problem}`);
    process.exit(1);
  }
  writeFileSync(resolve(REPO, out), `${JSON.stringify(ledger, null, 2)}\n`);
  console.log(
    `wrote ${out}: ${ledger.summary.rows} rows, ${ledger.summary.unique_locations} unique locations, exact ${ledger.summary.counts.exact}, file ${ledger.summary.counts.file_hit}, value ${ledger.summary.counts.value_covered}`
  );
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main();
}
