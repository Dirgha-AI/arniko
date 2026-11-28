/**
 * The baseline file: findings a person has accepted, with the reason and the
 * date that make the acceptance an audit record rather than a mute switch.
 *
 * A baseline entry matches on what identifies a finding's class at a location —
 * scanner, rule, file and title — and not on the line, because editing a file
 * above a finding must not silently un-suppress it. The content-derived finding
 * id is recorded so a reader can trace the entry to the run that produced it,
 * but the id is not what matches: it changes when the line moves.
 *
 * Nothing here decides what "suppressed" means. This module reads and writes the
 * file and answers whether an entry covers a finding; `suppress.ts` applies the
 * answer to a document and records it.
 */

import type { ContractDocument, ContractFinding } from './types.js';

/** The baseline schema string. A consumer gates on this, so a bump is breaking. */
export const BASELINE_SCHEMA = 'arniko.baseline/1';

/**
 * The states a baseline can carry. A finding the analysis already excluded —
 * `unreachable`, `not_applicable` — needs no acceptance: it is not actionable,
 * and writing it into a baseline would ask a reader to accept something nobody
 * is asking them to fix.
 */
const BASELINE_STATES: readonly string[] = ['exploitable', 'reachable', 'present', 'unknown'];

export interface BaselineEntry {
  /** The finding id at the time it was accepted. Informational: matching uses the key below. */
  id: string | null;
  scanner: string;
  rule: string | null;
  file: string | null;
  line: number | null;
  title: string;
  /** Required. An entry with no reason suppresses nothing and is named in the ledger. */
  reason: string;
  acceptedBy: string | null;
  /** Required, ISO 8601. */
  acceptedAt: string | null;
  /** Optional, ISO 8601. After this instant the entry stops applying. */
  expires: string | null;
}

export interface Baseline {
  schema: string;
  /** The target the baseline was written from, when it was recorded. */
  target: string | null;
  createdAt: string;
  entries: BaselineEntry[];
}

/** A baseline file a consumer cannot act on: wrong schema, a missing field, bad JSON. */
export class BaselineError extends Error {
  readonly issues: string[];

  constructor(path: string, issues: string[]) {
    super(`the baseline at ${path} cannot be used:\n- ${issues.join('\n- ')}`);
    this.name = 'BaselineError';
    this.issues = issues;
  }
}

function relative(path: string): string {
  return path.replace(/^\.\//, '');
}

/**
 * What an entry matches on: the finding's class at a location. Two findings in
 * one file with the same scanner, rule and title share a key, and accepting one
 * accepts both — which is what a reader means by "this rule at this place".
 */
export function baselineKey(entry: { scanner: string; rule: string | null; file: string | null; title: string }): string {
  return [entry.scanner, entry.rule ?? '', relative(entry.file ?? ''), entry.title].join('\u0000');
}

function stringOrNull(value: unknown): string | null {
  return typeof value === 'string' && value.length > 0 ? value : null;
}

/**
 * Reads a baseline file. The schema string, the entry shape and every entry's
 * scalar types are checked here, so a malformed file fails at load with the
 * path that holds it rather than halfway through suppressing findings.
 */
export function parseBaseline(text: string, path = 'baseline.json'): Baseline {
  const issues: string[] = [];
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch (error) {
    throw new BaselineError(path, [`not JSON: ${(error as Error).message}`]);
  }
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new BaselineError(path, ['the document is not an object']);
  }
  const source = raw as Record<string, unknown>;
  if (source.schema !== BASELINE_SCHEMA) {
    issues.push(`schema: expected "${BASELINE_SCHEMA}", found ${JSON.stringify(source.schema ?? null)}`);
  }
  if (!Array.isArray(source.entries)) {
    issues.push('entries: expected an array');
  }
  const entries: BaselineEntry[] = [];
  for (const [index, value] of (Array.isArray(source.entries) ? source.entries : []).entries()) {
    if (typeof value !== 'object' || value === null || Array.isArray(value)) {
      issues.push(`entries/${index}: not an object`);
      continue;
    }
    const entry = value as Record<string, unknown>;
    if (typeof entry.scanner !== 'string' || entry.scanner.length === 0) {
      issues.push(`entries/${index}/scanner: required`);
    }
    if (typeof entry.title !== 'string' || entry.title.length === 0) {
      issues.push(`entries/${index}/title: required`);
    }
    if (entry.line !== undefined && entry.line !== null && typeof entry.line !== 'number') {
      issues.push(`entries/${index}/line: expected a number or null`);
    }
    entries.push({
      id: stringOrNull(entry.id),
      scanner: typeof entry.scanner === 'string' ? entry.scanner : '',
      rule: stringOrNull(entry.rule),
      file: stringOrNull(entry.file),
      line: typeof entry.line === 'number' ? entry.line : null,
      title: typeof entry.title === 'string' ? entry.title : '',
      reason: typeof entry.reason === 'string' ? entry.reason.trim() : '',
      acceptedBy: stringOrNull(entry.acceptedBy),
      acceptedAt: stringOrNull(entry.acceptedAt),
      expires: stringOrNull(entry.expires),
    });
  }
  if (issues.length > 0) throw new BaselineError(path, issues);
  return {
    schema: BASELINE_SCHEMA,
    target: stringOrNull(source.target),
    createdAt: typeof source.createdAt === 'string' ? source.createdAt : new Date().toISOString(),
    entries,
  };
}

export interface WriteBaselineOptions {
  /** The reason recorded on every entry. Required: an acceptance has an author's words or it is not one. */
  reason: string;
  acceptedBy?: string | null;
  /** The instant recorded as the acceptance date. Defaults to now. */
  now?: Date;
  /** The instant after which the entries stop applying. Omitted leaves them open. */
  expires?: Date | null;
  target?: string | null;
}

/**
 * Writes this run's actionable findings as baseline entries.
 *
 * Findings the run already excluded are skipped, and so are findings a previous
 * baseline already covers: re-writing a baseline must not re-stamp a finding
 * somebody else accepted on a different date.
 */
export function writeBaseline(document: ContractDocument, options: WriteBaselineOptions): Baseline {
  const now = options.now ?? new Date();
  const created = now.toISOString();
  const entries = document.findings
    .filter((finding) => finding.suppression === null && BASELINE_STATES.includes(finding.state))
    .map((finding) => ({
      id: finding.id,
      scanner: finding.scanner,
      rule: finding.rule,
      file: finding.location ? relative(finding.location.file) : null,
      line: finding.location?.line ?? null,
      title: finding.title,
      reason: options.reason,
      acceptedBy: options.acceptedBy ?? null,
      acceptedAt: created,
      expires: options.expires ? options.expires.toISOString() : null,
    }));
  return {
    schema: BASELINE_SCHEMA,
    target: options.target ?? document.scan.target.value ?? null,
    createdAt: created,
    entries,
  };
}

export function serializeBaseline(baseline: Baseline): string {
  return `${JSON.stringify(baseline, null, 2)}\n`;
}

export interface BaselineMatch {
  /** The finding the entry covers. */
  finding: ContractFinding;
  entry: BaselineEntry;
  /** `baseline.json#3`: the baseline path and the entry's index, which is its id in the file. */
  source: string;
}

export interface BaselineRefusal {
  source: string;
  /** The finding the refused entry would have covered, when it matched one. */
  findingId: string | null;
  reason: string;
}

export interface BaselineOutcome {
  matched: BaselineMatch[];
  refused: BaselineRefusal[];
  /** Entries that cover no finding in this run. Reported, never silently dropped. */
  unmatched: string[];
}

/**
 * Matches the baseline's entries against a document's findings.
 *
 * A refused entry does not suppress: no reason recorded, an acceptance date that
 * is missing or unparseable, or an entry whose expiry has passed. Each refusal
 * carries the sentence a reader needs, and the finding it would have covered
 * comes back as an actionable finding on the next run.
 */
export function matchBaseline(document: ContractDocument, baseline: Baseline, path: string, now = new Date()): BaselineOutcome {
  const byKey = new Map<string, BaselineEntry>();
  const refused: BaselineRefusal[] = [];
  const duplicates: BaselineRefusal[] = [];

  for (const [index, entry] of baseline.entries.entries()) {
    const source = `${path}#${index}`;
    const key = baselineKey(entry);
    if (byKey.has(key)) {
      duplicates.push({ source, findingId: null, reason: 'another entry in this baseline covers the same scanner, rule, file and title' });
      continue;
    }
    if (entry.reason.length === 0) {
      refused.push({ source, findingId: null, reason: 'no reason recorded, so the acceptance is not an audit record' });
      continue;
    }
    if (!entry.acceptedAt || Number.isNaN(Date.parse(entry.acceptedAt))) {
      refused.push({ source, findingId: null, reason: 'no acceptance date recorded' });
      continue;
    }
    if (entry.expires) {
      const expiry = Date.parse(entry.expires);
      if (Number.isNaN(expiry)) {
        refused.push({ source, findingId: null, reason: `expiry ${entry.expires} is not a date` });
        continue;
      }
      if (expiry <= now.getTime()) {
        refused.push({ source, findingId: null, reason: `expired on ${entry.expires}` });
        continue;
      }
    }
    byKey.set(key, entry);
  }

  const matched: BaselineMatch[] = [];
  const seen = new Set<string>();
  for (const finding of document.findings) {
    const key = baselineKey({
      scanner: finding.scanner,
      rule: finding.rule,
      file: finding.location?.file ?? null,
      title: finding.title,
    });
    const entry = byKey.get(key);
    if (!entry) continue;
    seen.add(key);
    matched.push({ finding, entry, source: `${path}#${baseline.entries.indexOf(entry)}` });
  }

  const unmatched = [...byKey.keys()].filter((key) => !seen.has(key)).map((key) => {
    const entry = byKey.get(key) as BaselineEntry;
    return `${path}#${baseline.entries.indexOf(entry)} covers ${entry.scanner}${entry.rule ? ` ${entry.rule}` : ''} in ${
      entry.file ?? '(no file)'
    }`;
  });

  return { matched, refused: [...refused, ...duplicates], unmatched };
}
