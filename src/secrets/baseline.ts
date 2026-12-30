/**
 * The secrets baseline: known findings accepted by fingerprint.
 *
 * A baseline entry is keyed by a fingerprint derived from the rule id, the
 * normalised path and a hash of the credential — never the credential itself.
 * That is the whole safety property: accepting the key that was already leaked
 * must not accept a different key that later lands in the same file and line.
 * A new secret, or a rotated one, has a different hash and therefore a
 * different fingerprint, so the diff reports it.
 *
 * The file carries a masked preview for a human reader and the fingerprint for
 * the matcher. It never carries the raw value: a baseline is committed and
 * shared, and a suppression file that leaks the secret it suppresses would be a
 * second copy of the incident.
 */

import { createHash } from 'node:crypto';
import type { ScanFinding } from '../types/index.js';

export const SECRETS_BASELINE_SCHEMA = 'arniko.secrets-baseline/1';

export interface SecretBaselineEntry {
  /** sha256 over rule id, normalised path and the credential's hash. */
  fingerprint: string;
  ruleId: string;
  file: string;
  line: number | null;
  title: string;
  /** Masked preview only; never the credential. */
  secretPreview: string;
  reason?: string;
  acceptedAt?: string | null;
  expires?: string | null;
}

export interface SecretBaseline {
  schema: string;
  createdAt: string;
  entries: SecretBaselineEntry[];
}

export class SecretBaselineError extends Error {
  readonly issues: string[];

  constructor(path: string, issues: string[]) {
    super(`the secrets baseline at ${path} cannot be used:\n- ${issues.join('\n- ')}`);
    this.name = 'SecretBaselineError';
    this.issues = issues;
  }
}

/** Normalises a path so the same file matches on any platform. */
export function normaliseSecretPath(file: string): string {
  return file.replace(/\\/g, '/').replace(/^\.\//, '');
}

/** The hash of one credential. Stored on a finding so a baseline can match it. */
export function secretHash(secret: string): string {
  return createHash('sha256').update(secret, 'utf8').digest('hex');
}

/** The fingerprint of a finding, from its already-computed credential hash. */
export function fingerprintFromSecretHash(ruleId: string, file: string, hash: string): string {
  return createHash('sha256')
    .update(`${ruleId}\u0000${normaliseSecretPath(file)}\u0000${hash}`, 'utf8')
    .digest('hex');
}

/** The fingerprint of a credential, without exposing the credential in the result. */
export function secretFingerprint(ruleId: string, file: string, secret: string): string {
  return fingerprintFromSecretHash(ruleId, file, secretHash(secret));
}

function stringOrNull(value: unknown): string | null {
  return typeof value === 'string' && value.length > 0 ? value : null;
}

/** The fields a baseline entry may carry; anything else is refused. */
const ENTRY_KEYS = new Set([
  'fingerprint',
  'ruleId',
  'file',
  'line',
  'title',
  'secretPreview',
  'reason',
  'acceptedAt',
  'expires',
]);

/** A preview from `redact`: two visible characters, a run of stars, two more. */
const MASKED_PREVIEW = /^[^\s*]{0,4}\*{2,}[^\s*]{0,4}$/;

function isMaskedPreview(value: string): boolean {
  return value === '[REDACTED]' || MASKED_PREVIEW.test(value);
}

/**
 * A masked preview of whatever a finding put in `evidence`.
 *
 * The scanner already redacts its evidence, but a baseline can be written from
 * any finding, and copying the evidence verbatim would commit a raw credential
 * to a file that is meant to be shared. Already-masked evidence is kept; any
 * other string is masked here, or dropped when too short to keep a boundary.
 */
export function maskedSecretPreview(evidence: unknown): string {
  if (typeof evidence !== 'string' || evidence.length === 0) return '[REDACTED]';
  if (isMaskedPreview(evidence)) return evidence;
  if (evidence.length < 12) return '[REDACTED]';
  return `${evidence.slice(0, 2)}${'*'.repeat(Math.min(evidence.length - 4, 12))}${evidence.slice(-2)}`;
}

/** Reads and validates a secrets baseline file. */
export function parseSecretBaseline(text: string, path = 'secrets-baseline.json'): SecretBaseline {
  const issues: string[] = [];
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch (error) {
    throw new SecretBaselineError(path, [`not JSON: ${(error as Error).message}`]);
  }
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new SecretBaselineError(path, ['the document is not an object']);
  }
  const source = raw as Record<string, unknown>;
  if (source['schema'] !== SECRETS_BASELINE_SCHEMA) {
    issues.push(`schema: expected "${SECRETS_BASELINE_SCHEMA}", found ${JSON.stringify(source['schema'] ?? null)}`);
  }
  if (!Array.isArray(source['entries'])) {
    issues.push('entries: expected an array');
  }
  const entries: SecretBaselineEntry[] = [];
  for (const [index, value] of (Array.isArray(source['entries']) ? source['entries'] : []).entries()) {
    if (typeof value !== 'object' || value === null || Array.isArray(value)) {
      issues.push(`entries/${index}: not an object`);
      continue;
    }
    const entry = value as Record<string, unknown>;
    for (const key of Object.keys(entry)) {
      if (!ENTRY_KEYS.has(key)) {
        issues.push(
          `entries/${index}: unknown field ${JSON.stringify(key)}; only a fingerprint and masked preview are allowed`
        );
      }
    }
    if ('secret' in entry || 'Secret' in entry) {
      issues.push(`entries/${index}: stores a raw secret; only a fingerprint and masked preview are allowed`);
    }
    const fingerprint = entry['fingerprint'];
    if (typeof fingerprint !== 'string' || !/^[0-9a-f]{64}$/.test(fingerprint)) {
      issues.push(`entries/${index}/fingerprint: expected a sha256 hex string`);
    }
    if (typeof entry['ruleId'] !== 'string' || entry['ruleId'].length === 0) {
      issues.push(`entries/${index}/ruleId: required`);
    }
    if (typeof entry['file'] !== 'string') {
      issues.push(`entries/${index}/file: required`);
    }
    if (entry['line'] !== undefined && entry['line'] !== null && typeof entry['line'] !== 'number') {
      issues.push(`entries/${index}/line: expected a number or null`);
    }
    if (typeof entry['title'] !== 'string' || entry['title'].length === 0) {
      issues.push(`entries/${index}/title: required`);
    }
    if (typeof entry['secretPreview'] !== 'string') {
      issues.push(`entries/${index}/secretPreview: required`);
    } else if (!isMaskedPreview(entry['secretPreview'])) {
      issues.push(`entries/${index}/secretPreview: must be a masked preview, not the credential`);
    }
    entries.push({
      fingerprint: typeof fingerprint === 'string' ? fingerprint : '',
      ruleId: typeof entry['ruleId'] === 'string' ? entry['ruleId'] : '',
      file: typeof entry['file'] === 'string' ? entry['file'] : '',
      line: typeof entry['line'] === 'number' ? entry['line'] : null,
      title: typeof entry['title'] === 'string' ? entry['title'] : '',
      secretPreview: typeof entry['secretPreview'] === 'string' ? entry['secretPreview'] : '',
      ...(typeof entry['reason'] === 'string' ? { reason: entry['reason'] } : {}),
      acceptedAt: stringOrNull(entry['acceptedAt']),
      expires: stringOrNull(entry['expires']),
    });
  }
  if (issues.length > 0) throw new SecretBaselineError(path, issues);
  return {
    schema: SECRETS_BASELINE_SCHEMA,
    createdAt: typeof source['createdAt'] === 'string' ? source['createdAt'] : new Date().toISOString(),
    entries,
  };
}

/** The fingerprint of a finding produced by the secrets scanner. */
export function findingFingerprint(finding: ScanFinding): string | null {
  const ruleId = finding.ruleId ?? (finding.metadata?.['ruleId'] as string | undefined);
  const file = finding.location?.file;
  const hash = finding.metadata?.['secretHash'];
  if (typeof ruleId !== 'string' || typeof file !== 'string' || typeof hash !== 'string') return null;
  return fingerprintFromSecretHash(ruleId, file, hash);
}

export interface WriteSecretBaselineOptions {
  reason?: string;
  now?: Date;
  expires?: Date | null;
}

/**
 * Writes this run's secret findings as baseline entries.
 *
 * Entries are sorted by fingerprint so two runs over the same findings produce
 * the same file, and the raw credential never appears because the finding only
 * carries its hash and its masked preview.
 */
export function writeSecretBaseline(
  findings: readonly ScanFinding[],
  options: WriteSecretBaselineOptions = {}
): SecretBaseline {
  const now = options.now ?? new Date();
  const acceptedAt = now.toISOString();
  const entries: SecretBaselineEntry[] = [];
  for (const finding of findings) {
    const fingerprint = findingFingerprint(finding);
    if (fingerprint === null) continue;
    const ruleId = finding.ruleId ?? (finding.metadata?.['ruleId'] as string | undefined) ?? '';
    const file = finding.location?.file ?? '';
    entries.push({
      fingerprint,
      ruleId,
      file: normaliseSecretPath(file),
      line: finding.location?.line ?? null,
      title: finding.title,
      secretPreview: maskedSecretPreview(finding.evidence),
      ...(options.reason !== undefined ? { reason: options.reason } : {}),
      acceptedAt,
      expires: options.expires ? options.expires.toISOString() : null,
    });
  }
  entries.sort((a, b) => a.fingerprint.localeCompare(b.fingerprint));
  return { schema: SECRETS_BASELINE_SCHEMA, createdAt: acceptedAt, entries };
}

export function serializeSecretBaseline(baseline: SecretBaseline): string {
  return `${JSON.stringify(baseline, null, 2)}\n`;
}

export interface SecretBaselineMatch {
  finding: ScanFinding;
  entry: SecretBaselineEntry;
  source: string;
}

export interface SecretBaselineRefusal {
  source: string;
  fingerprint: string | null;
  reason: string;
}

export interface SecretBaselineOutcome {
  /** Findings not covered by the baseline: new or changed secrets. */
  findings: ScanFinding[];
  /** Known findings the baseline suppressed. */
  suppressed: SecretBaselineMatch[];
  /** Baseline entries that matched no current finding. */
  stale: Array<{ source: string; entry: SecretBaselineEntry }>;
  /** Entries that could not be applied, each with its reason. */
  refused: SecretBaselineRefusal[];
}

/**
 * Diffs a run's findings against a baseline.
 *
 * Matching is by fingerprint only. An entry is stale when no finding in this
 * run has its fingerprint; a stale entry is surfaced, never silently dropped,
 * because a baseline that has drifted from the code is a review item. A finding
 * whose secret changed at the same path keeps the same rule and path but has a
 * different credential hash, so it is new and is never suppressed by the old
 * entry.
 */
export function applySecretBaseline(
  findings: readonly ScanFinding[],
  baseline: SecretBaseline,
  path: string,
  now = new Date()
): SecretBaselineOutcome {
  const byFingerprint = new Map<string, { entry: SecretBaselineEntry; index: number }>();
  const refused: SecretBaselineRefusal[] = [];

  for (const [index, entry] of baseline.entries.entries()) {
    const source = `${path}#${index}`;
    if (!/^[0-9a-f]{64}$/.test(entry.fingerprint)) {
      refused.push({ source, fingerprint: null, reason: 'fingerprint is not a sha256 hex string' });
      continue;
    }
    if (byFingerprint.has(entry.fingerprint)) {
      refused.push({ source, fingerprint: entry.fingerprint, reason: 'another entry in this baseline has the same fingerprint' });
      continue;
    }
    if (entry.expires) {
      const expiry = Date.parse(entry.expires);
      if (Number.isNaN(expiry)) {
        refused.push({ source, fingerprint: entry.fingerprint, reason: `expiry ${entry.expires} is not a date` });
        continue;
      }
      if (expiry <= now.getTime()) {
        refused.push({ source, fingerprint: entry.fingerprint, reason: `expired on ${entry.expires}` });
        continue;
      }
    }
    byFingerprint.set(entry.fingerprint, { entry, index });
  }

  const remaining: ScanFinding[] = [];
  const suppressed: SecretBaselineMatch[] = [];
  const matched = new Set<string>();

  for (const finding of findings) {
    const fingerprint = findingFingerprint(finding);
    const known = fingerprint === null ? undefined : byFingerprint.get(fingerprint);
    if (fingerprint === null || known === undefined) {
      remaining.push(finding);
      continue;
    }
    matched.add(fingerprint);
    suppressed.push({ finding, entry: known.entry, source: `${path}#${known.index}` });
  }

  const stale: Array<{ source: string; entry: SecretBaselineEntry }> = [];
  for (const [fingerprint, known] of byFingerprint) {
    if (!matched.has(fingerprint)) stale.push({ source: `${path}#${known.index}`, entry: known.entry });
  }
  stale.sort((a, b) => a.source.localeCompare(b.source));

  return { findings: remaining, suppressed, stale, refused };
}
