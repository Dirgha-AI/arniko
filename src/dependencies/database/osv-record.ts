/**
 * One OSV record in, one set of rows out.
 *
 * Everything decided here is decided once, at build time, so the scan path is a
 * plain indexed lookup: which advisory id is canonical, how the severity was
 * arrived at, which affected entries are in scope for Arniko at all. A record
 * that cannot be read is counted as rejected with the reason, because a database
 * whose rejected count is invisible is a database that silently lost advisories.
 */

import { normaliseName, type Ecosystem } from '../ecosystems.js';
import type { OsvEvent, OsvRange } from '../ranges.js';
import { scoreCvssV3, severityFromScore, type CvssV3Result } from './cvss.js';

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type SeveritySource = 'source_label' | 'cvss_v3' | 'alias' | 'none';

export interface AffectedRow {
  ecosystem: Ecosystem;
  nameNorm: string;
  ranges: OsvRange[];
  versions: string[];
}

export interface ParsedAdvisory {
  id: string;
  summary: string;
  severity: Severity;
  severitySource: SeveritySource;
  severityBasis: string | null;
  published: string | null;
  modified: string | null;
  withdrawn: string | null;
  aliases: string[];
  references: string[];
  affected: AffectedRow[];
  /** Affected entries dropped, with the reason, so the build can report them. */
  dropped: string[];
}

export type RecordParse =
  | { kind: 'advisory'; advisory: ParsedAdvisory }
  | { kind: 'rejected'; id: string | null; reason: string };

const SEVERITY_LABELS: Record<string, Severity> = {
  critical: 'critical',
  high: 'high',
  moderate: 'medium',
  medium: 'medium',
  low: 'low',
  info: 'info',
  informational: 'info',
  none: 'info',
};

interface RawAffected {
  package?: { ecosystem?: unknown; name?: unknown; purl?: unknown };
  ranges?: unknown;
  versions?: unknown;
  ecosystem_specific?: unknown;
  database_specific?: unknown;
}

function asString(value: unknown): string | null {
  return typeof value === 'string' && value.trim() !== '' ? value.trim() : null;
}

function asStringArray(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((entry): entry is string => typeof entry === 'string') : [];
}

/** The CVSS vectors an OSV record states, in the order they are preferred. */
function cvssVectors(raw: { severity?: unknown }): { v3: string | null; v4: string | null } {
  const entries = Array.isArray(raw.severity) ? raw.severity : [];
  let v3: string | null = null;
  let v4: string | null = null;
  for (const entry of entries) {
    if (!entry || typeof entry !== 'object') continue;
    const record = entry as { type?: unknown; score?: unknown };
    const score = asString(record.score);
    if (!score) continue;
    if (record.type === 'CVSS_V3' && !v3) v3 = score;
    if (record.type === 'CVSS_V4' && !v4) v4 = score;
  }
  return { v3, v4 };
}

/**
 * Severity precedence: the feed's own word first, because a curated label carries
 * the maintainer's judgement and the vector sometimes disagrees with it; then the
 * v3.1 base score computed from the vector; then nothing. A v4 vector is recorded
 * as a basis without a score rather than scored wrongly.
 */
function resolveSeverity(raw: { severity?: unknown; database_specific?: unknown }): {
  severity: Severity;
  source: SeveritySource;
  basis: string | null;
} {
  const specific = raw.database_specific;
  if (specific && typeof specific === 'object') {
    const label = asString((specific as { severity?: unknown }).severity);
    if (label) {
      const mapped = SEVERITY_LABELS[label.toLowerCase()];
      if (mapped) return { severity: mapped, source: 'source_label', basis: label };
    }
  }

  const { v3, v4 } = cvssVectors(raw);
  if (v3) {
    const scored: CvssV3Result | null = scoreCvssV3(v3);
    if (scored) return { severity: severityFromScore(scored.score), source: 'cvss_v3', basis: v3 };
  }
  if (v4) return { severity: 'info', source: 'none', basis: v4 };
  return { severity: 'info', source: 'none', basis: null };
}

function parseRanges(value: unknown): OsvRange[] {
  if (!Array.isArray(value)) return [];
  const ranges: OsvRange[] = [];
  for (const entry of value) {
    if (!entry || typeof entry !== 'object') continue;
    const record = entry as { type?: unknown; repo?: unknown; events?: unknown };
    if (typeof record.type !== 'string' || !Array.isArray(record.events)) continue;
    const events: OsvEvent[] = [];
    for (const event of record.events) {
      if (!event || typeof event !== 'object') continue;
      const raw = event as Record<string, unknown>;
      const parsed: OsvEvent = {};
      for (const key of ['introduced', 'fixed', 'last_affected', 'limit'] as const) {
        const bound = asString(raw[key]);
        if (bound !== null) parsed[key] = bound;
      }
      if (Object.keys(parsed).length > 0) events.push(parsed);
    }
    ranges.push({
      type: record.type,
      ...(typeof record.repo === 'string' ? { repo: record.repo } : {}),
      events,
    });
  }
  return ranges;
}

export function parseOsvRecord(json: unknown, supported: ReadonlySet<Ecosystem>): RecordParse {
  if (!json || typeof json !== 'object') return { kind: 'rejected', id: null, reason: 'not an object' };
  const raw = json as Record<string, unknown>;
  const id = asString(raw.id);
  if (!id) return { kind: 'rejected', id: null, reason: 'no id' };

  const rawAffected = Array.isArray(raw.affected) ? (raw.affected as RawAffected[]) : [];
  if (rawAffected.length === 0) return { kind: 'rejected', id, reason: 'no affected entries' };

  const dropped: string[] = [];
  const affected: AffectedRow[] = [];
  let outOfScope = 0;
  let informational = 0;
  for (const entry of rawAffected) {
    if (!entry || typeof entry !== 'object') {
      dropped.push('affected entry is not an object');
      continue;
    }
    const ecosystemName = asString(entry.package?.ecosystem);
    const name = asString(entry.package?.name);
    if (!ecosystemName || !name) {
      dropped.push('affected entry names no package');
      continue;
    }
    // OSV allows an ecosystem suffix after a colon (`Packagist:https://packages.drupal.org/8`).
    // The suffix narrows where a package came from; the package identity and
    // its version ranges are still the base ecosystem's.
    const baseEcosystem = ecosystemName.split(':')[0] ?? ecosystemName;
    if (!supported.has(baseEcosystem as Ecosystem)) {
      // A record in one archive can describe packages from another ecosystem.
      // That is not a defect in the record, so it is not reported as a reject;
      // it matters only when it leaves nothing in scope, which is handled below.
      outOfScope += 1;
      continue;
    }
    // RustSec publishes maintenance notices ("unmaintained", "notice") in the
    // same feed as its advisories. They name no vulnerability, so they are not
    // ingested: a package whose only record is a notice is not reported as
    // affected. "unsound" advisories are real soundness bugs and stay.
    const notice = (entry.database_specific as { informational?: unknown } | undefined)?.informational;
    if (notice === 'unmaintained' || notice === 'notice') {
      informational += 1;
      continue;
    }
    const ecosystem = baseEcosystem as Ecosystem;
    const versions = asStringArray(entry.versions);
    const ranges = parseRanges(entry.ranges);
    if (versions.length === 0 && ranges.length === 0) {
      dropped.push(`${ecosystemName}/${name}: neither a version list nor a range`);
      continue;
    }
    affected.push({
      ecosystem,
      nameNorm: normaliseName(ecosystem, name),
      ranges,
      versions,
    });
  }

  if (affected.length === 0) {
    return {
      kind: 'rejected',
      id,
      reason:
        dropped[0] ??
        `no affected entry for ${[...supported].join(', ')}${outOfScope > 0 ? ` (${outOfScope} for other ecosystems)` : ''}${informational > 0 ? ` (${informational} informational notices skipped)` : ''}`,
    };
  }

  const severity = resolveSeverity(raw);
  return {
    kind: 'advisory',
    advisory: {
      id,
      summary: asString(raw.summary) ?? '',
      severity: severity.severity,
      severitySource: severity.source,
      severityBasis: severity.basis,
      published: asString(raw.published),
      modified: asString(raw.modified),
      withdrawn: asString(raw.withdrawn),
      aliases: asStringArray(raw.aliases).sort(),
      references: (Array.isArray(raw.references) ? raw.references : [])
        .map((reference) =>
          reference && typeof reference === 'object'
            ? asString((reference as { url?: unknown }).url)
            : asString(reference),
        )
        .filter((url): url is string => url !== null)
        .sort(),
      affected,
      dropped,
    },
  };
}

/**
 * The id a finding is filed under: the first CVE alias when the record has one,
 * otherwise the record's own id. Two feeds describing the same CVE therefore
 * produce one finding instead of two, while a record with no CVE keeps its
 * feed-specific id.
 */
export function canonicalId(id: string, aliases: readonly string[]): string {
  const cve = aliases.find((alias) => /^CVE-\d{4}-\d+$/i.test(alias));
  return cve ? cve.toUpperCase() : id;
}
