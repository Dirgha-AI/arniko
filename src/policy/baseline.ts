/**
 * Baseline comparison: which findings are known, and which are new.
 *
 * `src/contract/baseline.ts` already answers whether an entry covers a finding:
 * it matches on scanner, rule, file and title, deliberately not on the line, so
 * editing a file above a finding does not silently un-suppress it. This module
 * adds the second identity a triage workflow needs and keeps the two apart:
 *
 * - **key**: the location-class match above. It survives a moved line.
 * - **id**: the content-derived `fnd_…` id recorded when the entry was written.
 *   It survives nothing that changes the finding, which is why it is reported
 *   as a distinct identity rather than used to override the key.
 *
 * A finding covered by either is known. Everything else is new, and the
 * new-only gate is exactly "new is empty". An expired entry covers nothing: its
 * finding is new again, which is the point of writing an expiry.
 */

import {
  BASELINE_SCHEMA,
  matchBaseline,
  type Baseline,
  type BaselineEntry,
} from '../contract/baseline.js';
import type { ContractDocument, ContractFinding } from '../contract/types.js';

/** How a finding was recognised in the baseline. */
export interface BaselineIdentity {
  findingId: string;
  /** `<path>#<entry index>`. */
  source: string;
  identity: 'key' | 'id';
}

export interface BaselineComparison {
  path: string;
  entries: number;
  /** Findings the baseline covers, one per finding. */
  known: BaselineIdentity[];
  /** Finding ids no unexpired entry covers. */
  new: string[];
  /** Entry sources whose expiry has passed, so they cover nothing. */
  expired: string[];
  /** Entries refused for a missing reason, a missing date or a duplicate key. */
  refused: Array<{ source: string; reason: string }>;
  /** Entries that cover no finding in this run. */
  unmatched: string[];
}

/**
 * Compares a document against a baseline.
 *
 * The key match is `matchBaseline`'s, so a finding excluded by the baseline
 * during a scan and a finding called known here are the same finding under the
 * same rule. The id match only adds findings the key missed, and says so.
 */
export function compareBaseline(
  document: ContractDocument,
  baseline: Baseline,
  path: string,
  now = new Date()
): BaselineComparison {
  const outcome = matchBaseline(document, baseline, path, now);
  const refusedSources = new Set(outcome.refused.map((refusal) => refusal.source));

  const expired: string[] = [];
  const byId = new Map<string, string>();
  for (const [index, entry] of baseline.entries.entries()) {
    const source = `${path}#${index}`;
    if (refusedSources.has(source)) {
      if (entry.expires !== null && !Number.isNaN(Date.parse(entry.expires)) && Date.parse(entry.expires) <= now.getTime()) {
        expired.push(source);
      }
      continue;
    }
    if (entry.id !== null && entry.id.length > 0) byId.set(entry.id, source);
  }

  const known: BaselineIdentity[] = [];
  const covered = new Set<string>();
  for (const match of outcome.matched) {
    known.push({ findingId: match.finding.id, source: match.source, identity: 'key' });
    covered.add(match.finding.id);
  }
  for (const finding of document.findings) {
    if (covered.has(finding.id)) continue;
    const source = byId.get(finding.id);
    if (source === undefined) continue;
    known.push({ findingId: finding.id, source, identity: 'id' });
    covered.add(finding.id);
  }

  known.sort((a, b) => (a.findingId < b.findingId ? -1 : a.findingId > b.findingId ? 1 : 0));
  const fresh = document.findings
    .filter((finding) => !covered.has(finding.id))
    .map((finding) => finding.id)
    .sort();

  return {
    path,
    entries: baseline.entries.length,
    known,
    new: fresh,
    expired: expired.sort(),
    refused: outcome.refused
      .map((refusal) => ({ source: refusal.source, reason: refusal.reason }))
      .sort((a, b) => (a.source < b.source ? -1 : a.source > b.source ? 1 : 0)),
    unmatched: outcome.unmatched.sort(),
  };
}

/** The states an acceptance may carry, the same rule `writeBaseline` applies. */
const ACCEPTED_STATES: readonly string[] = ['exploitable', 'reachable', 'present', 'unknown'];

export interface SaveBaselineOptions {
  reason: string;
  acceptedBy?: string | null;
  now?: Date;
  expires?: Date | null;
  target?: string | null;
}

/**
 * Writes a baseline from a findings document.
 *
 * Findings the document already excluded are skipped: accepting something a
 * VEX document refuted would re-open a decision already taken. Every entry
 * records the reason, because an acceptance with no reason is a mute switch
 * with a date on it.
 */
export function baselineFromFindings(findings: readonly ContractFinding[], options: SaveBaselineOptions): Baseline {
  const now = options.now ?? new Date();
  const created = now.toISOString();
  const entries: BaselineEntry[] = findings
    .filter((finding) => finding.suppression === null && ACCEPTED_STATES.includes(finding.state))
    .map((finding) => ({
      id: finding.id,
      scanner: finding.scanner,
      rule: finding.rule,
      file: finding.location ? finding.location.file.replace(/^\.\//, '') : null,
      line: finding.location?.line ?? null,
      title: finding.title,
      reason: options.reason,
      acceptedBy: options.acceptedBy ?? null,
      acceptedAt: created,
      expires: options.expires ? options.expires.toISOString() : null,
    }));
  return {
    schema: BASELINE_SCHEMA,
    target: options.target ?? null,
    createdAt: created,
    entries,
  };
}
