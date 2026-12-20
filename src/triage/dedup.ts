/**
 * Deduplication and correlation.
 *
 * Two findings are merged only when their exact-duplicate keys are equal: same
 * class, same rule, same place, same content. Correlation is a separate,
 * weaker relation that groups findings describing one underlying issue — one
 * secret in two files, one CVE for one package from two scanners, two checks on
 * one IaC resource — and never merges them. A report that merged on the
 * correlation key would lose the second location, and the second location is
 * the reason the credential has to be rotated twice.
 */

import { createHash } from 'node:crypto';
import { assignStableIds, fingerprintFinding, type FingerprintOptions } from './fingerprint.js';
import { assessSeverity, canonicalSeverityRank } from './severity.js';
import type {
  CanonicalSeverity,
  CorrelationGroup,
  DedupMetrics,
  FindingClass,
  Fingerprint,
  SeverityAssessment,
  TriageFinding,
  TriageResult,
  TriagedFinding,
} from './types.js';

/** How exact duplicates are merged. */
export type MergeMode =
  /** Every exact-duplicate group becomes one finding. */
  | 'all'
  /** Only groups reported by more than one tool become one finding. */
  | 'cross-tool'
  /** Nothing is merged; findings are only fingerprinted and correlated. */
  | 'none';

export interface DedupOptions extends FingerprintOptions {
  /** Default `all`. */
  merge?: MergeMode;
  /** Build correlation groups. Default true. */
  correlate?: boolean;
}

interface Entry {
  finding: TriageFinding;
  fingerprint: Fingerprint;
  severity: SeverityAssessment;
}

/** One duplicate group, or one member of it when merging is off for that group. */
interface Row {
  entries: Entry[];
  fingerprint: Fingerprint;
}

const CLASSES: readonly FindingClass[] = ['secret', 'vulnerability', 'sast', 'iac', 'sbom', 'other'];
const SEVERITIES: readonly CanonicalSeverity[] = ['critical', 'high', 'medium', 'low', 'info', 'unknown'];

function compare(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

/** `cor_` plus twelve hex characters, derived from the correlation key alone. */
export function correlationId(correlationKey: string): string {
  return `cor_${createHash('sha256').update(correlationKey, 'utf8').digest('hex').slice(0, 12)}`;
}

/** The survivor of one duplicate group: the most severe, then the first by name. */
function survivorOf(group: Entry[]): Entry {
  return [...group].sort((a, b) => {
    const bySeverity = canonicalSeverityRank(b.severity.severity) - canonicalSeverityRank(a.severity.severity);
    if (bySeverity !== 0) return bySeverity;
    const byTool = compare(String(a.finding.tool), String(b.finding.tool));
    if (byTool !== 0) return byTool;
    const byTitle = compare(String(a.finding.title ?? ''), String(b.finding.title ?? ''));
    if (byTitle !== 0) return byTitle;
    return compare(a.fingerprint.contentHash, b.fingerprint.contentHash);
  })[0] as Entry;
}

/** The most severe level any member of the group carried; merging never lowers it. */
function severityOf(group: Entry[]): CanonicalSeverity {
  return [...group]
    .map((entry) => entry.severity.severity)
    .sort((a, b) => canonicalSeverityRank(b) - canonicalSeverityRank(a))[0] as CanonicalSeverity;
}

/**
 * Fingerprints every finding, merges exact duplicates and correlates the
 * survivors.
 *
 * The output order is fixed (severity, class, rule, location, id) so two runs
 * over one input return the same list whatever order the input arrived in.
 */
export function deduplicate(findings: TriageFinding[], options: DedupOptions = {}): TriageResult {
  const merge = options.merge ?? 'all';
  const correlate = options.correlate ?? true;

  const entries: Entry[] = findings.map((finding) => ({
    finding,
    fingerprint: fingerprintFinding(finding, options),
    severity: assessSeverity(finding),
  }));

  // Exact-duplicate groups, in input order so the survivor choice sees every member.
  const byKey = new Map<string, Entry[]>();
  for (const entry of entries) {
    const group = byKey.get(entry.fingerprint.key);
    if (group) group.push(entry);
    else byKey.set(entry.fingerprint.key, [entry]);
  }

  const rows: Row[] = [];
  for (const group of byKey.values()) {
    const tools = new Set(group.map((entry) => String(entry.finding.tool)));
    const shouldMerge = merge === 'all' || (merge === 'cross-tool' && tools.size > 1);
    if (shouldMerge) rows.push({ entries: group, fingerprint: group[0]?.fingerprint as Fingerprint });
    else for (const entry of group) rows.push({ entries: [entry], fingerprint: entry.fingerprint });
  }

  // Ids are assigned over the rows that exist, never over the input order: two
  // rows that share an identity are told apart by their content digest.
  const ids = assignStableIds(
    rows.map((row) => row.entries[0]?.finding as TriageFinding),
    options,
  );

  const survivors: TriagedFinding[] = rows.map((row, index) => {
    const survivor = survivorOf(row.entries);
    const sources = [...new Set(row.entries.map((entry) => String(entry.finding.tool)))].sort();
    const severity = severityOf(row.entries);
    const merged = row.entries.length > 1;
    return {
      id: ids[index] as string,
      fingerprint: row.fingerprint.key,
      correlationId: null,
      correlationKey: row.fingerprint.correlationKey,
      findingClass: row.fingerprint.findingClass,
      severity,
      severitySource: survivor.severity.source,
      cvss: survivor.severity.cvss,
      originalSeverity: survivor.severity.original,
      sources,
      mergedCount: row.entries.length,
      related: [],
      finding: merged
        ? {
            ...survivor.finding,
            metadata: {
              ...(survivor.finding.metadata ?? {}),
              mergedSources: sources,
              mergedFindingCount: row.entries.length,
            },
          }
        : survivor.finding,
    };
  });

  // Correlation runs over what survived: two rows that were already merged are
  // one finding, not two that need relating.
  const correlations: CorrelationGroup[] = [];
  if (correlate) {
    const byCorrelation = new Map<string, TriagedFinding[]>();
    for (const survivor of survivors) {
      const group = byCorrelation.get(survivor.correlationKey);
      if (group) group.push(survivor);
      else byCorrelation.set(survivor.correlationKey, [survivor]);
    }
    for (const [key, group] of byCorrelation) {
      if (group.length < 2) continue;
      const id = correlationId(key);
      const ids = group.map((entry) => entry.id).sort();
      correlations.push({ correlationKey: key, correlationId: id, findingIds: ids });
      for (const entry of group) {
        entry.correlationId = id;
        entry.related = ids.filter((findingId) => findingId !== entry.id);
      }
    }
    correlations.sort((a, b) => compare(a.correlationId, b.correlationId));
  }

  survivors.sort(
    (a, b) =>
      canonicalSeverityRank(b.severity) - canonicalSeverityRank(a.severity) ||
      compare(a.findingClass, b.findingClass) ||
      compare(String(a.finding.ruleId ?? a.finding.rule ?? ''), String(b.finding.ruleId ?? b.finding.rule ?? '')) ||
      compare(String(a.finding.file ?? ''), String(b.finding.file ?? '')) ||
      (a.finding.line ?? 0) - (b.finding.line ?? 0) ||
      compare(a.id, b.id),
  );

  const byClass = Object.fromEntries(CLASSES.map((key) => [key, { input: 0, output: 0, merged: 0 }])) as DedupMetrics['byClass'];
  for (const entry of entries) byClass[entry.fingerprint.findingClass].input += 1;
  for (const survivor of survivors) byClass[survivor.findingClass].output += 1;
  for (const key of CLASSES) byClass[key].merged = byClass[key].input - byClass[key].output;

  const bySeverity = Object.fromEntries(SEVERITIES.map((key) => [key, 0])) as DedupMetrics['bySeverity'];
  for (const survivor of survivors) bySeverity[survivor.severity] += 1;

  const input = entries.length;
  const output = survivors.length;
  return {
    findings: survivors,
    correlations,
    metrics: {
      input,
      output,
      merged: input - output,
      reduction: input === 0 ? 0 : (input - output) / input,
      correlatedGroups: correlations.length,
      correlatedFindings: correlations.reduce((total, group) => total + group.findingIds.length, 0),
      byClass,
      bySeverity,
    },
  };
}
