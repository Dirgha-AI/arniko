/**
 * Lockfiles in, OSV advisories out, with the accounting that makes silence
 * checkable.
 *
 * The adapters and the OSV record parser are the ones this repository already
 * uses for the offline database (`src/dependencies/adapters`, `ranges.ts`,
 * `database/osv-record.ts`). What changes is the source of the records: a review
 * asks OSV about the exact versions a lockfile pins instead of downloading the
 * four full archives.
 *
 * The rule the offline matcher states applies here unchanged. A package is clean
 * only when OSV answered for that exact package and the answer was an empty set.
 * A failed batch, a failed advisory fetch, a record this parser rejects, an
 * unreadable lockfile and a cache miss in offline mode are all `unknown` with a
 * reason, and `status` is never `complete`.
 */

import { ECOSYSTEMS, normaliseName, type Ecosystem } from '../ecosystems.js';
import { readManifests } from '../adapters/index.js';
import { canonicalId, parseOsvRecord, type AffectedRow } from '../database/osv-record.js';
import { evaluateRange, fixVersionsFrom, type MatchedWindow, type OsvRange } from '../ranges.js';
import { compareVersions, versionsEqual } from '../versions/index.js';
import type { PackageOrigin, UnresolvedDependency } from '../types.js';
import {
  queryOsvPackages,
  type OsvCacheStats,
  type OsvFetch,
  type OsvPackageAnswer,
  type OsvQueryPackage,
} from './query.js';

export type OsvScanStatus = 'complete' | 'incomplete' | 'skipped' | 'failed';

export type OsvSeveritySource = 'source_label' | 'cvss_v3' | 'alias' | 'none';

export interface OsvFinding {
  id: string;
  advisoryIds: string[];
  aliases: string[];
  summary: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  severitySource: OsvSeveritySource;
  severityBasis: string | null;
  package: {
    ecosystem: Ecosystem;
    name: string;
    version: string;
    purl: string;
  };
  /** Fix versions at or above the installed one, sorted. Empty means OSV recorded none. */
  fixedIn: string[];
  matchedRanges: MatchedWindow[];
  references: string[];
  published: string | null;
  modified: string | null;
  /** The database the finding came from, and the record a reader can open. */
  source: 'osv';
  sourceUrl: string;
  origin: PackageOrigin;
  state: 'present';
  reason: string;
}

export interface OsvUnknown {
  id: string;
  package: OsvFinding['package'] | null;
  advisoryId: string | null;
  reason: string;
  detail: string;
  origin: PackageOrigin | null;
  state: 'unknown';
}

export interface OsvQueryRecord {
  package: OsvFinding['package'];
  status: 'answered' | 'failed';
  advisories: number;
  reason: string | null;
  from: 'network' | 'cache' | null;
  stale: boolean;
}

export interface OsvScanResult {
  projectPath: string;
  status: OsvScanStatus;
  source: 'osv';
  lockfiles: Array<{ ecosystem: Ecosystem; files: string[] }>;
  packages: number;
  queried: number;
  answered: number;
  failed: number;
  skipped: number;
  findings: OsvFinding[];
  unknown: OsvUnknown[];
  unresolved: UnresolvedDependency[];
  queries: OsvQueryRecord[];
  cache: OsvCacheStats;
  warnings: string[];
  /** The sentence that says why a non-complete run is not a clean one. */
  reason: string | null;
}

export interface OsvScanOptions {
  projectPath: string;
  offline?: boolean;
  cacheDir?: string | null;
  fetchImpl?: OsvFetch;
  timeoutMs?: number;
  now?: Date;
  maxCacheAgeDays?: number;
  batchSize?: number;
  ecosystems?: Ecosystem[];
}

const SEVERITY_RANK: Record<OsvFinding['severity'], number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

function packageRecord(pkg: OsvQueryPackage | OsvFinding['package']): OsvFinding['package'] {
  return {
    ecosystem: pkg.ecosystem,
    name: pkg.name,
    version: pkg.version ?? '',
    purl: pkg.purl,
  };
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function isSupportedRange(range: OsvRange): boolean {
  return range.type === 'SEMVER' || range.type === 'ECOSYSTEM';
}

function sortedFixes(ecosystem: Ecosystem, fixes: Iterable<string>, version: string): string[] {
  return [...new Set(fixes)].sort((left, right) => {
    try {
      return compareVersions(ecosystem, left, right);
    } catch {
      return left.localeCompare(right);
    }
  }).filter((fix) => {
    try {
      return compareVersions(ecosystem, fix, version) > 0;
    } catch {
      return true;
    }
  });
}

function windowsFor(
  ecosystem: Ecosystem,
  ranges: readonly OsvRange[],
  version: string,
): MatchedWindow[] {
  const windows: MatchedWindow[] = [];
  for (const range of ranges) {
    if (!isSupportedRange(range)) continue;
    const result = evaluateRange(ecosystem, range, version);
    if (result.kind === 'affected') windows.push(result.window);
  }
  return windows;
}

function affectedRows(ecosystem: Ecosystem, name: string, rows: readonly AffectedRow[]): AffectedRow[] {
  const normalised = normaliseName(ecosystem, name);
  return rows.filter((row) => row.ecosystem === ecosystem && row.nameNorm === normalised);
}

interface AdvisoryMapping {
  findings: OsvFinding[];
  unknown: OsvUnknown[];
}

function mapAdvisory(
  pkg: OsvQueryPackage,
  advisoryId: string,
  record: unknown,
  origin: PackageOrigin,
): AdvisoryMapping {
  const parsed = parseOsvRecord(record, new Set<Ecosystem>([pkg.ecosystem]));
  if (parsed.kind === 'rejected') {
    return {
      findings: [],
      unknown: [
        {
          id: `osv-record:${pkg.purl}:${advisoryId}`,
          package: packageRecord(pkg),
          advisoryId,
          reason: 'osv_record_rejected',
          detail: `OSV record ${advisoryId} could not be read for ${pkg.name}@${pkg.version}: ${parsed.reason}`,
          origin,
          state: 'unknown',
        },
      ],
    };
  }

  const advisory = parsed.advisory;
  const rows = affectedRows(pkg.ecosystem, pkg.name, advisory.affected);
  if (rows.length === 0) {
    return {
      findings: [],
      unknown: [
        {
          id: `osv-record:${pkg.purl}:${advisoryId}`,
          package: packageRecord(pkg),
          advisoryId,
          reason: 'osv_record_mismatch',
          detail:
            `OSV named ${advisoryId} for ${pkg.name}@${pkg.version}, but the fetched record names no affected entry ` +
            `for ${pkg.ecosystem}/${pkg.name}; the fixed version is therefore unknown`,
          origin,
          state: 'unknown',
        },
      ],
    };
  }

  const id = canonicalId(advisory.id, advisory.aliases);
  const windows: MatchedWindow[] = [];
  const fixes = new Set<string>();
  let listed = false;
  for (const row of rows) {
    for (const version of row.versions) {
      try {
        if (versionsEqual(pkg.ecosystem, version, pkg.version)) listed = true;
      } catch {
        // A listed version this build cannot order is not evidence either way;
        // the range evaluation below still has its say.
      }
    }
    for (const range of row.ranges) {
      for (const fix of fixVersionsFrom(pkg.ecosystem, range, pkg.version)) fixes.add(fix);
    }
    windows.push(...windowsFor(pkg.ecosystem, row.ranges, pkg.version));
  }

  return {
    findings: [
      {
        id,
        advisoryIds: [advisory.id],
        aliases: advisory.aliases,
        summary: advisory.summary,
        severity: advisory.severity,
        severitySource: advisory.severitySource,
        severityBasis: advisory.severityBasis,
        package: packageRecord(pkg),
        fixedIn: sortedFixes(pkg.ecosystem, fixes, pkg.version),
        matchedRanges: windows,
        references: advisory.references,
        published: advisory.published,
        modified: advisory.modified,
        source: 'osv',
        sourceUrl: `https://osv.dev/vulnerability/${advisory.id}`,
        origin,
        state: 'present',
        reason:
          `OSV reports ${pkg.name}@${pkg.version} inside the affected set of ${advisory.id}` +
          `${listed && windows.length === 0 ? ' (the affected version list, not a range)' : ''}` +
          `${fixes.size === 0 ? '; the record names no fixed version' : ''}`,
      },
    ],
    unknown: [],
  };
}

/** Two packages can share a CVE; one finding per package and vulnerability. */
function mergeFindings(findings: readonly OsvFinding[]): OsvFinding[] {
  const merged = new Map<string, OsvFinding>();
  for (const finding of findings) {
    const key = `${finding.package.purl}\u0000${finding.id}`;
    const existing = merged.get(key);
    if (!existing) {
      merged.set(key, {
        ...finding,
        advisoryIds: [...finding.advisoryIds],
        aliases: [...finding.aliases],
        fixedIn: [...finding.fixedIn],
        matchedRanges: [...finding.matchedRanges],
        references: [...finding.references],
      });
      continue;
    }
    existing.advisoryIds = [...new Set([...existing.advisoryIds, ...finding.advisoryIds])].sort();
    existing.aliases = [...new Set([...existing.aliases, ...finding.aliases])].sort();
    existing.fixedIn = [...new Set([...existing.fixedIn, ...finding.fixedIn])].sort((a, b) => {
      try {
        return compareVersions(finding.package.ecosystem, a, b);
      } catch {
        return a.localeCompare(b);
      }
    });
    existing.matchedRanges.push(...finding.matchedRanges);
    existing.references = [...new Set([...existing.references, ...finding.references])].sort();
    if (SEVERITY_RANK[finding.severity] > SEVERITY_RANK[existing.severity]) {
      existing.severity = finding.severity;
      existing.severitySource = finding.severitySource;
      existing.severityBasis = finding.severityBasis;
    }
  }
  return [...merged.values()].sort((a, b) => {
    const severity = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (severity !== 0) return severity;
    const pkg = a.package.purl.localeCompare(b.package.purl);
    return pkg !== 0 ? pkg : a.id.localeCompare(b.id);
  });
}

function emptyResult(
  projectPath: string,
  status: OsvScanStatus,
  reason: string,
  extra: Partial<OsvScanResult> = {},
): OsvScanResult {
  return {
    projectPath,
    status,
    source: 'osv',
    lockfiles: [],
    packages: 0,
    queried: 0,
    answered: 0,
    failed: 0,
    skipped: 0,
    findings: [],
    unknown: [],
    unresolved: [],
    queries: [],
    cache: { dir: null, offline: false, hits: 0, misses: 0, staleHits: 0, stored: 0, rejected: 0 },
    warnings: [reason],
    reason,
    ...extra,
  };
}

function queryRecord(answer: OsvPackageAnswer): OsvQueryRecord {
  return {
    package: packageRecord(answer.package),
    status: answer.status,
    advisories: answer.vulns.length,
    reason: answer.reason,
    from: answer.from,
    stale: answer.stale,
  };
}

/** A failed pass a caller can record without inventing a clean one. */
export function osvScanFailure(projectPath: string, reason: string): OsvScanResult {
  return emptyResult(projectPath, 'failed', reason);
}

export async function scanOsvDependencies(options: OsvScanOptions): Promise<OsvScanResult> {
  const ecosystems: Ecosystem[] = options.ecosystems ?? [...ECOSYSTEMS];
  let manifests: Awaited<ReturnType<typeof readManifests>>;
  try {
    manifests = await readManifests(options.projectPath, ecosystems);
  } catch (error) {
    return emptyResult(
      options.projectPath,
      'failed',
      `the lockfile readers could not run: ${errorMessage(error)}`,
    );
  }

  const reports = manifests.reports;
  const lockfiles = reports
    .filter((report) => report.files.length > 0)
    .map((report) => ({ ecosystem: report.ecosystem, files: [...report.files] }));
  const failedAdapters = reports.filter((report) => report.failed === true);
  const warnings: string[] = [];
  for (const report of reports) {
    if (report.reason !== null) warnings.push(`${report.ecosystem}: ${report.reason}`);
  }
  for (const report of failedAdapters) {
    warnings.push(`${report.ecosystem}: the lockfile reader failed (${report.reason ?? 'no reason'})`);
  }

  if (lockfiles.length === 0 && failedAdapters.length > 0) {
    return emptyResult(
      options.projectPath,
      'failed',
      `a lockfile reader failed, so this tree's dependencies were not enumerated: ${failedAdapters
        .map((report) => `${report.ecosystem} (${report.reason ?? 'no reason'})`)
        .join('; ')}`,
      { warnings, unresolved: manifests.unresolved },
    );
  }

  if (lockfiles.length === 0) {
    return emptyResult(
      options.projectPath,
      'skipped',
      `no supported lockfile in ${options.projectPath}: ${reports
        .map((report) => `${report.ecosystem} (${report.reason ?? 'not found'})`)
        .join('; ')}`,
      {
        warnings,
        unresolved: manifests.unresolved,
        cache: {
          dir: options.cacheDir === undefined ? null : options.cacheDir,
          offline: options.offline === true,
          hits: 0,
          misses: 0,
          staleHits: 0,
          stored: 0,
          rejected: 0,
        },
      },
    );
  }

  const queryable: OsvQueryPackage[] = [];
  const skippedPackages = manifests.packages.filter((pkg) => pkg.version === null);
  for (const pkg of manifests.packages) {
    if (pkg.version === null) continue;
    queryable.push({
      ecosystem: pkg.ecosystem,
      name: pkg.name,
      version: pkg.version,
      purl: pkg.purl,
    });
  }

  if (queryable.length === 0) {
    const unresolved = manifests.unresolved;
    return emptyResult(
      options.projectPath,
      'incomplete',
      `lockfiles were found (${lockfiles.map((entry) => entry.files.join(', ')).join('; ')}), but no package with a pinned version could be resolved, so OSV was not asked about anything`,
      {
        lockfiles,
        packages: manifests.packages.length,
        skipped: skippedPackages.length,
        unresolved,
        warnings: [...warnings, ...manifests.unresolved.map((entry) => `${entry.ecosystem}/${entry.name ?? entry.declaration}: ${entry.detail}`)],
      },
    );
  }

  const query = await queryOsvPackages(queryable, {
    ...(options.offline !== undefined ? { offline: options.offline } : {}),
    ...(options.cacheDir !== undefined ? { cacheDir: options.cacheDir } : {}),
    ...(options.fetchImpl ? { fetchImpl: options.fetchImpl } : {}),
    ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
    ...(options.now ? { now: options.now } : {}),
    ...(options.maxCacheAgeDays !== undefined ? { maxCacheAgeDays: options.maxCacheAgeDays } : {}),
    ...(options.batchSize !== undefined ? { batchSize: options.batchSize } : {}),
  });
  warnings.push(...query.warnings);

  const detailById = new Map<string, (typeof query.details)[number]>();
  for (const detail of query.details) detailById.set(detail.id, detail);

  const findings: OsvFinding[] = [];
  const unknown: OsvUnknown[] = [];
  for (const answer of query.answers) {
    if (answer.status === 'failed') {
      unknown.push({
        id: `osv-query:${answer.package.purl}`,
        package: packageRecord(answer.package),
        advisoryId: null,
        reason: 'osv_query_failed',
        detail: `${answer.package.name}@${answer.package.version} was not checked: ${answer.reason ?? 'OSV did not answer'}`,
        origin: null,
        state: 'unknown',
      });
      continue;
    }
    if (answer.vulns.length === 0) continue;

    const origin = manifests.packages.find((pkg) => pkg.purl === answer.package.purl)?.origin ?? {
      file: lockfiles[0]?.files[0] ?? 'lockfile',
      locator: answer.package.name,
    };
    for (const advisory of answer.vulns) {
      const detail = detailById.get(advisory.id);
      if (!detail || detail.status !== 'ok') {
        unknown.push({
          id: `osv-advisory:${answer.package.purl}:${advisory.id}`,
          package: packageRecord(answer.package),
          advisoryId: advisory.id,
          reason: 'osv_advisory_unavailable',
          detail: `${advisory.id} was named for ${answer.package.name}@${answer.package.version}, but its record could not be read: ${detail?.reason ?? 'no detail response'}`,
          origin,
          state: 'unknown',
        });
        continue;
      }
      const mapped = mapAdvisory(answer.package, advisory.id, detail.record, origin);
      findings.push(...mapped.findings);
      unknown.push(...mapped.unknown);
    }
  }

  for (const entry of manifests.unresolved) {
    if (entry.reason === 'non_registry_source') continue;
    unknown.push({
      id: `osv-unresolved:${entry.ecosystem}:${entry.name ?? entry.declaration}`,
      package: null,
      advisoryId: null,
      reason: `unresolved:${entry.reason}`,
      detail: `${entry.name ?? entry.declaration} was not checked: ${entry.detail}`,
      origin: entry.origin,
      state: 'unknown',
    });
  }

  const answered = query.answers.filter((answer) => answer.status === 'answered').length;
  const failed = query.answers.filter((answer) => answer.status === 'failed').length;
  const failedDetails = query.details.filter((detail) => detail.status === 'failed').length;
  const blockingUnresolved = manifests.unresolved.filter(
    (entry) => entry.reason !== 'non_registry_source',
  ).length;

  let status: OsvScanStatus;
  if (answered === 0) {
    status = 'failed';
  } else if (
    failedAdapters.length > 0 ||
    failed > 0 ||
    failedDetails > 0 ||
    unknown.length > 0 ||
    blockingUnresolved > 0
  ) {
    status = 'incomplete';
  } else {
    status = 'complete';
  }

  if (skippedPackages.length > 0) {
    warnings.push(
      `${skippedPackages.length} declared package(s) had no pinned version, so OSV could not be asked about them`,
    );
  }
  if (manifests.unresolved.length > 0) {
    warnings.push(
      `${manifests.unresolved.length} declared dependency(ies) could not be resolved; they are reported as unknown, not as clean`,
    );
  }
  if (failed > 0 || failedDetails > 0) {
    warnings.push(
      `${failed} of ${queryable.length} package query(ies) and ${failedDetails} advisory fetch(es) failed; the packages they cover were not checked`,
    );
  }

  const reason =
    status === 'complete'
      ? null
      : status === 'failed'
        ? `OSV answered for none of ${queryable.length} queried package(s), so no package is known clean`
        : `${unknown.length} package or advisory question(s) could not be answered, so this run is not a clean result`;

  return {
    projectPath: options.projectPath,
    status,
    source: 'osv',
    lockfiles,
    packages: manifests.packages.length,
    queried: queryable.length,
    answered,
    failed,
    skipped: skippedPackages.length,
    findings: mergeFindings(findings),
    unknown,
    unresolved: manifests.unresolved,
    queries: query.answers.map(queryRecord),
    cache: query.cache,
    warnings,
    reason,
  };
}
