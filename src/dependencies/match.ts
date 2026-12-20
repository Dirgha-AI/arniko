/**
 * Matching: package references and advisory rows in, findings and per-package
 * outcomes out.
 *
 * The one design decision that matters here is what "no advisory" is allowed to
 * mean. It means "clean" only when a fresh database for that ecosystem answered
 * and the answer was an empty set. In every other case — no database, an older
 * one, a range we cannot order, a version string we cannot parse — the package is
 * `unchecked` with a reason, and the reason is the whole output. A matcher that
 * returned `[]` in those cases would be indistinguishable from one that returned
 * `[]` after checking, which is the defect this module exists to remove.
 */

import { normaliseName, purlFor, type Ecosystem } from './ecosystems.js';
import { evaluateRange, fixVersionsFrom, type MatchedWindow, type OsvRange } from './ranges.js';
import { compareVersions, isComparable, versionsEqual, VersionParseError } from './versions/index.js';
import type { AffectedMatch, OpenOutcome } from './database/open.js';
import { canonicalId } from './database/osv-record.js';
import type {
  DatabaseAssessment,
  DependencyFinding,
  PackageRef,
  PackageResolution,
  PackageUncheckedReason,
} from './types.js';

const SEVERITY_RANK: Record<DependencyFinding['severity'], number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

export interface MatchContext {
  /** The open database, or the reason there is none. */
  database: OpenOutcome;
  assessments: Map<Ecosystem, DatabaseAssessment>;
  /** The instant freshness was measured against, used to date findings. */
  now: Date;
}

export interface MatchResult {
  findings: DependencyFinding[];
  resolutions: PackageResolution[];
}

/** The reason a package could not be checked, from the database's state. */
function reasonForState(assessment: DatabaseAssessment): PackageUncheckedReason {
  switch (assessment.state) {
    case 'missing':
      return 'no_advisory_database';
    case 'schema_mismatch':
      return 'advisory_database_schema_mismatch';
    case 'unreadable':
      return 'advisory_database_unreadable';
    case 'not_redistributable':
      return 'no_advisory_database';
    default:
      return 'advisory_database_stale';
  }
}

export function matchPackages(packages: readonly PackageRef[], context: MatchContext): MatchResult {
  const findings: DependencyFinding[] = [];
  const resolutions: PackageResolution[] = [];
  const db = context.database.kind === 'open' ? context.database.db : null;

  for (const pkg of packages) {
    const assessment = context.assessments.get(pkg.ecosystem);
    if (!assessment) {
      resolutions.push({
        package: pkg,
        outcome: {
          kind: 'unchecked',
          reason: 'no_advisory_database',
          detail: `no database state was recorded for ${pkg.ecosystem}, so ${pkg.name} was not checked`,
        },
      });
      continue;
    }

    if (pkg.version === null) {
      resolutions.push({
        package: pkg,
        outcome: {
          kind: 'unchecked',
          reason: 'missing_version',
          detail: `${pkg.name} is declared without a version, so no advisory can be matched against it`,
        },
      });
      continue;
    }

    if (assessment.state === 'missing' || assessment.state === 'schema_mismatch' || assessment.state === 'unreadable' || assessment.state === 'not_redistributable') {
      resolutions.push({
        package: pkg,
        outcome: { kind: 'unchecked', reason: reasonForState(assessment), detail: assessment.detail },
      });
      continue;
    }

    if (!db) {
      resolutions.push({
        package: pkg,
        outcome: {
          kind: 'unchecked',
          reason: 'no_advisory_database',
          detail: 'the advisory database could not be opened',
        },
      });
      continue;
    }

    let rows: AffectedMatch[];
    try {
      rows = db.affectedFor(pkg.ecosystem, normaliseName(pkg.ecosystem, pkg.name));
    } catch (error) {
      resolutions.push({
        package: pkg,
        outcome: {
          kind: 'unchecked',
          reason: 'advisory_database_unreadable',
          detail: `the ${pkg.ecosystem} lookup failed: ${error instanceof Error ? error.message : String(error)}`,
        },
      });
      continue;
    }

    const active = rows.filter((row) => row.withdrawn === null);
    const evaluated = evaluatePackage(pkg, active, assessment.ecosystem);

    if (evaluated.matched.length > 0) {
      findings.push(...mergeFindings(pkg, evaluated.matched));
      resolutions.push({
        package: pkg,
        outcome: {
          kind: 'matched',
          findings: evaluated.matched.length,
          ...(evaluated.undetermined.length > 0 ? { undetermined: evaluated.undetermined } : {}),
        },
      });
      continue;
    }

    if (evaluated.undetermined.length > 0) {
      resolutions.push({
        package: pkg,
        outcome: {
          kind: 'unchecked',
          reason: 'advisory_range_unsupported',
          detail: `${evaluated.undetermined.join(', ')} could not be evaluated for ${pkg.name}@${pkg.version}${evaluated.detail ? `: ${evaluated.detail}` : ''}`,
        },
      });
      continue;
    }

    if (assessment.state === 'stale') {
      resolutions.push({
        package: pkg,
        outcome: { kind: 'unchecked', reason: 'advisory_database_stale', detail: assessment.detail },
      });
      continue;
    }

    resolutions.push({ package: pkg, outcome: { kind: 'clean' } });
  }

  return { findings: dedupeFindings(findings), resolutions };
}

interface Evaluated {
  matched: Array<{ row: AffectedMatch; windows: MatchedWindow[]; fixes: string[] }>;
  /** Advisory ids that could not be decided either way. */
  undetermined: string[];
  detail: string;
}

function evaluatePackage(pkg: PackageRef, rows: readonly AffectedMatch[], ecosystem: Ecosystem): Evaluated {
  const version = pkg.version as string;
  const matched: Evaluated['matched'] = [];
  const undetermined: string[] = [];
  let detail = '';

  for (const row of rows) {
    try {
      const inList = row.versions.some((listed) => versionsEqual(ecosystem, listed, version));
      const windows = inList ? [] : windowsFor(ecosystem, row.ranges, version);
      if (inList || windows.length > 0) {
        const fixes = new Set<string>();
        for (const window of windows) for (const fix of window.fixed) fixes.add(fix);
        for (const range of row.ranges) for (const fix of fixVersionsFrom(ecosystem, range, version)) fixes.add(fix);
        matched.push({ row, windows, fixes: [...fixes] });
        continue;
      }

      // No window matched. That is only a decision if every range could be read...
      const unsupported = row.ranges.filter((range) => !isSupportedRange(range));
      if (unsupported.length > 0 && row.versions.length === 0) {
        undetermined.push(`${row.advisoryId} (${unsupported.map((range) => range.type).join(', ')})`);
      }
      // ...and if every version in the record's own affected list could be
      // compared. A list entry this matcher cannot order is a version that might
      // be ours, so a record with only such a list is undetermined, not "outside".
      if (row.ranges.length === 0) {
        if (row.versions.some((listed) => !isComparable(ecosystem, listed))) {
          undetermined.push(`${row.advisoryId} (affected version list cannot be ordered)`);
        }
      }
    } catch (error) {
      if (error instanceof VersionParseError) {
        undetermined.push(`${row.advisoryId} (unparseable version)`);
        detail = error.message;
        continue;
      }
      throw error;
    }
  }

  return { matched, undetermined, detail };
}

function isSupportedRange(range: OsvRange): boolean {
  return range.type === 'SEMVER' || range.type === 'ECOSYSTEM';
}

function windowsFor(ecosystem: Ecosystem, ranges: readonly OsvRange[], version: string): MatchedWindow[] {
  const windows: MatchedWindow[] = [];
  let parseFailure: unknown = null;
  for (const range of ranges) {
    if (!isSupportedRange(range)) continue;
    const result = evaluateRange(ecosystem, range, version);
    if (result.kind === 'affected') windows.push(result.window);
    if (result.kind === 'unparseable') {
      parseFailure = new VersionParseError(ecosystem, version, `${range.type} range`, [result.detail]);
    }
  }
  if (windows.length === 0 && parseFailure) throw parseFailure;
  return windows;
}

/**
 * One finding per vulnerability, not per advisory id.
 *
 * The same CVE arrives twice when two feeds cover it — a GHSA record and its
 * PySEC or RustSec mirror — and reporting both is how a scanner makes a single
 * issue look like two. The group is keyed on the canonical id, and the severity
 * published is the highest any member states, with the id that stated it
 * recorded.
 */
function mergeFindings(
  pkg: PackageRef,
  matched: ReadonlyArray<{ row: AffectedMatch; windows: MatchedWindow[]; fixes: string[] }>,
): DependencyFinding[] {
  const version = pkg.version as string;
  type Entry = { row: AffectedMatch; windows: MatchedWindow[]; fixes: string[] };
  const groups = new Map<string, Entry[]>();
  for (const entry of matched) {
    const key = canonicalId(entry.row.advisoryId, entry.row.aliases);
    const group = groups.get(key) ?? [];
    group.push(entry);
    groups.set(key, group);
  }

  const findings: DependencyFinding[] = [];
  for (const [id, group] of groups) {
    const sorted = [...group].sort((a, b) => a.row.advisoryId.localeCompare(b.row.advisoryId));
    const severityHolder = sorted.reduce((best, entry) =>
      SEVERITY_RANK[entry.row.severity] > SEVERITY_RANK[best.row.severity] ? entry : best,
    );
    const aliases = new Set<string>();
    const references = new Set<string>();
    const advisoryIds = new Set<string>();
    const fixes = new Set<string>();
    const windows: MatchedWindow[] = [];
    let published: string | null = null;
    let modified: string | null = null;
    let summary = '';

    for (const entry of sorted) {
      advisoryIds.add(entry.row.advisoryId);
      for (const alias of entry.row.aliases) aliases.add(alias);
      for (const reference of entry.row.references) references.add(reference);
      for (const fix of entry.fixes) fixes.add(fix);
      windows.push(...entry.windows.map((window) => ({ ...window })));
      if (summary === '' && entry.row.summary !== '') summary = entry.row.summary;
      if (entry.row.published && (published === null || entry.row.published < published)) published = entry.row.published;
      if (entry.row.modified && (modified === null || entry.row.modified > modified)) modified = entry.row.modified;
    }

    findings.push({
      id,
      advisoryIds: [...advisoryIds].sort(),
      aliases: [...aliases].sort(),
      summary,
      severity: severityHolder.row.severity,
      severitySource: severityHolder.row.severitySource as DependencyFinding['severitySource'],
      severityBasis: severityHolder.row.severityBasis,
      package: {
        ecosystem: pkg.ecosystem,
        name: pkg.name,
        version,
        purl: pkg.purl || purlFor(pkg.ecosystem, pkg.name, version),
      },
      matchedRanges: windows,
      fixedIn: [...fixes].sort((a, b) => {
        try {
          return compareVersions(pkg.ecosystem, a, b);
        } catch {
          return a.localeCompare(b);
        }
      }),
      references: [...references].sort(),
      published,
      modified,
      scope: pkg.scope,
      origin: pkg.origin,
      direct: pkg.direct ?? false,
      declaredRange: pkg.declaredRange ?? null,
    });
  }

  return findings;
}

/** Two ecosystems cannot produce the same finding, but a re-read lockfile could. */
function dedupeFindings(findings: DependencyFinding[]): DependencyFinding[] {
  const byKey = new Map<string, DependencyFinding>();
  for (const finding of findings) {
    const key = `${finding.package.purl}\u0000${finding.id}`;
    if (!byKey.has(key)) byKey.set(key, finding);
  }
  return [...byKey.values()];
}

/** Exported for the tests that pin the grouping rule. */
export const severityRank = SEVERITY_RANK;
