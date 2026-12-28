/**
 * The whole offline scan, in one call.
 *
 * Reads the manifests in a directory, opens the advisory database, and joins them.
 * No network access happens anywhere in this path: the only thing that can reach
 * a socket is `database/update.ts`, which is a separate step an operator runs.
 *
 * `complete` on the result is the honest summary. It is true only when every
 * resolved package was answered by a fresh database — so a caller can print
 * "no findings in the checked set" and "the checked set is everything" as two
 * separate claims instead of one.
 */

import { ECOSYSTEMS, type Ecosystem } from './ecosystems.js';
import { readManifests } from './adapters/index.js';
import { openAdvisoryDatabase } from './database/open.js';
import { matchPackages } from './match.js';
import { attachFixSuggestions } from './fixes.js';
import type {
  DatabaseAssessment,
  DependencyCoverage,
  DependencyScanOptions,
  DependencyScanResult,
} from './types.js';

export const DEFAULT_MAX_AGE_DAYS = 30;

export async function scanDependencies(options: DependencyScanOptions): Promise<DependencyScanResult> {
  const now = options.now ?? new Date();
  const maxAgeDays = options.maxAgeDays ?? DEFAULT_MAX_AGE_DAYS;
  const ecosystems: Ecosystem[] = options.ecosystems ?? [...ECOSYSTEMS];

  const manifests = await readManifests(options.projectPath, ecosystems, {
    includeTests: options.includeTests === true,
  });
  const loadDatabase = options.openDatabase ?? openAdvisoryDatabase;
  const database = loadDatabase(options.databasePath ?? null);

  const assessments = new Map<Ecosystem, DatabaseAssessment>();
  for (const ecosystem of ecosystems) {
    if (database.kind === 'open') {
      assessments.set(ecosystem, database.db.assess(ecosystem, now, maxAgeDays));
      continue;
    }
    assessments.set(ecosystem, {
      ecosystem,
      state: database.reason,
      readAt: null,
      ageDays: null,
      records: 0,
      detail: database.detail,
    });
  }

  const matched = matchPackages(manifests.packages, { database, assessments, now });
  const findings = attachFixSuggestions(matched.findings, {
    availableVersions: options.upgradeCatalog,
  });

  let checked = 0;
  let matchedPackages = 0;
  let clean = 0;
  let unchecked = 0;
  for (const resolution of matched.resolutions) {
    if (resolution.outcome.kind === 'clean') {
      clean += 1;
      checked += 1;
    } else if (resolution.outcome.kind === 'matched') {
      matchedPackages += 1;
      checked += 1;
    } else {
      unchecked += 1;
    }
  }

  /**
   * `complete` is the only word allowed to mean "nothing to report here".
   *
   * Every clause is load-bearing. `checked > 0` stops a tree with no lockfile —
   * or a lockfile naming nothing — from reading as checked: the absence of
   * findings in a set that was never built is not evidence. `failed` stops a
   * crashed adapter from passing as a directory with no manifest.
   */
  const coverage: DependencyCoverage = {
    resolved: manifests.packages.length,
    checked,
    matched: matchedPackages,
    clean,
    unchecked,
    unresolved: manifests.unresolved.length,
    complete:
      checked > 0 &&
      unchecked === 0 &&
      manifests.unresolved.length === 0 &&
      manifests.reports.every((report) => report.failed !== true) &&
      [...assessments.values()].every((assessment) => assessment.state === 'fresh'),
  };

  const warnings: string[] = [];
  if (manifests.packages.length === 0) {
    warnings.push(
      'no dependency was resolved in this directory, so nothing was checked: a manifest without a lockfile, or a manager this matcher does not read, is not a clean tree',
    );
  }
  for (const report of manifests.reports) {
    if (report.reason !== null) {
      warnings.push(`${report.ecosystem}: ${report.reason}`);
    }
  }
  for (const assessment of assessments.values()) {
    if (assessment.state !== 'fresh') {
      warnings.push(`${assessment.ecosystem}: ${assessment.detail}`);
    }
  }
  if (manifests.skipped.length > 0) {
    warnings.push(
      `${manifests.skipped.length} director${manifests.skipped.length === 1 ? 'y' : 'ies'} holding a manifest in a test, example, documentation, fixture or non-shipping tooling path ${manifests.skipped.length === 1 ? 'was' : 'were'} not scanned (${manifests.skipped
        .slice(0, 3)
        .join(', ')}${manifests.skipped.length > 3 ? ', …' : ''}); pass --include-tests to scan them`,
    );
  }
  if (manifests.unresolved.length > 0) {
    const byReason = new Map<string, number>();
    for (const entry of manifests.unresolved) {
      byReason.set(entry.reason, (byReason.get(entry.reason) ?? 0) + 1);
    }
    const summary = [...byReason.entries()].map(([reason, count]) => `${count} ${reason}`).join(', ');
    warnings.push(`${manifests.unresolved.length} declared dependencies could not be resolved (${summary})`);
  }
  const partiallyEvaluated = matched.resolutions.filter(
    (resolution) => resolution.outcome.kind === 'matched' && (resolution.outcome.undetermined?.length ?? 0) > 0,
  );
  if (partiallyEvaluated.length > 0) {
    const ids = partiallyEvaluated.flatMap((resolution) =>
      resolution.outcome.kind === 'matched' ? (resolution.outcome.undetermined ?? []) : [],
    );
    warnings.push(
      `${partiallyEvaluated.length} package(s) matched at least one advisory and could not be evaluated against others (${ids
        .slice(0, 3)
        .join(', ')}${ids.length > 3 ? ', …' : ''}); those are reported as unknown findings beside the matches`,
    );
  }
  if (unchecked > 0) {
    warnings.push(
      `${unchecked} of ${manifests.packages.length} resolved packages were not checked; their absence from the findings is not a clean result`,
    );
  }
  const unrated = findings.filter((finding) => finding.severitySource === 'none');
  if (unrated.length > 0) {
    warnings.push(
      `${unrated.length} finding(s) carry no severity in their source record (${unrated
        .slice(0, 3)
        .map((finding) => finding.id)
        .join(', ')}${unrated.length > 3 ? ', …' : ''}); they are reported at info and a severity threshold will not select them`,
    );
  }
  if (database.kind === 'open') {
    for (const source of database.db.sources) {
      if (source.rejected > 0) {
        warnings.push(
          `${source.ecosystem}: ${source.rejected} of ${source.records} upstream records were rejected at build time`,
        );
      }
    }
  }

  const result: DependencyScanResult = {
    projectPath: options.projectPath,
    databasePath: options.databasePath ?? null,
    databaseBuiltAt: database.kind === 'open' ? database.db.builtAt : null,
    adapters: manifests.reports,
    databases: [...assessments.values()],
    findings,
    resolutions: matched.resolutions,
    unresolved: manifests.unresolved,
    skipped: manifests.skipped,
    coverage,
    warnings,
  };

  if (database.kind === 'open') database.db.close();
  return result;
}
