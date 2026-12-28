/**
 * From a dependency scan to the two shapes a caller consumes: the internal
 * `ScanFinding` list the orchestrator collects, and the contract's
 * `ContractFindingInput` list, where an unchecked package must arrive as
 * `unknown` rather than as an absence.
 *
 * The mapping is where a dependency result could quietly lose its honesty, so it
 * is explicit: a matched advisory becomes a `present` finding citing its own
 * advisory id, and every package that was not checked becomes an `unknown`
 * finding carrying the reason it was not. A package that *was* checked and came
 * back clean produces no finding — that is the only case where silence is
 * correct, and `coverage.complete` on the result is what says so.
 */

import type { ScanFinding } from '../types/index.js';
import type { ContractFindingInput } from '../contract/normalise.js';
import type { DependencyFinding, DependencyScanResult, PackageUncheckedReason } from './types.js';
import { findingFingerprint } from '../scanners/deterministic.js';

export const DEPENDENCY_SCANNER_ID = 'dependencies';

/** The exclusion ref a development-only dependency finding carries. */
export const DEV_DEPENDENCY_EXCLUSION = 'dev-dependency';

/**
 * Mark development-only dependency findings as excluded by the `dev-dependency`
 * rule.
 *
 * The default install reports what ships. A package that is only a development
 * tool is not part of the runtime artifact, and reporting it beside production
 * findings is how a dependency scan's precision drops. The finding stays in the
 * document as `not_applicable` with the exclusion named, so the count is visible
 * and `--include-dev` judges it like any other finding.
 */
export function excludeDevDependencyFindings<T extends { metadata?: Record<string, unknown>; exclusion?: unknown }>(
  findings: T[],
  includeDev = false,
): T[] {
  if (includeDev) {
    // `--include-dev` judges development-only findings: the exclusion this rule
    // added is lifted, while an exclusion another rule recorded stays. A state
    // that only restated this exclusion is lifted with it.
    return findings.map((finding) => {
      const exclusion = finding.exclusion as { kind?: string; ref?: string } | undefined;
      if (exclusion?.kind !== 'exclusion_rule' || exclusion.ref !== DEV_DEPENDENCY_EXCLUSION) return finding;
      const { exclusion: _lifted, ...rest } = finding;
      const record = rest as Record<string, unknown>;
      const support = record['stateSupport'] as { kind?: string; ref?: string } | undefined;
      if (
        record['state'] === 'not_applicable' &&
        support?.kind === 'exclusion_rule' &&
        support.ref === DEV_DEPENDENCY_EXCLUSION
      ) {
        delete record['state'];
        delete record['stateSupport'];
      }
      return rest as T;
    });
  }
  return findings.map((finding) =>
    finding.exclusion || finding.metadata?.['devOnly'] !== true
      ? finding
      : { ...finding, exclusion: { kind: 'exclusion_rule' as const, ref: DEV_DEPENDENCY_EXCLUSION } },
  );
}

/** Which contract citation a reason maps onto. */
function unanalysedRef(reason: PackageUncheckedReason, ecosystem: string): string {
  return `${reason}:${ecosystem}`;
}

const REASON_TITLES: Record<PackageUncheckedReason, string> = {
  missing_version: 'dependency version unresolved',
  no_advisory_database: 'no advisory database for this ecosystem',
  advisory_database_stale: 'advisory database is stale',
  advisory_database_schema_mismatch: 'advisory database was built by another version',
  advisory_database_unreadable: 'advisory database could not be read',
  advisory_range_unsupported: 'advisory range could not be evaluated',
  version_unparseable: 'installed version could not be ordered',
};

function fixSentence(finding: DependencyFinding): string {
  if (finding.fix?.fixedVersion) {
    return `fixed in ${finding.fix.fixedVersion}${finding.fix.firstPatched && finding.fix.firstPatched !== finding.fix.fixedVersion ? ` (first patched ${finding.fix.firstPatched})` : ''}`;
  }
  if (finding.fixedIn.length === 0) return 'no fixed version is available in the advisory data';
  return `fixed in ${finding.fixedIn.join(', ')}`;
}

/** The findings for advisories a package version falls inside. */
export function matchedFindings(result: DependencyScanResult): DependencyFinding[] {
  return result.findings;
}

export function dependencyScanFindings(result: DependencyScanResult): ScanFinding[] {
  const findings: ScanFinding[] = [];

  for (const finding of result.findings) {
    findings.push({
      id: `osv:${finding.id}:${finding.package.purl}`,
      tool: 'dependencies',
      severity: finding.severity,
      title: `${finding.package.name}@${finding.package.version}: ${finding.summary || finding.id}`,
      description:
        `${finding.package.ecosystem} package ${finding.package.name}@${finding.package.version} falls inside the affected range of ${finding.id}` +
        `${finding.aliases.length > 0 ? ` (${finding.aliases.join(', ')})` : ''}; ${fixSentence(finding)}.`,
      remediation:
        finding.fix?.remediation ??
        (finding.fixedIn.length > 0
          ? `Upgrade ${finding.package.name} to ${finding.fixedIn[0]} or later.`
          : `No fixed version is available in the advisory data; check the advisory for a workaround.`),
      evidence: JSON.stringify({
        advisory: finding.advisoryIds,
        ranges: finding.matchedRanges,
        severitySource: finding.severitySource,
        severityBasis: finding.severityBasis,
      }),
      ...(finding.origin ? { location: { file: finding.origin.file } } : {}),
      ruleId: finding.id,
      category: 'dependency_vulnerability',
      ...(finding.fix ? { fixes: [finding.fix] } : {}),
      metadata: {
        state: 'present',
        ecosystem: finding.package.ecosystem,
        package: finding.package.name,
        installedVersion: finding.package.version,
        purl: finding.package.purl,
        fixedIn: finding.fixedIn,
        fixedVersion: finding.fix?.fixedVersion ?? null,
        firstPatched: finding.fix?.firstPatched ?? null,
        upgradePath: finding.fix?.upgradePath ?? [],
        fix: finding.fix ?? null,
        aliases: finding.aliases,
        references: finding.references,
        scope: finding.scope ?? 'runtime',
        devOnly: finding.scope === 'development',
        direct: finding.direct ?? false,
        declaredRange: finding.declaredRange ?? null,
        origin: finding.origin ?? null,
        fingerprint: findingFingerprint({
          tool: 'dependencies',
          ruleId: finding.id,
          file: finding.package.purl,
          discriminator: finding.package.ecosystem,
        }),
      },
    });
  }

  // A package that matched one advisory and could not be evaluated against
  // another is not a clean package: name the advisory it could not be asked about.
  for (const resolution of result.resolutions) {
    if (resolution.outcome.kind !== 'matched') continue;
    const undetermined = resolution.outcome.undetermined ?? [];
    if (undetermined.length === 0) continue;
    const pkg = resolution.package;
    findings.push({
      id: `undetermined:${pkg.purl}`,
      tool: 'dependencies',
      severity: 'info',
      title: `${pkg.name}@${pkg.version ?? '?'}: ${undetermined.length} advisory could not be evaluated`,
      description:
        `${undetermined.join(', ')} could not be placed on either side for ${pkg.name}. ` +
        'They are reported as unknown rather than assumed not to apply.',
      ruleId: 'advisory_range_unsupported',
      category: 'dependency_undetermined',
      unanalysed: { kind: 'unanalysed', ref: `advisory_range_unsupported:${pkg.ecosystem}` },
      metadata: {
        state: 'unknown',
        reason: 'advisory_range_unsupported',
        ecosystem: pkg.ecosystem,
        package: pkg.name,
        installedVersion: pkg.version,
        purl: pkg.purl,
        advisories: undetermined,
        fingerprint: findingFingerprint({
          tool: 'dependencies',
          ruleId: 'advisory_range_unsupported',
          file: pkg.purl,
          discriminator: pkg.ecosystem,
        }),
      },
    });
  }

  return findings;
}

/**
 * One `unknown` per package that could not be checked.
 *
 * Not one per ecosystem, deliberately: an operator needs to know which package
 * went unchecked, and the reason is per package because a stale database and a
 * missing one can occur in the same run. With `collapseStale`, packages left
 * unchecked only because the database is stale are summarised as one `unknown`
 * per ecosystem: a bundled snapshot that has aged past its freshness window
 * must not turn every clean package in a tree into a finding of its own.
 */
export function uncheckedFindings(
  result: DependencyScanResult,
  options: { collapseStale?: boolean } = {},
): ScanFinding[] {
  const findings: ScanFinding[] = [];
  const staleByEcosystem = new Map<string, { count: number; detail: string }>();

  for (const resolution of result.resolutions) {
    if (resolution.outcome.kind !== 'unchecked') continue;
    const { reason, detail } = resolution.outcome;
    const pkg = resolution.package;
    if (options.collapseStale === true && reason === 'advisory_database_stale') {
      const entry = staleByEcosystem.get(pkg.ecosystem) ?? { count: 0, detail };
      entry.count += 1;
      staleByEcosystem.set(pkg.ecosystem, entry);
      continue;
    }
    findings.push({
      id: `unchecked:${pkg.purl}`,
      tool: 'dependencies',
      severity: 'info',
      title: `${pkg.name}${pkg.version ? `@${pkg.version}` : ''}: ${REASON_TITLES[reason]}`,
      description: `${detail} This package was not checked, so its absence from the findings is not evidence that it is clean.`,
      ...(pkg.origin ? { location: { file: pkg.origin.file } } : {}),
      ruleId: reason,
      category: 'dependency_unchecked',
      // The citation that makes this `unknown` in the contract. It travels on the
      // finding itself because the shipped path (`contractForScan`) copies a
      // fixed field list and would otherwise drop it, leaving an unchecked
      // package reading as `present`.
      unanalysed: { kind: 'unanalysed', ref: unanalysedRef(reason, pkg.ecosystem) },
      metadata: {
        state: 'unknown',
        reason,
        ecosystem: pkg.ecosystem,
        package: pkg.name,
        installedVersion: pkg.version,
        purl: pkg.purl,
        origin: pkg.origin,
        fingerprint: findingFingerprint({
          tool: 'dependencies',
          ruleId: reason,
          file: pkg.purl,
          discriminator: `${pkg.ecosystem}:${pkg.origin.file}`,
        }),
      },
    });
  }

  for (const [ecosystem, entry] of staleByEcosystem) {
    findings.push({
      id: `unchecked:stale:${ecosystem}`,
      tool: 'dependencies',
      severity: 'info',
      title: `${entry.count} ${ecosystem} package${entry.count === 1 ? '' : 's'} not checked: ${REASON_TITLES.advisory_database_stale}`,
      description: `${entry.detail} ${entry.count} package${entry.count === 1 ? ' was' : 's were'} not checked, so their absence from the findings is not evidence that they are clean. Run \`arniko deps update\` to refresh the database.`,
      ruleId: 'advisory_database_stale',
      category: 'dependency_unchecked',
      unanalysed: { kind: 'unanalysed', ref: unanalysedRef('advisory_database_stale', ecosystem) },
      metadata: {
        state: 'unknown',
        reason: 'advisory_database_stale',
        ecosystem,
        packages: entry.count,
        fingerprint: findingFingerprint({
          tool: 'dependencies',
          ruleId: 'advisory_database_stale',
          file: `stale:${ecosystem}`,
          discriminator: ecosystem,
        }),
      },
    });
  }
  return findings;
}

/**
 * Declarations the adapters could not resolve, as `unknown` findings.
 *
 * A floating specifier or a path dependency is a direct dependency that was not
 * checked, and the accounting rule is that it must be named: an operator who
 * reads "9 findings" needs to know that nine other declarations were never asked
 * about. They are not packages — there is no version to match — so they carry the
 * reason they could not be resolved rather than a purl with a version.
 */
export function unresolvedFindings(result: DependencyScanResult): ScanFinding[] {
  return result.unresolved.map((entry) => ({
    id: `unresolved:${entry.ecosystem}:${entry.name ?? entry.declaration}`,
    tool: 'dependencies',
    severity: 'info',
    title: `${entry.name ?? entry.declaration} could not be resolved (${entry.reason})`,
    description: `${entry.detail} This declaration was not checked against any advisory database.`,
    location: { file: entry.origin.file },
    ruleId: entry.reason,
    category: 'dependency_unresolved',
    unanalysed: { kind: 'unanalysed', ref: `dependency_unresolved:${entry.reason}` },
    metadata: {
      state: 'unknown',
      reason: entry.reason,
      ecosystem: entry.ecosystem,
      declaration: entry.declaration,
      origin: entry.origin,
      fingerprint: findingFingerprint({
        tool: 'dependencies',
        ruleId: entry.reason,
        file: `${entry.origin.file}:${entry.origin.locator}`,
        discriminator: `${entry.ecosystem}:${entry.declaration}`,
      }),
    },
  }));
}

/** The dependency scan as contract inputs, with `unknown` carrying its reason. */
export function toContractFindings(result: DependencyScanResult): ContractFindingInput[] {
  const inputs: ContractFindingInput[] = [];

  for (const finding of result.findings) {
    inputs.push({
      tool: DEPENDENCY_SCANNER_ID,
      severity: finding.severity,
      title: `${finding.package.name}@${finding.package.version}: ${finding.id}`,
      description:
        `${finding.package.ecosystem} package ${finding.package.name}@${finding.package.version} falls inside the affected range of ${finding.id}` +
        `${finding.summary ? `: ${finding.summary}` : ''}; ${fixSentence(finding)}.`,
      message: `${finding.package.name}@${finding.package.version} is affected by ${finding.id}`,
      ruleId: finding.id,
      category: 'dependency_vulnerability',
      remediation: finding.fix?.remediation,
      ...(finding.fix ? { fixes: [finding.fix] } : {}),
      metadata: {
        ecosystem: finding.package.ecosystem,
        purl: finding.package.purl,
        aliases: finding.aliases,
        advisoryIds: finding.advisoryIds,
        fixedIn: finding.fixedIn,
        fixedVersion: finding.fix?.fixedVersion ?? null,
        firstPatched: finding.fix?.firstPatched ?? null,
        upgradePath: finding.fix?.upgradePath ?? [],
        fix: finding.fix ?? null,
        matchedRanges: finding.matchedRanges,
        severitySource: finding.severitySource,
        severityBasis: finding.severityBasis,
        references: finding.references,
      },
    });
  }

  for (const resolution of result.resolutions) {
    if (resolution.outcome.kind !== 'unchecked') continue;
    const { reason, detail } = resolution.outcome;
    const pkg = resolution.package;
    inputs.push({
      tool: DEPENDENCY_SCANNER_ID,
      severity: 'info',
      title: `${pkg.name}${pkg.version ? `@${pkg.version}` : ''}: ${REASON_TITLES[reason]}`,
      description: detail,
      message: `${pkg.name} was not checked: ${reason}`,
      ruleId: reason,
      category: 'dependency_unchecked',
      metadata: {
        ecosystem: pkg.ecosystem,
        purl: pkg.purl,
        installedVersion: pkg.version,
        origin: pkg.origin,
      },
      unanalysed: { kind: 'unanalysed', ref: unanalysedRef(reason, pkg.ecosystem) },
    });
  }

  for (const entry of result.unresolved) {
    inputs.push({
      tool: DEPENDENCY_SCANNER_ID,
      severity: 'info',
      title: `${entry.name ?? entry.declaration} could not be resolved (${entry.reason})`,
      description: entry.detail,
      message: `${entry.declaration} was not checked: ${entry.reason}`,
      ruleId: entry.reason,
      category: 'dependency_unresolved',
      metadata: {
        ecosystem: entry.ecosystem,
        declaration: entry.declaration,
        origin: entry.origin,
      },
      unanalysed: { kind: 'unanalysed', ref: `dependency_unresolved:${entry.reason}` },
    });
  }

  return inputs;
}
