/**
 * The dependency scanner, as the orchestrator sees it.
 *
 * This is the in-process adapter around `src/dependencies`: it takes the same
 * `ScanTarget` every other adapter takes and returns the same `ScanResult`, so a
 * dependency scan can run beside the CLI scanners with no separate pipeline. What
 * it adds is the honest classification of a run that could not look: a target
 * with no lockfile is `skipped` with the reason, and a run whose advisory
 * database is absent everywhere is `failed`, because a scan that checked nothing
 * must not be indistinguishable from one that found nothing.
 */

import { completedResult, failedResult, skippedResult } from './contract.js';
import type { ScanFinding, ScanResult, ScanTarget } from '../types/index.js';
import { scanDependencies } from '../dependencies/scan.js';
import { dependencyScanFindings, uncheckedFindings, unresolvedFindings } from '../dependencies/findings.js';
import type { DependencyScanResult } from '../dependencies/types.js';
import { sortFindings } from './deterministic.js';

export interface DependencyScannerConfig {
  /** The advisory database file. Defaults to `ARNIKO_ADVISORY_DB` or the scan step's default. */
  databasePath?: string | null;
  /** Days after which a database's read date makes it stale. */
  maxAgeDays?: number;
  /** Offline available-version catalogue for upgrade paths, keyed by package. */
  upgradeCatalog?: Readonly<Record<string, readonly string[]>>;
}

export class DependencyScanner {
  private readonly config: DependencyScannerConfig;

  constructor(config: DependencyScannerConfig = {}) {
    this.config = config;
  }

  async run(target: ScanTarget): Promise<ScanResult> {
    const startedAt = new Date();
    const projectPath = target.identifier;

    let result: DependencyScanResult;
    try {
      result = await scanDependencies({
        projectPath,
        databasePath: this.config.databasePath ?? null,
        maxAgeDays: this.config.maxAgeDays,
        upgradeCatalog: this.config.upgradeCatalog,
      });
    } catch (error) {
      return failedResult(
        'dependencies',
        target,
        startedAt,
        `the dependency matcher could not run: ${error instanceof Error ? error.message : String(error)}`,
        [],
        'internal',
      );
    }

    const failed = result.adapters.filter((adapter) => adapter.failed === true);
    if (failed.length > 0) {
      return failedResult(
        'dependencies',
        target,
        startedAt,
        `an adapter could not read the tree: ${failed.map((adapter) => `${adapter.ecosystem} (${adapter.reason})`).join('; ')}`,
        [],
        'internal',
      );
    }

    const foundNothing = result.adapters.every((adapter) => adapter.files.length === 0);
    if (foundNothing) {
      return skippedResult(
        'dependencies',
        target,
        startedAt,
        `no manifest or lockfile in ${projectPath}: ${result.adapters.map((adapter) => `${adapter.ecosystem} (${adapter.reason})`).join('; ')}`,
      );
    }

    const findings: ScanFinding[] = sortFindings([
      ...dependencyScanFindings(result),
      ...uncheckedFindings(result),
      ...unresolvedFindings(result),
    ]);
    const metadata = {
      databasePath: result.databasePath,
      databaseBuiltAt: result.databaseBuiltAt,
      coverage: result.coverage,
      databases: result.databases,
      adapters: result.adapters,
      unresolved: result.unresolved,
      warnings: result.warnings,
    };

    const checkedAnything = result.coverage.checked > 0;
    if (!checkedAnything) {
      return {
        ...failedResult(
          'dependencies',
          target,
          startedAt,
          `no package could be checked: ${result.warnings.join('; ') || 'no advisory data was available'}`,
          findings,
          'internal',
        ),
        metadata,
      };
    }

    return { ...completedResult('dependencies', target, startedAt, findings, metadata), metadata };
  }
}
