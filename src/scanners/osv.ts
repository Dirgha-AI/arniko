/**
 * OSV-Scanner adapter.
 *
 * Reads lockfiles and SBOMs, matches them against OSV advisories, and writes
 * one JSON document: `results[]`, each naming a source file and the packages
 * read from it, each package carrying the advisories that matched.
 *
 * Three things decide this adapter's shape:
 *
 * 1. **Exit 1 means it found vulnerabilities**, not that it broke. It is a
 *    report-carrying code and `signals.ts` declares it, so the shared wrapper
 *    is what decides.
 * 2. **A package with no `vulnerabilities` key is a package with none**, and a
 *    document that is not `results[]` is a parse failure rather than an empty
 *    scan. The advisory database it consulted is a cache the operator owns;
 *    its freshness is the operator's, and the report keeps the advisory id so
 *    a stale match is checkable.
 * 3. **The tool's own severity is kept as the tool stated it.** OSV records a
 *    CVSS vector and, usually, a database-specific label; only the label is
 *    mapped here, and a record with neither is `info` with the absence
 *    recorded, never a guessed `medium`.
 *
 * Requires: osv-scanner (https://google.github.io/osv-scanner/installation/).
 */

import { probeOnce } from './availability.js';
import { completedResult, failedResult, normaliseSeverity, reportedPath, skippedResult } from './contract.js';
import { runTool } from './execution.js';
import { scannerEnv } from './env.js';
import { SIGNALS } from './signals.js';
import type { ScanFinding, ScanResult, ScanTarget } from '../types/index.js';

interface OsvSeverity {
  type?: string;
  score?: string;
}

interface OsvRangeEvent {
  introduced?: string;
  fixed?: string;
}

interface OsvRange {
  type?: string;
  events?: OsvRangeEvent[];
}

interface OsvAffected {
  package?: { name?: string; ecosystem?: string; purl?: string };
  ranges?: OsvRange[];
}

export interface OsvVulnerability {
  id?: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  severity?: OsvSeverity[];
  database_specific?: { severity?: string };
  affected?: OsvAffected[];
}

interface OsvPackage {
  package?: { name?: string; version?: string; ecosystem?: string; purl?: string };
  vulnerabilities?: OsvVulnerability[];
}

interface OsvResultRow {
  source?: { path?: string; type?: string };
  packages?: OsvPackage[];
}

export interface OsvReport {
  results?: OsvResultRow[];
}

export interface OsvScannerConfig {
  binary?: string;
  timeoutMs?: number;
  /** Bytes of combined stdout and stderr allowed before the run is stopped. */
  maxOutputBytes?: number;
  /** Pass `--offline`, for an install with a local advisory database. */
  offline?: boolean;
}

export class OsvScanner {
  private readonly config: OsvScannerConfig;

  constructor(config: OsvScannerConfig = {}) {
    this.config = config;
  }

  private get binary(): string {
    return this.config.binary ?? 'osv-scanner';
  }

  async checkInstalled(): Promise<boolean> {
    return probeOnce(this.binary, ['--version'], 20_000);
  }

  async run(target: ScanTarget): Promise<ScanResult> {
    const startedAt = new Date();
    if (!(await this.checkInstalled())) {
      return skippedResult(
        'osv-scanner',
        target,
        startedAt,
        `osv-scanner CLI not found (checked \`${this.binary} --version\`); install from https://google.github.io/osv-scanner/installation/`
      );
    }

    try {
      const run = await runTool(
        {
          tool: 'osv-scanner',
          bin: this.binary,
          args: this.scanArguments(target.identifier),
          signals: SIGNALS['osv-scanner'],
          timeoutMs: this.config.timeoutMs,
          env: scannerEnv(),
          ...(this.config.maxOutputBytes === undefined ? {} : { maxOutputBytes: this.config.maxOutputBytes }),
        },
        (text) => this.readDocument(text)
      );
      if (run.outcome === 'failed') {
        return failedResult('osv-scanner', target, startedAt, run.reason, [], run.failureKind);
      }

      const findings = this.findingsFrom(run.report, target.identifier);
      return completedResult('osv-scanner', target, startedAt, findings, {
        packagesRead: this.packagesRead(run.report),
        advisories: findings.length,
      });
    } catch (error) {
      return failedResult(
        'osv-scanner',
        target,
        startedAt,
        error instanceof Error ? error.message : String(error),
        [],
        'internal'
      );
    }
  }

  /** The report document, or a thrown error for anything that is not one. */
  private readDocument(text: string): OsvReport {
    const parsed = JSON.parse(text) as OsvReport;
    if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.results)) {
      throw new Error('osv-scanner report has no `results` array');
    }
    for (const row of parsed.results) {
      if (row?.packages !== undefined && !Array.isArray(row.packages)) {
        throw new Error('osv-scanner result has no `packages` array');
      }
      for (const pkg of row?.packages ?? []) {
        if (pkg?.vulnerabilities !== undefined && !Array.isArray(pkg.vulnerabilities)) {
          throw new Error('osv-scanner package has no `vulnerabilities` array');
        }
      }
    }
    return parsed;
  }

  private packagesRead(report: OsvReport): number {
    return (report.results ?? []).reduce((total, row) => total + (row.packages?.length ?? 0), 0);
  }

  /** Maps each matched advisory onto one finding, at the file that matched it. */
  private findingsFrom(report: OsvReport, root?: string): ScanFinding[] {
    const findings: ScanFinding[] = [];
    for (const row of report.results ?? []) {
      const file = reportedPath(row.source?.path, root);
      for (const pkg of row.packages ?? []) {
        const name = pkg.package?.name ?? 'unknown package';
        const version = pkg.package?.version ?? 'unknown version';
        for (const vulnerability of pkg.vulnerabilities ?? []) {
          const id = vulnerability.id ?? 'OSV';
          const reportedSeverity = vulnerability.database_specific?.severity;
          const fixed = fixedVersion(vulnerability);
          findings.push({
            id: `${id}:${pkg.package?.purl ?? `${name}@${version}`}`,
            tool: 'osv-scanner',
            ruleId: id,
            severity: normaliseSeverity(reportedSeverity),
            title: vulnerability.summary ? `${id}: ${vulnerability.summary}` : id,
            description: vulnerability.details ?? vulnerability.summary ?? 'OSV advisory with no details',
            remediation: fixed ? `Upgrade ${name} to ${fixed}` : undefined,
            ...(file ? { location: { file } } : {}),
            metadata: {
              package: name,
              version,
              ecosystem: pkg.package?.ecosystem,
              purl: pkg.package?.purl,
              aliases: vulnerability.aliases ?? [],
              // What the advisory said about itself, so a reader can tell a
              // reported `info` from a record nobody scored.
              severityReported: reportedSeverity ?? null,
              fixedVersion: fixed ?? null,
            },
          });
        }
      }
    }
    return findings;
  }

  /** One argv entry per argument: the target is never joined into a shell string. */
  private scanArguments(targetPath: string): string[] {
    const args = ['scan', '--format', 'json', '--recursive'];
    if (this.config.offline) args.push('--offline');
    args.push(targetPath);
    return args;
  }
}

/** The first fixed version the advisory names for the affected range. */
function fixedVersion(vulnerability: OsvVulnerability): string | undefined {
  for (const affected of vulnerability.affected ?? []) {
    for (const range of affected.ranges ?? []) {
      for (const event of range.events ?? []) {
        if (event.fixed) return event.fixed;
      }
    }
  }
  return undefined;
}

export function createOsvScanner(config: OsvScannerConfig = {}): OsvScanner {
  return new OsvScanner(config);
}
