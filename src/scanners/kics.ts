/**
 * KICS, the IaC misconfiguration scanner, as an adapter.
 *
 * KICS is a CLI Arniko shells out to, like Checkov, so it follows the same
 * contract: `runTool` owns the process and the decision that a report is empty,
 * and this file owns the flags and the mapping. Two things are KICS's own:
 *
 * - It writes its JSON report into a directory instead of stdout, so the run
 *   gets an output directory (a scratch one, removed afterwards, unless the
 *   config names one) and reads `<output>/results.json` back.
 * - It exits 50 when it reports results. That is the answer we asked for, not a
 *   failure, so 50 is one of the codes `signals.ran` accepts.
 *
 * A document that also names files it could not scan, or queries it could not
 * execute, is not a clean document: those counts reach `failedForReportedErrors`
 * so a partial run cannot read as a complete one.
 */

import { mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  failedForReportedErrors,
  failedResult,
  normaliseSeverity,
  reportedPath,
  skippedResult,
} from './contract.js';
import type { ToolReportError } from './contract.js';
import { probeOnce } from './availability.js';
import { runTool } from './execution.js';
import { scannerEnv } from './env.js';
import { SIGNALS } from './signals.js';
import type { ScanFinding, ScanResult, ScanTarget } from '../types/index.js';

export interface KicsConfig {
  /** A directory to scan, when the target identifier is not one. */
  path?: string;
  binary?: string;
  /** A directory of custom Rego queries (`--queries-path`). */
  queriesPath?: string;
  /** Paths KICS should not scan (`--exclude-paths`, comma-joined). */
  excludePaths?: string[];
  timeoutMs?: number;
  /** Where the JSON report is written. A scratch directory is used, and removed, when unset. */
  outputPath?: string;
  /** Refuse a report larger than this many bytes. Defaults to 64 MiB. */
  maxReportBytes?: number;
}

/** One file KICS found an issue in, under one query. */
interface KicsFileIssue {
  file_name?: string;
  similarity_id?: string;
  line?: number;
  resource_type?: string;
  resource_name?: string;
  issue_type?: string;
  search_key?: string;
  search_line?: number;
  search_value?: string;
  expected_value?: string;
  actual_value?: string;
}

/** One query that fired, with every file it fired in. */
interface KicsQuery {
  query_name?: string;
  query_id?: string;
  query_url?: string;
  severity?: string;
  platform?: string;
  cloud_provider?: string;
  category?: string;
  description?: string;
  files?: KicsFileIssue[];
}

/**
 * A `kics scan --report-formats json` document.
 *
 * The counters are optional because older builds omit some of them, and the
 * ones that matter for honesty are read as zero only when absent: a document
 * that does not say it failed to scan a file is taken at its word, and one that
 * says it did is refused.
 */
interface KicsReport {
  kics_version?: string;
  files_scanned?: number;
  files_failed_to_scan?: number;
  queries_total?: number;
  queries_failed_to_execute?: number;
  severity_counters?: Record<string, number>;
  total_counter?: number;
  queries?: KicsQuery[];
}

export class KicsScanner {
  private readonly config: KicsConfig;
  private readonly DEFAULT_TIMEOUT = 300_000; // 5 minutes
  /** A JSON IaC report past this size is a broken run, not a finding set to load. */
  private readonly DEFAULT_MAX_REPORT_BYTES = 64 * 1024 * 1024;

  constructor(config: KicsConfig = {}) {
    this.config = config;
  }

  private get binary(): string {
    return this.config.binary ?? 'kics';
  }

  /**
   * True when `kics version` answers. KICS is a Go binary, so the probe is
   * quick; the timeout is still there because a hung binary is not available.
   */
  async checkInstalled(): Promise<boolean> {
    return probeOnce(this.binary, ['version'], 10_000);
  }

  async run(target: ScanTarget): Promise<ScanResult> {
    const startedAt = new Date();
    const path = this.config.path ?? target.identifier;

    if (!(await this.checkInstalled())) {
      return skippedResult(
        'kics',
        target,
        startedAt,
        `kics CLI not found (checked \`${this.binary} version\`); install from https://docs.kics.io/`
      );
    }

    const scratch = this.config.outputPath === undefined;
    const outputDir = this.config.outputPath ?? mkdtempSync(join(tmpdir(), 'arniko-kics-'));
    const reportPath = join(outputDir, 'results.json');
    try {
      const run = await runTool(
        {
          tool: 'kics',
          bin: this.binary,
          args: this.scanArguments(path, outputDir),
          signals: SIGNALS['kics'],
          timeoutMs: this.config.timeoutMs ?? this.DEFAULT_TIMEOUT,
          env: scannerEnv(),
          readReport: async () => this.readReport(reportPath),
        },
        (text) => this.readDocument(text)
      );
      if (run.outcome === 'failed') {
        return failedResult('kics', target, startedAt, run.reason, [], run.failureKind);
      }

      const findings = this.findingsFrom(run.report, path);
      const errors = this.reportedErrors(run.report);
      const unread = failedForReportedErrors('kics', target, startedAt, errors, findings);
      if (unread) return unread;
      // A document that counts results it does not list is disagreeing with
      // itself: reading it as clean would take the counter's word over its own
      // entries, and reading it as a finding set would invent them.
      const counted = run.report.total_counter ?? 0;
      if (findings.length === 0 && counted > 0) {
        return failedResult(
          'kics',
          target,
          startedAt,
          `kics reported ${counted} result(s) but its queries list none that could be read`,
          [],
          'parse_error'
        );
      }

      const completedAt = new Date();
      return {
        scanId: randomUUID(),
        status: 'completed',
        tool: 'kics',
        target,
        findings,
        startedAt,
        completedAt,
        durationMs: completedAt.getTime() - startedAt.getTime(),
        metadata: {
          kicsVersion: run.report.kics_version,
          filesScanned: run.report.files_scanned,
          queriesTotal: run.report.queries_total,
          totalCounter: run.report.total_counter,
          severityCounters: run.report.severity_counters,
          filesFailedToScan: run.report.files_failed_to_scan ?? 0,
          queriesFailedToExecute: run.report.queries_failed_to_execute ?? 0,
        },
      };
    } catch (error) {
      return failedResult(
        'kics',
        target,
        startedAt,
        error instanceof Error ? error.message : String(error),
        [],
        'internal'
      );
    } finally {
      if (scratch) rmSync(outputDir, { recursive: true, force: true });
    }
  }

  /** Parses a captured `results.json`. Exported for tests so the mapping is checked without the binary. */
  parseOutput(rawOutput: string, root?: string): ScanFinding[] {
    return this.findingsFrom(this.readDocument(rawOutput), root);
  }

  /** The arguments for one scan. The wrapper owns the process; this owns the flags. */
  private scanArguments(path: string, outputDir: string): string[] {
    const args: string[] = [
      'scan',
      '-p',
      path,
      '--report-formats',
      'json',
      // Named rather than left to the default, so the file read back is the
      // file asked for.
      '--output-name',
      'results',
      '-o',
      outputDir,
      '--no-progress',
    ];
    if (this.config.queriesPath) args.push('--queries-path', this.config.queriesPath);
    if (this.config.excludePaths && this.config.excludePaths.length > 0) {
      args.push('--exclude-paths', this.config.excludePaths.join(','));
    }
    return args;
  }

  /**
   * The report file, or null when KICS wrote none.
   *
   * A missing file is null so the wrapper can say "wrote no report"; a file over
   * the bound is an error, because reading it would be the memory the bound
   * exists to protect on a small host.
   */
  private readReport(path: string): string | null {
    let size: number;
    try {
      size = statSync(path).size;
    } catch {
      return null;
    }
    const limit = this.config.maxReportBytes ?? this.DEFAULT_MAX_REPORT_BYTES;
    if (size > limit) {
      throw new Error(`kics report at ${path} is ${size} bytes, over the ${limit}-byte bound`);
    }
    return readFileSync(path, 'utf8');
  }

  /**
   * The report, or a thrown error.
   *
   * A KICS document is an object with a `queries` array. Anything else is a
   * document KICS did not write, and saying so is what stops it reading as a
   * clean tree.
   */
  private readDocument(text: string): KicsReport {
    const parsed = JSON.parse(text) as KicsReport;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) || !Array.isArray(parsed.queries)) {
      throw new Error('kics report has no `queries` array');
    }
    return parsed;
  }

  /**
   * One finding per query and file, with a key that does not change between
   * runs: KICS's own query id, the path, the line and its similarity id. A
   * repeated entry is dropped rather than counted twice.
   */
  private findingsFrom(report: KicsReport, root?: string): ScanFinding[] {
    const seen = new Set<string>();
    const findings: ScanFinding[] = [];
    for (const query of report.queries ?? []) {
      for (const issue of query.files ?? []) {
        const file = reportedPath(issue.file_name, root);
        const line = typeof issue.line === 'number' && issue.line > 0 ? issue.line : undefined;
        const id = [query.query_id ?? 'unknown', file ?? 'unknown', line ?? 0, issue.similarity_id ?? ''].join(':');
        if (seen.has(id)) continue;
        seen.add(id);
        findings.push({
          id,
          tool: 'kics',
          severity: normaliseSeverity(query.severity),
          title: query.query_name ?? query.query_id ?? 'KICS query',
          description:
            query.description ?? `${query.query_name ?? 'A KICS query'} failed on ${issue.resource_type ?? 'a resource'}`,
          location: { file, line },
          ruleId: query.query_id,
          category: 'misconfiguration',
          metadata: {
            ruleId: query.query_id,
            platform: query.platform,
            cloudProvider: query.cloud_provider,
            category: query.category,
            queryUrl: query.query_url,
            resourceType: issue.resource_type,
            resourceName: issue.resource_name,
            issueType: issue.issue_type,
            similarityId: issue.similarity_id,
            expectedValue: issue.expected_value,
            actualValue: issue.actual_value,
          },
        });
      }
    }
    return findings;
  }

  /** The failures KICS states about its own run, in its words. */
  private reportedErrors(report: KicsReport): ToolReportError[] {
    const errors: ToolReportError[] = [];
    const files = report.files_failed_to_scan ?? 0;
    if (files > 0) {
      errors.push({ message: `kics could not scan ${files} file(s)` });
    }
    const queries = report.queries_failed_to_execute ?? 0;
    if (queries > 0) {
      errors.push({ message: `kics could not execute ${queries} quer(ies)` });
    }
    return errors;
  }
}

/** Factory function to create a KicsScanner instance. */
export function createKicsScanner(config: KicsConfig = {}): KicsScanner {
  return new KicsScanner(config);
}
