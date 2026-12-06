import { spawn } from 'child_process';
import { failedForReportedErrors, failedResult } from './contract.js';
import { runTool } from './execution.js';
import { scannerEnv } from './env.js';
import { SIGNALS } from './signals.js';
import { randomUUID } from 'crypto';
import { normaliseSeverity, reportedPath, skippedResult } from './contract.js';
import type { ToolReportError } from './contract.js';
import type { ScanFinding, ScanResult, ScanTarget } from '../types/index.js';
import { probeOnce } from './availability.js';

export interface CheckovConfig {
  path?: string;
  binary?: string;
  framework?: 'terraform' | 'cloudformation' | 'kubernetes' | 'dockerfile' | 'all';
}

interface CheckovCheck {
  check_id: string;
  check_name: string;
  check_result: {
    result: 'PASSED' | 'FAILED';
    evaluated_keys?: string[];
  };
  file_path: string;
  file_abs_path: string;
  repo_file_path: string;
  file_line_range?: [number, number];
  resource: string;
  guidelines?: string;
  guideline?: string | Record<string, unknown>;
  description?: string;
  severity?: string | null;
}

/**
 * One framework's part of a `checkov --output json` document. Checkov prints an
 * array of these — one per framework it detected — with the checks nested under
 * `results`. Older versions printed a single flat object, which is still
 * accepted.
 */
interface CheckovReport {
  check_type?: string;
  results?: {
    passed_checks?: CheckovCheck[];
    failed_checks?: CheckovCheck[];
    /**
     * Files checkov could not parse, by path. It records them and carries on, and
     * exits 0 unless `CHECKOV_PARSE_ERROR_FAIL` is set — so a framework whose
     * files are all unreadable arrives as a block with no failed checks.
     */
    parsing_errors?: string[];
  };
  passed_checks?: CheckovCheck[];
  failed_checks?: CheckovCheck[];
  parsing_errors?: string[];
  summary?: {
    passed: number;
    failed: number;
    skipped: number;
    parsing_errors: number;
    checkov_version?: string;
  };
}

export class CheckovScanner {
  private config: CheckovConfig;

  constructor(config: CheckovConfig) {
    this.config = config;
  }

  /**
   * Verifies that Checkov is installed and available in PATH
   */
  async checkInstalled(): Promise<boolean> {
    // Python, and slow to start: this had no timeout before, and a short one
    // here reads as "not installed" on a tool that is.
    return probeOnce(this.config.binary ?? 'checkov', ['--version'], 20_000);
  }

  /**
   * Main execution method that runs the scan and returns parsed findings
   */
  async run(target: ScanTarget | string): Promise<ScanResult> {
    const startedAt = new Date();
    const scanTarget: ScanTarget =
      typeof target === 'string' ? { type: 'codebase', identifier: target } : target;
    const binary = this.config.binary ?? 'checkov';

    if (!(await this.checkInstalled())) {
      return skippedResult(
        'checkov',
        scanTarget,
        startedAt,
        `checkov CLI not found on PATH; install with: pip install checkov`
      );
    }

    try {
      const run = await runTool(
        {
          tool: 'checkov',
          bin: binary,
          args: this.scanArguments(this.config.path ?? scanTarget.identifier),
          signals: SIGNALS['checkov'],
          cwd: this.config.path,
          env: {
            ...scannerEnv(['PYTHONUNBUFFERED', 'CHECKOV_CONFIG_FILE', 'CHECKOV_EXTERNAL_CHECKS_DIR']),
            PYTHONUNBUFFERED: '1',
          },
        },
        (text) => this.readDocument(text)
      );
      if (run.outcome === 'failed') {
        return failedResult('checkov', scanTarget, startedAt, run.reason, [], run.failureKind);
      }
      const findings = this.findingsFrom(run.report, this.config.path ?? scanTarget.identifier);
      // A report that names files it could not parse is not a clean report: this
      // branch refuses to call it completed, with the paths main now normalises.
      const parsingErrors = this.reportedParsingErrors(run.report);
      const unread = failedForReportedErrors(
        'checkov',
        scanTarget,
        startedAt,
        parsingErrors,
        findings
      );
      if (unread) return unread;

      const completedAt = new Date();
      // Every framework block's summary names the checkov build that wrote
      // it; record the first one named, where the orchestrator lifts run
      // evidence from. A capture naming no version records none.
      const scannerVersion = run.report
        .map((report) => report.summary?.checkov_version)
        .find((version) => typeof version === 'string' && version.length > 0);
      return {
        scanId: randomUUID(),
        status: 'completed',
        tool: 'checkov',
        target: scanTarget,
        findings,
        startedAt,
        completedAt,
        durationMs: completedAt.getTime() - startedAt.getTime(),
        metadata: {
          parsingErrors: parsingErrors.length,
          frameworks: run.report.length,
          ...(scannerVersion !== undefined ? { scannerVersion } : {}),
        },
      };
    } catch (error) {
      return {
        scanId: randomUUID(),
        status: 'failed',
        tool: 'checkov',
        target: scanTarget,
        findings: [],
        startedAt,
        completedAt: new Date(),
        durationMs: Date.now() - startedAt.getTime(),
        error: error instanceof Error ? error.message : String(error),
      };
    }
  }

  /** Parses a captured `checkov --output json` document. Exported for tests. */
  parseOutput(rawOutput: string): ScanFinding[] {
    return this.parseResult(rawOutput);
  }

  /** The arguments for one scan. The wrapper owns the process; this owns the flags. */
  private scanArguments(target: string): string[] {
    const args: string[] = ['-d', target, '--output', 'json', '--compact'];
    if (this.config.framework && this.config.framework !== 'all') {
      args.push('--framework', this.config.framework);
    }
    // `--soft-fail` keeps the JSON coming when checks fail.
    args.push('--soft-fail');
    return args;
  }

  /**
   * The report, or a thrown error.
   *
   * Checkov can prefix its JSON with log lines, so the first document in the
   * stream is taken; anything that is not a checkov document after that is an
   * error rather than an empty scan.
   */
  private readDocument(jsonOutput: string): CheckovReport[] {
    const cleanedOutput = jsonOutput.trim();
    let parsed: CheckovReport | CheckovReport[];
    try {
      parsed = JSON.parse(cleanedOutput) as CheckovReport | CheckovReport[];
    } catch (parseError) {
      const jsonMatch = cleanedOutput.match(/\[[\s\S]*\]|\{[\s\S]*\}/);
      if (!jsonMatch) throw parseError;
      parsed = JSON.parse(jsonMatch[0]) as CheckovReport | CheckovReport[];
    }
    return Array.isArray(parsed) ? parsed : [parsed];
  }

  /**
   * Parses a captured `checkov --output json` document into findings.
   *
   * Checkov prints one object per framework in an array, with the checks under
   * `results` (`[{check_type: 'terraform', results: {failed_checks: [...]}},
   * {check_type: 'dockerfile', ...}]`). Reading `passed_checks` off the top
   * level, as this parser used to, found nothing at all on real output.
   *
   * Passed checks are not findings. A run that reports 29 passing checks has
   * nothing to fix, so only failures become findings.
   */
  parseResult(jsonOutput: string): ScanFinding[] {
    return this.findingsFrom(this.readDocument(jsonOutput));
  }

  /**
   * The files checkov said it could not parse, in its own words where it has any.
   *
   * `results.parsing_errors` is the list of paths, one per file it failed to read;
   * older builds carry only the `summary.parsing_errors` count, which is enough to
   * know a report is not clean but not enough to name a file.
   */
  private reportedParsingErrors(reports: CheckovReport[]): ToolReportError[] {
    const errors: ToolReportError[] = [];
    for (const report of reports) {
      const results = report.results ?? report;
      const paths = results.parsing_errors;
      if (Array.isArray(paths) && paths.length > 0) {
        for (const file of paths) {
          errors.push({ file: String(file).replace(/^\/+/, ''), message: 'checkov could not parse the file' });
        }
        continue;
      }
      const counted = report.summary?.parsing_errors;
      if (typeof counted === 'number' && counted > 0) {
        for (let i = 0; i < counted; i++) {
          errors.push({ message: `checkov reported ${counted} parsing error(s) without naming the files` });
        }
      }
    }
    return errors;
  }

  /** Maps parsed checkov framework blocks onto findings. */
  private findingsFrom(reports: CheckovReport[], root?: string): ScanFinding[] {
    const findings: ScanFinding[] = [];
    for (const report of reports) {
      const results = report.results ?? report;
      for (const check of results.failed_checks ?? []) {
        findings.push(this.mapCheckToFinding(check, report.check_type, root));
      }
    }
    return findings;
  }

  /**
   * Maps one failed Checkov check onto Arniko's finding shape.
   *
   * Checkov reports paths relative to the scan root with a leading slash
   * (`/Dockerfile`, `/deploy/main.tf`). The root is prepended so the finding
   * names a file that exists, the way opengrep's absolute paths do.
   */
  private mapCheckToFinding(check: CheckovCheck, framework: string | undefined, root?: string): ScanFinding {
    const file = reportedPath(check.file_path || check.repo_file_path, root);
    const line = check.file_line_range?.[0];
    return {
      id: `${check.check_id}:${file || 'unknown'}:${line ?? 0}`,
      tool: 'checkov',
      severity: check.severity ? normaliseSeverity(check.severity) : 'medium',
      title: check.check_name || check.check_id,
      description: `Checkov ${check.check_id} failed on ${check.resource || 'a resource'}`,
      remediation:
        typeof check.guideline === 'string'
          ? check.guideline
          : typeof check.guidelines === 'string'
            ? check.guidelines
            : undefined,
      location: { file, line },
      metadata: {
        ruleId: check.check_id,
        framework,
        resource: check.resource,
        evaluatedKeys: check.check_result?.evaluated_keys ?? [],
      },
    };
  }

  /**
   * Normalizes severity levels, defaulting based on pass/fail status if not provided
   */
  private normalizeSeverity(severity: string | undefined, status: 'passed' | 'failed'): string {
    if (severity) {
      return severity.toLowerCase();
    }
    // Default severity based on status
    return status === 'failed' ? 'medium' : 'info';
  }
}