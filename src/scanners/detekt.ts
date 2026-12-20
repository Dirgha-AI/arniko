/**
 * detekt adapter: Kotlin static analysis through its SARIF report.
 *
 * detekt writes its report where it is told (`--report sarif:<path>`), so the
 * adapter declares a file report and reads the file the wrapper names. Two
 * facts shape it:
 *
 * - **Exit 3 is the max-issues threshold, not a crash.** detekt exits 0 when
 *   clean, 1 when it found issues, 3 when it hit the configured maximum. All
 *   three carry a report. Exit 2 is a configuration error and stays out.
 * - **A SARIF run can record its own failure.** `executionSuccessful: false`
 *   or an error-level notification beside an empty `results` array is the tool
 *   saying part of the analysis did not happen; that is a failed run, not a
 *   clean one.
 *
 * The report goes to a scratch directory by default, so two concurrent scans
 * cannot read each other's SARIF.
 *
 * Requires: detekt (https://detekt.dev/docs/gettingstarted/cli/).
 */

import { randomUUID } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { probeOnce } from './availability.js';
import { failedForReportedErrors, failedResult, normaliseSeverity, skippedResult, type ToolReportError } from './contract.js';
import { runTool } from './execution.js';
import { scannerEnv } from './env.js';
import { SIGNALS } from './signals.js';
import type { ScanFinding, ScanResult, ScanTarget } from '../types/index.js';

interface DetektSarifResult {
  ruleId?: string;
  ruleIndex?: number;
  level?: string;
  message?: { text?: string } | string;
  locations?: Array<{
    physicalLocation?: {
      artifactLocation?: { uri?: string };
      region?: { startLine?: number; startColumn?: number; endLine?: number };
    };
  }>;
}

interface DetektSarifNotification {
  level?: string;
  message?: { text?: string } | string;
}

interface DetektSarifRun {
  tool?: { driver?: { rules?: Array<{ id?: string; name?: string }>; version?: string } };
  results?: DetektSarifResult[];
  invocations?: Array<{
    executionSuccessful?: boolean;
    exitCodeDescription?: string;
    toolExecutionNotifications?: DetektSarifNotification[];
  }>;
}

export interface DetektSarifDocument {
  runs: DetektSarifRun[];
}

export interface DetektScannerConfig {
  binary?: string;
  /** Where the SARIF report is written. Defaults to a fresh scratch directory. */
  reportDir?: string;
  timeoutMs?: number;
  maxOutputBytes?: number;
}

export class DetektScanner {
  private readonly config: DetektScannerConfig;

  constructor(config: DetektScannerConfig = {}) {
    this.config = config;
  }

  private get binary(): string {
    return this.config.binary ?? 'detekt';
  }

  async checkInstalled(): Promise<boolean> {
    return probeOnce(this.binary, ['--version'], 20_000);
  }

  async run(target: ScanTarget): Promise<ScanResult> {
    const startedAt = new Date();
    if (!(await this.checkInstalled())) {
      return skippedResult(
        'detekt',
        target,
        startedAt,
        `detekt CLI not found (checked \`${this.binary} --version\`); install from https://detekt.dev/docs/gettingstarted/cli/`
      );
    }

    const ownDir = this.config.reportDir ? undefined : mkdtempSync(join(tmpdir(), 'arniko-detekt-'));
    const reportDir = this.config.reportDir ?? ownDir!;
    const reportPath = join(reportDir, 'detekt.sarif');

    try {
      const run = await runTool(
        {
          tool: 'detekt',
          bin: this.binary,
          args: ['--input', target.identifier, '--report', `sarif:${reportPath}`],
          signals: SIGNALS['detekt'],
          timeoutMs: this.config.timeoutMs,
          env: scannerEnv(),
          ...(this.config.maxOutputBytes === undefined ? {} : { maxOutputBytes: this.config.maxOutputBytes }),
          readReport: () => readReport(reportPath),
        },
        (text) => this.readDocument(text)
      );
      if (run.outcome === 'failed') {
        return failedResult('detekt', target, startedAt, run.reason, [], run.failureKind);
      }

      const findings = this.findingsFrom(run.report);
      const unread = failedForReportedErrors('detekt', target, startedAt, this.analysisErrors(run.report), findings);
      if (unread) return unread;

      return {
        scanId: randomUUID(),
        status: 'completed',
        tool: 'detekt',
        target,
        findings,
        startedAt,
        completedAt: new Date(),
        durationMs: Date.now() - startedAt.getTime(),
        metadata: {
          sarifReport: reportPath,
          detektVersion: run.report.runs[0]?.tool?.driver?.version ?? null,
          results: findings.length,
        },
      };
    } catch (error) {
      return failedResult('detekt', target, startedAt, error instanceof Error ? error.message : String(error), [], 'internal');
    } finally {
      if (ownDir) rmSync(ownDir, { recursive: true, force: true });
    }
  }

  private readDocument(text: string): DetektSarifDocument {
    const parsed = JSON.parse(text) as DetektSarifDocument;
    if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.runs)) {
      throw new Error('detekt SARIF has no `runs` array');
    }
    for (const run of parsed.runs) {
      if (run?.results !== undefined && !Array.isArray(run.results)) {
        throw new Error('detekt SARIF run has no `results` array');
      }
    }
    return parsed;
  }

  /** What the SARIF says about the analysis itself, in the tool's own words. */
  private analysisErrors(document: DetektSarifDocument): ToolReportError[] {
    const errors: ToolReportError[] = [];
    for (const run of document.runs) {
      for (const invocation of run.invocations ?? []) {
        const failedNotifications = (invocation.toolExecutionNotifications ?? []).filter(
          (notification) => notification.level === 'error'
        );
        if (invocation.executionSuccessful === false) {
          errors.push({
            message:
              invocation.exitCodeDescription ??
              messageOf(failedNotifications[0]?.message) ??
              'detekt recorded that the analysis did not succeed',
          });
        }
        for (const notification of failedNotifications) {
          errors.push({ message: messageOf(notification.message) ?? 'detekt reported an error' });
        }
      }
    }
    return errors;
  }

  private findingsFrom(document: DetektSarifDocument): ScanFinding[] {
    const findings: ScanFinding[] = [];
    for (const run of document.runs) {
      const rules = run.tool?.driver?.rules ?? [];
      for (const result of run.results ?? []) {
        const ruleId =
          result.ruleId ?? (result.ruleIndex === undefined ? 'detekt' : (rules[result.ruleIndex]?.id ?? 'detekt'));
        const region = result.locations?.[0]?.physicalLocation?.region;
        const file = result.locations?.[0]?.physicalLocation?.artifactLocation?.uri;
        findings.push({
          id: `${ruleId}:${file ?? '-'}:${region?.startLine ?? '-'}`,
          tool: 'detekt',
          ruleId,
          severity: normaliseSeverity(result.level),
          title: ruleId,
          description: messageOf(result.message) ?? 'detekt finding with no message',
          ...(file
            ? { location: { file, line: region?.startLine, column: region?.startColumn, ...(region?.endLine ? { endLine: region.endLine } : {}) } }
            : {}),
          metadata: { level: result.level, ruleIndex: result.ruleIndex },
        });
      }
    }
    return findings;
  }
}

function messageOf(message: DetektSarifNotification['message']): string | undefined {
  if (typeof message === 'string') return message;
  return message?.text;
}

/** Reads the report the tool was told to write; its absence is a thrown error. */
async function readReport(path: string): Promise<string> {
  return readFile(path, 'utf8');
}

export function createDetektScanner(config: DetektScannerConfig = {}): DetektScanner {
  return new DetektScanner(config);
}
