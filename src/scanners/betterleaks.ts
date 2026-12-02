/**
 * Betterleaks Scanner Adapter
 *
 * Runs Betterleaks — the fork of Gitleaks maintained by its original author and
 * the rest of the Gitleaks team — over the target and reports the standard
 * result contract.
 *
 * Betterleaks keeps Gitleaks' report shape and adds two things the finding
 * carries: a per-finding `confidence` and, when validation is enabled, a
 * `ValidationStatus` that says whether the credential answered a live provider.
 * Both go into `metadata`, because they are the reason for running this scanner
 * instead of its predecessor: a low-confidence generic hit and a validated live
 * key are not the same event.
 *
 * Requires: betterleaks (https://github.com/betterleaks/betterleaks#installation).
 * When the binary is absent the scanner reports `skipped` with the reason.
 */

import { spawn } from 'child_process';
import { failedResult } from './contract.js';
import { runTool } from './execution.js';
import { SIGNALS } from './signals.js';
import { scannerEnv } from './env.js';
import { promises as fs } from 'fs';
import { tmpdir } from 'os';
import * as path from 'path';
import { randomUUID } from 'crypto';
import { skippedResult } from './contract.js';
import type { ScanFinding, ScanResult, ScanSeverity, ScanTarget } from '../types/index.js';

export interface BetterLeaksConfig {
  path?: string;
  gitRepo?: string;
  configPath?: string;
  /** Betterleaks executable, defaults to 'betterleaks'. */
  binary?: string;
  timeoutMs?: number;
  /** Minimum confidence to report: 'low', 'medium' or 'high'. */
  minConfidence?: 'low' | 'medium' | 'high';
  /**
   * Ask betterleaks to validate each finding against its live provider.
   *
   * Off by default: validation makes outbound HTTP requests to the credential's
   * provider, which a scan of a customer's tree should not do unless asked.
   */
  validation?: boolean;
}

interface BetterLeaksAttributes {
  confidence?: string;
  path?: string;
  resource?: string;
}

export interface BetterLeaksRawFinding {
  RuleID: string;
  Description: string;
  StartLine: number;
  EndLine: number;
  StartColumn?: number;
  EndColumn?: number;
  Match: string;
  Secret: string;
  File: string;
  Attributes?: BetterLeaksAttributes;
  Tags?: string[];
  Fingerprint?: string;
  SymlinkFile?: string;
  Commit?: string;
  Author?: string;
  Email?: string;
  Date?: string;
  Message?: string;
  Entropy?: number;
  /** Present only when the scan ran with `--validation`. */
  ValidationStatus?: string;
  ValidationReason?: string;
}

/**
 * Maps one betterleaks report entry to a ScanFinding.
 *
 * The raw `Match`/`Secret` values are the credential itself, so they never
 * leave the adapter: only a redacted form is kept.
 */
export function mapBetterLeaksFinding(raw: BetterLeaksRawFinding): ScanFinding {
  const confidence = raw.Attributes?.confidence;
  return {
    id: raw.Fingerprint || `${raw.RuleID}-${raw.File}-${raw.StartLine}`,
    tool: 'betterleaks',
    severity: severityForConfidence(confidence),
    title: raw.Description || `Secret detected: ${raw.RuleID}`,
    description: `${raw.Description || raw.RuleID} detected in ${raw.File}:${raw.StartLine}`,
    evidence: redactSecret(raw.Secret),
    location: {
      file: raw.File,
      line: raw.StartLine,
      column: raw.StartColumn,
    },
    metadata: {
      ruleId: raw.RuleID,
      secret: redactSecret(raw.Secret),
      // Betterleaks' two additions over Gitleaks. A caller can rank a validated
      // live key above a low-confidence generic match without re-running it.
      confidence,
      ...(raw.ValidationStatus !== undefined ? { validationStatus: raw.ValidationStatus } : {}),
      ...(raw.ValidationReason !== undefined ? { validationReason: raw.ValidationReason } : {}),
      entropy: raw.Entropy,
      endLine: raw.EndLine,
      endColumn: raw.EndColumn,
      commit: raw.Commit,
      author: raw.Author,
      date: raw.Date,
      tags: raw.Tags,
    },
  };
}

/**
 * Parses a betterleaks JSON report body into findings. Exported for tests.
 *
 * Betterleaks reports one secret once per decoder that found it: a PEM block and
 * the same block decoded from base64 are two entries over the same source span,
 * with the state's own fingerprint (`file:rule:line`) and different entropy,
 * which reads as a duplicate row. Only a decoded entry whose span matches an
 * entry already kept is dropped — the line is not enough, because two different
 * credentials on one line (a minified JSON file, a `.env` with two keys) share
 * the rule and the line and differ only in where on it they sit. A lost finding
 * is worse than a duplicate row, so an entry whose span differs is kept.
 *
 * The gitleaks-family report is an array of `Finding` and carries no field of its
 * own for a failure (`gitleaks/gitleaks` `report/finding.go`): a path it cannot
 * read is an exit code and a stderr line, which the wrapper's rules already fail
 * on. There is nothing here to misread as clean.
 */
export function parseBetterLeaksReport(report: string): ScanFinding[] {
  const parsed = JSON.parse(report) as unknown;
  // A gitleaks-format report is always an array. Anything else is a document
  // this tool did not write, and reading it as "no leaks" is the false clean
  // the shared contract exists to stop.
  if (!Array.isArray(parsed)) {
    throw new Error('betterleaks report is not an array of findings');
  }

  const spans = new Set<string>();
  const findings: ScanFinding[] = [];
  for (const raw of parsed as BetterLeaksRawFinding[]) {
    const span = `${raw.File}:${raw.RuleID}:${raw.StartLine}:${raw.StartColumn}:${raw.EndLine}:${raw.EndColumn}`;
    const decoded = (raw.Tags ?? []).some((tag) => /^decoded:/i.test(tag));
    if (decoded && spans.has(span)) continue;
    spans.add(span);
    findings.push(mapBetterLeaksFinding(raw));
  }
  return findings;
}

/**
 * Betterleaks reports no severity of its own; confidence is its statement about
 * how sure it is that the match is a secret. A high-confidence credential is a
 * high-severity finding, a generic-rule match it is unsure about is lower, and a
 * report with no confidence at all keeps the previous Gitleaks mapping of high.
 */
function severityForConfidence(confidence: string | undefined): ScanSeverity {
  switch (String(confidence ?? '').toLowerCase()) {
    case 'high':
      return 'high';
    case 'medium':
      return 'medium';
    case 'low':
      return 'low';
    default:
      return 'high';
  }
}

function redactSecret(secret: string): string {
  if (!secret) return '[REDACTED]';
  if (secret === 'REDACTED' || secret === '[redacted]') return '[REDACTED]';
  if (secret.length <= 8) return '[REDACTED]';
  const firstTwo = secret.substring(0, 2);
  const lastTwo = secret.substring(secret.length - 2);
  const asterisks = '*'.repeat(Math.min(secret.length - 4, 8));
  return `${firstTwo}${asterisks}${lastTwo}`;
}

export class BetterLeaksScanner {
  private config: BetterLeaksConfig;

  constructor(config: BetterLeaksConfig = {}) {
    this.config = config;
  }

  private get binary(): string {
    return this.config.binary ?? 'betterleaks';
  }

  /** Check if Betterleaks is installed by running `betterleaks version`. */
  async checkInstalled(): Promise<boolean> {
    return new Promise((resolve) => {
      const proc = spawn(this.binary, ['version']);
      let output = '';
      let settled = false;

      const done = (installed: boolean) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve(installed);
      };

      proc.stdout?.on('data', (data: Buffer) => {
        output += data.toString();
      });

      proc.on('close', (code: number | null) => {
        done(
          code === 0 &&
            (/^\d+\.\d+\.\d+/.test(output.trim()) || output.toLowerCase().includes('betterleaks'))
        );
      });

      proc.on('error', () => done(false));

      const timer = setTimeout(() => {
        proc.kill();
        done(false);
      }, 5000);
    });
  }

  /**
   * Runs betterleaks against the target and reports the standard result contract.
   *
   * `--exit-code 0` makes betterleaks exit 0 once the scan completes, so a
   * non-zero exit unambiguously means the scan itself failed rather than
   * "secrets found".
   */
  async run(target: ScanTarget | string): Promise<ScanResult> {
    const startedAt = new Date();
    const scanTarget: ScanTarget =
      typeof target === 'string' ? { type: 'codebase', identifier: target } : target;

    if (!(await this.checkInstalled())) {
      return skippedResult(
        'betterleaks',
        scanTarget,
        startedAt,
        `betterleaks CLI not found (checked \`${this.binary} version\`); install from https://github.com/betterleaks/betterleaks#installation`
      );
    }

    const sourcePath = this.config.gitRepo ?? this.resolveSource(scanTarget);
    const reportPath = path.join(tmpdir(), `arniko-betterleaks-${randomUUID()}.json`);

    try {
      const run = await runTool(
        {
          tool: 'betterleaks',
          bin: this.binary,
          args: await this.scanArguments(sourcePath, reportPath),
          signals: SIGNALS['betterleaks'],
          timeoutMs: this.config.timeoutMs ?? 300_000,
          env: scannerEnv(),
          readReport: () => this.readReportText(reportPath),
        },
        (text) => parseBetterLeaksReport(text)
      );
      if (run.outcome === 'failed') {
        return failedResult('betterleaks', scanTarget, startedAt, run.reason, [], run.failureKind);
      }
      const findings = run.report ?? [];
      const completedAt = new Date();
      return {
        scanId: randomUUID(),
        status: 'completed',
        tool: 'betterleaks',
        target: scanTarget,
        findings,
        startedAt,
        completedAt,
        durationMs: completedAt.getTime() - startedAt.getTime(),
        metadata: {
          scannedPath: sourcePath,
          resultCount: findings.length,
          validated: this.config.validation === true,
        },
      };
    } catch (error) {
      return {
        scanId: randomUUID(),
        status: 'failed',
        tool: 'betterleaks',
        target: scanTarget,
        findings: [],
        startedAt,
        completedAt: new Date(),
        durationMs: Date.now() - startedAt.getTime(),
        error: error instanceof Error ? error.message : String(error),
      };
    } finally {
      await fs.unlink(reportPath).catch(() => undefined);
    }
  }

  /** Parses a betterleaks report body. Exported for fixture tests. */
  parseOutput(report: string): ScanFinding[] {
    return parseBetterLeaksReport(report);
  }

  private resolveSource(target: ScanTarget): string {
    return this.config.path ?? target.identifier;
  }

  /** The arguments for one scan. The wrapper owns the process; this owns the flags. */
  private async scanArguments(sourcePath: string, reportPath: string): Promise<string[]> {
    const args: string[] = [
      'detect',
      '--source', sourcePath,
      '--report-format', 'json',
      '--report-path', reportPath,
      '--exit-code', '0',
      '--no-banner',
      // Redact at the source: the report is a temporary file holding real
      // credentials otherwise, and it is written to /tmp before it is read.
      '--redact',
    ];

    if (this.config.configPath) {
      args.push('--config', this.config.configPath);
    }

    if (this.config.minConfidence) {
      args.push('--confidence', this.config.minConfidence);
    }

    if (this.config.validation) {
      // Without an explicit status list betterleaks drops unvalidated findings
      // from the report, which would turn "not validated" into "not found".
      args.push(
        '--validation',
        '--validation-status', 'valid,needs_validation,invalid,revoked,error,unknown,none'
      );
    }

    if (!this.config.gitRepo && !(await this.isGitRepo(sourcePath))) {
      args.push('--no-git');
    }

    return args;
  }

  /**
   * The report file's text, or null when the tool wrote none.
   *
   * A missing file is betterleaks' clean signal and its declaration says so; the
   * wrapper decides what that means. A file that exists and cannot be read is a
   * different thing and throws.
   */
  private async readReportText(reportPath: string): Promise<string | null> {
    try {
      return await fs.readFile(reportPath, 'utf-8');
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') return null;
      throw new Error(`Failed to read Betterleaks report: ${(error as Error).message}`);
    }
  }

  private async isGitRepo(targetPath: string): Promise<boolean> {
    try {
      const stat = await fs.stat(path.join(targetPath, '.git'));
      return stat.isDirectory();
    } catch {
      return false;
    }
  }
}
