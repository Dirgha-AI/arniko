/**
 * gosec adapter: Go static analysis.
 *
 * `gosec -fmt=json` writes one document with `Issues`, `Stats` and the tool's
 * own version. It exits 1 when it reports issues, which is a successful answer
 * to the question we asked, so `signals.ts` declares both codes.
 *
 * Two shapes decide the contract:
 *
 * - On a tree with no issues gosec writes `"Issues": null`, not `[]`. The
 *   declaration treats null as the tool's own empty answer and anything else
 *   that is not an array as a parse failure.
 * - A rule id is `G101` and the CWE is a number in the issue, so the finding
 *   carries both: a consumer that gates on the rule and one that classifies by
 *   weakness read the same record.
 *
 * Requires: gosec (https://github.com/securego/gosec#installation).
 */

import { probeOnce } from './availability.js';
import { completedResult, failedResult, normaliseSeverity, skippedResult } from './contract.js';
import { runTool } from './execution.js';
import { scannerEnv } from './env.js';
import { SIGNALS } from './signals.js';
import type { ScanFinding, ScanResult, ScanTarget } from '../types/index.js';

interface GosecIssue {
  rule_id?: string;
  details?: string;
  file?: string;
  code?: string;
  line?: string | number;
  column?: string | number;
  severity?: string;
  confidence?: string;
  cwe?: { id?: string | number; url?: string };
}

export interface GosecReport {
  Issues?: GosecIssue[] | null;
  Stats?: Record<string, unknown>;
  GosecVersion?: string;
}

export interface GosecScannerConfig {
  binary?: string;
  timeoutMs?: number;
  maxOutputBytes?: number;
  /** Extra gosec flags, one argv entry each, placed before the target. */
  extraArgs?: string[];
}

export class GosecScanner {
  private readonly config: GosecScannerConfig;

  constructor(config: GosecScannerConfig = {}) {
    this.config = config;
  }

  private get binary(): string {
    return this.config.binary ?? 'gosec';
  }

  async checkInstalled(): Promise<boolean> {
    return probeOnce(this.binary, ['--version'], 20_000);
  }

  async run(target: ScanTarget): Promise<ScanResult> {
    const startedAt = new Date();
    if (!(await this.checkInstalled())) {
      return skippedResult(
        'gosec',
        target,
        startedAt,
        `gosec CLI not found (checked \`${this.binary} --version\`); install from https://github.com/securego/gosec#installation`
      );
    }

    try {
      const run = await runTool(
        {
          tool: 'gosec',
          bin: this.binary,
          args: this.scanArguments(target.identifier),
          signals: SIGNALS['gosec'],
          timeoutMs: this.config.timeoutMs,
          env: scannerEnv(),
          ...(this.config.maxOutputBytes === undefined ? {} : { maxOutputBytes: this.config.maxOutputBytes }),
        },
        (text) => this.readDocument(text)
      );
      if (run.outcome === 'failed') {
        return failedResult('gosec', target, startedAt, run.reason, [], run.failureKind);
      }

      const findings = this.findingsFrom(run.report);
      return completedResult('gosec', target, startedAt, findings, {
        gosecVersion: run.report.GosecVersion ?? null,
        issues: findings.length,
      });
    } catch (error) {
      return failedResult('gosec', target, startedAt, error instanceof Error ? error.message : String(error), [], 'internal');
    }
  }

  private readDocument(text: string): GosecReport {
    const parsed = JSON.parse(text) as GosecReport;
    if (!parsed || typeof parsed !== 'object' || !('Issues' in parsed)) {
      throw new Error('gosec report has no `Issues` field');
    }
    if (parsed.Issues !== null && parsed.Issues !== undefined && !Array.isArray(parsed.Issues)) {
      throw new Error('gosec `Issues` is not an array');
    }
    return parsed;
  }

  private findingsFrom(report: GosecReport): ScanFinding[] {
    return (report.Issues ?? []).map((issue) => {
      const rule = issue.rule_id ?? 'gosec';
      const line = toNumber(issue.line);
      const cwe = issue.cwe?.id === undefined ? undefined : `CWE-${issue.cwe.id}`;
      return {
        id: `${rule}:${issue.file ?? '-'}:${line ?? '-'}`,
        tool: 'gosec',
        ruleId: rule,
        severity: normaliseSeverity(issue.severity),
        title: rule,
        description: issue.details ?? 'gosec issue with no details',
        evidence: issue.code,
        ...(issue.file
          ? { location: { file: issue.file, line, column: toNumber(issue.column) } }
          : {}),
        cwe,
        metadata: {
          confidence: issue.confidence,
          gosecVersion: report.GosecVersion ?? null,
          cweUrl: issue.cwe?.url,
        },
      };
    });
  }

  private scanArguments(targetPath: string): string[] {
    const args = ['-fmt=json', '-quiet', ...(this.config.extraArgs ?? [])];
    args.push(targetPath);
    return args;
  }
}

function toNumber(value: string | number | undefined): number | undefined {
  if (value === undefined || value === '') return undefined;
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : undefined;
}

export function createGosecScanner(config: GosecScannerConfig = {}): GosecScanner {
  return new GosecScanner(config);
}
