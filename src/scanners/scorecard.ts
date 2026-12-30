/**
 * OpenSSF Scorecard adapter: repository posture checks.
 *
 * Scorecard scores a repository's supply-chain practices, one check at a time.
 * `--format json` writes `checks[]`, each with a `name`, a `score` from 0 to 10
 * and the tool's own `reason`. It is not a code scanner and reads no source
 * finding; a check that scores below 10 is a practice the repository does not
 * meet, and that is what becomes a finding here.
 *
 * Two values need care:
 *
 * - **-1 means the check could not be run** (no token, no branch protection to
 *   read, a repository shape it does not understand). It is not a pass and not
 *   a defect: it becomes an `info` finding carrying an `unanalysed` reference,
 *   so a report never shows a silent gap.
 * - **The score is the tool's, not a severity.** The mapping below is Arniko's
 *   own reading of it, stated per band, and the raw score travels in metadata
 *   so a consumer can disagree with the band rather than with a hidden number.
 *
 * Requires: scorecard (https://github.com/ossf/scorecard#installation).
 */

import { probeOnce } from './availability.js';
import { completedResult, failedResult, normaliseSeverity, skippedResult } from './contract.js';
import { runTool } from './execution.js';
import { SIGNALS } from './signals.js';
import type { ScanFinding, ScanResult, ScanSeverity, ScanTarget } from '../types/index.js';

interface ScorecardCheck {
  name?: string;
  score?: number;
  reason?: string;
  risk?: string;
  documentation?: { short?: string; url?: string };
}

export interface ScorecardReport {
  date?: string;
  score?: number;
  scorecard?: { version?: string; commit?: string };
  checks?: ScorecardCheck[];
}

export interface ScorecardScannerConfig {
  binary?: string;
  timeoutMs?: number;
  maxOutputBytes?: number;
  /** Extra argv entries, e.g. `--checks`, placed before the target. */
  extraArgs?: string[];
}

export class ScorecardScanner {
  private readonly config: ScorecardScannerConfig;

  constructor(config: ScorecardScannerConfig = {}) {
    this.config = config;
  }

  private get binary(): string {
    return this.config.binary ?? 'scorecard';
  }

  async checkInstalled(): Promise<boolean> {
    return probeOnce(this.binary, ['--version'], 20_000);
  }

  async run(target: ScanTarget): Promise<ScanResult> {
    const startedAt = new Date();
    if (!(await this.checkInstalled())) {
      return skippedResult(
        'scorecard',
        target,
        startedAt,
        `scorecard CLI not found (checked \`${this.binary} --version\`); install from https://github.com/ossf/scorecard#installation`
      );
    }

    try {
      const run = await runTool(
        {
          tool: 'scorecard',
          bin: this.binary,
          args: this.scanArguments(target.identifier),
          signals: SIGNALS['scorecard'],
          timeoutMs: this.config.timeoutMs,
          ...(this.config.maxOutputBytes === undefined ? {} : { maxOutputBytes: this.config.maxOutputBytes }),
        },
        (text) => this.readDocument(text)
      );
      if (run.outcome === 'failed') {
        return failedResult('scorecard', target, startedAt, run.reason, [], run.failureKind);
      }

      const findings = this.findingsFrom(run.report);
      return completedResult('scorecard', target, startedAt, findings, {
        overallScore: typeof run.report.score === 'number' ? run.report.score : null,
        scorecardVersion: run.report.scorecard?.version ?? null,
        checks: run.report.checks?.length ?? 0,
        notMeasured: findings.filter((finding) => finding.unanalysed).length,
      });
    } catch (error) {
      return failedResult(
        'scorecard',
        target,
        startedAt,
        error instanceof Error ? error.message : String(error),
        [],
        'internal'
      );
    }
  }

  private readDocument(text: string): ScorecardReport {
    const parsed = JSON.parse(text) as ScorecardReport;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) || !Array.isArray(parsed.checks)) {
      throw new Error('scorecard report has no `checks` array');
    }
    if (parsed.score !== undefined && (typeof parsed.score !== 'number' || !Number.isFinite(parsed.score))) {
      throw new Error('scorecard report has a non-numeric score');
    }
    if (parsed.scorecard !== undefined && (!parsed.scorecard || typeof parsed.scorecard !== 'object' || Array.isArray(parsed.scorecard))) {
      throw new Error('scorecard report has a malformed `scorecard` block');
    }
    for (const check of parsed.checks) {
      if (!check || typeof check !== 'object' || Array.isArray(check) || typeof check.name !== 'string' || check.name === '') {
        throw new Error('scorecard check has no `name`');
      }
      if (check.score !== undefined && (typeof check.score !== 'number' || !Number.isFinite(check.score))) {
        throw new Error(`scorecard check ${check.name} has a non-numeric score`);
      }
      if (check.risk !== undefined && typeof check.risk !== 'string') {
        throw new Error(`scorecard check ${check.name} has a non-string risk`);
      }
      if (check.reason !== undefined && typeof check.reason !== 'string') {
        throw new Error(`scorecard check ${check.name} has a non-string reason`);
      }
      if (check.documentation !== undefined) {
        const documentation = check.documentation;
        if (!documentation || typeof documentation !== 'object' || Array.isArray(documentation)) {
          throw new Error(`scorecard check ${check.name} has a malformed documentation block`);
        }
        if (documentation.short !== undefined && typeof documentation.short !== 'string') {
          throw new Error(`scorecard check ${check.name} has a non-string documentation short text`);
        }
        if (documentation.url !== undefined && typeof documentation.url !== 'string') {
          throw new Error(`scorecard check ${check.name} has a non-string documentation url`);
        }
      }
    }
    return parsed;
  }

  private findingsFrom(report: ScorecardReport): ScanFinding[] {
    const findings: ScanFinding[] = [];
    for (const check of report.checks ?? []) {
      const name = check.name!;
      const score = typeof check.score === 'number' ? check.score : -1;
      // A perfect score is the only "nothing to report": -1 is not measured,
      // and every value below 10 is a practice the repository does not meet.
      if (score >= 10) continue;

      const unmeasured = score < 0;
      findings.push({
        id: `scorecard:${name}`,
        tool: 'scorecard',
        ruleId: name,
        severity: unmeasured ? 'info' : severityOf(score, check.risk),
        title: unmeasured ? `Not measured: ${name}` : `${name}: ${score}/10`,
        description: check.reason ?? check.documentation?.short ?? 'scorecard check with no reason',
        remediation: check.documentation?.url,
        ...(unmeasured ? { unanalysed: { kind: 'unanalysed' as const, ref: `scorecard check ${name} was not run` } } : {}),
        metadata: {
          score,
          risk: check.risk ?? null,
          documentation: check.documentation?.short ?? null,
          overallScore: report.score ?? null,
        },
      });
    }
    return findings;
  }

  private scanArguments(targetPath: string): string[] {
    return ['--local', targetPath, '--format', 'json', ...(this.config.extraArgs ?? [])];
  }
}

/**
 * The tool's own risk label when it gives one, then the score bands:
 * 0 high, 1-3 medium, 4-6 low, 7-9 info, -1 info.
 *
 * Both paths end in `normaliseSeverity`, the contract's one mapping: the label
 * is a label this file chose, not a second severity vocabulary.
 */
function severityOf(score: number, risk?: string): ScanSeverity {
  if (risk) {
    const named = normaliseSeverity(risk);
    // `info` is both a real label and the fallback for an unknown one, so an
    // unrecognised risk falls through to the bands rather than swallowing them.
    if (named !== 'info' || /^(info|none|unknown|negligible)$/i.test(risk.trim())) return named;
  }
  if (score <= 0) return normaliseSeverity('high');
  if (score <= 3) return normaliseSeverity('medium');
  if (score <= 6) return normaliseSeverity('low');
  return normaliseSeverity('info');
}

export function createScorecardScanner(config: ScorecardScannerConfig = {}): ScorecardScanner {
  return new ScorecardScanner(config);
}
