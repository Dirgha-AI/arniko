/**
 * Bearer CLI Scanner Adapter
 *
 * Runs Bearer's static analysis as a second SAST engine beside Opengrep. Bearer
 * is rule-driven like Opengrep, but its value is that each finding is a
 * data-flow result — source, sink and the route between them — rather than a
 * pattern match, so the two engines disagree in useful ways.
 *
 * `bearer scan --format json --report security` groups findings by severity:
 * `{"critical": [...], "high": [...], ...}`. An empty scan is `{}`, so a missing
 * severity key is a clean category, not a failed one.
 *
 * Licence note: Bearer CLI is Elastic License 2.0, which is not an OSI licence
 * and forbids offering the software to third parties as a hosted service. Arniko
 * invokes the binary installed on the host as a subprocess and does not
 * redistribute it; see NOTICE before shipping Arniko itself as a hosted scanner.
 *
 * Requires: bearer (https://github.com/Bearer/bearer#get-started).
 */

import { spawn } from 'child_process';
import { failedResult } from './contract.js';
import { runTool } from './execution.js';
import { SIGNALS } from './signals.js';
import { randomUUID } from 'crypto';
import * as path from 'path';
import { normaliseSeverity } from './contract.js';
import type { BearerConfig, ScanFinding, ScanResult, ScanTarget } from '../types/index.js';
import { probeTool, probeUnavailable } from './availability.js';

interface BearerRawFinding {
  id?: string;
  title?: string;
  description?: string;
  cwe_ids?: string[];
  documentation_url?: string;
  line_number?: number;
  full_filename?: string;
  filename?: string;
  fingerprint?: string;
  code_extract?: string;
  source?: { start?: number; end?: number; column?: { start?: number; end?: number } };
}

/** `bearer scan --format json --report security`: severity label → findings. */
export type BearerReport = Record<string, BearerRawFinding[]>;

/**
 * Parses Bearer's security report into findings.
 *
 * Exported so the parser can be tested against captured CLI output without
 * bearer installed.
 */
export function parseBearerReport(report: BearerReport, scanPath?: string): ScanFinding[] {
  const findings: ScanFinding[] = [];
  for (const [severity, group] of Object.entries(report)) {
    if (!Array.isArray(group)) continue;
    for (const raw of group) findings.push(mapBearerFinding(raw, severity, scanPath));
  }
  return findings;
}

/**
 * The path to report, in the form the target was given in.
 *
 * Bearer reports `filename` relative to the scanned root and `full_filename`
 * absolute. Every other code adapter reports a path that carries the target
 * prefix, and a scan that mixed the two forms would have policy rules and SARIF
 * artifact URIs pointing at files that do not exist: a policy matching
 * `tests/fixtures/scan/app/*` misses a finding reported as `app/vulnerable.py`.
 * So the scanned root is prepended to bearer's own relative name, and an
 * absolute name is kept as it is.
 */
function bearerFilePath(raw: BearerRawFinding, scanPath?: string): string {
  const name = String(raw.filename ?? '');
  if (name && path.isAbsolute(name)) return name;
  if (!scanPath) return name || String(raw.full_filename ?? '');
  if (path.isAbsolute(scanPath) && raw.full_filename && path.isAbsolute(raw.full_filename)) {
    return raw.full_filename;
  }
  return path.join(scanPath, name);
}

function mapBearerFinding(raw: BearerRawFinding, severityKey: string, scanPath?: string): ScanFinding {
  const file = bearerFilePath(raw, scanPath);
  const line = raw.line_number ?? raw.source?.start;

  return {
    // Bearer's fingerprint identifies the same finding across runs; a rule that
    // fires twice in one file still gets one id per site.
    id: raw.fingerprint || `${raw.id ?? 'bearer'}:${file}:${line ?? 0}`,
    tool: 'bearer',
    severity: normaliseSeverity(severityKey),
    title: raw.title || String(raw.id || 'Bearer Finding'),
    description: raw.title ? `${raw.title} in ${file}:${line ?? 0}` : 'Bearer security finding',
    // Bearer's own code extract is the line it matched, not the credential
    // case, so it is safe to keep as evidence.
    evidence: raw.code_extract || undefined,
    location: {
      file,
      line,
      column: raw.source?.column?.start,
    },
    cwe: raw.cwe_ids?.[0] ? `CWE-${raw.cwe_ids[0]}` : undefined,
    category: 'sast',
    metadata: {
      ruleId: raw.id,
      fullPath: raw.full_filename,
      cweIds: raw.cwe_ids?.map((id) => `CWE-${id}`),
      documentationUrl: raw.documentation_url,
      fingerprint: raw.fingerprint,
      // Bearer's rule description carries its remediation steps.
      ruleDescription: raw.description,
    },
  };
}

/**
 * Bearer downloads its rule pack into a shared temp directory on first use and
 * fails when two processes create it at once ("mkdir /tmp/bearer-rules: file
 * exists", or a half-written rule file read as "unexpected EOF"). The first
 * scan in this process therefore runs alone; later scans reuse the downloaded
 * pack concurrently.
 */
let rulesWarmup: Promise<void> | null = null;

async function withRulesWarmup<T>(run: () => Promise<T>, loaded: (value: T) => boolean): Promise<T> {
  if (rulesWarmup) {
    await rulesWarmup;
    return run();
  }
  let release!: () => void;
  rulesWarmup = new Promise<void>((resolve) => {
    release = resolve;
  });
  try {
    const value = await run();
    if (!loaded(value)) rulesWarmup = null;
    return value;
  } catch (error) {
    rulesWarmup = null;
    throw error;
  } finally {
    release();
  }
}

export class BearerScanner {
  private config: BearerConfig;

  constructor(config: BearerConfig = {}) {
    this.config = config;
  }

  private get binary(): string {
    return this.config.binary ?? 'bearer';
  }

  async run(target: ScanTarget | string): Promise<ScanResult> {
    const startedAt = new Date();
    const scanTarget: ScanTarget =
      typeof target === 'string' ? { type: 'codebase', identifier: target } : target;

    const probe = await probeTool('bearer', this.binary, ['version'], 20_000);
    const unavailable = probeUnavailable(
      'bearer',
      scanTarget,
      startedAt,
      probe,
      this.binary,
      ['version'],
      'install from https://github.com/Bearer/bearer#get-started'
    );
    if (unavailable) return unavailable;

    const scanPath = this.config.path ?? scanTarget.identifier;

    try {
      const run = await withRulesWarmup(
        () =>
          runTool(
            {
              tool: 'bearer',
              bin: this.binary,
              args: this.scanArguments(scanPath),
              signals: SIGNALS['bearer'],
              timeoutMs: this.config.timeoutMs,
            },
            (text) => this.parseReport(text)
          ),
        (outcome) => outcome.outcome !== 'failed'
      );
      if (run.outcome === 'failed') {
        return failedResult('bearer', scanTarget, startedAt, run.reason, [], run.failureKind);
      }

      const findings = parseBearerReport(run.report, scanPath);
      const completedAt = new Date();
      return {
        scanId: randomUUID(),
        status: 'completed',
        tool: 'bearer',
        target: scanTarget,
        findings,
        startedAt,
        completedAt,
        durationMs: completedAt.getTime() - startedAt.getTime(),
        metadata: {
          scannedPath: scanPath,
          report: 'security',
          resultCount: findings.length,
        },
      };
    } catch (error) {
      return {
        scanId: randomUUID(),
        status: 'failed',
        tool: 'bearer',
        target: scanTarget,
        findings: [],
        startedAt,
        completedAt: new Date(),
        durationMs: Date.now() - startedAt.getTime(),
        error: error instanceof Error ? error.message : String(error),
      };
    }
  }

  /** Parses a captured `bearer scan --format json` document. Throws when it is not one. */
  parseOutput(stdout: string, scanPath?: string): ScanFinding[] {
    return parseBearerReport(this.parseReport(stdout), scanPath);
  }

  /**
   * The report document, or a thrown error.
   *
   * Bearer writes `{}` for a scan that read the tree and found nothing, and that
   * is the only empty document that means clean. Empty stdout, unparseable JSON
   * and a bare array all mean the report did not arrive, and reading them as `{}`
   * would turn a lost report into a completed scan of a clean repository.
   */
  private parseReport(stdout: string): BearerReport {
    const trimmed = stdout.trim();
    if (!trimmed) throw new Error('bearer wrote no report (empty stdout)');

    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch (error) {
      throw new Error(`bearer wrote a report that is not JSON: ${(error as Error).message}`);
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('bearer wrote a report document that is not an object of severity groups');
    }
    // Every value in a bearer report is a group of findings. A document whose
    // values are not arrays is something else that happened to be JSON.
    for (const [key, group] of Object.entries(parsed as Record<string, unknown>)) {
      if (!Array.isArray(group)) {
        throw new Error(`bearer report group \`${key}\` is not an array of findings`);
      }
    }
    return parsed as BearerReport;
  }

  /**
   * `--format json --report security` writes severity → findings and nothing else,
   * so there is no partial-failure field here to read (`Bearer/bearer`
   * `pkg/report/output/security/formatter.go`, which returns
   * `FindingsBySeverity`). Bearer does keep them: `AddError` is on its report
   * interface, and its `json-v2` format writes them as `errors` beside `findings`.
   * This adapter uses the severity form, where an unreadable file reaches us only
   * as an exit code and a stderr line. Moving to `json-v2` would be a different
   * report shape, not one field.
   *
   * Whether the binary runs is answered once per process; see
   * `src/scanners/availability.ts`.
   */
  async checkInstalled(): Promise<boolean> {
    return (await probeTool('bearer', this.binary, ['version'], 20_000)).kind === 'ok';
  }

  /** The arguments for one scan. The wrapper owns the process; this owns the flags. */
  private scanArguments(scanPath: string): string[] {
    const args: string[] = [
      'scan', scanPath,
      '--format', 'json',
      '--report', 'security',
      // Without this, exit 1 means "found something" and a real error is
      // indistinguishable from a finding.
      '--exit-code', '0',
      '--quiet',
      '--hide-progress-bar',
      // The version check is an outbound request a scan of a customer's tree
      // does not need.
      '--disable-version-check',
    ];

    if (this.config.skipPaths?.length) {
      args.push('--skip-path', this.config.skipPaths.join(','));
    }
    return args;
  }

}

export function createBearerScanner(config: BearerConfig = {}): BearerScanner {
  return new BearerScanner(config);
}
