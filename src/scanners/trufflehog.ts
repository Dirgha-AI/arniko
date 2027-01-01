/**
 * TruffleHog Scanner Adapter
 *
 * Scans for secrets and credentials in codebases.
 * Uses TruffleHog v3 (Go binary) with JSON output format.
 *
 * Requires: trufflehog (brew install trufflesecurity/trufflehog/trufflehog)
 * Or download from: https://github.com/trufflesecurity/trufflehog/releases
 * 
 * Production-ready implementation with:
 * - Support for filesystem, git repository, and docker scanning
 * - Verified vs unverified secret detection
 * - Proper severity mapping based on verification status
 * - Robust error handling and timeout management
 */

import { spawn } from 'child_process';
import { failedResult } from './contract.js';
import { runTool } from './execution.js';
import { SIGNALS } from './signals.js';
import { randomUUID } from 'crypto';
import { resolve } from 'path';
import { pathToFileURL } from 'url';
import type { ScanResult, ScanFinding, ScanSeverity, ScanTarget, TruffleHogConfig } from '../types/index.js';
import { probeTool, probeUnavailable } from './availability.js';

/**
 * Internal type representing a TruffleHog raw JSON finding.
 */
interface TruffleHogRawFinding {
  SourceMetadata?: {
    Data?: {
      Git?: {
        commit?: string;
        file?: string;
        line?: number;
        branch?: string;
        email?: string;
        timestamp?: string;
        repository?: string;
        link?: string;
      };
      Filesystem?: {
        file?: string;
        line?: number;
      };
      Docker?: {
        file?: string;
        layer?: string;
      };
    };
  };
  DetectorName?: string;
  DecoderName?: string;
  Verified?: boolean;
  Raw?: string;
  RawV2?: string;
  Redacted?: string;
  ExtraData?: Record<string, unknown>;
  StructuredData?: Record<string, unknown>;
}

export class TruffleHogScanner {
  private config: TruffleHogConfig;
  private readonly DEFAULT_TIMEOUT = 300000; // 5 minutes

  constructor(config: TruffleHogConfig = {}) {
    this.config = {
      onlyVerified: false,
      ...config
    };
  }

  private get binary(): string {
    return this.config.binary ?? 'trufflehog';
  }

  /**
   * Parses captured trufflehog JSON output into findings.
   * Exported for tests so the parser can be checked without the binary.
   */
  parseOutput(stdout: string, target: ScanTarget = { type: 'codebase', identifier: '.' }): ScanFinding[] {
    const raw: TruffleHogRawFinding[] = [];
    for (const line of stdout.split('\n')) {
      if (!line.trim()) continue;
      try {
        const parsed = JSON.parse(line) as TruffleHogRawFinding;
        if (parsed && typeof parsed === 'object' && 'DetectorName' in parsed) raw.push(parsed);
      } catch {
        // trufflehog interleaves structured log lines with findings
      }
    }
    return this.standardizeFindings(raw, target);
  }

  /**
   * Executes a secret detection scan against the provided target.
   * 
   * @param {ScanTarget} target - The target to scan
   * @returns {Promise<ScanResult>} Promise resolving to standardized scan results
   */
  async run(target: ScanTarget): Promise<ScanResult> {
    const scanId = randomUUID();
    const startedAt = new Date();

    try {
      const probe = await probeTool('trufflehog', this.binary, ['--version'], 10_000);
      const unavailable = probeUnavailable(
        'trufflehog',
        target,
        startedAt,
        probe,
        this.binary,
        ['--version'],
        'install from https://github.com/trufflesecurity/trufflehog'
      );
      if (unavailable) {
        // The licence and the calling convention are facts about this adapter,
        // not about the run: a reader deciding whether the binary may be
        // installed needs them even when it is absent.
        return {
          ...unavailable,
          metadata: { ...unavailable.metadata, licence: 'AGPL-3.0-only', invocation: 'external-binary' },
        };
      }

      // Determine target path/URL from the scan target
      const scanTarget = this.determineScanTarget(target);
      
      if (!scanTarget) {
        return this.createErrorResult(
          scanId,
          target,
          startedAt,
          'Unable to determine scan target from provided ScanTarget'
        );
      }

      const run = await runTool(
        {
          tool: 'trufflehog',
          bin: this.binary,
          args: this.scanArguments(scanTarget),
          signals: SIGNALS['trufflehog'],
          timeoutMs: this.DEFAULT_TIMEOUT,
        },
        (text) => this.readDocument(text)
      );
      if (run.outcome === 'failed') {
        return failedResult('trufflehog', target, startedAt, run.reason, [], run.failureKind);
      }
      const rawFindings = run.report ?? [];
      const standardizedFindings = this.standardizeFindings(rawFindings, target);
      
      const completedAt = new Date();

      return {
        scanId,
        status: 'completed',
        tool: 'trufflehog',
        target,
        findings: standardizedFindings,
        startedAt,
        completedAt,
        durationMs: completedAt.getTime() - startedAt.getTime(),
        metadata: {
          totalDetections: rawFindings.length,
          verifiedCount: rawFindings.filter(f => f.Verified).length,
          unverifiedCount: rawFindings.filter(f => !f.Verified).length,
          onlyVerified: this.config.onlyVerified,
          // The external binary is AGPL-3.0-only and is never bundled or
          // linked. Verification is off by default so a scan stays offline.
          licence: 'AGPL-3.0-only',
          invocation: 'external-binary',
          verification: this.config.onlyVerified === true || this.config.verify === true ? 'enabled' : 'disabled-by-default',
        }
      };
    } catch (error) {
      const completedAt = new Date();
      const errorMessage = error instanceof Error ? error.message : String(error);
      
      return {
        scanId,
        status: 'failed',
        tool: 'trufflehog',
        target,
        findings: [],
        startedAt,
        completedAt,
        durationMs: completedAt.getTime() - startedAt.getTime(),
        error: errorMessage,
      };
    }
  }

  /**
   * Determines the appropriate scan target string based on ScanTarget.
   */
  private determineScanTarget(target: ScanTarget): string | null {
    // If gitRepo is configured in the config, use that
    if (this.config.gitRepo) {
      return this.config.gitRepo;
    }

    // If path is configured in the config, use that
    if (this.config.path) {
      return this.config.path;
    }

    // Otherwise use the target identifier
    if (target.identifier) {
      return target.identifier;
    }

    // Check metadata for additional paths
    if (target.metadata?.['path']) {
      return String(target.metadata['path']);
    }

    return null;
  }

  /**
   * Verifies that the TruffleHog CLI is installed and accessible.
   * 
   * @returns {Promise<boolean>} True if TruffleHog is installed
   */
  async checkInstalled(): Promise<boolean> {
    return (await probeTool('trufflehog', this.binary, ['--version'], 10_000)).kind === 'ok';
  }

  /** The arguments for one scan. The wrapper owns the process; this owns the flags. */
  private scanArguments(target: string): string[] {
    const args: string[] = ['--json'];

    const verify = this.config.onlyVerified === true || this.config.verify === true;
    if (this.config.onlyVerified) {
      args.push('--only-verified');
    }
    if (!verify) {
      // Offline default: the external binary does not send candidates to
      // provider endpoints to ask whether they are live.
      args.push('--no-verification');
    }

    if (this.config.since) {
      args.push('--since-commit', this.config.since);
    }

    // Never phone home for an update mid-scan.
    args.push('--no-update');

    if (this.config.results) {
      args.push('--results', this.config.results);
    }

    // Determine the scan type based on target format. Only an explicit
    // `docker://` scheme names a Docker image, and only a `.git` suffix names
    // a git repository; a path that merely contains either word is a filesystem
    // target. `--` ends flag parsing so a target beginning with `-` is read as
    // a positional argument, never as a flag.
    let command: string;
    let leadingArgs: string[];

    if (target.startsWith('http://') || target.startsWith('https://') || target.startsWith('git@')) {
      command = 'git';
      leadingArgs = ['--', target];
    } else if (target.replace(/[\\/]+$/, '').endsWith('.git')) {
      command = 'git';
      leadingArgs = ['--', pathToFileURL(resolve(target)).href];
    } else if (target.startsWith('docker://')) {
      command = 'docker';
      leadingArgs = [`--image=${target.slice('docker://'.length)}`];
    } else {
      command = 'filesystem';
      leadingArgs = ['--', target];
    }

    for (const pattern of this.config.excludePaths ?? []) {
      args.push('--exclude-paths', pattern);
    }
    for (const pattern of this.config.includePaths ?? []) {
      args.push('--include-paths', pattern);
    }

    // Every option has to precede `--`: after it trufflehog reads positional
    // arguments only, so a flag placed after the target turns off `--json` and
    // the run prints plain text instead of the JSON lines the parser expects.
    return [command, ...args, ...leadingArgs];
  }

  /**
   * The report, one JSON object per line.
   *
   * A line that is not JSON used to be skipped, so a stream of diagnostics and
   * one real finding parsed as zero findings. TruffleHog keeps its progress on
   * stderr, so a bad line is a document it did not write.
   *
   * There is no partial-failure field to read: every line is a detection result,
   * and a repository or archive TruffleHog could not reach is an exit code and a
   * stderr line. Unlike bandit, it does not carry on and write a clean document
   * over the part it failed to read.
   */
  private readDocument(stdout: string): TruffleHogRawFinding[] {
    const lines = stdout.split('\n').filter((line) => line.trim().length > 0);
    return lines.map((line, index) => {
      let entry: unknown;
      try {
        entry = JSON.parse(line);
      } catch {
        throw new Error(`trufflehog line ${index + 1} is not JSON`);
      }
      // A line that parses to nothing is not a detection: `{}` and `[]` are what
      // a broken run leaves behind, and counting them as "no findings" would
      // report a crashed scan as a clean repository.
      const record = entry as Record<string, unknown> | null;
      if (
        !record ||
        typeof record !== 'object' ||
        Array.isArray(record) ||
        typeof record['DetectorName'] !== 'string'
      ) {
        throw new Error(`trufflehog line ${index + 1} is not a detection`);
      }
      return entry as TruffleHogRawFinding;
    });
  }

  /**
   * Converts raw TruffleHog findings to standardized ScanFinding format.
   */
  private standardizeFindings(rawFindings: TruffleHogRawFinding[], target: ScanTarget): ScanFinding[] {
    return rawFindings.map(raw => {
      const detectorName = raw.DetectorName || 'Unknown';
      const isVerified = raw.Verified === true;
      const severity = this.determineSeverity(isVerified, detectorName);
      
      const sourceMetadata = raw.SourceMetadata?.Data || {};
      const git = sourceMetadata.Git || {};
      const filesystem = sourceMetadata.Filesystem || {};
      const docker = sourceMetadata.Docker || {};

      // Determine location based on source type
      let file: string | undefined;
      let line: number | undefined;
      let commit: string | undefined;
      let branch: string | undefined;

      if (git.file) {
        file = git.file;
        line = git.line;
        commit = git.commit;
        branch = git.branch;
      } else if (filesystem.file) {
        file = filesystem.file;
        line = filesystem.line;
      } else if (docker.file) {
        file = docker.file;
      }

      // Create redacted version of the secret. Prefer the detector's own
      // redaction; otherwise mask the whole value, because revealing the first
      // and last characters leaks most of a short credential.
      const secretCandidates = [raw.Raw, raw.RawV2].filter(
        (value): value is string => typeof value === 'string' && value.length > 0
      );
      const redacted =
        typeof raw.Redacted === 'string' && raw.Redacted.length > 0
          ? raw.Redacted
          : secretCandidates.length > 0
            ? '[REDACTED]'
            : '';
      const extraData = scrubDeep(raw.ExtraData, secretCandidates) as Record<string, unknown> | undefined;
      const structuredData = scrubDeep(raw.StructuredData, secretCandidates) as Record<string, unknown> | undefined;

      return {
        id: randomUUID(),
        tool: 'trufflehog',
        severity,
        title: `${isVerified ? 'VERIFIED' : 'POTENTIAL'} Secret: ${detectorName}`,
        description: this.createDescription(detectorName, isVerified, { ...raw, ExtraData: extraData }),
        remediation: this.createRemediation(detectorName, isVerified),
        evidence: redacted,
        location: {
          file,
          line,
        },
        metadata: {
          detectorName,
          decoderName: raw.DecoderName,
          verified: isVerified,
          redactedSecret: redacted,
          extraData,
          structuredData,
          commit,
          branch,
          repository: git.repository,
          dockerLayer: docker.layer,
        }
      };
    });
  }

  /**
   * Determines severity based on verification status and detector type.
   */
  private determineSeverity(isVerified: boolean, detectorName: string): ScanSeverity {
    if (isVerified) {
      // Verified live secrets are always critical
      return 'critical';
    }

    // High-value targets get high severity even if unverified
    const highValueDetectors = [
      'AWS',
      'GitHub',
      'GitLab',
      'Slack',
      'Stripe',
      'PrivateKey',
      'OpenAI',
      'Azure',
      'GCP',
    ];

    if (highValueDetectors.some(d => detectorName.toLowerCase().includes(d.toLowerCase()))) {
      return 'high';
    }

    return 'medium';
  }

  /**
   * Creates a human-readable description for the finding.
   */
  private createDescription(detectorName: string, isVerified: boolean, raw: TruffleHogRawFinding): string {
    let description = `TruffleHog detected a potential ${detectorName} credential.`;
    
    if (isVerified) {
      description += ' This secret has been VERIFIED as live and active. Immediate action is required.';
    } else {
      description += ' This secret could not be verified and may be inactive or a false positive.';
    }

    if (raw.DecoderName && raw.DecoderName !== 'PLAIN') {
      description += ` The secret was decoded using ${raw.DecoderName}.`;
    }

    if (raw.ExtraData && Object.keys(raw.ExtraData).length > 0) {
      const extraInfo = Object.entries(raw.ExtraData)
        .map(([key, value]) => `${key}: ${value}`)
        .join(', ');
      description += ` Additional context: ${extraInfo}.`;
    }

    return description;
  }

  /**
   * Creates remediation guidance based on detector type.
   */
  private createRemediation(detectorName: string, isVerified: boolean): string {
    let remediation = isVerified 
      ? 'URGENT: This secret is verified as live. '
      : 'This secret should be treated as potentially active. ';

    remediation += `1. Immediately revoke the ${detectorName} credential from the provider dashboard. `;
    remediation += '2. Rotate all secrets in affected files and any systems that may have used this credential. ';
    remediation += '3. Review access logs for unauthorized usage. ';
    remediation += '4. Update your secret management practices to prevent future exposures. ';
    remediation += '5. Consider using secret scanning pre-commit hooks to prevent future commits.';

    return remediation;
  }

  /**
   * Creates a failed scan result with error information.
   */
  private createErrorResult(
    scanId: string,
    target: ScanTarget,
    startedAt: Date,
    errorMessage: string
  ): ScanResult {
    const completedAt = new Date();
    return {
      scanId,
      status: 'failed',
      tool: 'trufflehog',
      target,
      findings: [],
      startedAt,
      completedAt,
      durationMs: completedAt.getTime() - startedAt.getTime(),
      error: errorMessage,
    };
  }
}

/** Replaces any occurrence of a detected secret in a metadata key or value. */
function scrubDeep(value: unknown, secrets: string[]): unknown {
  const scrubString = (text: string): string =>
    secrets.reduce((current, secret) => current.split(secret).join('[REDACTED]'), text);
  if (secrets.length === 0) return value;
  if (typeof value === 'string') return scrubString(value);
  if (Array.isArray(value)) return value.map((entry) => scrubDeep(entry, secrets));
  if (typeof value === 'object' && value !== null) {
    const out: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
      out[scrubString(key)] = scrubDeep(entry, secrets);
    }
    return out;
  }
  return value;
}

/**
 * Factory function to create a TruffleHogScanner instance.
 * 
 * @param {TruffleHogConfig} config - Configuration for the TruffleHog scanner
 * @returns {TruffleHogScanner} Configured TruffleHogScanner instance
 */
export function createTruffleHogScanner(config: TruffleHogConfig = {}): TruffleHogScanner {
  return new TruffleHogScanner(config);
}
