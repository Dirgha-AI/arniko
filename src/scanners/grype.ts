import { spawn } from 'child_process';
import { failedResult } from './contract.js';
import { runTool } from './execution.js';
import { scannerEnv } from './env.js';
import { SIGNALS } from './signals.js';
import { randomUUID } from 'crypto';
import { normaliseSeverity, reportedPath, skippedResult } from './contract.js';
import type { ScanFinding, ScanResult, ScanTarget } from '../types/index.js';

/**
 * Internal type definitions matching Grype JSON output structure
 */
interface GrypeVulnerability {
  id: string;
  severity: string;
  fix?: {
    versions?: string[];
    state?: string;
  };
}

interface GrypeArtifact {
  name: string;
  version: string;
  type?: string;
  locations?: Array<{ path: string }>;
}

interface GrypeMatch {
  vulnerability: GrypeVulnerability;
  artifact: GrypeArtifact;
}

interface GrypeJsonOutput {
  matches: GrypeMatch[];
}

export interface GrypeScannerConfig {
  target?: string;
  binary?: string;
  failOnSeverity?: string;
}

export class GrypeScanner {
  private config: GrypeScannerConfig;

  constructor(config: GrypeScannerConfig = {}) {
    this.config = config;
  }

  private get binary(): string {
    return this.config.binary ?? 'grype';
  }

  /**
   * Checks if Grype CLI is installed by spawning 'grype version'
   * @returns Promise<boolean> Resolves true if grype is available
   * @throws Error if grype is not installed or not in PATH
   */
  async checkInstalled(): Promise<boolean> {
    return new Promise((resolve, reject) => {
      const grypeProcess = spawn(this.binary, ['version']);
      
      let stderr = '';

      grypeProcess.stderr.on('data', (data: Buffer) => {
        stderr += data.toString();
      });

      grypeProcess.on('error', (error) => {
        reject(new Error(`Grype is not installed or not available in PATH: ${error.message}`));
      });

      grypeProcess.on('close', (code) => {
        if (code === 0) {
          resolve(true);
        } else {
          reject(new Error(`Grype version check failed with exit code ${code}: ${stderr}`));
        }
      });
    });
  }

  /** The arguments for one scan. The wrapper owns the process; this owns the flags. */
  private scanArguments(target?: string): string[] {
    const scanTarget = target || this.config.target;
    if (!scanTarget) {
      throw new Error('No scan target specified. Provide target in constructor or run() method.');
    }
    const args: string[] = [scanTarget, '-o', 'json'];
    if (this.config.failOnSeverity) {
      args.push('--fail-on', this.config.failOnSeverity);
    }
    return args;
  }

  /**
   * The report document, or a thrown error. Grype always writes `matches`, even
   * when it is empty, so a document without it is not its report.
   */
  /**
   * Looked for a partial-failure field and there is none: grype's JSON document
   * is `matches`, `ignoredMatches`, `source`, `distro`, `descriptor`
   * (`anchore/grype` `grype/presenter/models/document.go`). A catalogue or image
   * it could not read is an exit code and a stderr line, which the wrapper's own
   * rules already turn into `failed` — there is nothing in the document to read.
   */
  private readDocument(rawOutput: string): GrypeJsonOutput {
    const parsed = JSON.parse(rawOutput) as GrypeJsonOutput;
    if (!Array.isArray(parsed?.matches)) {
      throw new Error('grype report has no `matches` array');
    }
    return parsed;
  }

  /**
   * Parses Grype JSON output and maps matches to ScanFinding array
   * Maps fields: vulnerability.id, vulnerability.severity, artifact.name, 
   * artifact.version, vulnerability.fix.versions
   * @param rawOutput Raw JSON string from Grype CLI
   * @returns ScanFinding[] Array of mapped vulnerability findings
   */
  parseResult(rawOutput: string, root?: string): ScanFinding[] {
    return this.findingsFrom(this.readDocument(rawOutput), root);
  }

  /** Maps a parsed grype document onto findings. */
  private findingsFrom(parsed: GrypeJsonOutput, root?: string): ScanFinding[] {
    {
      return parsed.matches.map((match): ScanFinding => ({
        id: match.vulnerability.id,
        tool: 'grype',
        severity: normaliseSeverity(match.vulnerability.severity),
        title: `${match.vulnerability.id} in ${match.artifact.name}`,
        description: `${match.artifact.name}@${match.artifact.version} is affected by ${match.vulnerability.id}`,
        remediation:
          match.vulnerability.fix?.versions?.length
            ? `Upgrade ${match.artifact.name} to ${match.vulnerability.fix.versions.join(' or ')}`
            : undefined,
        // Grype reports a path relative to the scan root, with a leading slash
        // (`/package-lock.json`); the root is prepended so the finding names a
        // file that exists, the way opengrep's absolute paths do.
        location: { file: reportedPath(match.artifact.locations?.[0]?.path, root) },
        metadata: {
          packageName: match.artifact.name,
          packageVersion: match.artifact.version,
          fixVersions: match.vulnerability.fix?.versions || [],
          artifactType: match.artifact.type,
          fixState: match.vulnerability.fix?.state,
        },
      }));
    }
  }

  /**
   * Main execution method - runs full scan pipeline
   * Checks installation, runs CLI, and parses results
   * @param target Optional target override (defaults to constructor config)
   * @returns Promise<ScanFinding[]> Array of vulnerability findings
   */
  async run(target?: ScanTarget | string): Promise<ScanResult> {
    const startedAt = new Date();
    const scanTarget: ScanTarget =
      typeof target === 'string'
        ? { type: 'codebase', identifier: target }
        : target ?? { type: 'codebase', identifier: this.config.target ?? '.' };

    try {
      await this.checkInstalled();
    } catch (error) {
      return skippedResult(
        'grype',
        scanTarget,
        startedAt,
        `grype CLI not found (checked \`${this.binary} version\`): ${error instanceof Error ? error.message : String(error)}`
      );
    }

    try {
      const run = await runTool(
        {
          tool: 'grype',
          bin: this.binary,
          args: this.scanArguments(this.config.target ?? scanTarget.identifier),
          signals: SIGNALS['grype'],
          env: scannerEnv([
            'GRYPE_DB_CACHE_DIR',
            'GRYPE_DB_AUTO_UPDATE',
            'GRYPE_DB_VALIDATE_AGE',
            'GRYPE_CHECK_FOR_APP_UPDATE',
          ]),
        },
        (text) => this.readDocument(text)
      );
      if (run.outcome === 'failed') {
        return failedResult('grype', scanTarget, startedAt, run.reason, [], run.failureKind);
      }
      const findings = this.findingsFrom(run.report, scanTarget.identifier);
      const completedAt = new Date();
      return {
        scanId: randomUUID(),
        status: 'completed',
        tool: 'grype',
        target: scanTarget,
        findings,
        startedAt,
        completedAt,
        durationMs: completedAt.getTime() - startedAt.getTime(),
      };
    } catch (error) {
      return {
        scanId: randomUUID(),
        status: 'failed',
        tool: 'grype',
        target: scanTarget,
        findings: [],
        startedAt,
        completedAt: new Date(),
        durationMs: Date.now() - startedAt.getTime(),
        error: error instanceof Error ? error.message : String(error),
      };
    }
  }
}