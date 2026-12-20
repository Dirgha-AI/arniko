import { spawn } from 'child_process';
import { runTool } from './execution.js';
import { scannerEnv } from './env.js';
import { SIGNALS } from './signals.js';
import { randomUUID } from 'crypto';
import * as fs from 'fs/promises';
import * as os from 'os';
import * as path from 'path';
import { completedResult, failedForReportedErrors, failedResult, skippedResult } from './contract.js';
import type { ToolReportError } from './contract.js';
import { ScanFinding, ScanResult, ScanTarget } from '../types/index.js';
import { probeTool, probeUnavailable } from './availability.js';

interface OWASPConfig {
  /** The dependency-check executable; defaults to `dependency-check` on PATH. */
  path?: string;
  /** The tree to scan; defaults to the scan target. */
  scanPath?: string;
  format?: 'json' | 'sarif' | 'html';
  suppressionFile?: string;
}

interface OWASPReference {
  source: string;
  url: string;
  name: string;
}

interface OWASPVulnerability {
  source: string;
  name: string;
  severity: string;
  cvssv2?: {
    score: number;
    severity?: string;
  };
  cvssv3?: {
    baseScore: number;
    baseSeverity: string;
  };
  description: string;
  references?: OWASPReference[];
  vulnerableSoftware?: Array<{ software: string; allPreviousVersion: boolean }>;
}

interface OWASPDependency {
  fileName: string;
  filePath: string;
  md5?: string;
  sha1?: string;
  packages?: Array<{ id: string; confidence: string }>;
  vulnerabilities?: OWASPVulnerability[];
}

interface OWASPReport {
  reportSchema: string;
  scanInfo: {
    engineVersion: string;
    dataSource: Array<{ name: string; timestamp: string }>;
    /**
     * Files dependency-check could not analyse, from the report schema
     * (`dependency-check.2.5.xsd`: `scanInfo/analysisExceptions`). It reports them
     * and finishes, so a directory it read nothing from arrives as a document with
     * no dependencies and an exception for each file.
     */
    analysisExceptions?: { exception?: unknown[] } | unknown[];
  };
  projectInfo: {
    name: string;
    reportDate: string;
    credits: {
      NVD: string;
      NPM: string;
      RETIREJS: string;
      OSSINDEX: string;
    };
  };
  dependencies: OWASPDependency[];
}

/**
 * A Windows batch file, which can only be run through a shell.
 *
 * Exported with an explicit platform so the rule is testable off Windows: the
 * shipped `dependency-check.bat` launcher is the reason this exists.
 */
export function windowsBatchFile(binary: string, platform: string = process.platform): boolean {
  return platform === 'win32' && /\.(bat|cmd)$/i.test(binary);
}

export class OWASPDependencyCheckScanner {
  private config: Required<Pick<OWASPConfig, 'path'>> & Omit<OWASPConfig, 'path'>;
  private readonly defaultFormat: 'json' | 'sarif' | 'html' = 'json';

  constructor(config: OWASPConfig) {
    this.config = {
      // The orchestrator hands every adapter an empty config; a missing binary
      // path is the CLI on PATH, not `undefined`.
      path: config.path ?? 'dependency-check',
      scanPath: config.scanPath,
      format: config.format || this.defaultFormat,
      suppressionFile: config.suppressionFile
    };
  }

  /**
   * Verify that dependency-check CLI is installed and accessible.
   *
   * No shell: the configured path is executed directly, and a path that cannot
   * be executed that way — a `.bat` on Windows among them — answers false.
   * `run()` answers the `.bat` case first with the action that fixes it, so this
   * probe's false is only what a caller asking on its own gets; it is not the
   * place the refusal lives.
   *
   * Some spawn failures arrive as an event and some are thrown by native code
   * before a child exists — Windows refuses a batch file with UV_EINVAL, which
   * Node raises synchronously — so both roads have to end at false.
   */
  async checkInstalled(): Promise<boolean> {
    return (await probeTool('owasp-dependency-check', this.config.path, ['--version'], 20_000)).kind === 'ok';
  }

  /** The arguments for one scan. The wrapper owns the process; this owns the flags. */
  private scanArguments(target: string, outputDir: string): string[] {
    const args: string[] = [
      '--scan', target,
      '--format', 'JSON',
      '--out', outputDir,
      '--project', path.basename(target),
    ];

    if (this.config.suppressionFile) {
      args.push('--suppression', this.config.suppressionFile);
    }

    // Enable experimental analyzers for comprehensive scanning
    args.push('--enableExperimental');
    return args;
  }

  /**
   * The report the CLI wrote, or null when it wrote none.
   *
   * dependency-check writes into a directory it is given rather than to a path,
   * so the report is found by name; the wrapper decides whether a missing one is
   * a failure.
   */
  private async readReportText(dir: string): Promise<string | null> {
    const report = await this.findReport(dir);
    if (!report) return null;
    return fs.readFile(report, 'utf-8');
  }

  /**
   * The report document, or a thrown error. dependency-check always writes a
   * `dependencies` array, even when it flags nothing.
   */
  private readDocument(content: string): OWASPReport {
    const report = JSON.parse(content) as OWASPReport;
    if (!report || typeof report !== 'object') {
      throw new Error('dependency-check report is not a document');
    }
    return report;
  }

  /**
   * Parse OWASP JSON report and map to ScanFinding array
   */
  async parseResult(reportPath: string): Promise<ScanFinding[]> {
    return this.findingsFrom(this.readDocument(await fs.readFile(reportPath, 'utf-8')));
  }

  /** Maps a parsed dependency-check document onto findings. */
  private findingsFrom(report: OWASPReport): ScanFinding[] {
    {
      
      const findings: ScanFinding[] = [];

      if (!report.dependencies || !Array.isArray(report.dependencies)) {
        return findings;
      }

      for (const dependency of report.dependencies) {
        if (!dependency.vulnerabilities || dependency.vulnerabilities.length === 0) {
          continue;
        }

        // Extract package identifier from evidence or filename
        const packageId = dependency.packages?.[0]?.id || 
                         dependency.fileName || 
                         'unknown';

        for (const vuln of dependency.vulnerabilities) {
          // Determine severity from CVSS v3 first, then v2, then raw severity field
          let severity = vuln.severity || 'UNKNOWN';
          if (vuln.cvssv3?.baseSeverity) {
            severity = vuln.cvssv3.baseSeverity;
          } else if (vuln.cvssv2?.severity) {
            severity = vuln.cvssv2.severity;
          }

          // Extract CVSS score
          const cvssScore = vuln.cvssv3?.baseScore || vuln.cvssv2?.score;

          const finding: ScanFinding = {
            id: vuln.name || randomUUID(),
            tool: 'custom',
            severity: this.normalizeSeverity(severity),
            title: vuln.name || 'Dependency Vulnerability',
            description: vuln.description || 'No description available',
            metadata: {
              cve: vuln.name,
              references: this.extractReferences(vuln.references),
              packageName: packageId,
              filePath: dependency.filePath || '',
              cvssScore,
              source: vuln.source || 'NVD',
              fileName: dependency.fileName,
              md5: dependency.md5,
              sha1: dependency.sha1,
              vulnerableSoftware: vuln.vulnerableSoftware?.map((vs: any) => vs.software) || []
            }
          };

          findings.push(finding);
        }
      }

      return findings;
    }
  }

  /**
   * Normalize severity strings to standard format
   */
  private normalizeSeverity(severity: string): 'critical' | 'high' | 'medium' | 'low' | 'info' {
    const upper = severity.toUpperCase();

    if (upper === 'CRITICAL') return 'critical';
    if (upper === 'HIGH') return 'high';
    if (upper === 'MEDIUM') return 'medium';
    if (upper === 'LOW') return 'low';
    if (upper === 'INFO') return 'info';

    // Handle numeric-like severity strings (e.g., CVSS scores or level numbers)
    const numericValue = parseFloat(severity);
    if (!isNaN(numericValue)) {
      if (numericValue >= 9.0) return 'critical';
      if (numericValue >= 7.0) return 'high';
      if (numericValue >= 4.0) return 'medium';
      if (numericValue >= 2.0) return 'low';
      return 'info';
    }

    return 'info';
  }

  private extractReferences(references: OWASPReference[] | undefined): string[] {
    if (!references) {
      return [];
    }
    return references
      .filter(ref => !!ref.url)
      .map(ref => ref.url);
  }

  /**
   * Runs the dependency-check CLI against the target and parses what it wrote.
   *
   * The previous version read `target.identifier` as if it were a report: on a
   * directory it produced `EISDIR: illegal operation on a directory` and was
   * recorded as a parse error, which described a bug in this adapter as a
   * property of the target. The CLI is now actually invoked, into a temporary
   * directory it owns.
   */
  async run(target: ScanTarget): Promise<ScanResult> {
    const startedAt = new Date();
    const scanPath = this.config.scanPath ?? target.identifier;

    // Checked before the install probe: a `.bat` fails that probe, and "not
    // found" would send the user to reinstall a tool they already have. A batch
    // file cannot be run without a shell, and a shell is what let the scanned
    // path become command text, so the answer is an action, not a shell.
    if (windowsBatchFile(this.config.path)) {
      return skippedResult(
        'owasp-dependency-check',
        target,
        startedAt,
        `${this.config.path} is a Windows batch file: Node cannot execute one without a shell, and a shell would let the scanned path inject commands. Point \`path\` at the dependency-check .exe or a wrapper that starts it.`
      );
    }

    // Windows finds a bare name only as `.com` or `.exe`, so the official
    // `.bat` launcher alone is a real install this probe cannot see.
    const batchOnly =
      process.platform === 'win32' &&
      !/[\\/]/.test(this.config.path) &&
      !/\.exe$/i.test(this.config.path);
    const probe = await probeTool('owasp-dependency-check', this.config.path, ['--version'], 20_000);
    const unavailable = probeUnavailable(
      'owasp-dependency-check',
      target,
      startedAt,
      probe,
      this.config.path,
      ['--version'],
      'install from https://owasp.org/www-project-dependency-check/' +
        (batchOnly
          ? ' An install that provides only dependency-check.bat is not reachable this way: point `path` at the .exe or a wrapper that starts it.'
          : '')
    );
    if (unavailable) return unavailable;

    const workDir = await fs.mkdtemp(path.join(os.tmpdir(), 'arniko-dependency-check-'));
    try {
      const run = await runTool(
        {
          tool: 'owasp-dependency-check',
          bin: this.config.path,
          args: this.scanArguments(scanPath, workDir),
          signals: SIGNALS['owasp-dependency-check'],
          env: scannerEnv(['NVD_API_KEY']),
          readReport: () => this.readReportText(workDir),
        },
        (text) => this.readDocument(text)
      );
      if (run.outcome === 'failed') {
        return failedResult(
          'owasp-dependency-check',
          target,
          startedAt,
          run.reason,
          [],
          run.failureKind
        );
      }
      const findings = this.findingsFrom(run.report);
      const analysed = run.report.dependencies.length;
      const exceptions = this.reportedExceptions(run.report);

      // No analysed dependency is the same statement bandit makes with an empty
      // `results`: the tool read nothing. With dependencies analysed, findings and
      // exceptions coexist the way bandit's findings and file errors do — what it
      // did analyse is real, and the exception count travels in the metadata.
      if (analysed === 0) {
        const unread = failedForReportedErrors(
          'owasp-dependency-check',
          target,
          startedAt,
          exceptions,
          findings
        );
        if (unread) return unread;
      }

      return completedResult('owasp-dependency-check', target, startedAt, findings, {
        scannedPath: scanPath,
        analysedDependencies: analysed,
        analysisExceptions: exceptions.length,
      });
    } finally {
      await fs.rm(workDir, { recursive: true, force: true }).catch(() => undefined);
    }
  }

  /**
   * The exceptions dependency-check recorded about its own analysis.
   *
   * The schema stores each one the way it stores a Java exception — `message` is
   * the message chain, `stackTrace` the frames — so the first message is the tool's
   * own sentence and the rest is noise for a reader who is not debugging it. The
   * list arrives either as an array of exceptions or wrapped under `exception`,
   * depending on the writer.
   */
  private reportedExceptions(report: OWASPReport): ToolReportError[] {
    const field = report.scanInfo?.analysisExceptions;
    const entries = Array.isArray(field)
      ? field
      : Array.isArray((field as { exception?: unknown[] } | undefined)?.exception)
        ? ((field as { exception?: unknown[] }).exception ?? [])
        : [];

    return entries.map((entry) => {
      const messages = (entry as { message?: unknown })?.message;
      const text = Array.isArray(messages) ? messages[0] : messages;
      return {
        message:
          typeof text === 'string' && text.trim().length > 0
            ? text
            : 'dependency-check recorded an analysis exception',
      };
    });
  }

  /** The report the CLI wrote, named `<project>-dependency-check-report.json`. */
  private async findReport(dir: string): Promise<string | null> {
    const entries = await fs.readdir(dir).catch(() => [] as string[]);
    const reports = entries.filter((name) => name.endsWith('.json'));
    if (reports.length === 0) return null;
    return path.join(dir, reports.sort()[0]!);
  }
}
