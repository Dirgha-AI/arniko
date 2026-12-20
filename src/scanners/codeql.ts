import { spawn } from 'child_process';
import { failedResult } from './contract.js';
import { runTool } from './execution.js';
import { scannerEnv } from './env.js';
import { SIGNALS } from './signals.js';
import type { FailureKind } from '../contract/types.js';
import type { ToolRun } from './execution.js';

/** The part of a SARIF 2.1.0 document this adapter reads. */
interface SarifResult {
  ruleId?: string;
  ruleIndex?: number;
  level?: string;
  message?: unknown;
  locations?: any[];
  codeFlows?: unknown;
}

/**
 * One notification a SARIF run recorded about the analysis itself, as opposed to
 * something it found. `level: 'error'` is the run saying part of the work failed.
 */
interface SarifNotification {
  level?: string;
  message?: { text?: string } | string;
  locations?: { physicalLocation?: { artifactLocation?: { uri?: string } } }[];
}

/**
 * The record SARIF keeps of the process that produced it. `executionSuccessful`
 * is false when the tool knows its own run failed (SARIF 2.1.0 §3.20.14), which
 * it has to say separately because a non-zero exit is not the only way to fail.
 */
interface SarifInvocation {
  executionSuccessful?: boolean;
  exitCode?: number;
  exitCodeDescription?: string;
  toolExecutionNotifications?: SarifNotification[];
}

interface SarifRun {
  tool?: { driver?: { rules?: { id?: string; name?: string }[] } };
  results?: SarifResult[];
  invocations?: SarifInvocation[];
}

interface SarifDocument {
  runs: SarifRun[];
}
import * as fsp from 'node:fs/promises';
import { promises as fs } from 'fs';
import * as path from 'path';
import { randomUUID } from 'crypto';
import { failedForReportedErrors } from './contract.js';
import type { ToolReportError } from './contract.js';
import type { ScanTarget, ScanResult, ScanFinding } from '../types/index.js';
import { probeTool, probeUnavailable } from './availability.js';

export class CodeQLScanner {
  private config: {
    database?: string;
    binary?: string;
    language: 'javascript' | 'typescript' | 'python' | 'go' | 'java';
    querySuites: string[];
    /** Where the database and SARIF files go. Defaults to the working directory. */
    outputDir?: string;
  };

  constructor(config: {
    database?: string;
    binary?: string;
    language?: 'javascript' | 'typescript' | 'python' | 'go' | 'java';
    querySuites?: string[];
    outputDir?: string;
  } = {}) {
    this.config = {
      ...config,
      language: config.language ?? 'javascript',
      querySuites: config.querySuites || ['security-extended', 'security-and-quality']
    };
  }

  /**
   * Checks if the CodeQL CLI is installed and available in PATH
   */
  async checkInstalled(): Promise<boolean> {
    return (await probeTool('codeql', this.config.binary ?? 'codeql', ['--version'], 20_000)).kind === 'ok';
  }

  /**
   * Creates a CodeQL database for the target codebase
   */
  async createDatabase(sourcePath: string): Promise<{ dbPath: string; run: ToolRun<undefined> }> {
    const dbPath =
      this.config.database || path.join(this.config.outputDir ?? process.cwd(), `codeql-db-${Date.now()}`);

    // A setup step writes no report: its only outcome is its exit status, and
    // `report: 'none'` is the declaration that says so rather than the adapter
    // quietly ignoring the streams.
    const run = await runTool(
      {
        tool: 'codeql',
        bin: this.config.binary ?? 'codeql',
        args: [
          'database', 'create', dbPath,
          '--language', this.config.language,
          '--source-root', sourcePath,
          '--overwrite',
        ],
        signals: { ...SIGNALS['codeql'], report: 'none' },
        env: scannerEnv(['CODEQL_HOME', 'CODEQL_JAVA_HOME', 'CODEQL_PYTHON']),
      },
      () => undefined
    );
    return { dbPath, run };
  }

  /**
   * Runs CodeQL queries against a database and generates SARIF output
   */
  async runQueries(database: string, suite: string): Promise<{ outputPath: string; run: ToolRun<unknown> }> {
    const outputPath = path.join(
      this.config.outputDir ?? process.cwd(),
      `codeql-results-${suite.replace(/[^a-z0-9]/gi, '_')}.sarif`
    );

    const run = await runTool(
      {
        tool: 'codeql',
        bin: this.config.binary ?? 'codeql',
        args: [
          'database', 'analyze', database, suite,
          '--format', 'sarifv2.1.0',
          '--output', outputPath,
          '--sarif-add-snippets',
          '--no-sarif-add-file-contents',
        ],
        signals: SIGNALS['codeql'],
        env: scannerEnv(['CODEQL_HOME', 'CODEQL_JAVA_HOME', 'CODEQL_PYTHON']),
        readReport: () => fsp.readFile(outputPath, 'utf-8'),
      },
      (text) => this.readDocument(text)
    );
    return { outputPath, run };
  }

  /**
   * The SARIF document, or a thrown error: a document without `runs` is not a
   * report codeql wrote.
   */
  private readDocument(content: string): SarifDocument {
    const parsed = JSON.parse(content) as SarifDocument;
    if (!Array.isArray(parsed?.runs)) {
      throw new Error('codeql SARIF has no `runs` array');
    }
    return parsed;
  }

  /**
   * What the SARIF document says about the analysis itself.
   *
   * A query suite can exit 0, write a valid SARIF file, and record in it that the
   * run did not succeed — the extraction of some files failed, or a query died
   * mid-pass. Reading only `runs[].results` turns that into "completed, nothing
   * found". Only error-level notifications count: codeql writes warnings for
   * ordinary extraction gaps, and treating those as failures would fail most real
   * scans.
   */
  private analysisErrors(sarif: SarifDocument): ToolReportError[] {
    const errors: ToolReportError[] = [];
    for (const run of sarif.runs) {
      for (const invocation of run.invocations ?? []) {
        const failedNotifications = (invocation.toolExecutionNotifications ?? []).filter(
          (notification) => notification.level === 'error'
        );
        const message = (notification: SarifNotification): string => {
          const text = notification.message;
          return typeof text === 'string' ? text : String(text?.text ?? 'no message');
        };
        if (invocation.executionSuccessful === false) {
          const first = failedNotifications[0];
          errors.push({
            message: invocation.exitCodeDescription
              ? `${invocation.exitCodeDescription} (exit ${invocation.exitCode ?? 'unknown'})`
              : first
                ? message(first)
                : 'codeql recorded that the analysis did not succeed',
          });
        }
        for (const notification of failedNotifications) {
          errors.push({
            file: notification.locations?.[0]?.physicalLocation?.artifactLocation?.uri,
            message: message(notification),
          });
        }
      }
    }
    return errors;
  }

  /**
   * Parses a SARIF file into an array of ScanFindings
   */
  async parseSARIF(sarifPath: string): Promise<ScanFinding[]> {
    return this.findingsFrom(this.readDocument(await fs.readFile(sarifPath, 'utf-8')));
  }

  /** Maps a parsed SARIF document onto findings. */
  private findingsFrom(sarif: SarifDocument): ScanFinding[] {
    {
      const findings: ScanFinding[] = [];

      for (const run of sarif.runs) {
        if (!run.results || !Array.isArray(run.results)) continue;
        
        const ruleMap = new Map<number, string>();
        if (run.tool?.driver?.rules) {
          run.tool.driver.rules.forEach((rule: any, index: number) => {
            ruleMap.set(index, rule.id || rule.name);
          });
        }
        
        for (const result of run.results) {
          const ruleId = result.ruleId || 
                        (result.ruleIndex !== undefined && ruleMap.has(result.ruleIndex) 
                          ? ruleMap.get(result.ruleIndex) 
                          : 'unknown');
          
          const finding: any = {
            ruleId: ruleId,
            message: this.extractMessage(result),
            severity: this.mapSARIFLevel(result.level),
            location: this.extractLocation(result.locations),
            code: result.codeFlows ? 'has-flow' : undefined,
            metadata: {
              ruleIndex: result.ruleIndex,
              rule:
                result.ruleIndex === undefined
                  ? undefined
                  : run.tool?.driver?.rules?.[result.ruleIndex],
            }
          };
          findings.push(finding);
        }
      }
      
      return findings;
    }
  }

  /**
   * Main execution method that orchestrates the full scan process
   */
  async run(target: ScanTarget): Promise<ScanResult> {
    const startedAt = new Date();
    const probe = await probeTool('codeql', this.config.binary ?? 'codeql', ['--version'], 20_000);
    const unavailable = probeUnavailable(
      'codeql',
      target,
      startedAt,
      probe,
      this.config.binary ?? 'codeql',
      ['--version'],
      'install from https://codeql.github.com/docs/codeql-cli/'
    );
    if (unavailable) return unavailable;

    const { dbPath, run: database } = await this.createDatabase(target.identifier);
    if (database.outcome === 'failed') {
      return failedResult('codeql', target, startedAt, database.reason, [], database.failureKind);
    }

    const allFindings: ScanFinding[] = [];
    const sarifFiles: string[] = [];
    const errors: string[] = [];
    const failureKinds: FailureKind[] = [];
    const notAnalysed: ToolReportError[] = [];

    for (const suite of this.config.querySuites) {
      const { outputPath, run } = await this.runQueries(dbPath, suite);
      if (run.outcome === 'failed') {
        const errorMsg = `Suite ${suite} failed: ${run.reason}`;
        console.warn(errorMsg);
        errors.push(errorMsg);
        failureKinds.push(run.failureKind);
        continue;
      }
      sarifFiles.push(outputPath);
      const sarif = run.report as SarifDocument;
      allFindings.push(...this.findingsFrom(sarif));
      notAnalysed.push(...this.analysisErrors(sarif));
    }

    // A suite that did not run leaves part of the repository unexamined, and a
    // `completed` status would say otherwise: the findings the other suites
    // produced are kept, and the row says which suites are missing. This also
    // closes the silent partial that predates the wrapper — a suite exiting
    // non-zero used to be collected into `metadata.errors`, which nothing in
    // the contract or the orchestrator reads.
    if (errors.length > 0) {
      return failedResult(
        'codeql',
        target,
        startedAt,
        `${errors.length} of ${this.config.querySuites.length} query suites did not run: ${errors.join('; ')}`,
        allFindings,
        // A suite that timed out is a timeout, and one that was killed is a
        // crash; collapsing both to "exited non-zero" would lose the only thing
        // a reader needs to know about a run that never finished.
        ['timeout', 'crash', 'parse_error', 'exit_nonzero', 'internal'].find((kind) =>
          failureKinds.includes(kind as FailureKind)
        ) as FailureKind
      );
    }

    // A suite that exited 0 and recorded its own failure in the SARIF is a suite
    // that did not run, and calling the result completed would say otherwise.
    const unread = failedForReportedErrors('codeql', target, startedAt, notAnalysed, allFindings);
    if (unread) return unread;

    const summary = {
      total: allFindings.length,
      critical: allFindings.filter(f => f.severity === 'critical').length,
      high: allFindings.filter(f => f.severity === 'high').length,
      medium: allFindings.filter(f => f.severity === 'medium').length,
      low: allFindings.filter(f => f.severity === 'low').length,
      info: allFindings.filter(f => f.severity === 'info').length
    };

    const completedAt = new Date();
    return {
      scanId: randomUUID(),
      status: 'completed',
      tool: 'codeql',
      target,
      findings: allFindings,
      startedAt,
      completedAt,
      durationMs: completedAt.getTime() - startedAt.getTime(),
      summary,
      metadata: {
        tool: 'codeql',
        language: this.config.language,
        querySuites: this.config.querySuites,
        databasePath: dbPath,
        sarifFiles,
        errors: errors.length > 0 ? errors : undefined,
        analysisErrors: notAnalysed.length > 0 ? notAnalysed.length : undefined,
        timestamp: new Date().toISOString()
      }
    } as unknown as ScanResult;
  }

  private runCommand(command: string, args: string[]): Promise<void> {
    return new Promise((resolve, reject) => {
      const child = spawn(command, args);
      
      let stderr = '';
      let stdout = '';
      
      child.stdout.on('data', (data) => {
        stdout += data.toString();
      });
      
      child.stderr.on('data', (data) => {
        stderr += data.toString();
      });

      child.on('close', (code) => {
        if (code === 0) {
          resolve();
        } else {
          reject(new Error(`Command failed with code ${code}: ${stderr || stdout}`));
        }
      });

      child.on('error', (err) => {
        reject(new Error(`Failed to spawn ${command}: ${err.message}`));
      });
    });
  }

  private mapSARIFLevel(level?: string): 'critical' | 'high' | 'medium' | 'low' | 'info' {
    switch (level?.toLowerCase()) {
      case 'error': return 'high';
      case 'warning': return 'medium';
      case 'note': return 'low';
      case 'none': return 'info';
      default: return 'medium';
    }
  }

  private extractMessage(result: any): string {
    if (typeof result.message === 'string') return result.message;
    if (result.message?.text) return result.message.text;
    if (result.message?.markdown) return result.message.markdown;
    return 'No message provided';
  }

  private extractLocation(locations?: any[]): { file: string; line: number; column: number; endLine?: number; endColumn?: number } | undefined {
    if (!locations || !Array.isArray(locations) || locations.length === 0) {
      return undefined;
    }
    
    const location = locations[0].physicalLocation;
    if (!location) return undefined;
    
    const region = location.region;
    
    return {
      file: location.artifactLocation?.uri || 'unknown',
      line: region?.startLine || 0,
      column: region?.startColumn || 0,
      endLine: region?.endLine,
      endColumn: region?.endColumn
    };
  }
}