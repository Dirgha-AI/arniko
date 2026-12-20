import { completedResult, failedResult, normaliseSeverity, skippedResult } from './contract.js';
import { killProcessTree, runTool } from './execution.js';
import { scannerEnv } from './env.js';
import { SIGNALS } from './signals.js';
import { probeTool, probeUnavailable } from './availability.js';
import { spawnTool } from './toolProcess.js';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import type { ScanFinding, ScanTarget, ScanResult } from '../types/index.js';

interface Vulnerability { id: string; title: string; severity: string; packageName: string; version: string; fixedIn?: string[]; from?: string[]; description?: string; [key: string]: unknown; }
interface SnykIssue { id: string; title: string; severity: string; type?: string; [key: string]: unknown; }
interface SnykMonitorResponse { id?: string; publicId?: string; [key: string]: unknown; }
interface SnykTestResult { ok: boolean; vulnerabilities?: Vulnerability[]; dependencyCount?: number; summary?: string; [key: string]: unknown; }

/** Snyk exits non-zero when it has vulnerabilities, so the caller reads stdout from the error too. */
interface SnykCliError extends Error {
  stdout?: string;
  stderr?: string;
  code?: number | null;
}

/**
 * Adapter for Snyk vulnerability scanner supporting dependencies, containers, and IaC.
 * Uses both Snyk CLI (preferred for local scans) and REST API v3.
 */
export class SnykScanner {
  private readonly apiKey: string | undefined;
  private readonly orgId: string | undefined;
  private readonly baseUrl: string = 'https://api.snyk.io/rest';
  private readonly apiVersion: string = '2024-01-23';
  private readonly headers: Record<string, string>;

  constructor(config: { apiKey?: string; orgId?: string }) {
    this.apiKey = config.apiKey;
    this.orgId = config.orgId;

    this.headers = {
      'Content-Type': 'application/json',
      'Accept': 'application/json',
      'Snyk-Version': '2024-01-23',
    };

    if (this.apiKey) {
      this.headers['Authorization'] = `token ${this.apiKey}`;
    }
  }

  /**
   * Check if Snyk CLI is installed and available
   * @returns Object containing installation status and version
   */
  async checkInstalled(): Promise<{ installed: boolean; version?: string }> {
    return new Promise((resolve) => {
      const child = spawnTool('snyk', ['version'], {
        env: scannerEnv(),
        stdio: ['ignore', 'pipe', 'pipe'],
        windowsHide: true,
      });

      let output = '';
      let settled = false;
      const done = (value: { installed: boolean; version?: string }): void => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve(value);
      };

      const timer = setTimeout(() => {
        killProcessTree(child, 'SIGKILL');
        done({ installed: false });
      }, 5000);

      child.stdout?.on('data', (data: Buffer) => {
        output += data.toString();
      });

      child.on('close', (code: number | null) => {
        done(code === 0 && output ? { installed: true, version: output.trim() } : { installed: false });
      });

      child.on('error', () => done({ installed: false }));
    });
  }

  /**
   * Runs one snyk command and returns stdout.
   *
   * The arguments are an array from first to last; no value is pasted into a
   * command string. Snyk exits non-zero when it finds vulnerabilities and still
   * writes JSON, so a non-zero exit is reported with stdout attached and the
   * caller decides whether the document is a report.
   */
  private runCli(args: string[], timeoutMs: number, cwd?: string): Promise<string> {
    return new Promise((resolve, reject) => {
      const child = spawnTool('snyk', args, {
        cwd,
        env: scannerEnv(['SNYK_TOKEN']),
        stdio: ['ignore', 'pipe', 'pipe'],
        windowsHide: true,
      });

      let stdout = '';
      let stderr = '';
      let settled = false;
      let timer: NodeJS.Timeout | undefined;

      const finish = (settle: () => void): void => {
        if (settled) return;
        settled = true;
        if (timer) clearTimeout(timer);
        settle();
      };
      const failure = (message: string, code: number | null): SnykCliError => {
        const error = Object.assign(new Error(message), { stdout, stderr, code }) as SnykCliError;
        return error;
      };

      timer = setTimeout(() => {
        killProcessTree(child, 'SIGKILL');
        finish(() => reject(failure(`snyk ${args[0]} timed out after ${timeoutMs}ms`, null)));
      }, timeoutMs);

      child.stdout?.on('data', (chunk: Buffer) => {
        stdout += chunk.toString();
      });
      child.stderr?.on('data', (chunk: Buffer) => {
        stderr += chunk.toString();
      });
      child.on('error', (error) => finish(() => reject(error)));
      child.on('close', (code) => {
        finish(() => {
          if (code === 0) resolve(stdout);
          else reject(failure(`snyk ${args[0]} exited ${code}: ${stderr.trim() || 'no stderr'}`, code));
        });
      });
    });
  }

  /**
   * Test a project for vulnerabilities
   * Uses CLI if available, falls back to REST API
   * @param path - Path to project directory or manifest file
   * @returns Vulnerability report with dependencies and summary
   */
  async testProject(path: string): Promise<{
    vulnerabilities: Array<{
      id: string;
      title: string;
      severity: string;
      packageName: string;
      version: string;
      fixedIn?: string[];
      from: string[];
    }>;
    dependencyCount: number;
    summary: string;
  }> {
    // Prefer CLI for local testing (more accurate with local node_modules)
    const cliCheck = await this.checkInstalled();
    
    if (cliCheck.installed) {
      // No shell: the file path is caller-supplied and used to be interpolated
      // into a command string. Snyk exits 1 when it reports vulnerabilities and
      // still writes the report, which its declaration says.
      const run = await runTool(
        {
          tool: 'snyk',
          bin: 'snyk',
          args: this.testArguments(path),
          signals: SIGNALS['snyk'],
          timeoutMs: 300_000,
          env: scannerEnv(['SNYK_TOKEN']),
        },
        (text) => this.readTestDocument(text)
      );

      if (run.outcome === 'report') {
        return this.testSummary(run.report);
      }
      // The CLI broke rather than answering. With no API key there is nothing
      // to fall back to, and the reason names what the CLI said; the kind rides
      // along so the failure is not downgraded to a generic internal error.
      if (!this.apiKey) {
        throw Object.assign(new Error(run.reason), { failureKind: run.failureKind });
      }
    }

    // Fallback to REST API
    if (!this.apiKey) {
      throw new Error('Snyk CLI not installed and no API key provided for API fallback');
    }

    return this.testProjectViaApi(path);
  }

  /**
   * Test project via Snyk REST API v3
   * @private
   */
  /** The arguments for `snyk test`. The wrapper owns the process. */
  private testArguments(path: string): string[] {
    const args = ['test', '--json', `--file=${path}`];
    if (this.orgId) args.push(`--org=${this.orgId}`);
    return args;
  }

  /**
   * The test report, or a thrown error.
   *
   * Snyk writes `vulnerabilities` even when it finds none; a document without
   * that array is not a test report, and reading it as "no vulnerabilities"
   * would report a broken run as a clean project.
   *
   * That is also how snyk's own partial-failure shape is handled: it answers a
   * project it cannot process with `{ok: false, error: "…", path: "…"}` — no
   * `vulnerabilities` array at all — so the throw below reports `failed` carrying
   * the tool's sentence, rather than a completed run over dependencies it never
   * resolved.
   */
  private readTestDocument(stdout: string): SnykTestResult {
    const result = JSON.parse(stdout) as SnykTestResult;
    if (!Array.isArray(result?.vulnerabilities)) {
      throw new Error('snyk report has no `vulnerabilities` array');
    }
    return result;
  }

  private testSummary(result: SnykTestResult): {
    vulnerabilities: {
      id: string;
      title: string;
      severity: string;
      packageName: string;
      version: string;
      fixedIn?: string[];
      from: string[];
    }[];
    dependencyCount: number;
    summary: string;
  } {
    return {
      vulnerabilities: (result.vulnerabilities ?? []).map((v) => ({
        id: v.id,
        title: v.title,
        severity: v.severity,
        packageName: v.packageName,
        version: v.version,
        fixedIn: v.fixedIn,
        from: v.from ?? [],
      })),
      dependencyCount: result.dependencyCount || 0,
      summary: result.summary || `Found ${result.vulnerabilities?.length || 0} vulnerabilities`,
    };
  }

  private async testProjectViaApi(path: string): Promise<any> {
    const manifestPath = join(path, 'package.json');
    let manifestContent: string;

    try {
      manifestContent = await readFile(manifestPath, 'utf-8');
    } catch (error) {
      throw new Error(`Could not read package.json at ${manifestPath}: ${error}`);
    }

    const orgId = this.orgId || 'default';
    const response = await fetch(
      `${this.baseUrl}/orgs/${orgId}/test/dep-graph?version=${this.apiVersion}`,
      {
        method: 'POST',
        headers: this.headers,
        body: JSON.stringify({
          depGraph: {
            schemaVersion: '1.2.0',
            pkgManager: { name: 'npm' },
            pkgs: [{ id: 'app@1.0.0', info: { name: 'app', version: '1.0.0' } }],
            graph: { rootNodeId: 'root-node', nodes: [{ nodeId: 'root-node', pkgId: 'app@1.0.0', deps: [] }] },
          },
          target: { remoteUrl: path },
        }),
      },
    );

    if (!response.ok) {
      const errorText = await response.text();
      throw new Error(`Snyk API error (${response.status}): ${errorText}`);
    }

    const result = await response.json();
    
    return {
      vulnerabilities: result.issues?.vulnerabilities || [],
      dependencyCount: result.dependencyCount || 0,
      summary: result.summary || '',
    };
  }

  /**
   * Register project for continuous monitoring
   * @param path - Path to project directory
   * @returns Monitor response with project ID and URL
   */
  async monitorProject(path: string): Promise<SnykMonitorResponse> {
    const cliCheck = await this.checkInstalled();
    
    if (cliCheck.installed) {
      try {
        const args = ['monitor', '--json', `--file=${path}`];
        if (this.orgId) args.push(`--org=${this.orgId}`);
        const stdout = await this.runCli(args, 120_000, process.cwd());

        return JSON.parse(stdout) as SnykMonitorResponse;
      } catch (error: any) {
        if (error.stdout) {
          return JSON.parse(error.stdout) as SnykMonitorResponse;
        }
        throw new Error(`Snyk monitor CLI failed: ${error.message}`);
      }
    }

    // API Fallback
    if (!this.apiKey) {
      throw new Error('API key required for monitor API');
    }

    const manifestPath = join(path, 'package.json');
    const manifestContent = await readFile(manifestPath, 'utf-8');
    const projectName = path.split('/').pop() || 'unknown-project';

    const response = await fetch(`${this.baseUrl}/monitor/npm`, {
      method: 'POST',
      headers: this.headers,
      body: JSON.stringify({
        files: {
          target: {
            contents: Buffer.from(manifestContent).toString('base64'),
          },
        },
        target: {
          name: projectName,
        },
        ...(this.orgId && { org: this.orgId }),
      }),
    });

    if (!response.ok) {
      const errorText = await response.text();
      throw new Error(`Snyk monitor API error (${response.status}): ${errorText}`);
    }

    return await response.json() as SnykMonitorResponse;
  }

  /**
   * List organization-wide issues
   * @param orgId - Snyk organization ID (overrides constructor orgId if provided)
   * @returns Array of issues across all projects in org
   */
  async listIssues(orgId: string): Promise<SnykIssue[]> {
    if (!this.apiKey) {
      throw new Error('API key required to list organization issues');
    }

    const targetOrg = orgId || this.orgId;
    if (!targetOrg) {
      throw new Error('Organization ID required');
    }

    const response = await fetch(
      `${this.baseUrl}/orgs/${targetOrg}/issues?version=${this.apiVersion}&limit=100`,
      {
        method: 'GET',
        headers: this.headers,
      },
    );

    if (!response.ok) {
      const errorText = await response.text();
      throw new Error(`Failed to list issues (${response.status}): ${errorText}`);
    }

    const data = await response.json();
    // v3 response: { data: [{ attributes: { title, severity, coordinates } }] }
    const items = data.data || data.issues || [];
    return items.map((item: any) => item.attributes ?? item) as SnykIssue[];
  }

  /**
   * Generic scan dispatcher supporting multiple target types
   * @param target - Scan target configuration
   * @returns Standardized scan result
   */
  async run(target: ScanTarget): Promise<ScanResult> {
    const t = target as any;
    const targetPath: string = t.path ?? target.identifier;

    // Container and IaC scans only exist in the CLI; dependency scans have an
    // API fallback that needs a key. With neither, the scan never ran, so say
    // so instead of throwing and leaving a caller to read it as an error.
    const needsCli = ['docker', 'container', 'iac', 'terraform', 'kubernetes', 'cloudformation'].includes(t.type);
    const probe = await probeTool('snyk', 'snyk', ['version'], 5_000);
    if (probe.kind !== 'ok' && (needsCli || !this.apiKey)) {
      const hint = needsCli
        ? 'container and IaC scans require it: npm install -g snyk'
        : 'no API key configured: npm install -g snyk';
      return (
        probeUnavailable('snyk', target, Date.now(), probe, 'snyk', ['version'], hint) ??
        skippedResult('snyk', target, Date.now(), `snyk CLI not found (checked \`snyk version\`); ${hint}`)
      );
    }

    switch (t.type) {
      case 'npm':
      case 'maven':
      case 'gradle':
      case 'pip':
        return this.dependencyScan(target, targetPath, Date.now());
      case 'docker':
      case 'container':
        return this.scanContainer(targetPath);
      case 'iac':
      case 'terraform':
      case 'kubernetes':
      case 'cloudformation':
        return this.scanIaC(targetPath, t.type);
      default:
        return this.dependencyScan(target, target.identifier, Date.now());
    }
  }

  /**
   * A dependency scan as a scan result.
   *
   * `testProject` answers with a summary — dependency count, a sentence, the
   * vulnerability list — and the adapter used to hand that object back as if it
   * were a result. The orchestrator read no status and no findings from it, so
   * every snyk dependency scan has been reported completed with nothing found,
   * whatever the project contained.
   */
  private async dependencyScan(target: ScanTarget, path: string, startedAt: number): Promise<ScanResult> {
    let summary: Awaited<ReturnType<SnykScanner['testProject']>>;
    try {
      summary = await this.testProject(path);
    } catch (error) {
      return failedResult(
        'snyk',
        target,
        startedAt,
        error instanceof Error ? error.message : String(error),
        [],
        (error as { failureKind?: 'timeout' | 'exit_nonzero' | 'parse_error' | 'crash' | 'service_unavailable' | 'internal' })
          .failureKind ?? 'internal'
      );
    }

    const findings: ScanFinding[] = summary.vulnerabilities.map((vulnerability) => ({
      id: vulnerability.id,
      tool: 'custom',
      severity: normaliseSeverity(vulnerability.severity),
      title: vulnerability.title,
      description: `${vulnerability.packageName}@${vulnerability.version}: ${vulnerability.title}`,
      remediation: vulnerability.fixedIn?.length
        ? `Upgrade ${vulnerability.packageName} to ${vulnerability.fixedIn.join(' or ')}`
        : undefined,
      metadata: {
        packageName: vulnerability.packageName,
        packageVersion: vulnerability.version,
        fixedIn: vulnerability.fixedIn ?? [],
        from: vulnerability.from,
      },
    }));

    return completedResult('snyk', target, startedAt, findings, {
      dependencyCount: summary.dependencyCount,
      summary: summary.summary,
    });
  }

  private transformContainerResult(data: any): ScanResult {
    return data as ScanResult;
  }

  /**
   * Scan container image
   * @private
   */
  private async scanContainer(imagePath: string): Promise<ScanResult> {
    const cliCheck = await this.checkInstalled();
    if (!cliCheck.installed) {
      throw new Error('Snyk CLI required for container scanning');
    }

    try {
      const args = ['container', 'test', imagePath, '--json'];
      if (this.orgId) args.push(`--org=${this.orgId}`);
      const stdout = await this.runCli(args, 300_000);

      return this.transformContainerResult(JSON.parse(stdout));
    } catch (error: any) {
      if (error.stdout) {
        return this.transformContainerResult(JSON.parse(error.stdout));
      }
      throw new Error(`Container scan failed: ${error.message}`);
    }
  }

  /**
   * Scan Infrastructure as Code
   * @private
   */
  private async scanIaC(path: string, type: string): Promise<ScanResult> {
    const cliCheck = await this.checkInstalled();
    if (!cliCheck.installed) {
      throw new Error('Snyk CLI required for IaC scanning');
    }

    try {
      const stdout = await this.runCli(['iac', 'test', path, '--json'], 300_000);
      return JSON.parse(stdout) as ScanResult;
    } catch (error: any) {
      if (error.stdout) return JSON.parse(error.stdout) as ScanResult;
      throw new Error(`IaC scan failed for ${path}: ${error.message}`);
    }
  }
}
