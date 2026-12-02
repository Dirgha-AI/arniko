import type { ChildProcess } from 'node:child_process';
import { spawnTool } from './toolProcess.js';
import { failedResult } from './contract.js';
import { runTool } from './execution.js';
import { scannerEnv } from './env.js';
import { SIGNALS } from './signals.js';
import { randomUUID } from 'crypto';
import { join } from 'path';
import type { ScanFinding, ScanResult, ScanTarget, ScanStatus } from '../types/index.js';

export interface PromptfooConfig {
  timeoutMs?: number;
  checks?: string[];
}

export class PromptfooScanner {
  private timeoutMs: number;
  private checks: string[];

  constructor(config: PromptfooConfig) {
    this.timeoutMs = config.timeoutMs ?? 60_000;
    this.checks = config.checks ?? [];
  }

  async run(target: ScanTarget): Promise<ScanResult> {
    const scanId = randomUUID();
    const startedAt = new Date();

    const binary = await this.resolveBinary();

    if (!binary) {
      return {
        scanId,
        status: 'skipped' as ScanStatus,
        tool: 'custom',
        target,
        findings: [],
        startedAt,
        completedAt: new Date(),
        durationMs: Date.now() - startedAt.getTime(),
        reason: 'promptfoo CLI not found; install with: npm install -g promptfoo',
      };
    }

    try {
      const run = await runTool(
        {
          tool: 'promptfoo',
          bin: binary,
          args: ['redteam', '--target', target.identifier, '--output', 'json'],
          signals: SIGNALS['promptfoo'],
          timeoutMs: this.timeoutMs,
          env: scannerEnv([
            'OPENAI_API_KEY',
            'ANTHROPIC_API_KEY',
            'GOOGLE_API_KEY',
            'PROMPTFOO_API_KEY',
          ]),
        },
        (text) => this.readDocument(text)
      );
      if (run.outcome === 'failed') {
        return failedResult('promptfoo', target, startedAt, run.reason, [], run.failureKind);
      }
      const report = this.toFindings(run.report);
      const completedAt = new Date();
      return {
        scanId,
        status: 'completed' as ScanStatus,
        tool: 'custom',
        target,
        findings: report.findings,
        startedAt,
        completedAt,
        durationMs: completedAt.getTime() - startedAt.getTime(),
        // A redteam run holds both failures and passes. A passing test is not a
        // finding, so the passes are counted here instead of being reported.
        metadata: { testsPassed: report.passed, testsFailed: report.failed },
      };
    } catch (error) {
      return {
        scanId,
        status: 'failed' as ScanStatus,
        tool: 'custom',
        target,
        findings: [],
        startedAt,
        completedAt: new Date(),
        error: error instanceof Error ? error.message : String(error),
      };
    }
  }

  /**
   * The promptfoo to run, or null when there is none, decided without going to
   * the network.
   *
   * This used to ask `npx promptfoo --version`. On a machine without promptfoo
   * that made npx resolve and install the package from the registry before it
   * could answer: four and a half seconds of a scan, spent deciding not to run a
   * scanner, with a package install as a side effect of the question. A probe
   * answers a question about this machine; it does not change it.
   *
   * So the binary is looked for where a scanner can be — the project's own
   * `node_modules/.bin` first, then `PATH` — and the same binary answers the
   * probe and runs the scan. Probing one thing and running another is how an
   * adapter reports `completed` for a tool it never started.
   */
  private async resolveBinary(): Promise<string | null> {
    const local = join(process.cwd(), 'node_modules', '.bin', 'promptfoo');
    // A binary spawned without a shell cannot run a `.cmd`, and on Windows the
    // npm-installed launchers are exactly that, so the name has to be tried.
    const onPath = process.platform === 'win32' ? ['promptfoo.cmd', 'promptfoo'] : ['promptfoo'];
    for (const candidate of [local, ...onPath]) {
      if (await this.canRun(candidate)) return candidate;
    }
    return null;
  }

  /** Spawns `<candidate> --version` and waits a bounded time for exit 0. */
  private canRun(candidate: string): Promise<boolean> {
    return new Promise((resolve) => {
      let settled = false;
      const settle = (answer: boolean) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve(answer);
      };
      let p: ChildProcess;
      try {
        p = spawnTool(candidate, ['--version'], { stdio: 'ignore' });
      } catch {
        resolve(false);
        return;
      }
      // A binary that hangs is not an available binary: two seconds is longer
      // than any version flag takes and shorter than a scan should wait.
      const timer = setTimeout(() => {
        p.kill();
        settle(false);
      }, 2_000);
      p.on('error', () => settle(false));
      p.on('exit', (code) => settle(code === 0));
    });
  }

  /**
   * The redteam report, or a thrown error.
   *
   * promptfoo writes `results` either way, and a document without that array is
   * not its report. Each result is read with `isFailure` below, which is the
   * tool's own verdict for one test.
   *
   * Its failures are per test, not per document: a probe whose provider call threw
   * arrives as a result with `error` and `success: false`, which `isFailure`
   * already counts as a finding, and `stats.errors` is that count. There is no
   * document-level failure field, so nothing else can read as a false clean.
   */
  private readDocument(stdout: string): { results: unknown[] } {
    const data = JSON.parse(stdout) as { results?: unknown };
    if (!Array.isArray(data?.results)) {
      throw new Error('promptfoo report has no `results` array');
    }
    return { results: data.results };
  }

  /** Maps a parsed redteam report onto findings, counting the passes. */
  private toFindings(report: { results: unknown[] }): {
    findings: ScanFinding[];
    passed: number;
    failed: number;
  } {
    const findings: ScanFinding[] = [];
    let passed = 0;

    for (const x of report.results) {
      const r = x as Record<string, unknown>;
      if (!isFailure(r)) {
        passed++;
        continue;
      }
      findings.push({
        id: randomUUID(),
        tool: 'custom',
        severity: r['grade'] === 'fail' ? 'high' : 'medium',
        title:
          ((r['description'] as string) ||
            ((r['test'] as Record<string, unknown>)?.['description'] as string) ||
            'Promptfoo finding'),
        description: JSON.stringify(r).slice(0, 500),
        remediation: 'See promptfoo redteam report for details.',
        metadata: { raw: r },
      } satisfies ScanFinding);
    }

    return { findings, passed, failed: findings.length };
  }
}

/**
 * Reads promptfoo's verdict for one redteam result.
 *
 * promptfoo reports a result as failed with `grade: 'fail'`, or with a boolean
 * on older shapes. Anything else passed, and a pass is not a finding.
 */
function isFailure(result: Record<string, unknown>): boolean {
  return result.grade === 'fail' || result.success === false || result.passed === false;
}

export function createPromptfooScanner(config: PromptfooConfig): PromptfooScanner {
  return new PromptfooScanner(config);
}
