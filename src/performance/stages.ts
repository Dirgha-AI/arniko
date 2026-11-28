/**
 * Stage timings for one scan.
 *
 * A scan spends its time in six places that are fixed by the code rather than
 * by its input: how long the process takes to become a scan, building the code
 * graph, running the scanners, deciding reachability, assembling the contract
 * document, and writing it out. A wall-clock total tells you none of that, so
 * this records each region separately and prints the table when asked.
 *
 * Off unless `ARNIKO_STAGES` is set. It is off by default because a scan should
 * not pay for its own instrumentation, and on for the benchmark, where a
 * regression is only visible against a budget per stage.
 *
 * The recorder is a module singleton, the way `observability/instruments.ts`
 * is: the regions it times are in three different files (the CLI, the
 * orchestrator, the graph), and passing a recorder through every constructor
 * between them would put a profiling argument in six signatures to answer a
 * question one process asks about itself.
 */

import { performance } from 'node:perf_hooks';

/** Set to `1` to print the table after every scan. */
export const STAGES_ENV = 'ARNIKO_STAGES';

export interface StageTiming {
  stage: string;
  ms: number;
  /**
   * `series` stages run one after another inside the scan and sum to less than
   * its wall clock; `overlap` stages run under `scanner_execution` and must not
   * be added to it.
   */
  kind: 'series' | 'overlap';
}

export class StageRecorder {
  private readonly entries: StageTiming[] = [];
  private readonly openTimes = new Map<string, number>();
  private enabled: boolean;

  constructor(enabled: boolean) {
    this.enabled = enabled;
  }

  get on(): boolean {
    return this.enabled;
  }

  /** Turns recording on or off for this process. */
  set(enabled: boolean): void {
    this.enabled = enabled;
  }

  /**
   * Milliseconds from process start to this call. The first call from the CLI
   * is the whole cost of becoming able to scan: node boot, then every adapter's
   * module body, then argument parsing.
   */
  sinceStart(stage: string): void {
    if (!this.enabled) return;
    this.entries.push({ stage, ms: performance.now(), kind: 'series' });
  }

  begin(stage: string): void {
    if (!this.enabled) return;
    this.openTimes.set(stage, performance.now());
  }

  end(stage: string, kind: StageTiming['kind'] = 'series'): void {
    if (!this.enabled) return;
    const started = this.openTimes.get(stage);
    if (started === undefined) return;
    this.openTimes.delete(stage);
    this.entries.push({ stage, ms: performance.now() - started, kind });
  }

  /** A region whose duration the caller already measured. */
  record(stage: string, ms: number, kind: StageTiming['kind'] = 'series'): void {
    if (!this.enabled) return;
    this.entries.push({ stage, ms, kind });
  }

  /** Time an async region and keep its value. */
  async time<T>(stage: string, fn: () => Promise<T>, kind: StageTiming['kind'] = 'series'): Promise<T> {
    if (!this.enabled) return fn();
    this.begin(stage);
    try {
      return await fn();
    } finally {
      this.end(stage, kind);
    }
  }

  timings(): StageTiming[] {
    return [...this.entries];
  }

  reset(): void {
    this.entries.length = 0;
    this.openTimes.clear();
  }

  /** The table, oldest stage first. */
  table(): string {
    const width = Math.max('STAGE'.length, ...this.entries.map((entry) => entry.stage.length));
    let out = `${'STAGE'.padEnd(width)} |        MS | KIND\n`;
    out += `${'-'.repeat(width)}-+-----------+--------\n`;
    for (const entry of this.entries) {
      out += `${entry.stage.padEnd(width)} | ${entry.ms.toFixed(1).padStart(9)} | ${entry.kind}\n`;
    }
    return out;
  }

  print(): void {
    if (!this.enabled) return;
    process.stderr.write(`\n${this.table()}`);
  }
}

function envEnabled(env: NodeJS.ProcessEnv): boolean {
  const value = (env[STAGES_ENV] ?? '').trim().toLowerCase();
  return value === '1' || value === 'true' || value === 'on' || value === 'yes';
}

export const stages = new StageRecorder(envEnabled(process.env));
