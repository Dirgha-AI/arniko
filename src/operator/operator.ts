/**
 * The reconcile loop.
 *
 * One pass reads every `ArnikoScan` in a namespace and decides, per resource,
 * whether to run now, wait, or refuse. The decision is a pure function in this
 * file's `plan()` so it can be tested without a cluster, and the effects are the
 * two patches the loop makes around a run.
 *
 * Three states are reported honestly rather than assumed:
 *
 * - A resource whose spec cannot be honoured is marked `Failed` with the reason,
 *   not skipped. A skipped resource looks like a resource that is fine.
 * - A resource left `Running` by a process that is no longer alive is marked
 *   `Failed` with `Interrupted`. Silence there would read as a scan still in
 *   progress, forever.
 * - A run that could not analyse anything is `Failed`, from `deriveOutcome`, and
 *   never `Succeeded` with a zero.
 */

import { statSync } from 'node:fs';
import { parseScanSpec, type ArnikoScanResource, type ArnikoScanStatus, type ParsedSpec } from './crd.js';
import { nextRun, type Cron } from './schedule.js';
import { conditionsFor, deriveOutcome, refusalConditions, type ScanAttempt } from './outcome.js';
import type { KubernetesClient } from './client.js';
import type { Logger } from '../observability/logger.js';

export interface OperatorOptions {
  client: KubernetesClient;
  namespace: string;
  /** Runs one scan and returns what happened. Injected so the loop can be tested. */
  scan: (spec: ParsedSpec, name: string) => Promise<ScanAttempt>;
  log: Logger;
  now?: () => Date;
}

export interface StepSummary {
  listed: number;
  ran: number;
  refused: number;
  interrupted: number;
  waiting: number;
}

type Plan =
  | { action: 'run'; spec: ParsedSpec; cron: Cron | null }
  | { action: 'wait'; reason: 'not-due' | 'suspended' | 'in-flight' | 'already-ran' }
  | { action: 'refuse'; reason: string; message: string }
  | { action: 'interrupted'; message: string };

function targetExists(path: string): boolean {
  try {
    statSync(path);
    return true;
  } catch {
    return false;
  }
}

const STALE_RUNNING = 'a previous operator process stopped while this run was in progress, so no result was recorded';

/**
 * What to do with one resource, given the time and whether this process is
 * already scanning it.
 *
 * `generation` is how a spec edit re-arms a one-shot resource: the status
 * records the generation it describes, so editing the target of a CR that has
 * already run is a new request rather than a no-op.
 */
export function plan(scan: ArnikoScanResource, options: { now: Date; inFlight: boolean }): Plan {
  const parsed = parseScanSpec(scan.spec);
  if (!parsed.ok) return { action: 'refuse', reason: parsed.reason, message: parsed.message };

  const status = scan.status;
  if (options.inFlight || status?.phase === 'Running') {
    // A run this process started is left alone. A run nobody is holding is
    // finished by a process that no longer exists.
    return options.inFlight ? { action: 'wait', reason: 'in-flight' } : { action: 'interrupted', message: STALE_RUNNING };
  }

  if (parsed.spec.suspend) return { action: 'wait', reason: 'suspended' };

  if (parsed.spec.targetType === 'repository' && !targetExists(parsed.spec.target)) {
    // A repository path this container cannot see is not a scan of an empty
    // tree. An adapter handed a missing path can complete having read nothing,
    // and that lands as a successful scan with no findings.
    return {
      action: 'refuse',
      reason: 'InvalidSpec',
      message: `spec.target '${parsed.spec.target}' does not exist in this container`,
    };
  }

  const generation = scan.metadata.generation ?? 0;
  const observed = status?.observedGeneration;

  if (!parsed.spec.cron) {
    // No schedule: one run per spec generation, then a terminal state.
    if (status && observed === generation && (status.phase === 'Succeeded' || status.phase === 'Failed')) {
      return { action: 'wait', reason: 'already-ran' };
    }
    return { action: 'run', spec: parsed.spec, cron: null };
  }

  if (!status?.lastRun) return { action: 'run', spec: parsed.spec, cron: parsed.spec.cron };

  const due = status.nextRunAt ? new Date(status.nextRunAt) : null;
  if (!due || Number.isNaN(due.getTime())) {
    // No next run recorded for a schedule that fires: treat as due rather than
    // never. A resource that never scans is the failure mode this operator is
    // most likely to produce by accident.
    return { action: 'run', spec: parsed.spec, cron: parsed.spec.cron };
  }
  if (options.now.getTime() < due.getTime()) return { action: 'wait', reason: 'not-due' };

  return { action: 'run', spec: parsed.spec, cron: parsed.spec.cron };
}

export class Operator {
  private readonly inFlight = new Set<string>();
  private readonly now: () => Date;

  constructor(private readonly options: OperatorOptions) {
    this.now = options.now ?? (() => new Date());
  }

  /** One reconcile pass over every resource in the namespace. */
  async step(): Promise<StepSummary> {
    const summary: StepSummary = { listed: 0, ran: 0, refused: 0, interrupted: 0, waiting: 0 };
    const scans = await this.options.client.listScans(this.options.namespace);
    summary.listed = scans.length;

    for (const scan of scans) {
      const name = scan.metadata.name;
      const decision = plan(scan, { now: this.now(), inFlight: this.inFlight.has(name) });

      if (decision.action === 'wait') {
        summary.waiting += 1;
        continue;
      }

      if (decision.action === 'refuse') {
        await this.recordRefusal(scan, decision.reason, decision.message);
        summary.refused += 1;
        continue;
      }

      if (decision.action === 'interrupted') {
        await this.record(scan, {
          phase: 'Failed',
          observedGeneration: scan.metadata.generation,
          nextRunAt: null,
          conditions: refusalConditions('Interrupted', decision.message, this.now()),
        });
        summary.interrupted += 1;
        continue;
      }

      await this.runOne(scan, decision.spec, decision.cron);
      summary.ran += 1;
    }

    return summary;
  }

  /**
   * Scan, then record. The `Running` patch lands before the scanners start, so a
   * run is visible while it happens and a crash leaves a trace that the next
   * pass turns into `Interrupted`.
   */
  private async runOne(scan: ArnikoScanResource, spec: ParsedSpec, cron: Cron | null): Promise<void> {
    const name = scan.metadata.name;
    const startedAt = this.now();

    this.inFlight.add(name);
    try {
      await this.options.client.patchStatus(this.options.namespace, name, {
        phase: 'Running',
        observedGeneration: scan.metadata.generation,
        ...(scan.status?.lastRun ? { lastRun: scan.status.lastRun } : {}),
        nextRunAt: scan.status?.nextRunAt ?? null,
        conditions: [
          {
            type: 'ScanSucceeded',
            status: 'Unknown',
            reason: 'ScanRunning',
            message: `a scan started at ${startedAt.toISOString()}`,
            lastTransitionTime: startedAt.toISOString(),
          },
        ],
      });
    } catch (error) {
      // Nothing was run, so nothing is claimed. The previous status stands and
      // the failure is logged: a run the cluster cannot see would be a scan
      // whose result is lost.
      this.inFlight.delete(name);
      throw error;
    }

    let attempt: ScanAttempt;
    try {
      attempt = await this.options.scan(spec, name);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      this.options.log.error('operator.scan_failed', { scan_name: name, err: error });
      await this.record(scan, {
        phase: 'Failed',
        observedGeneration: scan.metadata.generation,
        nextRunAt: cron ? this.nextRunOrNull(cron, this.now()) : null,
        conditions: refusalConditions('ScanFailed', message, this.now()),
      });
      this.inFlight.delete(name);
      return;
    } finally {
      this.inFlight.delete(name);
    }

    const finishedAt = this.now();
    const outcome = deriveOutcome(attempt);
    await this.record(scan, {
      phase: outcome.phase,
      observedGeneration: scan.metadata.generation,
      lastRun: outcome.lastRun,
      nextRunAt: cron ? this.nextRunOrNull(cron, finishedAt) : null,
      conditions: conditionsFor(outcome, finishedAt),
    });
    this.options.log.info('operator.scan_finished', {
      scan_name: name,
      phase: outcome.phase,
      reason: outcome.reason,
      findings: outcome.lastRun.findings?.total ?? null,
      analysed: outcome.lastRun.analysed,
    });
  }

  private nextRunOrNull(cron: Cron, from: Date): string | null {
    const next = nextRun(cron, from);
    if (!next) {
      // Parse time already rejected a schedule with no run, so this is a clock
      // that has moved past the horizon. Say so rather than leave the resource
      // waiting on a next run that will not arrive.
      this.options.log.warn('operator.schedule_exhausted', { expression: cron.expression });
      return null;
    }
    return next.toISOString();
  }

  private async recordRefusal(scan: ArnikoScanResource, reason: string, message: string): Promise<void> {
    const current = scan.status;
    const unchanged =
      current?.phase === 'Failed' &&
      current.conditions?.some((condition) => condition.type === 'ScanSucceeded' && condition.reason === reason);
    // Patching the same refusal on every pass would rewrite lastTransitionTime
    // forever and make a two-hour-old problem look like a new one.
    if (unchanged) return;
    this.options.log.warn('operator.refused', { scan_name: scan.metadata.name, reason, message });
    await this.record(scan, {
      phase: 'Failed',
      observedGeneration: scan.metadata.generation,
      ...(current?.lastRun ? { lastRun: current.lastRun } : {}),
      nextRunAt: null,
      conditions: refusalConditions(reason, message, this.now()),
    });
  }

  private async record(scan: ArnikoScanResource, status: ArnikoScanStatus): Promise<void> {
    await this.options.client.patchStatus(this.options.namespace, scan.metadata.name, status);
  }
}
