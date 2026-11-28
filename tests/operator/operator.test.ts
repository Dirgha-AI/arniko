/**
 * One reconcile pass, against a fake API and a fake scanner.
 *
 * The assertions are on the patches, because the patch is the only thing a
 * cluster sees. A scan that failed must leave a status that says so, and must
 * not leave one that reads as a finished scan with nothing in it.
 */

import { describe, expect, it, vi } from 'vitest';
import { Operator, plan } from '../../src/operator/operator.js';
import type { ArnikoScanResource, ArnikoScanStatus } from '../../src/operator/crd.js';
import type { ScanAttempt } from '../../src/operator/outcome.js';
import type { KubernetesClient } from '../../src/operator/client.js';
import type { ScannerReport } from '../../src/types/index.js';

const log = { debug() {}, info() {}, warn() {}, error() {}, child() { return log; } };

const NOW = new Date('2026-11-24T10:00:00.000Z');

function resource(over: Partial<ArnikoScanResource> & { spec?: unknown; status?: ArnikoScanStatus } = {}): ArnikoScanResource {
  return {
    apiVersion: 'arniko.dirgha.ai/v1alpha1',
    kind: 'ArnikoScan',
    metadata: { name: 'app-scan', namespace: 'security', generation: 1 },
    spec: { target: process.cwd(), tools: ['opengrep'] },
    ...over,
  };
}

const report = (tool: string, status: ScannerReport['status'], findings = 0): ScannerReport => ({
  tool,
  status,
  durationMs: 100,
  findings,
});

const attempt = (over: Partial<ScanAttempt> = {}): ScanAttempt => ({
  scanId: 'scan-1',
  status: 'completed',
  scanners: [report('opengrep', 'completed')],
  findings: [],
  startedAt: new Date('2026-11-24T09:59:59.000Z'),
  completedAt: NOW,
  durationMs: 1000,
  ...over,
});

function harness(scans: ArnikoScanResource[], run: () => Promise<ScanAttempt>) {
  const patches: Array<{ namespace: string; name: string; status: ArnikoScanStatus }> = [];
  const client: KubernetesClient = {
    listScans: vi.fn(async () => scans),
    patchStatus: vi.fn(async (namespace: string, name: string, status: ArnikoScanStatus) => {
      patches.push({ namespace, name, status });
    }),
    whoAmI: vi.fn(async () => 'ok'),
  };
  const scan = vi.fn(async () => run());
  const operator = new Operator({ client, namespace: 'security', scan, log: log as never, now: () => NOW });
  return { operator, patches, scan, client };
}

describe('Operator.step — a run that worked', () => {
  it('marks the resource running, then records a completed scan', async () => {
    const { operator, patches, scan } = harness([resource()], async () => attempt());

    const summary = await operator.step();

    expect(summary).toMatchObject({ listed: 1, ran: 1, waiting: 0 });
    expect(scan).toHaveBeenCalledTimes(1);
    expect(patches.map((patch) => patch.status.phase)).toEqual(['Running', 'Succeeded']);

    const final = patches[1]!.status;
    expect(final.observedGeneration).toBe(1);
    expect(final.lastRun!.findings).toEqual({ total: 0, bySeverity: {} });
    expect(final.lastRun!.analysed).toBe(true);
    expect(final.conditions?.find((condition) => condition.type === 'ScanSucceeded')).toMatchObject({
      status: 'True',
      reason: 'ScanCompleted',
    });
    // A one-shot resource has nothing further scheduled.
    expect(final.nextRunAt).toBeNull();
  });
});

describe('Operator.step — a run that did not work', () => {
  it('records a failed scan as failed, with the error and no false zero', async () => {
    const { operator, patches } = harness([resource()], async () =>
      attempt({
        status: 'failed',
        error: 'opengrep could not run: binary missing from PATH',
        scanners: [report('opengrep', 'failed')],
      })
    );

    await operator.step();

    const final = patches[1]!.status;
    expect(final.phase).toBe('Failed');
    expect(final.lastRun!.findings).toBeNull();
    expect(final.lastRun!.analysed).toBe(false);
    expect(final.lastRun!.error).toContain('binary missing from PATH');
    expect(final.conditions?.find((condition) => condition.type === 'ScanSucceeded')).toMatchObject({
      status: 'False',
      reason: 'NothingAnalysed',
    });
  });

  it('records a scan whose scanners all failed as failed, even when the run said completed', async () => {
    const { operator, patches } = harness([resource()], async () =>
      attempt({ status: 'completed', scanners: [report('opengrep', 'skipped'), report('trivy', 'failed')] })
    );

    await operator.step();

    const final = patches[1]!.status;
    expect(final.phase).toBe('Failed');
    expect(final.lastRun!.findings).toBeNull();
    expect(final.conditions?.[0]!.reason).toBe('NothingAnalysed');
  });

  it('records an exception from the scan as a failed phase rather than leaving it running', async () => {
    const { operator, patches } = harness([resource()], async () => {
      throw new Error('the orchestrator exited');
    });

    await operator.step();

    expect(patches).toHaveLength(2);
    const final = patches[1]!.status;
    expect(final.phase).toBe('Failed');
    expect(final.lastRun).toBeUndefined();
    expect(final.conditions?.[0]).toMatchObject({ status: 'False', reason: 'ScanFailed' });
    expect(final.conditions?.[0]!.message).toBe('the orchestrator exited');
  });

  it('does not run a scan when the Running patch itself is refused', async () => {
    const scans = [resource()];
    const scan = vi.fn(async () => attempt());
    const client: KubernetesClient = {
      listScans: vi.fn(async () => scans),
      patchStatus: vi.fn(async () => {
        throw new Error('forbidden');
      }),
      whoAmI: vi.fn(async () => 'ok'),
    };
    const operator = new Operator({ client, namespace: 'security', scan, log: log as never, now: () => NOW });

    await expect(operator.step()).rejects.toThrow(/forbidden/);
    // Nothing was scanned, so there is no result to lose. A run whose record
    // cannot be written is not a run that happened.
    expect(scan).not.toHaveBeenCalled();
  });
});

describe('Operator.step — a second run is reported on its own', () => {
  it('records a failed second run with no leftover lastRun from the first', async () => {
    const first = {
      phase: 'Succeeded' as const,
      observedGeneration: 1,
      lastRun: {
        scanId: 'scan-0',
        startedAt: NOW.toISOString(),
        completedAt: NOW.toISOString(),
        durationMs: 10,
        findings: { total: 2, bySeverity: { high: 2 } },
        analysed: true,
        scanners: { completed: 1, skipped: 0, failed: 0 },
      },
      nextRunAt: NOW.toISOString(),
    };
    const { operator, patches } = harness(
      [
        resource({
          spec: { target: process.cwd(), schedule: '0 * * * *' },
          status: { ...first, nextRunAt: new Date(NOW.getTime() - 60_000).toISOString() },
        }),
      ],
      async () => {
        throw new Error('the scanner binary is missing');
      }
    );

    await operator.step();

    const final = patches[patches.length - 1]!.status;
    expect(final.phase).toBe('Failed');
    // The previous run's findings are gone from the record of this one. If the
    // patch were a merge, they would survive and the resource would show two
    // findings for a run that examined nothing.
    expect(final.lastRun).toBeUndefined();
    expect(final.conditions?.[0]).toMatchObject({ status: 'False', reason: 'ScanFailed' });
  });
});

describe('Operator.step — resources it will not scan', () => {
  it('marks an invalid spec failed with the reason and scans nothing', async () => {
    const { operator, patches, scan } = harness([resource({ spec: { targetType: 'repository' } })], async () => attempt());

    const summary = await operator.step();

    expect(summary.refused).toBe(1);
    expect(scan).not.toHaveBeenCalled();
    expect(patches).toHaveLength(1);
    expect(patches[0]!.status.phase).toBe('Failed');
    expect(patches[0]!.status.conditions?.[0]).toMatchObject({ status: 'False', reason: 'InvalidSpec' });
    expect(patches[0]!.status.conditions?.[0]!.message).toMatch(/spec.target is required/);
  });

  it('refuses a target the container cannot see, naming the path', async () => {
    // An adapter given a missing path can complete having read an empty tree, and
    // that lands as a successful scan with no findings.
    const { operator, patches, scan } = harness(
      [resource({ spec: { target: '/srv/sources/does-not-exist' } })],
      async () => attempt()
    );

    const summary = await operator.step();

    expect(summary.refused).toBe(1);
    expect(scan).not.toHaveBeenCalled();
    expect(patches[0]!.status.conditions?.[0]).toMatchObject({ reason: 'InvalidSpec' });
    expect(patches[0]!.status.conditions?.[0]!.message).toContain('/srv/sources/does-not-exist');
  });

  it('leaves a suspended resource alone entirely', async () => {
    const { operator, patches, scan } = harness(
      [resource({ spec: { target: process.cwd(), suspend: true } })],
      async () => attempt()
    );

    const summary = await operator.step();

    expect(summary.waiting).toBe(1);
    expect(scan).not.toHaveBeenCalled();
    expect(patches).toHaveLength(0);
  });

  it('marks a run left running by a dead process as interrupted, and does not run another', async () => {
    const { operator, patches, scan } = harness(
      [resource({ status: { phase: 'Running', observedGeneration: 1 } })],
      async () => attempt()
    );

    const summary = await operator.step();

    expect(summary.interrupted).toBe(1);
    expect(scan).not.toHaveBeenCalled();
    expect(patches[0]!.status.phase).toBe('Failed');
    expect(patches[0]!.status.conditions?.[0]).toMatchObject({ reason: 'Interrupted' });
  });

  it('does not re-run a one-shot resource whose generation already has a result', async () => {
    const { operator, patches, scan } = harness(
      [resource({ status: { phase: 'Succeeded', observedGeneration: 1 } })],
      async () => attempt()
    );

    const summary = await operator.step();

    expect(summary.waiting).toBe(1);
    expect(scan).not.toHaveBeenCalled();
    expect(patches).toHaveLength(0);
  });

  it('runs again when the spec generation moved', async () => {
    const { operator, patches, scan } = harness(
      [resource({ metadata: { name: 'app-scan', generation: 2 }, status: { phase: 'Succeeded', observedGeneration: 1 } })],
      async () => attempt()
    );

    await operator.step();

    expect(scan).toHaveBeenCalledTimes(1);
    expect(patches[1]!.status.observedGeneration).toBe(2);
  });

  it('waits for a scheduled run that is not due, and schedules the next one after running', async () => {
    const future = new Date(NOW.getTime() + 60 * 60_000).toISOString();
    const waiting = harness(
      [
        resource({
          spec: { target: process.cwd(), schedule: '0 * * * *' },
          status: {
            phase: 'Succeeded',
            observedGeneration: 1,
            nextRunAt: future,
            lastRun: {
              scanId: 'scan-0',
              startedAt: NOW.toISOString(),
              completedAt: NOW.toISOString(),
              durationMs: 10,
              findings: null,
              analysed: false,
              scanners: { completed: 0, skipped: 0, failed: 0 },
            },
          },
        }),
      ],
      async () => attempt()
    );

    expect((await waiting.operator.step()).waiting).toBe(1);
    expect(waiting.scan).not.toHaveBeenCalled();

    const due = harness(
      [
        resource({
          spec: { target: process.cwd(), schedule: '0 * * * *' },
          status: {
            phase: 'Succeeded',
            observedGeneration: 1,
            nextRunAt: new Date(NOW.getTime() - 60_000).toISOString(),
            lastRun: {
              scanId: 'scan-0',
              startedAt: NOW.toISOString(),
              completedAt: NOW.toISOString(),
              durationMs: 10,
              findings: { total: 0, bySeverity: {} },
              analysed: true,
              scanners: { completed: 1, skipped: 0, failed: 0 },
            },
          },
        }),
      ],
      async () => attempt()
    );

    await due.operator.step();
    expect(due.scan).toHaveBeenCalledTimes(1);
    expect(due.patches[1]!.status.nextRunAt).toBe(new Date(NOW.getTime() + 60 * 60_000).toISOString());
  });

  it('runs a scheduled resource that has never run', async () => {
    const { operator, scan } = harness(
      [resource({ spec: { target: process.cwd(), schedule: '0 3 * * *' } })],
      async () => attempt()
    );

    await operator.step();
    expect(scan).toHaveBeenCalledTimes(1);
  });

  it('fails the pass when the list itself fails, so a broken operator is not a quiet one', async () => {
    const client: KubernetesClient = {
      listScans: vi.fn(async () => {
        throw new Error('answered 403');
      }),
      patchStatus: vi.fn(async () => undefined),
      whoAmI: vi.fn(async () => 'ok'),
    };
    const operator = new Operator({
      client,
      namespace: 'security',
      scan: vi.fn(async () => attempt()),
      log: log as never,
      now: () => NOW,
    });

    await expect(operator.step()).rejects.toThrow(/403/);
  });
});

describe('plan', () => {
  it('reads a spec it cannot honour as a refusal, not as nothing to do', () => {
    const result = plan(resource({ spec: {} }), { now: NOW, inFlight: false });
    expect(result).toMatchObject({ action: 'refuse', reason: 'InvalidSpec' });
  });

  it('does not treat a resource as due when this process is already scanning it', () => {
    const result = plan(resource(), { now: NOW, inFlight: true });
    expect(result).toMatchObject({ action: 'wait', reason: 'in-flight' });
  });
});
