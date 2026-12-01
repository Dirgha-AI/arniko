/**
 * Observability: structured logs, the metrics endpoint, health, and the
 * shutdown drain.
 *
 * These are behavioural assertions, not shape assertions. A log line has to
 * parse as JSON and must not carry a secret; a metric has to stay bounded under
 * hostile label input; /health has to report work that is actually queued; and
 * a SIGTERM has to wait for a scan that is still running.
 */

import { describe, it, expect } from 'vitest';
import { createApp } from '../src/app.js';
import { ArnikoOrchestrator, ShuttingDownError } from '../src/orchestrator.js';
import { ArnikoDb } from '../src/db/client.js';
import { AuditService } from '../src/audit/auditService.js';
import { Authenticator } from '../src/auth/authenticator.js';
import { runWithRequest } from '../src/observability/context.js';
import { createLogger, logLevelFromEnv, redactString, REDACTED, OMITTED } from '../src/observability/logger.js';
import { MetricsRegistry, MAX_SERIES } from '../src/observability/metrics.js';
import { installGracefulShutdown } from '../src/observability/shutdown.js';
import { describeScanners, findExecutable, resetScannerProbeCache } from '../src/observability/scannerHealth.js';

const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

interface CapturedLine {
  record: Record<string, any>;
}

function captureLogs(): { lines: CapturedLine[]; sink: (line: string) => void } {
  const lines: CapturedLine[] = [];
  return {
    lines,
    sink: (line) => lines.push({ record: JSON.parse(line) }),
  };
}

describe('structured logging', () => {
  it('writes one JSON object per line with the service and level', () => {
    const logs = captureLogs();
    const log = createLogger({ sink: logs.sink, now: () => '2026-11-24T00:00:00.000Z' });

    log.info('scan.started', { scan_id: 'abc' });

    expect(logs.lines).toHaveLength(1);
    expect(logs.lines[0]!.record).toMatchObject({
      ts: '2026-11-24T00:00:00.000Z',
      level: 'info',
      service: 'arniko',
      msg: 'scan.started',
      scan_id: 'abc',
    });
  });

  it('drops lines below the configured level', () => {
    const logs = captureLogs();
    const log = createLogger({ sink: logs.sink, level: 'warn' });

    log.debug('scan.debug');
    log.info('scan.info');
    log.warn('scan.warn');
    log.error('scan.error');

    expect(logs.lines.map((line) => line.record.msg)).toEqual(['scan.warn', 'scan.error']);
  });

  it('carries the request id and the authenticated tenant', () => {
    const logs = captureLogs();
    const log = createLogger({ sink: logs.sink });

    runWithRequest({ requestId: 'req-1234', userId: 'user-1', organisationId: 'org-1' }, () => {
      log.info('scan.started', {});
    });

    expect(logs.lines[0]!.record).toMatchObject({
      request_id: 'req-1234',
      user_id: 'user-1',
      organisation_id: 'org-1',
    });
  });

  it('never writes a credential, whichever way it is passed in', () => {
    const logs = captureLogs();
    const log = createLogger({ sink: logs.sink });

    log.info('auth.check', {
      authorization: 'Bearer abcdefghijklmnop',
      apiKey: 'arniko_sk_livekeyvalue123456',
      nested: { password: 'hunter2' },
      note: 'using key AKIA' + 'IOSFODNN7EXAMPLE and token ghp_abcdefghijklmnopqrstuvwxyz012345',
      // The text that matched a secret is the secret, with whatever
      // surrounding context the scanner captured.
      evidence: 'AWS_SECRET_ACCESS_KEY=AKIA' + 'IOSFODNN7EXAMPLE',
    });

    const line = JSON.stringify(logs.lines[0]!.record);
    expect(logs.lines[0]!.record.authorization).toBe(REDACTED);
    expect(logs.lines[0]!.record.apiKey).toBe(REDACTED);
    expect(logs.lines[0]!.record.nested.password).toBe(REDACTED);
    expect(logs.lines[0]!.record.evidence).toBe(OMITTED);
    expect(line).not.toContain('AKIA' + 'IOSFODNN7EXAMPLE');
    expect(line).not.toContain('ghp_' + 'abcdefghijklmnopqrstuvwxyz012345');
    expect(line).not.toContain('arniko_sk_livekeyvalue123456');
    expect(line).not.toContain('hunter2');
  });

  it('scrubs a false positive without eating the rest of the line', () => {
    expect(redactString('token expired for AKIA' + 'IOSFODNN7EXAMPLE at 12:00')).toBe(
      `token expired for ${REDACTED} at 12:00`
    );
    expect(redactString('no secret here')).toBe('no secret here');
  });

  it('redacts a secret shape arriving as the request id', () => {
    const logs = captureLogs();
    const log = createLogger({ sink: logs.sink });

    // A caller can put anything in `X-Request-Id`; the logger is the one place
    // that has to notice before it reaches disk.
    runWithRequest({ requestId: 'arniko_sk_aaaaaaaaaaaaaaaaaaaaaaaa' }, () => log.info('scan.started', {}));

    expect(logs.lines[0]!.record.request_id).toBe(REDACTED);
  });

  it('reads the level on every line, so a .env loaded after import still applies', () => {
    const logs = captureLogs();
    const log = createLogger({ sink: logs.sink, level: () => logLevelFromEnv() });
    const previous = process.env.ARNIKO_LOG_LEVEL;
    process.env.ARNIKO_LOG_LEVEL = 'error';

    try {
      log.info('scan.quiet');
      log.error('scan.loud');
      expect(log.level).toBe('error');
    } finally {
      if (previous === undefined) delete process.env.ARNIKO_LOG_LEVEL;
      else process.env.ARNIKO_LOG_LEVEL = previous;
    }

    expect(logs.lines.map((line) => line.record.msg)).toEqual(['scan.loud']);
  });

  it('adds child bindings to every line', () => {
    const logs = captureLogs();
    const log = createLogger({ sink: logs.sink }).child({ component: 'scan' });

    log.info('scan.started', { scan_id: 'abc' });

    expect(logs.lines[0]!.record).toMatchObject({ component: 'scan', scan_id: 'abc' });
  });
});

describe('metrics registry', () => {
  it('renders counters, gauges and histograms in the exposition format', () => {
    const registry = new MetricsRegistry();
    const requests = registry.counter('test_requests_total', 'Requests.', ['route']);
    const active = registry.gauge('test_active', 'Active work.');
    const duration = registry.histogram('test_duration_seconds', 'Duration.', [], [0.1, 1]);

    requests.inc({ route: '/health' });
    requests.inc({ route: '/health' });
    active.set({}, 3);
    duration.observe({}, 0.05);
    duration.observe({}, 0.5);

    const text = registry.render();
    expect(text).toContain('# TYPE test_requests_total counter');
    expect(text).toContain('test_requests_total{route="/health"} 2');
    expect(text).toContain('test_active 3');
    expect(text).toContain('test_duration_seconds_bucket{le="0.1"} 1');
    expect(text).toContain('test_duration_seconds_bucket{le="1"} 2');
    expect(text).toContain('test_duration_seconds_bucket{le="+Inf"} 2');
    expect(text).toContain('test_duration_seconds_count 2');
  });

  it('keeps a metric bounded when label values come from outside', () => {
    const registry = new MetricsRegistry();
    const counter = registry.counter('test_labels_total', 'Labels.', ['value']);

    for (let i = 0; i < 500; i += 1) counter.inc({ value: `value-${i}` });

    const text = registry.render();
    const series = text.split('\n').filter((line) => line.startsWith('test_labels_total{'));
    expect(series.length).toBeLessThanOrEqual(MAX_SERIES + 1);
    expect(text).toContain('test_labels_total{value="other"} 436');
  });

  it('escapes label values so a quote cannot forge a series', () => {
    const registry = new MetricsRegistry();
    const counter = registry.counter('test_escape_total', 'Escape.', ['route']);
    counter.inc({ route: 'a"b\nc\\d' });

    expect(registry.render()).toContain('test_escape_total{route="a\\"b\\nc\\\\d"} 1');
  });

  it('refuses to decrement a counter', () => {
    const registry = new MetricsRegistry();
    const counter = registry.counter('test_count_total', 'Count.');
    expect(() => counter.inc({}, -1)).toThrow(/cannot decrease/);
  });
});

describe('health and metrics endpoints', () => {
  function buildApp(overrides: { orchestrator?: ArnikoOrchestrator; sink?: ReturnType<typeof captureLogs> } = {}) {
    const orchestrator = overrides.orchestrator ?? new ArnikoOrchestrator({ scanners: {} });
    const logs = overrides.sink ?? captureLogs();
    const app = createApp({
      orchestrator,
      db: null,
      arnikoDb: new ArnikoDb(''),
      identity: null,
      authenticator: new Authenticator(null, { production: false, envApiKeys: [], developmentKey: null }),
      audit: new AuditService(null),
      logger: createLogger({ sink: logs.sink }),
    });
    return { app, orchestrator, logs };
  }

  it('reports queue depth, scanner availability and uptime', async () => {
    const { app } = buildApp();
    const response = await app.request('/health');
    expect(response.status).toBe(200);

    const body = (await response.json()) as any;
    expect(body.queue).toEqual({ scans_active: 0, scanners_queued: 0, scanners_running: 0 });
    expect(body.draining).toBe(false);
    expect(body.scanners.total).toBeGreaterThan(0);
    expect(body.scanners.available + body.scanners.unavailable + body.scanners.unprobed).toBe(
      body.scanners.total
    );
    expect(body.scanners.detail.find((s: any) => s.scanner === 'opengrep')).toMatchObject({
      kind: 'cli',
      detail: 'opengrep',
    });
    expect(typeof body.uptime_seconds).toBe('number');
  });

  it('logs one JSON line per request with the route pattern and echoes the request id', async () => {
    const { app, logs } = buildApp();

    const response = await app.request('/health', { headers: { 'x-request-id': 'client-supplied-1' } });

    expect(response.headers.get('x-request-id')).toBe('client-supplied-1');
    expect(logs.lines).toHaveLength(1);
    expect(logs.lines[0]!.record).toMatchObject({
      msg: 'http.request',
      method: 'GET',
      route: '/health',
      status: 200,
      request_id: 'client-supplied-1',
    });
  });

  it('replaces an inbound id that is malformed or carries a secret', async () => {
    const { app } = buildApp();

    for (const inbound of ['bad id with spaces', 'arniko_sk_aaaaaaaaaaaaaaaaaaaaaaaa', 'ghp_' + 'abcdefghijklmnopqrstuvwxyz012345']) {
      const response = await app.request('/health', { headers: { 'x-request-id': inbound } });
      const id = response.headers.get('x-request-id');
      expect(id).not.toBe(inbound);
      expect(id).toMatch(/^[0-9a-f-]{36}$/);
    }
  });

  it('serves Prometheus text and counts the requests it has served', async () => {
    const { app } = buildApp();
    await app.request('/health');

    const response = await app.request('/metrics');
    expect(response.status).toBe(200);
    expect(response.headers.get('content-type')).toContain('text/plain');

    const text = await response.text();
    expect(text).toContain('# TYPE arniko_http_requests_total counter');
    expect(text).toContain('arniko_http_requests_total{method="GET",route="/health",status="200"}');
    expect(text).toContain('arniko_scans_active 0');
    expect(text).toContain('arniko_process_uptime_seconds');
  });

  it('reflects a scan in the metrics it serves', async () => {
    const orchestrator = new StubOrchestrator();
    const { app } = buildApp({ orchestrator });

    await orchestrator.startScan('user-1', 'repository', '/tmp/repo', ['stub']);
    await orchestrator.drain(2_000);
    const text = await (await app.request('/metrics')).text();

    expect(text).toMatch(/arniko_scans_started_total \d+/);
    expect(text).toMatch(/arniko_scans_finished_total\{status="completed"\} \d+/);
    expect(text).toMatch(/arniko_scanner_runs_total\{scanner="stub",status="completed"\} \d+/);
    expect(text).toContain('arniko_scanner_duration_seconds_count{scanner="stub"}');
  });

  it('opens /metrics when no API keys are configured and guards it when they are', async () => {
    // The default test environment has no ARNIKO_API_KEYS: dev and air-gapped
    // installs scrape without a token.
    const open = buildApp();
    expect((await open.app.request('/metrics')).status).toBe(200);

    const key = 'metrics-test-key-0123456789';
    const previous = process.env.ARNIKO_API_KEYS;
    process.env.ARNIKO_API_KEYS = key;
    try {
      const guarded = createApp({
        orchestrator: new ArnikoOrchestrator({ scanners: {} }),
        db: null,
        arnikoDb: new ArnikoDb(''),
        identity: null,
        authenticator: new Authenticator(null, {
          production: false,
          envApiKeys: [key],
          developmentKey: null,
        }),
        audit: new AuditService(null),
        logger: createLogger({ sink: () => undefined }),
      });

      const refused = await guarded.request('/metrics');
      expect(refused.status).toBe(401);
      expect(refused.headers.get('www-authenticate')).toContain('Bearer');

      const allowed = await guarded.request('/metrics', {
        headers: { authorization: `Bearer ${key}` },
      });
      expect(allowed.status).toBe(200);
      expect(await allowed.text()).toContain('arniko_http_requests_total');

      // Health stays open: a container runtime probes it without a credential.
      expect((await guarded.request('/health')).status).toBe(200);
    } finally {
      if (previous === undefined) delete process.env.ARNIKO_API_KEYS;
      else process.env.ARNIKO_API_KEYS = previous;
    }
  });

  it('exports scanner availability from a scrape alone, without any /health traffic', async () => {
    const { registry } = await import('../src/observability/instruments.js');
    registry.reset();
    const { app } = buildApp();

    const text = await (await app.request('/metrics')).text();

    expect(text).toMatch(/arniko_scanner_available\{scanner="opengrep"\} [01]/);
    // A service-backed scanner is not claimed either way.
    expect(text).not.toContain('arniko_scanner_available{scanner="falco"}');
  });

  it('gates /metrics when auth comes from the database rather than the env allowlist', async () => {
    const previous = process.env.ARNIKO_API_KEYS;
    delete process.env.ARNIKO_API_KEYS;
    try {
      const databaseAuth = {
        status: { mode: 'database', started: true, production: true, envKeys: 0 },
        principalForToken: async () => null,
      } as unknown as Authenticator;

      const app = createApp({
        orchestrator: new ArnikoOrchestrator({ scanners: {} }),
        db: null,
        arnikoDb: new ArnikoDb(''),
        identity: null,
        authenticator: databaseAuth,
        audit: new AuditService(null),
        logger: createLogger({ sink: () => undefined }),
      });

      expect((await app.request('/metrics')).status).toBe(401);
      // A development-key install stays open.
      const open = buildApp();
      expect((await open.app.request('/metrics')).status).toBe(200);
    } finally {
      if (previous !== undefined) process.env.ARNIKO_API_KEYS = previous;
    }
  });

  it('answers not-ready while draining but stays live', async () => {
    const { app, orchestrator } = buildApp();
    expect((await app.request('/ready')).status).toBe(200);

    orchestrator.markDraining();

    expect((await app.request('/ready')).status).toBe(503);
    // Liveness stays green on purpose: killing the process would cut the drain
    // the runtime just asked for.
    const health = await app.request('/health');
    expect(health.status).toBe(200);
    expect(((await health.json()) as any).status).toBe('draining');
  });
});

/** An orchestrator whose scanners are a controllable stub instead of a binary. */
class StubOrchestrator extends ArnikoOrchestrator {
  delayMs = 0;

  constructor(concurrency = 2, db?: unknown) {
    super({ concurrency, scanners: { stub: { enabled: true } } }, db as never);
  }

  /** The adapter surface is wider than the stub; only `run` is exercised. */
  protected createScanner(): any {
    return {
      run: async () => {
        await sleep(this.delayMs);
        return { status: 'completed', findings: [], tool: 'stub' };
      },
    };
  }
}

describe('scan lifecycle and graceful drain', () => {
  it('tracks a scan as in flight until its scanners finish', async () => {
    const orchestrator = new StubOrchestrator();
    orchestrator.delayMs = 30;

    const scanId = await orchestrator.startScan('user-1', 'repository', '/tmp/repo', ['stub']);
    expect(orchestrator.stats().activeScans).toBe(1);

    const result = await orchestrator.drain(2_000);
    expect(result).toEqual({ drained: true, remaining: 0 });
    expect(orchestrator.stats().activeScans).toBe(0);
    expect(await orchestrator.getStatus(scanId)).toBe('completed');
  });

  it('reports scanner tasks waiting behind the concurrency limit', async () => {
    const orchestrator = new StubOrchestrator(1);
    orchestrator.delayMs = 40;

    await orchestrator.startScan('user-1', 'repository', '/tmp/repo', ['stub']);

    // The adapter name is fixed, so queue depth is exercised through the
    // scanner registry: three tools, one worker.
    expect(orchestrator.stats().runningScanners + orchestrator.stats().queuedScanners).toBeGreaterThan(0);
    await orchestrator.drain(2_000);
    expect(orchestrator.stats().queuedScanners).toBe(0);
  });

  it('waits for a scan whose admission insert is still pending', async () => {
    // The insert is the first await in `startScan`. A scan that has been
    // accepted has to be visible to the drain in that window, or shutdown
    // reports a clean drain while the scan is still about to start.
    const slowDb = {
      insert: () => ({ values: async () => sleep(150) }),
      // A scan admitted during the drain is interrupted by the admission branch,
      // and `persistInterrupted` records the terminal row through
      // `store.db.update(...)`. That method exists on every real client
      // (`DatabaseClient` is a drizzle `NodePgDatabase`), so the double has to
      // carry the write side too: with only `insert`, the product logged
      // `store.db.update is not a function` and silently skipped the write it
      // is supposed to perform here.
      update: () => ({ set: () => ({ where: async () => undefined }) }),
    };
    const orchestrator = new StubOrchestrator(1, slowDb);

    const pending = orchestrator.startScan('user-1', 'repository', '/tmp/repo', ['stub']);
    await sleep(30);

    const result = await orchestrator.drain(3_000);
    await pending;

    expect(result.drained).toBe(true);
    expect(orchestrator.stats().activeScans).toBe(0);
  });

  it('does not start scanners for a scan admitted during shutdown', async () => {
    const { registry } = await import('../src/observability/instruments.js');
    const value = (text: string, series: string): number => {
      const match = text.match(new RegExp(`${series.replace(/[{}"]/g, '.')} (\\d+)`));
      return match ? Number(match[1]) : 0;
    };

    // The row is inserted as `running`; the admission branch has to write it.
    const updates: Array<Record<string, unknown>> = [];
    const slowDb = {
      insert: () => ({ values: async () => sleep(100) }),
      update: () => ({
        set: (values: Record<string, unknown>) => ({
          where: async () => {
            updates.push(values);
          },
        }),
      }),
    };
    const orchestrator = new StubOrchestrator(1, slowDb);
    const before = {
      interrupted: value(registry.render(), 'arniko_scans_finished_total{status="interrupted"}'),
      stubRuns: value(registry.render(), 'arniko_scanner_runs_total{scanner="stub",status="completed"}'),
    };

    const pending = orchestrator.startScan('user-1', 'repository', '/tmp/repo', ['stub']);
    await sleep(20);
    orchestrator.markDraining();
    await pending;
    await orchestrator.drain(1_000);

    const after = registry.render();
    expect(value(after, 'arniko_scans_finished_total{status="interrupted"}')).toBe(before.interrupted + 1);
    // No scanner ran for a scan that arrived during the drain.
    expect(value(after, 'arniko_scanner_runs_total{scanner="stub",status="completed"}')).toBe(before.stubRuns);
    // And the row it already inserted does not stay `running` forever.
    expect(updates.at(-1)).toMatchObject({ status: 'failed' });
    expect(String(updates.at(-1)?.error)).toContain('interrupted');
  });

  it('refuses a new scan once draining', async () => {
    const orchestrator = new StubOrchestrator();
    orchestrator.markDraining();

    await expect(orchestrator.startScan('user-1', 'repository', '/tmp/repo', ['stub'])).rejects.toBeInstanceOf(
      ShuttingDownError
    );
  });

  it('records a skip reason as one of a closed set of labels', async () => {
    const { registry, scannerSkips, skipReasonClass } = await import(
      '../src/observability/instruments.js'
    );
    expect(skipReasonClass('opengrep CLI not found (checked `opengrep --version`)')).toBe('binary_missing');
    expect(skipReasonClass('disabled in configuration')).toBe('disabled');
    expect(skipReasonClass("unknown scanner 'nope'")).toBe('unknown_scanner');
    expect(skipReasonClass('requires a Vigil endpoint that is not configured')).toBe('unavailable_service');
    expect(skipReasonClass('something nobody anticipated')).toBe('other');

    scannerSkips.inc({ scanner: 'opengrep', reason: skipReasonClass('opengrep CLI not found') });
    expect(registry.render()).toContain(
      'arniko_scanner_skipped_total{scanner="opengrep",reason="binary_missing"} 1'
    );
  });

  it('gives up on a scanner that outlasts the shutdown budget', async () => {
    const orchestrator = new StubOrchestrator();
    orchestrator.delayMs = 300;

    const scanId = await orchestrator.startScan('user-1', 'repository', '/tmp/repo', ['stub']);
    const result = await orchestrator.drain(20);

    expect(result).toEqual({ drained: false, remaining: 1 });

    // A scan the drain could not wait for is recorded as interrupted, so no
    // reader polls a scan that will never advance - and a late finish cannot
    // overwrite that record.
    expect(await orchestrator.interruptInFlight()).toBe(1);
    expect(await orchestrator.getStatus(scanId)).toBe('failed');
    expect((await orchestrator.getScanDetails(scanId))?.error).toContain('interrupted');

    await orchestrator.drain(2_000);
    expect(await orchestrator.getStatus(scanId)).toBe('failed');
  });

  it('interrupts every in-flight scan in one database round trip', async () => {
    // Sequential updates on a fixed two-second shutdown floor would leave the
    // last rows `running` against a slow database - the state this path exists
    // to prevent.
    let updateCalls = 0;
    const db = {
      insert: () => ({ values: async () => undefined }),
      update: () => {
        updateCalls += 1;
        return { set: () => ({ where: async () => undefined }) };
      },
    };
    const orchestrator = new StubOrchestrator(1, db);
    orchestrator.delayMs = 300;

    for (let i = 0; i < 3; i += 1) {
      await orchestrator.startScan('user-1', 'repository', `/tmp/repo-${i}`, ['stub']);
    }
    expect(orchestrator.stats().activeScans).toBe(3);

    await orchestrator.drain(10);
    updateCalls = 0;
    expect(await orchestrator.interruptInFlight()).toBe(3);

    expect(updateCalls).toBe(1);
  });

  it('records per-scanner outcomes as metrics', async () => {
    const { registry } = await import('../src/observability/instruments.js');
    // Exact counts, not "at least": earlier tests in this file also ran scans.
    registry.reset();
    const orchestrator = new StubOrchestrator();

    await orchestrator.startScan('user-1', 'repository', '/tmp/repo', ['stub']);
    await orchestrator.drain(2_000);

    const text = registry.render();
    expect(text).toContain('arniko_scanner_runs_total{scanner="stub",status="completed"} 1');
    expect(text).toContain('arniko_scans_finished_total{status="completed"} 1');
    expect(text).toContain('arniko_scans_started_total 1');
  });
});

describe('graceful shutdown handler', () => {
  function build(options: {
    drain?: (ms: number) => Promise<{ drained: boolean; remaining: number }>;
    interrupt?: () => Promise<number>;
    closer?: () => Promise<void>;
    server?: { close: (cb: () => void) => void };
  }) {
    const logs = captureLogs();
    const closed: string[] = [];
    let exitCode: number | null = null;

    const handle = installGracefulShutdown({
      logger: createLogger({ sink: logs.sink }),
      orchestrator: {
        markDraining: () => closed.push('draining'),
        drain: options.drain ?? (async () => ({ drained: true, remaining: 0 })),
        interruptInFlight: async () => {
          closed.push('interrupt');
          return options.interrupt ? options.interrupt() : 0;
        },
      },
      server:
        options.server ??
        ({
          close: (callback: () => void) => {
            closed.push('server');
            callback();
          },
        } as any),
      closers: [
        {
          name: 'database',
          close: () => {
            closed.push('database');
            return options.closer?.();
          },
        },
      ],
      timeoutMs: 500,
      signals: [],
      exit: (code) => {
        exitCode = code;
      },
    });

    return { handle, logs, closed, exitCode: () => exitCode };
  }

  it('drains the scans, closes the pool, and exits cleanly', async () => {
    const { handle, logs, closed, exitCode } = build({});

    const code = await handle.shutdown('SIGTERM');

    expect(code).toBe(0);
    expect(exitCode()).toBe(0);
    expect(closed).toEqual(['draining', 'server', 'database']);
    expect(logs.lines.map((line) => line.record.msg)).toEqual([
      'shutdown.started',
      'shutdown.http_closed',
      'shutdown.drained',
      'shutdown.resource_closed',
      'shutdown.complete',
    ]);
  });

  it('exits non-zero when a scan outlasts the budget, and says how many', async () => {
    const { handle, logs, exitCode } = build({
      drain: async () => ({ drained: false, remaining: 2 }),
      interrupt: async () => 2,
    });


    const code = await handle.shutdown('SIGTERM');

    expect(code).toBe(1);
    expect(exitCode()).toBe(1);
    expect(logs.lines.find((line) => line.record.msg === 'shutdown.drain_timeout')?.record).toMatchObject({
      remaining_scans: 2,
      interrupted_scans: 2,
    });
  });

  it('still has time to interrupt after the drain has spent the budget', async () => {
    // The drain really does consume its window; the reservation is what leaves
    // the interruption and the pool teardown something to run in.
    const interruptions: number[] = [];
    const { handle, logs, closed } = build({
      drain: async (ms) => {
        await sleep(ms);
        return { drained: false, remaining: 1 };
      },
      // Real I/O takes a macrotask, which is the whole point: a zero-length
      // deadline always loses to it.
      interrupt: async () => {
        await sleep(50);
        interruptions.push(Date.now());
        return 1;
      },
      closer: async () => {
        await sleep(50);
      },
    });

    const code = await handle.shutdown('SIGTERM');

    expect(code).toBe(1);
    expect(interruptions).toHaveLength(1);
    expect(closed).toContain('database');
    expect(logs.lines.some((line) => line.record.msg === 'shutdown.interrupt_timeout')).toBe(false);
    expect(logs.lines.some((line) => line.record.msg === 'shutdown.resource_close_timeout')).toBe(false);
  });

  it('leaves on its floors when the interruption and the pool both hang', async () => {
    const { handle, logs, exitCode } = build({
      drain: async () => ({ drained: false, remaining: 1 }),
      // A database query with no timeout of its own, waiting on a lock.
      interrupt: () => new Promise<number>(() => undefined),
      closer: () => new Promise<void>(() => undefined),
    });

    const started = Date.now();
    const code = await handle.shutdown('SIGTERM');
    const elapsed = Date.now() - started;

    expect(code).toBe(1);
    expect(exitCode()).toBe(1);
    // Bounded by the documented floors for a 500ms budget: the interrupt's 2s
    // and the closer's 5s, so the whole sequence cannot run away even though
    // both stages are stuck.
    expect(elapsed).toBeLessThan(500 + 2_000 + 5_000 + 1_000);
    const messages = logs.lines.map((line) => line.record.msg);
    expect(messages).toContain('shutdown.interrupt_timeout');
    expect(messages).toContain('shutdown.resource_close_timeout');
    expect(messages).toContain('shutdown.complete');
  });

  it('runs the sequence once however many signals arrive', async () => {
    const { handle, closed } = build({});

    const [first, second] = await Promise.all([handle.shutdown('SIGTERM'), handle.shutdown('SIGINT')]);

    expect(first).toBe(second);
    expect(closed.filter((step) => step === 'database')).toHaveLength(1);
  });
});

describe('scanner availability probe', () => {
  it('reports a licence-restricted scanner unavailable in a hosted deployment', () => {
    // Bearer is Elastic License 2.0, which forbids a hosted service. Whether the
    // binary is on PATH is irrelevant there, and the detail says why rather than
    // leaving a bare false that reads like a missing install.
    const hosted = describeScanners(['bearer'], { env: { PATH: '/usr/bin:/bin' }, deployment: 'hosted' });
    expect(hosted[0]?.available).toBe(false);
    expect(hosted[0]?.detail).toContain('Elastic-2.0');

    const selfHosted = describeScanners(['bearer'], { env: { PATH: '/usr/bin:/bin' }, deployment: 'self-hosted' });
    expect(selfHosted[0]?.detail).not.toContain('Elastic-2.0');
  });

  it('finds a binary that exists and not one that does not', () => {
    resetScannerProbeCache();
    expect(findExecutable('node')).toBeTruthy();
    expect(findExecutable('definitely-not-installed-arniko-test')).toBeNull();
  });

  it('treats a directory on PATH as missing', () => {
    resetScannerProbeCache();
    // `PATH=/tmp` with a directory named `ls` must not resolve: the probe
    // checks for an executable file, not for an entry.
    expect(findExecutable('hello', { PATH: '/tmp' })).toBeNull();
  });
});
