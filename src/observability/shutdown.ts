/**
 * Graceful shutdown on SIGTERM and SIGINT.
 *
 * A container orchestrator sends SIGTERM and then kills the process after a
 * grace period. Without a handler, the default is to exit immediately: a scan
 * in flight is cut off mid-run, its row stays `running` forever, and the
 * database pool is torn down under whatever queries were open.
 *
 * This handler does four things in order, and each one is visible in the log:
 *
 * 1. it marks the process as draining, so `/ready` answers 503 and a new scan
 *    is refused with 503 instead of being accepted and never run;
 * 2. it closes the HTTP listener, so no new connection is accepted, while
 *    requests already being served are allowed to finish;
 * 3. it waits for the orchestrator's in-flight scans, bounded by the timeout;
 * 4. it closes the database pools.
 *
 * A second signal exits at once with code 1. It is the escape hatch for a drain
 * that will not finish, and it is handled here rather than left to the default
 * action: a listener registered with `once` is removed as it runs, so a repeat
 * delivery would kill the process before the first stage had written its line.
 */

import type { Logger } from './logger.js';

export interface DrainResult {
  /** True when every in-flight scan finished before the timeout. */
  drained: boolean;
  /** Scans still running when the timeout expired. */
  remaining: number;
}

/** The part of the orchestrator the shutdown path needs. */
export interface Drainable {
  markDraining(): void;
  drain(timeoutMs: number): Promise<DrainResult>;
  /**
   * Records whatever the timeout left running as interrupted, and returns the
   * count. Optional so a caller can supply a drain without one.
   */
  interruptInFlight?(reason?: string): Promise<number>;
}

/** The part of an HTTP server the shutdown path needs. */
export interface CloseableServer {
  close(callback: (error?: Error) => void): unknown;
  closeIdleConnections?(): void;
  closeAllConnections?(): void;
}

/** A resource to release after the scans have drained. */
export interface Closable {
  name: string;
  close(): void | Promise<void>;
}

export interface ShutdownOptions {
  logger: Logger;
  orchestrator: Drainable;
  server?: CloseableServer;
  closers?: Closable[];
  /** Total budget for the HTTP grace and the scan drain. Defaults to 30s. */
  timeoutMs?: number;
  /** Defaults to setting the exit code and letting the process end. */
  exit?: (code: number) => void;
  /** Defaults to SIGTERM and SIGINT. */
  signals?: NodeJS.Signals[];
}

export interface ShutdownHandle {
  /** Runs the shutdown sequence once; the exit code is in the result. */
  shutdown(signal: string): Promise<number>;
  /** Removes the signal listeners. For tests and for embedding code. */
  dispose(): void;
}

/** How much of the budget an in-flight HTTP request may keep. */
const HTTP_GRACE_CAP_MS = 10_000;

/**
 * Fixed allowance for each stage after the drain.
 *
 * These are not measured against what is left of the budget. On a drain timeout
 * the budget is spent, so anything that inherited the remainder would get a
 * zero-length deadline and lose to the first database write — the interruption
 * would report nothing and the pool teardown would never be awaited. The drain
 * owns the budget; cleanup owns these two numbers; the hard stop bounds the
 * total.
 */
const INTERRUPT_FLOOR_MS = 2_000;
const CLOSE_FLOOR_MS = 5_000;

/**
 * Awaits `work`, but not past `ms`.
 *
 * Every await in the sequence needs this: a database query with no timeout of
 * its own waits on a lock indefinitely, and a budget the process cannot enforce
 * is not a budget. The loser of the race keeps running in the background, which
 * is fine — the process is about to exit.
 */
async function within<T>(work: Promise<T>, ms: number, onTimeout: () => void): Promise<T | 'timeout'> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const guard = new Promise<'timeout'>((resolve) => {
    timer = setTimeout(() => {
      onTimeout();
      resolve('timeout');
    }, Math.max(0, ms));
    timer.unref?.();
  });
  const result = await Promise.race([work, guard]);
  if (timer) clearTimeout(timer);
  return result;
}

function defaultExit(code: number): void {
  process.exitCode = code;
  // If a handle nobody closed holds the loop open, do not hang the operator's
  // restart: leave shortly after the work is done either way.
  const timer = setTimeout(() => process.exit(code), 1_500);
  timer.unref();
}

function closeHttpServer(server: CloseableServer | undefined, graceMs: number): Promise<void> {
  if (!server) return Promise.resolve();
  return new Promise<void>((resolve) => {
    let settled = false;
    const done = (): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve();
    };
    const timer = setTimeout(() => {
      // Requests still running after the grace period are stuck; cut the
      // sockets so the drain can proceed, and let the log say so.
      server.closeAllConnections?.();
      done();
    }, Math.max(0, graceMs));

    try {
      server.close(() => done());
    } catch {
      done();
    }
    // Keep-alive connections with no request in flight would otherwise hold
    // `close()` open for the whole grace period.
    server.closeIdleConnections?.();
  });
}

export function installGracefulShutdown(options: ShutdownOptions): ShutdownHandle {
  const logger = options.logger.child({ component: 'shutdown' });
  const timeoutMs = options.timeoutMs ?? 30_000;
  const exit = options.exit ?? defaultExit;
  const signals = options.signals ?? ['SIGTERM', 'SIGINT'];
  let running: Promise<number> | null = null;

  const run = async (signal: string): Promise<number> => {
    const startedAt = Date.now();
    const deadline = startedAt + timeoutMs;
    const remaining = (): number => Math.max(0, deadline - Date.now());

    logger.info('shutdown.started', { signal, timeout_ms: timeoutMs });
    options.orchestrator.markDraining();

    // The last line of defence, and the only deadline measured against the
    // whole sequence: the budget, plus the fixed allowance for the stages that
    // run after it. A stage that hangs despite its own deadline cannot hold the
    // process past this.
    const hardStopAt =
      timeoutMs + INTERRUPT_FLOOR_MS + CLOSE_FLOOR_MS * (options.closers?.length ?? 0) + 1_000;
    const hardStop = setTimeout(() => {
      logger.error('shutdown.hard_timeout', { timeout_ms: timeoutMs, hard_stop_ms: hardStopAt });
      exit(1);
    }, hardStopAt);
    hardStop.unref();

    await closeHttpServer(options.server, Math.min(remaining(), HTTP_GRACE_CAP_MS));
    logger.info('shutdown.http_closed', { elapsed_ms: Date.now() - startedAt });

    let drain: DrainResult = { drained: true, remaining: 0 };
    try {
      drain = await options.orchestrator.drain(remaining());
    } catch (error) {
      logger.error('shutdown.drain_failed', { err: error });
      drain = { drained: false, remaining: -1 };
    }

    if (drain.drained) {
      logger.info('shutdown.drained', { elapsed_ms: Date.now() - startedAt });
    } else {
      // A scan that outlives the budget is interrupted, not abandoned: it is
      // recorded as failed with the reason, so no reader polls a scan that will
      // never advance.
      let interrupted = 0;
      try {
        const result = await within(
          options.orchestrator.interruptInFlight?.() ?? Promise.resolve(0),
          INTERRUPT_FLOOR_MS,
          () => logger.error('shutdown.interrupt_timeout', { floor_ms: INTERRUPT_FLOOR_MS })
        );
        interrupted = result === 'timeout' ? 0 : result;
      } catch (error) {
        logger.error('shutdown.interrupt_failed', { err: error });
      }
      logger.warn('shutdown.drain_timeout', {
        remaining_scans: drain.remaining,
        interrupted_scans: interrupted,
        timeout_ms: timeoutMs,
      });
    }

    for (const closer of options.closers ?? []) {
      try {
        const result = await within(
          Promise.resolve(closer.close()),
          CLOSE_FLOOR_MS,
          () => logger.error('shutdown.resource_close_timeout', { resource: closer.name, floor_ms: CLOSE_FLOOR_MS })
        );
        if (result !== 'timeout') logger.info('shutdown.resource_closed', { resource: closer.name });
      } catch (error) {
        logger.error('shutdown.resource_close_failed', { resource: closer.name, err: error });
      }
    }

    clearTimeout(hardStop);
    const code = drain.drained ? 0 : 1;
    logger.info('shutdown.complete', { signal, code, elapsed_ms: Date.now() - startedAt });
    exit(code);
    return code;
  };

  const shutdown = (signal: string): Promise<number> => {
    if (running) {
      // Second signal: stop waiting.
      logger.warn('shutdown.forced', { signal });
      exit(1);
      return running;
    }
    running = run(signal);
    return running;
  };

  const handlers = new Map<NodeJS.Signals, () => void>();
  for (const signal of signals) {
    const handler = (): void => {
      void shutdown(signal);
    };
    handlers.set(signal, handler);
    process.on(signal, handler);
  }

  return {
    shutdown,
    dispose: () => {
      for (const [signal, handler] of handlers) process.off(signal, handler);
      handlers.clear();
    },
  };
}

/** The budget from `ARNIKO_SHUTDOWN_TIMEOUT_MS`, defaulting to 30s. */
export function shutdownTimeoutFromEnv(env: NodeJS.ProcessEnv = process.env): number {
  const parsed = Number(env.ARNIKO_SHUTDOWN_TIMEOUT_MS);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : 30_000;
}
