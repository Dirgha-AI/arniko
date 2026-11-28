/**
 * A process that starts a scan and waits for a signal.
 *
 * Used by tests/observability-shutdown.test.ts, which sends a real SIGTERM to a
 * real process running the real orchestrator and shutdown handler. The scanner
 * is a stub with a controllable delay: the point under test is the drain, not
 * an external binary.
 */

import { ArnikoOrchestrator } from '../../src/orchestrator.js';
import { logger } from '../../src/observability/logger.js';
import { installGracefulShutdown, shutdownTimeoutFromEnv } from '../../src/observability/shutdown.js';

const scanMs = Number(process.env.FIXTURE_SCAN_MS ?? '2000');
/** Simulates a database query that never returns, during the interruption step. */
const hangInterrupt = process.env.FIXTURE_HANG_INTERRUPT === '1';

const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

class FixtureOrchestrator extends ArnikoOrchestrator {
  constructor() {
    super({ concurrency: 1, scanners: { stub: { enabled: true } } });
  }

  /** The adapter surface is wider than the stub; only `run` is exercised. */
  protected createScanner(): any {
    return {
      run: async () => {
        await sleep(scanMs);
        return { status: 'completed', findings: [], tool: 'stub' };
      },
    };
  }
}

const orchestrator = new FixtureOrchestrator();

// Installed before the scan starts, so the parent cannot send a signal into the
// window between the marker line and a registered handler.
if (hangInterrupt) {
  // A dependency whose query waits on a lock forever: the shutdown sequence has
  // to leave on its own budget rather than wait for it.
  Object.assign(orchestrator, {
    interruptInFlight: () => new Promise<number>(() => undefined),
  });
}

installGracefulShutdown({
  logger,
  orchestrator,
  server: {
    close: (callback: () => void) => {
      callback();
      return undefined;
    },
  },
  timeoutMs: shutdownTimeoutFromEnv(),
  closers: [],
});

const scanId = await orchestrator.startScan('fixture-user', 'repository', '/tmp/fixture', ['stub']);

// The parent test waits for this line before sending the signal, so the signal
// always arrives with a scan in flight.
process.stderr.write(`fixture:scan-started:${scanId}\n`);
