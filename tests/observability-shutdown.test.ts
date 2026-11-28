/**
 * SIGTERM, end to end.
 *
 * The unit tests in observability.test.ts prove the shutdown sequence; this one
 * proves the wiring: a real process, a real signal, a real scan in flight, and
 * the documented exit code. Kill semantics are the part most likely to be
 * quietly wrong, and they cannot be exercised in-process.
 */

import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { describe, it, expect } from 'vitest';

const FIXTURE = fileURLToPath(new URL('./fixtures/shutdown-child.ts', import.meta.url));

interface Run {
  code: number | null;
  stderr: string;
  records: Array<Record<string, any>>;
}

/** Runs the fixture, waits for its scan to start, sends SIGTERM, and collects the outcome. */
function runWithSignal(options: {
  scanMs: number;
  timeoutMs: number;
  hangInterrupt?: boolean;
}): Promise<Run> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['--import', 'tsx', FIXTURE], {
      env: {
        ...process.env,
        FIXTURE_SCAN_MS: String(options.scanMs),
        FIXTURE_HANG_INTERRUPT: options.hangInterrupt ? '1' : '0',
        ARNIKO_SHUTDOWN_TIMEOUT_MS: String(options.timeoutMs),
        ARNIKO_LOG_LEVEL: 'info',
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    let stderr = '';
    let signalled = false;
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error(`fixture did not start a scan in time; output was:\n${stderr}`));
    }, 20_000);

    child.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString();
      if (!signalled && stderr.includes('fixture:scan-started:')) {
        signalled = true;
        child.kill('SIGTERM');
      }
    });

    child.on('exit', (code) => {
      clearTimeout(timer);
      const records: Array<Record<string, any>> = [];
      for (const line of stderr.split('\n')) {
        const trimmed = line.trim();
        if (!trimmed.startsWith('{')) continue;
        try {
          records.push(JSON.parse(trimmed));
        } catch {
          // A non-JSON line is asserted on through `stderr` itself.
        }
      }
      resolve({ code, stderr, records });
    });
    child.on('error', (error) => {
      clearTimeout(timer);
      reject(error);
    });
  });
}

describe('SIGTERM with a scan in flight', () => {
  it('drains the scan and exits 0', async () => {
    const run = await runWithSignal({ scanMs: 1_500, timeoutMs: 15_000 });

    expect(run.code).toBe(0);

    const messages = run.records.map((record) => record.msg);
    expect(messages).toContain('shutdown.started');
    expect(messages).toContain('shutdown.http_closed');
    expect(messages).toContain('scan.finished');
    expect(messages).toContain('shutdown.drained');
    expect(messages).toContain('shutdown.complete');

    const started = run.records.find((record) => record.msg === 'shutdown.started');
    expect(started).toMatchObject({ signal: 'SIGTERM' });

    const finished = run.records.find((record) => record.msg === 'scan.finished');
    expect(finished).toMatchObject({ status: 'completed' });

    const complete = run.records.find((record) => record.msg === 'shutdown.complete');
    expect(complete).toMatchObject({ code: 0 });
  });

  it('exits 1 and records the scan as interrupted when it outlasts the budget', async () => {
    const run = await runWithSignal({ scanMs: 8_000, timeoutMs: 300 });

    expect(run.code).toBe(1);

    const interrupted = run.records.find((record) => record.msg === 'scan.interrupted');
    expect(interrupted).toBeDefined();
    expect(interrupted!.reason).toMatch(/interrupted/);

    const timeout = run.records.find((record) => record.msg === 'shutdown.drain_timeout');
    expect(timeout).toMatchObject({ interrupted_scans: 1 });

    const complete = run.records.find((record) => record.msg === 'shutdown.complete');
    expect(complete).toMatchObject({ code: 1 });
  });

  it('leaves on its budget when the interruption itself hangs', async () => {
    // The interruption writes the interrupted status through the database. If
    // that query never returns, SIGTERM must still stop the process inside its
    // budget instead of waiting for a lock that may never be released.
    const run = await runWithSignal({ scanMs: 8_000, timeoutMs: 300, hangInterrupt: true });

    expect(run.code).toBe(1);

    const messages = run.records.map((record) => record.msg);
    expect(messages).toContain('shutdown.interrupt_timeout');
    expect(messages).toContain('shutdown.complete');
  });
});
