/** SEM-RUN-078: real `scan --jobs` dispatch and its engine's parallelism. */
import { execFile } from 'node:child_process';
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { describe, expect, it, vi } from 'vitest';
import { ScanOrchestrator } from '../src/orchestrator.js';
import type { ScanResult, ScanTarget } from '../src/types/index.js';

const PROJECT_ROOT = fileURLToPath(new URL('../', import.meta.url));
const exec = promisify(execFile);

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason: unknown) => void;
  const promise = new Promise<T>((res, rej) => { resolve = res; reject = rej; });
  return { promise, resolve, reject };
}

class StubOrchestrator extends ScanOrchestrator {
  readonly started: string[] = [];
  readonly gates = new Map<string, ReturnType<typeof deferred<ScanResult>>>();
  active = 0;
  maximumActive = 0;

  protected override createScanner(tool: string, _config: unknown): { run: (_target?: ScanTarget) => Promise<ScanResult> } {
    const gate = deferred<ScanResult>();
    this.gates.set(tool, gate);
    return {
      run: async () => {
        this.started.push(tool);
        this.active += 1;
        this.maximumActive = Math.max(this.maximumActive, this.active);
        try {
          return await gate.promise;
        } finally { this.active -= 1; }
      },
    };
  }

  resolve(tool: string): void {
    this.gates.get(tool)!.resolve({
      scanId: 'stub', tool: tool as ScanResult['tool'], status: 'completed',
      target: { type: 'codebase', identifier: '.' },
      startedAt: new Date(), completedAt: new Date(), durationMs: 1, findings: [],
    });
  }
}

describe('--jobs in the real scanner dispatch', () => {
  it('bounds active scanners throughout a run and preserves declared report order', async () => {
    const orchestrator = new StubOrchestrator({ tools: ['a', 'b', 'c', 'd'], target: '.', concurrency: 4 });
    orchestrator.start();
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(orchestrator.started).toEqual(['a', 'b', 'c', 'd']);
    orchestrator.resolve('d');
    orchestrator.resolve('b');
    await new Promise((resolve) => setTimeout(resolve, 10));
    expect(orchestrator.maximumActive).toBe(4);
    orchestrator.resolve('a');
    orchestrator.resolve('c');
    for (let attempt = 0; attempt < 12000 && orchestrator.getState().status === 'running'; attempt += 1) {
      await new Promise((resolve) => setTimeout(resolve, 5));
    }
    expect(orchestrator.getState().scanners.map((entry) => entry.tool)).toEqual(['a', 'b', 'c', 'd']);
    expect(orchestrator.maximumActive).toBe(4);
  });

  it('does not let an unexpected worker throw strand the whole scan or its queue', async () => {
    const orchestrator = new StubOrchestrator({ tools: ['a', 'b', 'c'], target: '.', concurrency: 1 });
    orchestrator.start();
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(orchestrator.started).toEqual(['a']);
    expect(orchestrator.stats().queuedScanners).toBe(2);
    orchestrator.gates.get('a')!.reject(new Error('simulated worker rejection'));
    // Serial dispatch admits B only after A settles, and C only after B does.
    // Waiting for real admissions avoids counting two scanner instances as two
    // admitted workers, and does not make the test hold B while waiting for C.
    await vi.waitFor(() => expect(orchestrator.started).toEqual(['a', 'b']), { timeout: 5000, interval: 10 });
    orchestrator.resolve('b');
    await vi.waitFor(() => expect(orchestrator.started).toEqual(['a', 'b', 'c']), { timeout: 5000, interval: 10 });
    orchestrator.resolve('c');
    for (let attempt = 0; attempt < 12000 && orchestrator.getState().status === 'running'; attempt += 1) {
      await new Promise((resolve) => setTimeout(resolve, 5));
    }
    // The failed adapter is explicit. Other scanners did run and are not
    // erased; the resulting partial coverage makes the CLI inconclusive.
    expect(orchestrator.getState().status).toBe('completed');
    expect(orchestrator.getState().scanners).toMatchObject([
      { tool: 'a', status: 'failed' }, { tool: 'b', status: 'completed' }, { tool: 'c', status: 'completed' },
    ]);
    expect(orchestrator.getState().scanners[0]?.reason).toContain('simulated worker rejection');
    expect(orchestrator.stats()).toMatchObject({ queuedScanners: 0, runningScanners: 0 });
  });
});

async function runCli(argv: string[], target: string): Promise<{ code: number; stdout: string; stderr: string }> {
  try {
    const result = await exec(process.execPath, [join(PROJECT_ROOT, 'node_modules/tsx/dist/cli.mjs'), join(PROJECT_ROOT, 'src/cli.ts'), ...argv], {
      cwd: target,
      env: {
        ...process.env,
        PATH: `${target}:${process.env.PATH ?? ''}`,
        ARNIKO_HOME: join(target, '.arniko-home'),
        ARNIKO_CONFIG: join(target, 'missing-config.json'),
        ARNIKO_DATABASE_URL: '',
        DATABASE_URL: '',
        NO_COLOR: '1',
      },
      timeout: 15_000,
    });
    return { code: 0, ...result };
  } catch (error) {
    const e = error as { code?: number; stdout: string; stderr: string; message: string };
    if (e.code === undefined) throw new Error(JSON.stringify(e));
    return { code: e.code, stdout: e.stdout, stderr: e.stderr };
  }
}

describe('scan --jobs reaches the engine', () => {
  it('accepts a limit above the former adapter cap and renders that same integer', async () => {
    const target = mkdtempSync(join(tmpdir(), 'arniko-cli-jobs-'));
    try {
      const engine = join(target, 'opengrep');
      writeFileSync(engine, `#!/bin/sh\nif [ "$1" = "--version" ]; then echo 2.0.0; exit 0; fi\nfor arg in "$@"; do printf '%s\\n' "$arg"; done > '${join(target, 'args')}'\nprintf '%s\\n' '{"results":[],"errors":[],"paths":{"scanned":["app.js"]}}'\n`);
      chmodSync(engine, 0o755);
      writeFileSync(join(target, 'app.js'), 'const answer = 42;\n');
      const result = await runCli(['scan', '--tools', 'opengrep', '--no-graph', '--jobs', '4'], target);
      expect(result.stderr).not.toContain('unknown option');
      expect(result.code, result.stderr).toBe(0);
      const argv = readFileSync(join(target, 'args'), 'utf8').split('\n');
      expect(argv[argv.indexOf('--jobs') + 1]).toBe('4');
    } finally { rmSync(target, { recursive: true, force: true }); }
  }, 30_000);

  it.each(['0', '-1', '1.5', 'NaN', 'Infinity'])(
    'refuses invalid jobs before starting an engine (%s)',
    async (value) => {
      const target = mkdtempSync(join(tmpdir(), 'arniko-cli-jobs-invalid-'));
      try {
        writeFileSync(join(target, 'app.js'), 'const answer = 42;\n');
        const result = await runCli(['scan', '--tools', 'opengrep', '--jobs', value], target);
        expect(result.code, `${result.stderr}\n${result.stdout}`).toBe(3);
        expect(result.stderr).toContain('--jobs');
        expect(result.stderr).not.toContain('Unknown option');
      } finally { rmSync(target, { recursive: true, force: true }); }
    },
    15_000,
  );

  it('rejects a missing value without consuming the next option', async () => {
    const target = mkdtempSync(join(tmpdir(), 'arniko-cli-jobs-missing-'));
    try {
      writeFileSync(join(target, 'app.js'), 'const answer = 42;\n');
      const result = await runCli(['scan', '--jobs', '--tools', 'opengrep'], target);
      expect(result.code, `${result.stderr}\n${result.stdout}`).toBe(3);
      expect(result.stderr).toContain('--jobs');
      expect(result.stderr).not.toContain('Unknown option');
    } finally { rmSync(target, { recursive: true, force: true }); }
  }, 15_000);
});
