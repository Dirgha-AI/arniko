import { afterAll, describe, expect, it } from 'vitest';
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { killProcessTree } from '../../src/scanners/execution.js';

const dir = mkdtempSync(join(tmpdir(), 'arniko-process-tree-'));

afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitFor(predicate: () => boolean, timeoutMs: number): Promise<void> {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    if (predicate()) return;
    await sleep(50);
  }
  throw new Error('timed out waiting for process');
}

describe('scanner process tree', () => {
  it('stops a grandchild that keeps writing after the parent is killed', async () => {
    const heartbeat = join(dir, 'heartbeat.txt');
    const script = `
      const fs = require('node:fs');
      const { spawn } = require('node:child_process');
      const heartbeat = ${JSON.stringify(heartbeat)};
      fs.writeFileSync(heartbeat, '');
      fs.appendFileSync(heartbeat, 'p');
      spawn(process.execPath, [
        '-e',
        'setInterval(() => require("node:fs").appendFileSync(process.argv[1], "c"), 100)',
        heartbeat,
      ], { stdio: 'ignore' });
      setInterval(() => {}, 1000);
    `;

    const parent = spawn(process.execPath, ['-e', script], {
      stdio: 'ignore',
      detached: process.platform !== 'win32',
      windowsHide: true,
    });

    await waitFor(() => existsSync(heartbeat), 3000);
    await waitFor(() => statSync(heartbeat).size > 0, 3000);
    killProcessTree(parent, 'SIGKILL');
    await waitFor(
      () => parent.exitCode !== null || parent.signalCode !== null,
      5000,
    );

    const afterKill = statSync(heartbeat).size;
    await sleep(700);
    const afterWait = statSync(heartbeat).size;

    expect(readFileSync(heartbeat, 'utf8')).toContain('p');
    expect(afterWait).toBe(afterKill);
  }, 15_000);
});
