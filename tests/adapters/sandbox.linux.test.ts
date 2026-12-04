/**
 * The sandbox, enforced by a real bubblewrap on a host that can start one.
 *
 * These are the claims the sandbox exists for, so they are proven against the
 * kernel rather than a double: an agent cannot write to the host, cannot see a
 * network beyond loopback, cannot outlive its clock, and never leaves a copy of
 * the target behind. Every test here says why it skipped on a host without
 * namespaces instead of reading a missing backend as a pass.
 */

import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { runAgent } from '../../src/adapters/run.js';
import {
  bubblewrapSandbox,
  disposeWorkspace,
  prepareWorkspace,
} from '../../src/adapters/sandbox.js';
import type { AgentRequest, AgentRunnerOptions, ProcessShape, SandboxExecution } from '../../src/adapters/types.js';
import { installFakeAgent, sandboxUsable, type FakeAgent } from './fixture.js';

const usable = sandboxUsable();
if (!usable.ok) {
  console.warn(`[adapter sandbox] skipped, this host cannot start bubblewrap: ${usable.reason}`);
}

const agents: FakeAgent[] = [];
const dirs: string[] = [];

function fake(scenario = 'ok'): FakeAgent {
  const agent = installFakeAgent(scenario);
  agents.push(agent);
  return agent;
}

function temp(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'arniko-sandbox-linux-'));
  dirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const agent of agents.splice(0)) agent.cleanup();
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function request(agent: FakeAgent, overrides: Partial<AgentRequest> = {}): AgentRequest {
  return {
    agent: 'codex',
    workspace: agent.workspace,
    prompt: 'Review this repository for risky code.',
    ...overrides,
  };
}

function options(agent: FakeAgent, overrides: Partial<AgentRunnerOptions> = {}): AgentRunnerOptions {
  return {
    root: agent.root,
    scratchRoot: agent.scratchRoot,
    env: agent.env,
    now: () => new Date('2026-12-05T00:00:00.000Z'),
    ...overrides,
  };
}

async function execute(
  request: Partial<SandboxExecution> & Pick<SandboxExecution, 'command' | 'args'>
): Promise<ProcessShape> {
  return bubblewrapSandbox().execute({
    workspace: null,
    env: process.env,
    stdin: '',
    timeoutMs: 20_000,
    maxOutputBytes: 64 * 1024,
    network: 'none',
    limits: { cpuSeconds: 60, addressSpaceBytes: null },
    ...request,
  });
}

describe.skipIf(!usable.ok)('the disposable sandbox', () => {
  it('runs the agent and removes the copy afterwards', async () => {
    const agent = fake('ok');
    const result = await runAgent(request(agent), options(agent));

    expect(result.status).toBe('ran');
    if (result.status !== 'ran') throw new Error('unreachable');
    expect(result.record.sandbox.backend).toBe('bubblewrap');
    expect(result.record.sandbox.network).toBe('none');
    expect(result.record.sandbox.copyBytes).toBe(0);
    expect(existsSync(path.join(result.scratchDir, 'workspace'))).toBe(false);
    expect(existsSync(path.join(result.scratchDir, 'run.json'))).toBe(true);
  });

  it('removes the copy when the agent fails', async () => {
    const agent = fake('nonzero');
    const result = await runAgent(request(agent), options(agent));

    expect(result.status).toBe('failed');
    if (result.status !== 'failed') throw new Error('unreachable');
    expect(result.failureKind).toBe('exit_nonzero');
    expect(result.scratchDir).not.toBeNull();
    expect(existsSync(path.join(result.scratchDir!, 'workspace'))).toBe(false);
    expect(result.record?.sandbox.network).toBe('none');
  });

  it('kills a run past its clock and still removes the copy', async () => {
    const agent = fake('hang');
    const started = Date.now();
    const result = await runAgent(request(agent, { timeoutMs: 1_000 }), options(agent));

    expect(result.status).toBe('failed');
    if (result.status !== 'failed') throw new Error('unreachable');
    expect(result.failureKind).toBe('timeout');
    expect(Date.now() - started).toBeGreaterThanOrEqual(900);
    expect(existsSync(path.join(result.scratchDir!, 'workspace'))).toBe(false);
  }, 30_000);

  it('starts the version probe inside the same sandbox', async () => {
    const agent = fake('no-version');
    const result = await runAgent(request(agent), options(agent));

    expect(result.status).toBe('skipped');
    if (result.status !== 'skipped') throw new Error('unreachable');
    expect(result.skipReason).toBe('binary_missing');
    expect(result.reason).toContain('codex --version');
    expect(existsSync(agent.scratchRoot)).toBe(false);
  });
});

describe.skipIf(!usable.ok)('what the sandbox refuses', () => {
  it('sees no network beyond loopback', async () => {
    const source = temp();
    const copy = path.join(temp(), 'copy');
    const prepared = prepareWorkspace(source, copy);
    expect(prepared.ok).toBe(true);

    const shape = await execute({
      command: process.execPath,
      args: ['-e', "console.log(Object.keys(require('os').networkInterfaces()).join(','))"],
      workspace: copy,
    });
    expect(shape.spawnError).toBeUndefined();
    expect(shape.exitCode).toBe(0);
    const names = shape.stdout.trim().split(',').filter(Boolean);
    expect(names.length).toBeGreaterThan(0);
    expect(names.every((name) => name === 'lo')).toBe(true);
    disposeWorkspace(copy);
  });

  it('cannot write to the host, and can write to the copy', async () => {
    const agent = fake();
    const source = temp();
    writeFileSync(path.join(source, 'keep.txt'), 'original');
    const copy = path.join(temp(), 'copy');
    const prepared = prepareWorkspace(source, copy);
    expect(prepared.ok).toBe(true);
    const hostFile = path.join(agent.base, 'escaped.txt');
    const script = [
      "const fs=require('fs');const out={};",
      "try{fs.writeFileSync(process.argv[1],'x');out.host='wrote'}catch(e){out.host=e.code}",
      "try{fs.writeFileSync('probe.txt','x');out.work='wrote'}catch(e){out.work=e.code}",
      'console.log(JSON.stringify(out))',
    ].join('');

    const shape = await execute({
      command: process.execPath,
      args: ['-e', script, hostFile],
      workspace: copy,
    });

    expect(shape.exitCode).toBe(0);
    const answer = JSON.parse(shape.stdout.trim()) as { host: string; work: string };
    expect(answer.host).not.toBe('wrote');
    expect(answer.work).toBe('wrote');
    expect(existsSync(hostFile)).toBe(false);
    expect(existsSync(path.join(copy, 'probe.txt'))).toBe(true);

    // The copy is disposable; the original never learned about the write.
    expect(disposeWorkspace(copy)).toEqual({ ok: true });
    expect(existsSync(path.join(source, 'probe.txt'))).toBe(false);
    expect(existsSync(path.join(source, 'keep.txt'))).toBe(true);
  });

  it('applies a CPU limit when the platform can set one', async () => {
    if (!usable.limits.cpu) return;
    const copy = path.join(temp(), 'copy');
    const prepared = prepareWorkspace(temp(), copy);
    expect(prepared.ok).toBe(true);

    const started = Date.now();
    const shape = await execute({
      command: process.execPath,
      args: ['-e', 'for (;;) {}'],
      workspace: copy,
      timeoutMs: 15_000,
      limits: { cpuSeconds: 1, addressSpaceBytes: null },
    });
    // The wall clock was not what stopped it: RLIMIT_CPU was.
    expect(shape.timedOut).toBe(false);
    expect(shape.signal !== null || shape.exitCode !== 0).toBe(true);
    expect(Date.now() - started).toBeLessThan(10_000);
    disposeWorkspace(copy);
  });
});
