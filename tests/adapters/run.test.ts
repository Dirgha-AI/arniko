import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { CODEX_ARGS } from '../../src/adapters/codex.js';
import { AgentRequestError, runAgent } from '../../src/adapters/run.js';
import { AGENT_RUN_SCHEMA, LIMITS, type AgentRequest, type AgentSandbox } from '../../src/adapters/types.js';
import { capturedArgs, hostSandbox, installFakeAgent, type FakeAgent } from './fixture.js';

const agents: FakeAgent[] = [];

function fake(scenario = 'ok'): FakeAgent {
  const agent = installFakeAgent(scenario);
  agents.push(agent);
  return agent;
}

afterEach(() => {
  for (const agent of agents.splice(0)) agent.cleanup();
});

function request(agent: FakeAgent, overrides: Partial<AgentRequest> = {}): AgentRequest {
  return {
    agent: 'codex',
    workspace: agent.workspace,
    prompt: 'Review this repository for risky code.',
    ...overrides,
  };
}

function options(agent: FakeAgent, overrides: Record<string, unknown> = {}) {
  return {
    root: agent.root,
    scratchRoot: agent.scratchRoot,
    env: agent.env,
    now: () => new Date('2026-12-05T00:00:00.000Z'),
    sandbox: hostSandbox(),
    ...overrides,
  } as Parameters<typeof runAgent>[1];
}

function digest(text: string): string {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

describe('a dry run', () => {
  it('reports the plan and starts nothing, not even the version probe', async () => {
    const agent = fake();
    const result = await runAgent(request(agent, { dryRun: true }), options(agent));

    expect(result.status).toBe('dry-run');
    expect(result.executed).toBe(false);
    expect(result.scratchDir).toBeNull();
    if (result.status !== 'dry-run') throw new Error('unreachable');
    expect(result.plan.binary).toBe('codex');
    expect(result.plan.args).toEqual([...CODEX_ARGS]);
    expect(result.plan.cwd).toBe(realpathSync(agent.workspace));
    expect(result.plan.stdin.sha256).toBe(digest('Review this repository for risky code.'));
    expect(result.plan.stdin.bytes).toBe(Buffer.byteLength('Review this repository for risky code.'));
    expect(result.plan.scratchDir).toBeNull();
    expect('findings' in result).toBe(false);

    expect(existsSync(agent.capture)).toBe(false);
    expect(existsSync(agent.marker)).toBe(false);
    expect(existsSync(agent.scratchRoot)).toBe(false);
  });

  it('does not need the binary to exist', async () => {
    const agent = fake();
    const empty = path.join(agent.base, 'empty-bin');
    mkdirSync(empty);
    const env = { ...agent.env, PATH: empty };
    const result = await runAgent(request(agent, { dryRun: true }), options(agent, { env }));

    expect(result.status).toBe('dry-run');
    expect(existsSync(agent.marker)).toBe(false);
  });

  it('skips a planned adapter instead of inventing an invocation', async () => {
    const agent = fake();
    const result = await runAgent(request(agent, { agent: 'claude-code', dryRun: true }), options(agent));

    expect(result.status).toBe('skipped');
    if (result.status !== 'skipped') throw new Error('unreachable');
    expect(result.skipReason).toBe('policy_excluded');
    expect(result.reason).toContain('planned adapter');
    expect(result.reason).toContain('no binary was started');
    expect(existsSync(agent.marker)).toBe(false);
    expect(existsSync(agent.scratchRoot)).toBe(false);
  });
});

describe('a reference run', () => {
  it('captures both streams and a record, and keeps the prompt out of argv', async () => {
    const agent = fake();
    const prompt = 'Review this repository for risky code.';
    const result = await runAgent(request(agent), options(agent));

    expect(result.status).toBe('ran');
    expect(result.executed).toBe(true);
    if (result.status !== 'ran') throw new Error('unreachable');
    expect(result.finalMessage).toBe('Repo contains 2 risky areas.');
    expect(result.record.schema).toBe(AGENT_RUN_SCHEMA);
    expect(result.record.version).toBe('codex-cli 9.9.9');
    expect(result.record.status).toBe('ran');
    expect(result.record.failureKind).toBeNull();
    expect(result.record.reason).toBeNull();
    expect(result.record.startedAt).toBe('2026-12-05T00:00:00.000Z');
    expect(result.record.prompt).toEqual({ bytes: Buffer.byteLength(prompt), sha256: digest(prompt) });
    expect('findings' in result).toBe(false);
    expect('findings' in result.record).toBe(false);

    expect(result.stdout).toContain('"turn.completed"');
    expect(result.stderr).toContain('progress: reading repository');
    expect(readFileSync(path.join(result.scratchDir, 'stdout.log'), 'utf8')).toBe(result.stdout);
    expect(readFileSync(path.join(result.scratchDir, 'stderr.log'), 'utf8')).toBe(result.stderr);
    expect(JSON.parse(readFileSync(path.join(result.scratchDir, 'run.json'), 'utf8'))).toEqual(result.record);

    // The agent read a copy, and the copy is gone. Only the evidence remains.
    expect(result.record.sandbox.backend).toBe('test-host');
    expect(result.record.sandbox.network).toBe('none');
    expect(existsSync(path.join(result.scratchDir, 'workspace'))).toBe(false);

    const invocations = capturedArgs(agent.capture);
    expect(invocations).toHaveLength(2);
    expect(invocations[0]).toEqual(['--version']);
    expect(invocations[1]).toEqual([...CODEX_ARGS]);
    expect(invocations[1]?.join(' ')).not.toContain('risky code');
    expect(readFileSync(`${agent.capture}.stdin`, 'utf8')).toBe(prompt);
  });

  it('takes the last answer when the agent writes two', async () => {
    const agent = fake('two-messages');
    const result = await runAgent(request(agent), options(agent));
    expect(result.status).toBe('ran');
    if (result.status !== 'ran') throw new Error('unreachable');
    expect(result.finalMessage).toBe('second answer');
  });

  it('passes a multiline prompt and shell metacharacters literally on stdin', async () => {
    const agent = fake();
    const prompt = 'Review this.\n$(touch pwned); `touch pwned` && echo %PATH%\nDone.';
    const result = await runAgent(request(agent, { prompt }), options(agent));

    expect(result.status).toBe('ran');
    expect(readFileSync(`${agent.capture}.stdin`, 'utf8')).toBe(prompt);
    expect(existsSync(path.join(agent.workspace, 'pwned'))).toBe(false);
    expect(existsSync(path.join(agent.base, 'pwned'))).toBe(false);
  });
});

describe('a run that did not happen', () => {
  it('skips when the binary is not on PATH, and creates no scratch directory', async () => {
    const agent = fake();
    const empty = path.join(agent.base, 'empty-bin');
    mkdirSync(empty);
    const result = await runAgent(request(agent), options(agent, { env: { ...agent.env, PATH: empty } }));

    expect(result.status).toBe('skipped');
    if (result.status !== 'skipped') throw new Error('unreachable');
    expect(result.skipReason).toBe('binary_missing');
    expect(result.reason).toContain('codex --version');
    expect(result.scratchDir).toBeNull();
    expect(existsSync(agent.scratchRoot)).toBe(false);
  });

  it('skips when the version probe exits non-zero, naming the probe', async () => {
    const agent = fake('no-version');
    const result = await runAgent(request(agent), options(agent));

    expect(result.status).toBe('skipped');
    if (result.status !== 'skipped') throw new Error('unreachable');
    expect(result.skipReason).toBe('binary_missing');
    expect(result.reason).toContain('codex --version exited 1');
    expect(result.reason).toContain('cannot start');
    expect(existsSync(agent.scratchRoot)).toBe(false);
  });

  it('refuses a workspace outside the run root', async () => {
    const agent = fake();
    const outside = path.join(agent.base, 'outside');
    mkdirSync(outside);

    await expect(runAgent(request(agent, { workspace: outside }), options(agent))).rejects.toThrow(
      /outside the run root/
    );
    expect(existsSync(agent.scratchRoot)).toBe(false);
  });
});

describe('a run that failed', () => {
  it('fails on a non-zero exit and records the code and the error line', async () => {
    const agent = fake('nonzero');
    const result = await runAgent(request(agent), options(agent));

    expect(result.status).toBe('failed');
    if (result.status !== 'failed') throw new Error('unreachable');
    expect(result.failureKind).toBe('exit_nonzero');
    expect(result.reason).toContain('code 3');
    expect(result.reason).toContain('agent exited badly');
    expect(result.record?.exitCode).toBe(3);
    expect(result.record?.status).toBe('failed');
    expect(result.finalMessage).toBeNull();
  });

  it('fails when the agent reports its own failed turn on exit 0', async () => {
    const agent = fake('turn-failed');
    const result = await runAgent(request(agent), options(agent));

    expect(result.status).toBe('failed');
    if (result.status !== 'failed') throw new Error('unreachable');
    expect(result.failureKind).toBe('internal');
    expect(result.reason).toContain('turn.failed');
    expect(result.reason).toContain('model refused');
    expect(result.record?.exitCode).toBe(0);
    expect(result.record?.reason).toContain('model refused');
  });

  it('fails on an error event even when the stream also completed', async () => {
    const agent = fake('error-event');
    const result = await runAgent(request(agent), options(agent));

    expect(result.status).toBe('failed');
    if (result.status !== 'failed') throw new Error('unreachable');
    expect(result.reason).toContain('stream interrupted');
  });

  it('fails when the stream ends without a terminal event', async () => {
    const agent = fake('no-terminal');
    const result = await runAgent(request(agent), options(agent));

    expect(result.status).toBe('failed');
    if (result.status !== 'failed') throw new Error('unreachable');
    expect(result.failureKind).toBe('parse_error');
    expect(result.reason).toContain('turn.completed');
  });

  it('fails on output that is not JSON Lines', async () => {
    const agent = fake('garbage');
    const result = await runAgent(request(agent), options(agent));

    expect(result.status).toBe('failed');
    if (result.status !== 'failed') throw new Error('unreachable');
    expect(result.failureKind).toBe('parse_error');
    expect(result.reason).toContain('line 1 is not JSON');
  });

  it('fails on an empty stream rather than calling it an empty answer', async () => {
    const agent = fake('silent');
    const result = await runAgent(request(agent), options(agent));

    expect(result.status).toBe('failed');
    if (result.status !== 'failed') throw new Error('unreachable');
    expect(result.failureKind).toBe('parse_error');
    expect(result.reason).toContain('written no output');
  });

  it('stops a run past the output cap', async () => {
    const agent = fake('huge');
    const result = await runAgent(request(agent), options(agent, { maxOutputBytes: 1_024 }));

    expect(result.status).toBe('failed');
    if (result.status !== 'failed') throw new Error('unreachable');
    expect(result.failureKind).toBe('internal');
    expect(result.reason).toContain('more than 1024 bytes');
    expect(result.record?.stdout.bytes).toBe(0);
  });

  it('kills a run past its timeout and records the clock', async () => {
    const agent = fake('hang');
    const started = Date.now();
    const result = await runAgent(request(agent, { timeoutMs: 1_000 }), options(agent));

    expect(result.status).toBe('failed');
    if (result.status !== 'failed') throw new Error('unreachable');
    expect(result.failureKind).toBe('timeout');
    expect(result.record?.timedOut).toBe(true);
    expect(result.record?.reason).toContain('timed out');
    expect(Date.now() - started).toBeGreaterThanOrEqual(900);
    expect(result.scratchDir).not.toBeNull();
  });
});

describe('a sandbox that did not work', () => {
  it('reports an unavailable backend as adapter_error, before any process starts', async () => {
    const agent = fake();
    let executed = false;
    const missing: AgentSandbox = {
      backend: 'no-namespaces',
      async available() {
        return {
          ok: false,
          backend: 'no-namespaces',
          reason: 'this host cannot create a network namespace',
          limits: { cpu: false, memory: false },
        };
      },
      async execute() {
        executed = true;
        throw new Error('the sandbox must not be asked to run');
      },
    };

    const result = await runAgent(request(agent), options(agent, { sandbox: missing }));

    expect(result.status).toBe('failed');
    if (result.status !== 'failed') throw new Error('unreachable');
    expect(result.failureKind).toBe('adapter_error');
    expect(result.executed).toBe(false);
    expect(result.scratchDir).toBeNull();
    expect(result.record).toBeNull();
    expect(result.reason).toContain('no-namespaces');
    expect(result.reason).toContain('network namespace');
    expect(executed).toBe(false);
    expect(existsSync(agent.marker)).toBe(false);
    expect(existsSync(agent.scratchRoot)).toBe(false);
  });

  it('reports bubblewrap\'s own setup failure as adapter_error, not a missing binary', async () => {
    const agent = fake();
    const broken: AgentSandbox = {
      backend: 'bubblewrap',
      async available() {
        return { ok: true, backend: 'bubblewrap', limits: { cpu: true, memory: true } };
      },
      async execute() {
        return {
          stdout: '',
          stderr: "bwrap: Can't mount proc on /newroot/proc: Permission denied\n",
          exitCode: 1,
          signal: null,
          timedOut: false,
          durationMs: 4,
        };
      },
    };

    const result = await runAgent(request(agent), options(agent, { sandbox: broken }));

    expect(result.status).toBe('failed');
    if (result.status !== 'failed') throw new Error('unreachable');
    expect(result.failureKind).toBe('adapter_error');
    expect(result.executed).toBe(false);
    expect(result.reason).toContain('bubblewrap could not start');
    expect(result.reason).toContain('Permission denied');
    expect(result.scratchDir).toBeNull();
    expect(existsSync(agent.marker)).toBe(false);
  });

  it('records the limits the platform could not enforce as null', async () => {
    const agent = fake();
    const noLimits: AgentSandbox = {
      ...hostSandbox(),
      backend: 'bubblewrap',
      async available() {
        return { ok: true, backend: 'bubblewrap', limits: { cpu: false, memory: false } };
      },
    };

    const result = await runAgent(request(agent), options(agent, { sandbox: noLimits }));

    expect(result.status).toBe('ran');
    if (result.status !== 'ran') throw new Error('unreachable');
    expect(result.record.sandbox.cpuSeconds).toBeNull();
    expect(result.record.sandbox.addressSpaceBytes).toBeNull();
  });
});

describe('the request is data', () => {
  const refused = ['command', 'args', 'argv', 'shell', 'env', 'cwd', 'binary', 'script'];

  for (const field of refused) {
    it(`refuses "${field}"`, async () => {
      const agent = fake();
      const hostile = { ...request(agent), [field]: 'rm -rf /' } as unknown as AgentRequest;
      await expect(runAgent(hostile, options(agent))).rejects.toThrow(
        `agent request field "${field}" is not allowed`
      );
      expect(existsSync(agent.marker)).toBe(false);
    });
  }

  it('refuses an agent that is not on the allowlist', async () => {
    const agent = fake();
    const unknown = { ...request(agent), agent: 'arbitrary-binary' } as unknown as AgentRequest;
    await expect(runAgent(unknown, options(agent))).rejects.toThrow(/not on the allowlist/);
  });

  it('refuses a prompt past the byte cap', async () => {
    const agent = fake();
    const prompt = 'x'.repeat(LIMITS.promptBytes + 1);
    await expect(runAgent(request(agent, { prompt }), options(agent))).rejects.toThrow(/prompt limit/);
  });

  it('refuses a prompt with a NUL character', async () => {
    const agent = fake();
    await expect(runAgent(request(agent, { prompt: 'a\0b' }), options(agent))).rejects.toThrow(
      /NUL/
    );
  });

  it('refuses an empty prompt, a relative workspace and a non-boolean dryRun', async () => {
    const agent = fake();
    await expect(runAgent(request(agent, { prompt: '' }), options(agent))).rejects.toThrow(
      /non-empty prompt/
    );
    await expect(runAgent(request(agent, { workspace: '.' }), options(agent))).rejects.toThrow(
      /must be absolute/
    );
    const dry = { ...request(agent), dryRun: 'yes' } as unknown as AgentRequest;
    await expect(runAgent(dry, options(agent))).rejects.toThrow(/dryRun must be a boolean/);
  });

  it('refuses a timeout outside its bounded range', async () => {
    const agent = fake();
    for (const timeoutMs of [999, 1_800_001, 1_000.5]) {
      await expect(runAgent(request(agent, { timeoutMs }), options(agent))).rejects.toThrow(
        /timeoutMs must be an integer/
      );
    }
  });

  it('refuses a malformed run id and an output cap outside its range', async () => {
    const agent = fake();
    await expect(runAgent(request(agent), options(agent, { id: 'Bad_ID' }))).rejects.toThrow(/run id/);
    await expect(runAgent(request(agent), options(agent, { maxOutputBytes: 10 }))).rejects.toThrow(
      /maxOutputBytes/
    );
  });

  it('refuses to reuse a scratch directory, so a retry cannot double-apply', async () => {
    const agent = fake();
    const first = await runAgent(request(agent), options(agent, { id: 'run-one' }));
    expect(first.status).toBe('ran');

    await expect(runAgent(request(agent), options(agent, { id: 'run-one' }))).rejects.toThrow(
      /already has a scratch directory/
    );
  });

  it('fails loudly when the scratch root cannot be created', async () => {
    const agent = fake();
    const notADirectory = path.join(agent.base, 'not-a-directory');
    writeFileSync(notADirectory, 'x');

    await expect(
      runAgent(request(agent), options(agent, { scratchRoot: notADirectory }))
    ).rejects.toThrow(/could not create the scratch root/);
  });

  it('raises a named error type for a refused request', async () => {
    const agent = fake();
    await expect(runAgent(request(agent, { prompt: '' }), options(agent))).rejects.toBeInstanceOf(
      AgentRequestError
    );
  });
});
