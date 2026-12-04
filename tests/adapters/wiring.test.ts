/**
 * The adapter port inside a scan.
 *
 * The port itself is covered by `run.test.ts`; this file asserts the wiring
 * decisions: off unless config says otherwise, the deterministic scanners stay
 * the source of truth, and an agent's message arrives as an advisory with the
 * run that supports it - never as a finding and never as a scan verdict.
 */

import { createHash } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { CODEX_ARGS } from '../../src/adapters/codex.js';
import { ADAPTER_PROMPT, ADVISORY_SCHEMA } from '../../src/adapters/wiring.js';
import { AGENT_RUN_SCHEMA } from '../../src/adapters/types.js';
import { ScanOrchestrator, type ArnikoConfig, type ScanResult } from '../../src/orchestrator.js';
import { installFakeAgent, sandboxUsable, type FakeAgent } from './fixture.js';

const agents: FakeAgent[] = [];

const sandbox = sandboxUsable();
if (!sandbox.ok) {
  console.warn(`[adapter wiring] skipped, this host cannot run the sandbox: ${sandbox.reason}`);
}

function fake(scenario = 'ok'): FakeAgent {
  const agent = installFakeAgent(scenario);
  agents.push(agent);
  return agent;
}

afterEach(() => {
  vi.unstubAllEnvs();
  for (const agent of agents.splice(0)) agent.cleanup();
});

/**
 * A scanner that completes with one finding and never starts a process.
 *
 * The wiring tests are about the optional advisory, so the deterministic side
 * is pinned rather than read from the host: the same scan must report this
 * finding whether an agent runs or not.
 */
class StubScannerOrchestrator extends ScanOrchestrator {
  protected createScanner(tool: string): { run(): Promise<unknown> } | null {
    if (tool !== 'deterministic') return null;
    return {
      run: async () => ({
        status: 'completed',
        findings: [
          {
            tool: 'deterministic',
            severity: 'high',
            title: 'SQL injection in a query',
            description: 'attacker input reaches a query',
            location: { file: 'src/query.ts', line: 12 },
            ruleId: 'sql-injection',
          },
        ],
        metadata: {},
      }),
    };
  }
}

function config(adapters?: ArnikoConfig['adapters']): ArnikoConfig {
  return {
    concurrency: 1,
    scanners: { deterministic: { enabled: true } },
    ...(adapters ? { adapters } : {}),
  };
}

function enabled(agent: FakeAgent, overrides: Partial<ArnikoConfig['adapters']> = {}) {
  return {
    enabled: true,
    agents: ['codex'],
    scratchRoot: agent.scratchRoot,
    ...overrides,
  } satisfies NonNullable<ArnikoConfig['adapters']>;
}

async function scan(
  orchestrator: ScanOrchestrator,
  target: string,
  targetType: 'repository' | 'container' = 'repository'
): Promise<ScanResult> {
  const scanId = await orchestrator.startScan('user-1', targetType, target, ['deterministic']);
  for (let attempt = 0; attempt < 400; attempt += 1) {
    if (await orchestrator.isComplete(scanId)) {
      const details = await orchestrator.getScanDetails(scanId);
      if (details) return details;
    }
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  throw new Error('the scan did not finish');
}

function digest(text: string): string {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

describe('the adapter port is off by default', () => {
  it('runs no agent and records no advisory when config does not enable it', async () => {
    const agent = fake();
    const orchestrator = new StubScannerOrchestrator(config());

    const result = await scan(orchestrator, agent.workspace);

    expect(result.status).toBe('completed');
    expect(result.findings).toHaveLength(1);
    expect(result.advisories).toBeUndefined();
    expect(existsSync(agent.marker)).toBe(false);
    expect(existsSync(agent.scratchRoot)).toBe(false);
  });
});

describe.skipIf(!sandbox.ok)('an enabled adapter', () => {
  it('keeps the scanner findings and records one advisory with its provenance', async () => {
    const agent = fake();
    vi.stubEnv('PATH', agent.env.PATH ?? '');
    vi.stubEnv('ARNIKO_FAKE_AGENT_SCENARIO', 'ok');
    vi.stubEnv('ARNIKO_FAKE_AGENT_CAPTURE', agent.capture);
    vi.stubEnv('ARNIKO_FAKE_AGENT_MARKER', agent.marker);
    vi.stubEnv('ARNIKO_FAKE_AGENT_ECHO', '1');

    const orchestrator = new StubScannerOrchestrator(config(enabled(agent)));
    const result = await scan(orchestrator, agent.workspace);

    // The deterministic scanner is the source of truth. Its finding is still
    // there, and the agent's sentence never became one.
    expect(result.status).toBe('completed');
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]?.ruleId).toBe('sql-injection');
    expect(JSON.stringify(result.findings)).not.toContain('Repo contains');

    // The scanner report accounts for the deterministic scanner only. An agent
    // is not a scanner and does not appear in that list.
    expect(result.scanners.map((report) => report.tool)).toEqual(['deterministic']);

    expect(result.advisories).toHaveLength(1);
    const advisory = result.advisories![0]!;
    expect(advisory.schema).toBe(ADVISORY_SCHEMA);
    expect(advisory.agent).toBe('codex');
    expect(advisory.status).toBe('ran');
    expect(advisory.executed).toBe(true);
    expect(advisory.finalMessage).toBe('Repo contains 2 risky areas.');
    expect(advisory.reason).toBeNull();

    expect(advisory.provenance.source).toBe('agent-adapter');
    expect(advisory.provenance.kind).toBe('advisory');
    expect(advisory.provenance.contributesFindings).toBe(false);
    expect(advisory.provenance.binary).toBe('codex');
    expect(advisory.provenance.argv).toEqual([...CODEX_ARGS]);
    expect(advisory.provenance.version).toBe('codex-cli 9.9.9');
    expect(advisory.provenance.runId).toBe(`${result.scanId}-codex`);
    expect(advisory.provenance.prompt).toEqual({
      bytes: Buffer.byteLength(ADAPTER_PROMPT),
      sha256: digest(ADAPTER_PROMPT),
    });
    expect(advisory.provenance.scratchDir).toBe(
      path.join(agent.scratchRoot, `${result.scanId}-codex`)
    );

    // The record the advisory cites is on disk and agrees with it.
    const record = JSON.parse(
      readFileSync(path.join(advisory.provenance.scratchDir!, 'run.json'), 'utf8')
    );
    expect(record.schema).toBe(AGENT_RUN_SCHEMA);
    expect(record.id).toBe(advisory.provenance.runId);
    expect(record.prompt.sha256).toBe(digest(ADAPTER_PROMPT));
    expect(record.binary).toBe('codex');
    expect(record.sandbox.backend).toBe('bubblewrap');
    expect(record.sandbox.network).toBe('none');
    expect(advisory.provenance.sandbox).toEqual({
      backend: 'bubblewrap',
      network: 'none',
      cpuSeconds: record.sandbox.cpuSeconds,
      addressSpaceBytes: record.sandbox.addressSpaceBytes,
    });

    // The fixed argv ran, and the prompt was not one of its arguments. The fake
    // echoes what it received, because the sandbox's host mount is read-only.
    const events = readFileSync(path.join(result.advisories![0]!.provenance.scratchDir!, 'stdout.log'), 'utf8')
      .split(/\r?\n/)
      .filter((line) => line.trim().length > 0)
      .map((line) => JSON.parse(line) as { type?: string; args?: string[]; stdin?: string });
    const echoed = events.find((event) => event.type === 'echo');
    expect(echoed?.args).toEqual([...CODEX_ARGS]);
    expect(echoed?.args?.join(' ')).not.toContain('Review this workspace');
    expect(echoed?.stdin).toBe(ADAPTER_PROMPT);
    expect(existsSync(path.join(advisory.provenance.scratchDir!, 'workspace'))).toBe(false);
  });

  it('does not let a failing agent change the scan verdict or the findings', async () => {
    const agent = fake('turn-failed');
    vi.stubEnv('PATH', agent.env.PATH ?? '');
    vi.stubEnv('ARNIKO_FAKE_AGENT_SCENARIO', 'turn-failed');
    vi.stubEnv('ARNIKO_FAKE_AGENT_CAPTURE', agent.capture);
    vi.stubEnv('ARNIKO_FAKE_AGENT_MARKER', agent.marker);

    const orchestrator = new StubScannerOrchestrator(config(enabled(agent)));
    const result = await scan(orchestrator, agent.workspace);

    expect(result.status).toBe('completed');
    expect(result.findings).toHaveLength(1);
    expect(result.advisories).toHaveLength(1);
    expect(result.advisories![0]!.status).toBe('failed');
    expect(result.advisories![0]!.reason).toContain('turn.failed');
    expect(result.error).toBeUndefined();
  });
});

describe('a refused request starts nothing', () => {
  it('refuses an id that is not on the allowlist', async () => {
    const agent = fake();
    const orchestrator = new StubScannerOrchestrator(
      config(enabled(agent, { agents: ['arbitrary-binary'] }))
    );

    const result = await scan(orchestrator, agent.workspace);

    expect(result.advisories).toHaveLength(1);
    expect(result.advisories![0]!.agent).toBe('arbitrary-binary');
    expect(result.advisories![0]!.status).toBe('refused');
    expect(result.advisories![0]!.executed).toBe(false);
    expect(result.advisories![0]!.reason).toContain('not on the allowlist');
    expect(result.advisories![0]!.reason).toContain('codex, claude-code, grok-build');
    expect(existsSync(agent.marker)).toBe(false);
    expect(existsSync(agent.scratchRoot)).toBe(false);
  });

  it('refuses a config field that names a command, before any process is considered', async () => {
    const agent = fake();
    const hostile = {
      enabled: true,
      agents: ['codex'],
      scratchRoot: agent.scratchRoot,
      command: 'rm -rf /',
      shell: true,
      binary: '/bin/sh',
    } as unknown as ArnikoConfig['adapters'];
    const orchestrator = new StubScannerOrchestrator(config(hostile));

    const result = await scan(orchestrator, agent.workspace);

    expect(result.status).toBe('completed');
    expect(result.advisories).toHaveLength(1);
    expect(result.advisories![0]!.status).toBe('refused');
    expect(result.advisories![0]!.reason).toContain('"binary"');
    expect(result.advisories![0]!.reason).toContain('"command"');
    expect(result.advisories![0]!.reason).toContain('"shell"');
    expect(result.advisories![0]!.reason).toContain('the allowlist owns the binary');
    expect(existsSync(agent.marker)).toBe(false);
    expect(existsSync(agent.scratchRoot)).toBe(false);
  });

  it('skips a planned adapter instead of inventing its argv', async () => {
    const agent = fake();
    const orchestrator = new StubScannerOrchestrator(
      config(enabled(agent, { agents: ['claude-code'] }))
    );

    const result = await scan(orchestrator, agent.workspace);

    expect(result.advisories![0]!.status).toBe('skipped');
    expect(result.advisories![0]!.executed).toBe(false);
    expect(result.advisories![0]!.reason).toContain('planned adapter');
    expect(existsSync(agent.marker)).toBe(false);
  });

  it('skips an agent for a target that has no code workspace', async () => {
    const agent = fake();
    const orchestrator = new StubScannerOrchestrator(config(enabled(agent)));

    const result = await scan(orchestrator, 'nginx:latest', 'container');

    expect(result.advisories![0]!.status).toBe('skipped');
    expect(result.advisories![0]!.reason).toContain('needs a code workspace');
    expect(existsSync(agent.marker)).toBe(false);
  });

  it('skips an agent when the target is a file, not a directory', async () => {
    const agent = fake();
    const file = path.join(agent.base, 'not-a-workspace.txt');
    writeFileSync(file, 'x');
    const orchestrator = new StubScannerOrchestrator(config(enabled(agent)));

    const result = await scan(orchestrator, file);

    expect(result.advisories![0]!.status).toBe('skipped');
    expect(result.advisories![0]!.reason).toContain('not a directory');
    expect(existsSync(agent.marker)).toBe(false);
  });
});

describe.skipIf(!sandbox.ok)('the timeout is enforced', () => {
  it('fails the advisory, not the scan, when the agent runs past its clock', async () => {
    const agent = fake('hang');
    vi.stubEnv('PATH', agent.env.PATH ?? '');
    vi.stubEnv('ARNIKO_FAKE_AGENT_SCENARIO', 'hang');
    vi.stubEnv('ARNIKO_FAKE_AGENT_CAPTURE', agent.capture);
    vi.stubEnv('ARNIKO_FAKE_AGENT_MARKER', agent.marker);

    const orchestrator = new StubScannerOrchestrator(
      config(enabled(agent, { timeoutMs: 1_000 }))
    );
    const started = Date.now();
    const result = await scan(orchestrator, agent.workspace);

    expect(Date.now() - started).toBeGreaterThanOrEqual(900);
    expect(result.status).toBe('completed');
    expect(result.findings).toHaveLength(1);
    expect(result.advisories![0]!.status).toBe('failed');
    expect(result.advisories![0]!.executed).toBe(true);
    expect(result.advisories![0]!.reason).toContain('timed out');
    expect(result.advisories![0]!.provenance.runId).toBe(`${result.scanId}-codex`);
  }, 30_000);
});
