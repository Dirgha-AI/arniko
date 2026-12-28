/**
 * Post-scan wiring: the risk model and the policy rules have to be reachable
 * from the orchestrator a scan actually runs through, and the result a caller
 * reads has to carry both.
 *
 * These tests fail if the hook is removed, if findings come back in scanner
 * completion order, if the score stops matching the findings, or if a broken
 * rules file is ignored.
 */

import { describe, it, expect, afterEach } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { ArnikoOrchestrator } from '../src/orchestrator.js';
import type { ArnikoConfig } from '../src/orchestrator.js';
import { excludePublicClientKeyFindings } from '../src/triage/publicClientKeys.js';

interface StubFinding {
  id: string;
  tool: string;
  severity: string;
  title: string;
  description?: string;
  location?: { file: string; line: number };
  ruleId?: string;
  metadata?: Record<string, unknown>;
}

const stub = (findings: StubFinding[]) => ({
  run: async () => ({ status: 'completed', findings }),
});

const CLEAN = stub([]);

const MIXED = {
  opengrep: stub([
    {
      id: 's-1',
      tool: 'opengrep',
      severity: 'medium',
      title: 'Weak hash',
      location: { file: '/repo/src/hash.py', line: 4 },
    },
    {
      id: 's-2',
      tool: 'opengrep',
      severity: 'critical',
      title: 'Command injection',
      location: { file: '/repo/src/run.py', line: 9 },
    },
  ]),
  betterleaks: stub([
    {
      id: 'g-1',
      tool: 'betterleaks',
      severity: 'HIGH',
      title: 'AWS key',
      location: { file: '/repo/tests/fixtures/key.py', line: 1 },
    },
  ]),
  trivy: stub([
    {
      id: 't-1',
      tool: 'trivy',
      severity: 'low',
      title: 'Outdated image',
      location: { file: '/repo/Dockerfile', line: 1 },
    },
  ]),
};

class StubOrchestrator extends ArnikoOrchestrator {
  private readonly stubs: Record<string, { run: () => Promise<unknown> }>;

  constructor(config: ArnikoConfig, stubs: Record<string, { run: () => Promise<unknown> }>) {
    super(config, null as never);
    this.stubs = stubs;
  }

  protected override createScanner(tool: string): never {
    return (this.stubs[tool] ?? null) as never;
  }
}

/** The CLI's construction shape: a tool list and a target, no scanner map. */
class CliStubOrchestrator extends ArnikoOrchestrator {
  private readonly stubs: Record<string, { run: () => Promise<unknown> }>;

  constructor(tools: string[], stubs: Record<string, { run: () => Promise<unknown> }>) {
    super({ tools, target: '/repo', concurrency: 2 } as never, null as never);
    this.stubs = stubs;
  }

  protected override createScanner(tool: string): never {
    return (this.stubs[tool] ?? null) as never;
  }
}

async function finish(orchestrator: ArnikoOrchestrator, scanId: string) {
  let details = await orchestrator.getScanDetails(scanId);
  for (let i = 0; i < 100 && details && details.status === 'running'; i++) {
    await new Promise((resolve) => setTimeout(resolve, 20));
    details = await orchestrator.getScanDetails(scanId);
  }
  return details!;
}

async function runStubbed(stubs: Record<string, { run: () => Promise<unknown> }>, policy?: { rulesFile?: string }) {
  const tools = Object.keys(stubs);
  const config: ArnikoConfig = {
    scanners: Object.fromEntries(tools.map((tool) => [tool, { enabled: true }])),
    ...(policy ? { policy } : {}),
  };
  const orchestrator = new StubOrchestrator(config, stubs);
  const scanId = await orchestrator.startScan('user-1', 'repository', '/repo', tools);
  return { scanId, orchestrator, details: await finish(orchestrator, scanId) };
}

const tempDirs: string[] = [];

function rulesFile(document: unknown): string {
  const dir = mkdtempSync(join(tmpdir(), 'arniko-policy-'));
  tempDirs.push(dir);
  const path = join(dir, 'rules.json');
  writeFileSync(path, JSON.stringify(document));
  return path;
}

afterEach(() => {
  delete process.env['ARNIKO_POLICY_RULES'];
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe('risk model in the scan result', () => {
  it('scores the scan from the findings it returned', async () => {
    const { details } = await runStubbed(MIXED);

    expect(details.status).toBe('completed');
    expect(details.findings).toHaveLength(4);
    // Every finding here carries no context, so each factor is the 0.5 unknown
    // default and the union of 0.59, 0.47, 0.34 and 0.16 on ten is 15.
    expect(details.risk).toEqual({
      score: 15,
      level: 'critical',
      counts: { critical: 1, high: 1, medium: 1, low: 1, info: 0 },
      sla: 'P2',
      bySla: { P0: 0, P1: 0, P2: 2, P3: 2, P4: 0, excluded: 0 },
    });
  });

  it('returns findings most-dangerous first across scanners', async () => {
    const { details } = await runStubbed(MIXED);

    expect(details.findings.map((f) => f.severity)).toEqual(['critical', 'high', 'medium', 'low']);
  });

  it('reports a clean scan as scored zero with no level', async () => {
    const { details } = await runStubbed({ opengrep: CLEAN });

    expect(details.status).toBe('completed');
    expect(details.risk?.score).toBe(0);
    expect(details.risk?.level).toBe('none');
  });

  it("reports each finding's factors with its SLA class", async () => {
    const { details } = await runStubbed(MIXED);

    const injection = details.findings.find((f) => f.title === 'Command injection');
    expect(injection?.risk?.score).toBe(0.59);
    expect(injection?.risk?.sla).toBe('P2');
    expect(injection?.risk?.uncertain).toBe(true);
    expect(injection?.risk?.base).toMatchObject({ value: 9.5, source: 'adapter-severity', provenance: 'measured' });
    expect(injection?.risk?.reachability).toMatchObject({ value: 0.5, source: 'unknown', provenance: 'assumed' });
  });

  it('reads exposure from a deployment manifest in the scan target', async () => {
    const target = mkdtempSync(join(tmpdir(), 'arniko-target-'));
    tempDirs.push(target);
    writeFileSync(join(target, 'docker-compose.yml'), 'services:\n  api:\n    ports:\n      - "3000:3000"\n');

    const stubs = {
      opengrep: stub([
        {
          id: 's-1',
          tool: 'opengrep',
          severity: 'high',
          title: 'SSRF',
          metadata: { service: 'api' },
          location: { file: join(target, 'src/app.py'), line: 3 },
        },
      ]),
    };
    const orchestrator = new StubOrchestrator({ scanners: { opengrep: { enabled: true } } }, stubs);
    const scanId = await orchestrator.startScan('user-1', 'repository', target, ['opengrep']);

    let details = await orchestrator.getScanDetails(scanId);
    for (let i = 0; i < 100 && details && details.status === 'running'; i++) {
      await new Promise((resolve) => setTimeout(resolve, 20));
      details = await orchestrator.getScanDetails(scanId);
    }

    expect(details?.findings[0]?.risk?.exposure).toMatchObject({
      value: 1,
      provenance: 'measured',
      source: 'deployment',
    });
    expect(details?.findings[0]?.risk?.exposure.evidence).toContain('docker-compose.yml');
    // Exposure is measured, but reachability is not: the class stops at P2 until
    // a graph says the sink is reachable, which is the conservative answer.
    expect(details?.risk?.sla).toBe('P2');
  });

  it('reads the deployment manifest again for each scan instead of reusing the first', async () => {
    const target = mkdtempSync(join(tmpdir(), 'arniko-target-'));
    tempDirs.push(target);
    const compose = join(target, 'docker-compose.yml');
    writeFileSync(compose, 'services:\n  api:\n    expose:\n      - "3000"\n');

    const stubs = {
      opengrep: stub([
        {
          id: 's-1',
          tool: 'opengrep',
          severity: 'high',
          title: 'SSRF',
          metadata: { service: 'api' },
          location: { file: join(target, 'src/app.py'), line: 3 },
        },
      ]),
    };
    const orchestrator = new StubOrchestrator({ scanners: { opengrep: { enabled: true } } }, stubs);

    const settle = async (scanId: string) => {
      let details = await orchestrator.getScanDetails(scanId);
      for (let i = 0; i < 100 && details && details.status === 'running'; i++) {
        await new Promise((resolve) => setTimeout(resolve, 20));
        details = await orchestrator.getScanDetails(scanId);
      }
      return details;
    };

    const first = await settle(await orchestrator.startScan('user-1', 'repository', target, ['opengrep']));
    expect(first?.findings[0]?.risk?.exposure.value).toBe(0.4);

    writeFileSync(compose, 'services:\n  api:\n    ports:\n      - "3000:3000"\n');

    const second = await settle(await orchestrator.startScan('user-1', 'repository', target, ['opengrep']));
    expect(second?.findings[0]?.risk?.exposure.value).toBe(1);
    expect(second?.findings[0]?.risk?.exposure.evidence).toContain('publishes host ports');
  });

  it('scores a scan against the tree it started on, not the tree it finished on', async () => {
    const target = mkdtempSync(join(tmpdir(), 'arniko-target-'));
    tempDirs.push(target);
    const compose = join(target, 'docker-compose.yml');
    writeFileSync(compose, 'services:\n  api:\n    expose:\n      - "3000"\n');

    // A scanner that edits the deployment descriptor while it runs: the scan
    // began with an unpublished service, and that is what it must be scored on.
    const stubs = {
      opengrep: {
        run: async () => {
          writeFileSync(compose, 'services:\n  api:\n    ports:\n      - "3000:3000"\n');
          return {
            status: 'completed',
            findings: [
              {
                id: 's-1',
                tool: 'opengrep',
                severity: 'high',
                title: 'SSRF',
                metadata: { service: 'api' },
                location: { file: join(target, 'src/app.py'), line: 3 },
              },
            ],
          };
        },
      },
    };
    const orchestrator = new StubOrchestrator({ scanners: { opengrep: { enabled: true } } }, stubs);
    const scanId = await orchestrator.startScan('user-1', 'repository', target, ['opengrep']);

    let details = await orchestrator.getScanDetails(scanId);
    for (let i = 0; i < 100 && details && details.status === 'running'; i++) {
      await new Promise((resolve) => setTimeout(resolve, 20));
      details = await orchestrator.getScanDetails(scanId);
    }

    expect(details?.findings[0]?.risk?.exposure.value).toBe(0.4);
    expect(details?.findings[0]?.risk?.exposure.evidence).toContain('without publishing a host port');
  });

  it('carries the same score and order through getFindings', async () => {
    const { scanId, orchestrator, details } = await runStubbed(MIXED);

    const response = await orchestrator.getFindings(scanId);

    expect(response?.risk).toEqual(details.risk);
    expect(response?.findings.map((f) => f.title)).toEqual(details.findings.map((f) => f.title));
  });

  it('exposes the score on the CLI read path', async () => {
    const orchestrator = new CliStubOrchestrator(Object.keys(MIXED), MIXED);
    orchestrator.start();
    let state = orchestrator.getState();
    for (let i = 0; i < 100 && state.status === 'running'; i++) {
      await new Promise((resolve) => setTimeout(resolve, 20));
      state = orchestrator.getState();
    }

    expect(state.status).toBe('completed');
    expect(state.risk.score).toBe(15);
    expect(state.risk.level).toBe('critical');
    expect(state.findings[0]?.title).toBe('Command injection');
  });
});

describe('policy rules in the scan result', () => {
  it('suppresses findings a rule matches and scores what is left', async () => {
    const file = rulesFile({
      version: 1,
      rules: [
        {
          id: 'fixtures-are-not-secrets',
          action: 'suppress',
          match: [{ field: 'file', operator: 'contains', value: 'tests/fixtures' }],
        },
      ],
    });

    const { details } = await runStubbed(MIXED, { rulesFile: file });

    expect(details.status).toBe('completed');
    expect(details.findings.map((f) => f.title)).toEqual([
      'Command injection',
      'Weak hash',
      'Outdated image',
    ]);
    expect(details.risk?.score).toBe(11);
  });

  it('escalates findings a rule matches', async () => {
    const file = rulesFile({
      version: 1,
      rules: [
        {
          id: 'injection-is-critical',
          action: 'escalate',
          severity: 'critical',
          match: [{ field: 'title', operator: 'matches', value: 'injection' }],
        },
      ],
    });

    const { details } = await runStubbed(MIXED, { rulesFile: file });

    const escalated = details.findings.filter((f) => f.severity === 'critical');
    expect(escalated.map((f) => f.title)).toEqual(['Command injection']);
    expect(details.risk?.counts.critical).toBe(1);
  });

  it('keeps a policy-escalated public client key reported through the triage filter', async () => {
    const file = rulesFile({
      version: 1,
      rules: [
        {
          id: 'client-keys-are-secrets',
          action: 'escalate',
          severity: 'critical',
          match: [{ field: 'rule', operator: 'contains', value: 'gcp-api-key' }],
        },
      ],
    });
    const source = `export const firebaseConfig = { apiKey: 'AIza${'SyntheticKey0123456789AbCdEfGhIjKlm'}' };`;
    const { details } = await runStubbed(
      {
        betterleaks: stub([
          {
            id: 'g-2',
            tool: 'betterleaks',
            severity: 'medium',
            title: 'Google API key',
            ruleId: 'arniko.secret.gcp-api-key',
            location: { file: '/repo/src/firebase.ts', line: 1 },
          },
        ]),
      },
      { rulesFile: file },
    );

    const escalated = details.findings.find((f) => f.ruleId === 'arniko.secret.gcp-api-key');
    expect(escalated?.severity).toBe('critical');
    expect(escalated?.metadata?.['policyEscalated']).toBe(true);

    const out = excludePublicClientKeyFindings(details.findings, (path) =>
      path.endsWith('src/firebase.ts') ? source : null,
    );
    expect(out.find((f) => f.ruleId === 'arniko.secret.gcp-api-key')?.exclusion).toBeUndefined();
  });

  it('reads the rules file named by ARNIKO_POLICY_RULES', async () => {
    process.env['ARNIKO_POLICY_RULES'] = rulesFile({
      version: 1,
      rules: [{ id: 'drop-low', action: 'suppress', match: [{ field: 'severity', operator: 'equals', value: 'low' }] }],
    });

    const { details } = await runStubbed(MIXED);

    expect(details.findings.map((f) => f.severity)).toEqual(['critical', 'high', 'medium']);
  });

  it('fails the scan when the rules file will not load, and keeps the findings', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'arniko-policy-'));
    tempDirs.push(dir);
    const path = join(dir, 'rules.json');
    writeFileSync(path, JSON.stringify({ version: 1, rules: [{ id: 'broken', action: 'suppress', match: [] }] }));

    const { details } = await runStubbed(MIXED, { rulesFile: path });

    expect(details.status).toBe('failed');
    expect(details.error).toContain('policy rules at');
    expect(details.error).toContain('were not applied');
    expect(details.findings).toHaveLength(4);
  });

  it('fails the scan when the rules file is missing', async () => {
    const { details } = await runStubbed(MIXED, { rulesFile: '/tmp/arniko-no-such-rules.json' });

    expect(details.status).toBe('failed');
    expect(details.error).toContain('were not applied');
  });

  it('cannot add findings to a clean scan', async () => {
    const file = rulesFile({
      version: 1,
      rules: [
        {
          id: 'invent',
          action: 'escalate',
          severity: 'critical',
          match: [{ field: 'tool', operator: 'contains', value: '' }],
        },
      ],
    });

    const { details } = await runStubbed({ opengrep: CLEAN }, { rulesFile: file });

    expect(details.status).toBe('completed');
    expect(details.findings).toEqual([]);
    expect(details.risk?.score).toBe(0);
  });
});
