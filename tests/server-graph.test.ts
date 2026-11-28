/**
 * The reachability the HTTP surface actually runs.
 *
 * The server is the only face the testbed image offers: `arniko dashboard`
 * accepts scans over HTTP and nothing else starts them. When it built its
 * orchestrator without a graph, every scan it accepted recorded no reachability
 * at all, so every finding scored and read as `present` no matter what the code
 * graph could have said about it — and the image's own e2e suite, which drives
 * the orchestrator directly, could not see the difference.
 *
 * The two cases below pin both halves: a repository target gets a provider the
 * scan uses, and a target with no source tree gets none rather than a provider
 * that fails on every question.
 */

import { afterEach, describe, expect, it } from 'vitest';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ArnikoOrchestrator, type ArnikoConfig } from '../src/orchestrator.js';
import { graphForScan } from '../src/server.js';
import { sqliteAvailable } from '../src/graph/store.js';

const stub = (findings: unknown[]) => ({ run: async () => ({ status: 'completed', findings }) });

class StubOrchestrator extends ArnikoOrchestrator {
  constructor(config: ArnikoConfig, private readonly found: unknown[]) {
    super(config, null as never);
  }

  protected override createScanner(): never {
    return stub(this.found) as never;
  }
}

const dirs: string[] = [];
afterEach(() => {
  while (dirs.length > 0) rmSync(dirs.pop()!, { recursive: true, force: true });
});

/** A route that runs a command from the request, and a helper nothing calls. */
function repository(): string {
  const root = mkdtempSync(join(tmpdir(), 'arniko-server-graph-'));
  dirs.push(root);
  mkdirSync(join(root, 'app'), { recursive: true });
  writeFileSync(
    join(root, 'app', 'service.ts'),
    `import { exec } from 'node:child_process';

export function run(cmd: string) {
  return exec(cmd);
}
`
  );
  writeFileSync(
    join(root, 'app', 'routes.ts'),
    `import express from 'express';
import { run } from './service';

const app = express();

app.post('/run', (req, res) => {
  run(req.query.cmd as string);
  res.end();
});
`
  );
  return root;
}

async function finish(orchestrator: ArnikoOrchestrator, scanId: string) {
  let details = await orchestrator.getScanDetails(scanId);
  for (let i = 0; i < 300 && details && details.status === 'running'; i++) {
    await new Promise((resolve) => setTimeout(resolve, 20));
    details = await orchestrator.getScanDetails(scanId);
  }
  return details!;
}

describe('the server opens the graph a scan needs', () => {
  it('gives a repository target a provider and any other target none', () => {
    const root = repository();
    const provider = graphForScan(root, 'repository');
    expect(provider?.id, 'a repository scan got no reachability provider').toBe('graph');
    for (const targetType of ['container', 'llm', 'infrastructure']) {
      expect(graphForScan('nginx:latest', targetType), targetType).toBeNull();
    }
  });

  it.skipIf(!sqliteAvailable())('answers from the graph when the orchestrator opens it per target', async () => {
    const root = repository();
    const config: ArnikoConfig = {
      concurrency: 1,
      scanners: { opengrep: { enabled: true } },
      graphFor: graphForScan,
    };
    const orchestrator = new StubOrchestrator(config, [
      {
        id: 's-1',
        tool: 'opengrep',
        severity: 'high',
        title: 'Command injection',
        location: { file: join(root, 'app', 'service.ts'), line: 4 },
        ruleId: 'CWE-78',
        cwe: 'CWE-78',
      },
    ]);
    try {
      const scanId = await orchestrator.startScan('user-1', 'repository', root, ['opengrep']);
      const details = await finish(orchestrator, scanId);
      expect(details.status).toBe('completed');

      // The finding's reachability factor is the graph's answer, not the 0.5
      // assumed default an unanalysed scan gets: the route reaches the sink.
      const factor = details.findings[0]?.risk?.reachability;
      expect(factor?.provenance, 'the scan recorded no graph answer').toBe('measured');
      expect(['graph', 'proof']).toContain(factor?.source);
      expect(factor?.evidence ?? '').toMatch(/^graph:/);
    } finally {
      await orchestrator.close();
    }
  }, 120_000);

  it('gives every finding the state its scan recorded', async () => {
    const root = repository();
    const config: ArnikoConfig = {
      concurrency: 1,
      scanners: { opengrep: { enabled: true } },
      graphFor: graphForScan,
    };
    const orchestrator = new StubOrchestrator(config, [
      {
        id: 's-1',
        tool: 'opengrep',
        severity: 'high',
        title: 'Command injection',
        location: { file: join(root, 'app', 'service.ts'), line: 4 },
        ruleId: 'CWE-78',
        cwe: 'CWE-78',
      },
    ]);
    try {
      const scanId = await orchestrator.startScan('user-1', 'repository', root, ['opengrep']);
      await finish(orchestrator, scanId);
      const read = await orchestrator.getFindings(scanId);
      // The sink is reachable through the route, and a proven taint path is not
      // execution, so the state is `reachable` and not `exploitable`.
      expect(read?.findings[0]?.state, 'the read carried no finding state').toBe('reachable');
    } finally {
      await orchestrator.close();
    }
  }, 120_000);

  it('keeps the findings when the graph factory throws', async () => {
    // A provider that throws while being built is a broken analysis, not a
    // broken scan. The comment above `captureScanReachability` promises the
    // failure is logged; it used to fail the scan and discard every finding.
    const config: ArnikoConfig = {
      concurrency: 1,
      scanners: { opengrep: { enabled: true } },
      graphFor: () => {
        throw new Error('provider construction exploded');
      },
    };
    const orchestrator = new StubOrchestrator(config, [
      {
        id: 's-1',
        tool: 'opengrep',
        severity: 'high',
        title: 'Command injection',
        location: { file: '/repo/app/service.ts', line: 4 },
        ruleId: 'CWE-78',
        cwe: 'CWE-78',
      },
    ]);
    try {
      const scanId = await orchestrator.startScan('user-1', 'repository', '/repo', ['opengrep']);
      const details = await finish(orchestrator, scanId);
      expect(details.status, 'a throwing provider failed the whole scan').toBe('completed');
      expect(details.findings).toHaveLength(1);
      const factor = details.findings[0]?.risk?.reachability;
      expect(factor?.provenance).toBe('assumed');
      expect(factor?.source).toBe('unknown');
    } finally {
      await orchestrator.close();
    }
  }, 60_000);

  it('records no reachability for a target with no source tree', async () => {
    const config: ArnikoConfig = {
      concurrency: 1,
      scanners: { opengrep: { enabled: true } },
      graphFor: graphForScan,
    };
    const orchestrator = new StubOrchestrator(config, [
      {
        id: 's-1',
        tool: 'opengrep',
        severity: 'high',
        title: 'Finding in a container image',
        location: { file: 'usr/lib/libssl.so', line: 1 },
        ruleId: 'CWE-1104',
      },
    ]);
    try {
      const scanId = await orchestrator.startScan('user-1', 'container', 'nginx:latest', ['opengrep']);
      const details = await finish(orchestrator, scanId);
      const factor = details.findings[0]?.risk?.reachability;
      expect(factor?.provenance, 'a container scan claimed a measured reachability').toBe('assumed');
      expect(factor?.source).toBe('unknown');
      // No analysis ran for this target, so the finding stands on the scanner's
      // word rather than reading as a place nothing could reach.
      const read = await orchestrator.getFindings(scanId);
      expect(read?.findings[0]?.state).toBe('present');
    } finally {
      await orchestrator.close();
    }
  }, 60_000);
});
