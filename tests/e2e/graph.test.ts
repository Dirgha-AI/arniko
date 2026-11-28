/**
 * The planted command injection, reported reachable with the route it takes.
 *
 * The scanner is the real opengrep binary in the image; the rule pack is the
 * local one in fixtures/rules, so the case does not depend on a rule registry
 * being reachable. The tracer is the shipped code graph. The document
 * asserted on is the contract document a consumer receives.
 */
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { contractIssues } from '../../src/contract/validate.js';
import type { ReachableFinding, PresentFinding } from '../../src/contract/types.js';
import { openScanGraph } from '../../src/graph/scan.js';
import { processIndexLocation } from '../../src/graph/scan.js';
import { JudgementProtocol } from '../../src/judge/protocol.js';
import { ArnikoOrchestrator } from '../../src/orchestrator.js';
import { normaliseScan } from '../../src/contract/normalise.js';
import { FIXTURES, copyFixture, hasBinary } from './helpers.js';

const RULE_PACK = join(FIXTURES, 'rules', 'command-injection.yml');
const SINK_LINE = 4;

const sqliteUsable = ((): boolean => {
  const [major = 0, minor = 0] = process.versions.node.split('.').map(Number);
  return major > 22 || (major === 22 && minor >= 13);
})();

async function scanWithGraph(target: string, graphMode: 'on' | 'off') {
  const graph = openScanGraph({ target, mode: graphMode });
  const orchestrator = new ArnikoOrchestrator({
    concurrency: 1,
    scanners: { opengrep: { enabled: true, config: { rules: [RULE_PACK] } } },
    ...(graph ? { graph } : {}),
  });
  try {
    const scanId = await orchestrator.startScan('e2e-graph', 'repository', target, ['opengrep']);
    for (let attempt = 0; attempt < 900; attempt++) {
      const details = await orchestrator.getScanDetails(scanId);
      if (details && (details.status === 'completed' || details.status === 'failed')) {
        const document = await normaliseScan(
          {
            scanId: details.scanId,
            status: details.status === 'failed' ? 'failed' : 'completed',
            target,
            findings: details.findings,
            scanners: details.scanners ?? [],
            startedAt: details.startedAt ?? null,
            completedAt: details.completedAt ?? null,
            durationMs: details.durationMs ?? null,
            error: details.error ?? null,
            engineVersion: '0.2.0',
            risk: details.risk ?? null,
          },
          new JudgementProtocol(graph ? { reachability: graph } : {}),
        );
        return { details, document };
      }
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
    throw new Error('the scan did not finish within 90s');
  } finally {
    await orchestrator.close();
  }
}

describe.skipIf(!hasBinary('opengrep') || !sqliteUsable)('reachability, from the real scanner to the contract', () => {
  it('reports the planted command injection as reachable, with the functions it walks', async () => {
    const fixture = copyFixture('injection');
    try {
      const { details, document } = await scanWithGraph(fixture.path, 'on');

      expect(details.scanners.map((report) => [report.tool, report.status])).toEqual([['opengrep', 'completed']]);
      expect(contractIssues(document), 'the contract document has schema or invariant problems').toEqual([]);

      const reachable = document.findings.find(
        (finding): finding is ReachableFinding => finding.location?.file?.endsWith('app/service.ts') ?? false,
      );
      expect(
        reachable,
        `no finding on app/service.ts; findings: ${JSON.stringify(document.findings.map((f) => [f.location, f.state]))}`,
      ).toBeDefined();
      expect(reachable?.state, 'the graph did not call the sink reachable').toBe('reachable');
      expect(reachable?.stateSupport.kind).toBe('graph_path');
      expect(reachable?.path.hops.map((hop) => hop.file)).toContain('app/routes.ts');
      expect(reachable?.path.hops.at(-1)?.line).toBe(SINK_LINE);
      expect(reachable?.path.sinkConfirmed, 'the path does not end on the sink the scanner reported').toBe(true);
      expect(reachable?.judgement.rule).toBe('graph_reachable');

      expect(document.states.reachable).toBeGreaterThan(0);
      // The index belongs somewhere the scan can write, and the scanned tree is
      // someone else's repository: it may be a read-only mount, and dropping
      // `.arniko/` into it is how the analysis failed in the testbed image.
      expect(
        existsSync(processIndexLocation(fixture.path).dbPath),
        'the scan did not write its index outside the target',
      ).toBe(true);
      expect(
        existsSync(join(fixture.path, '.arniko')),
        'the scan wrote its index inside the tree it was asked to read',
      ).toBe(false);
    } finally {
      fixture.cleanup();
    }
  }, 300_000);

  it('with the graph off, reports the same finding as present and calls nothing unreachable', async () => {
    const fixture = copyFixture('injection');
    try {
      const { details, document } = await scanWithGraph(fixture.path, 'off');

      expect(details.scanners.map((report) => [report.tool, report.status])).toEqual([['opengrep', 'completed']]);
      const found = document.findings.find(
        (finding): finding is PresentFinding => finding.location?.file?.endsWith('app/service.ts') ?? false,
      );
      expect(found, 'the scanner finding is missing from the document').toBeDefined();
      expect(found?.state).toBe('present');
      expect(document.states.unreachable, 'a scan without the graph called something unreachable').toBe(0);
      expect(existsSync(join(fixture.path, '.arniko', 'graph.db')), 'a graph-off scan wrote an index').toBe(false);
    } finally {
      fixture.cleanup();
    }
  }, 300_000);
});
