/**
 * The census survives the scan row.
 *
 * `src/coverage/census.ts` decides what the dashboard can say, and it can only be
 * as honest as the record it reads. So this file asserts the write side end to
 * end: a repository scan writes a file census into the row it persists, a target
 * with no source tree writes the reason it has none, and a read of either comes
 * back through `getScanDetails` and the history row without a second derivation.
 */

import { describe, expect, it } from 'vitest';
import { mkdtempSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PGlite } from '@electric-sql/pglite';
import { drizzle as drizzlePgLite } from 'drizzle-orm/pglite';
import { ArnikoOrchestrator } from '../src/orchestrator.js';
import type { ArnikoConfig } from '../src/orchestrator.js';
import { CENSUS_RECORD_VERSION } from '../src/coverage/census.js';
import * as schema from '../src/db/schema.js';
import { readFileSync } from 'node:fs';

const SCHEMA_SQL = readFileSync(new URL('../src/db/schema.sql', import.meta.url), 'utf8');

const stubFindings = [
  {
    id: 'f-1',
    tool: 'opengrep',
    severity: 'high',
    title: 'Command injection',
    ruleId: 'python.command-injection',
    location: { file: 'src/run.py', line: 9 },
  },
];

class StubOrchestrator extends ArnikoOrchestrator {
  constructor(config: ArnikoConfig, db: unknown) {
    super(config, db as never);
  }

  protected override createScanner(): never {
    return { run: async () => ({ status: 'completed', findings: stubFindings }) } as never;
  }
}

async function database() {
  const client = new PGlite();
  await client.exec(SCHEMA_SQL);
  return drizzlePgLite(client, { schema });
}

function tree(files: Record<string, string>): string {
  const target = mkdtempSync(join(tmpdir(), 'arniko-census-scan-'));
  for (const [path, body] of Object.entries(files)) {
    mkdirSync(join(target, path, '..'), { recursive: true });
    writeFileSync(join(target, path), body);
  }
  return target;
}

/** A tenant that is a uuid, because the row's organisation column is one. */
const ORGANISATION = '7d1c3f62-9b0a-4a15-8c55-1e2b3a4c5d6e';
const PROJECT = '2c4d6e80-1f3a-4b5c-9d7e-8f90a1b2c3d4';
const USER = '3f1a2b4c-5d6e-4f70-8a91-b2c3d4e5f607';

async function scan(
  target: string,
  targetType: 'repository' | 'container' | 'llm' | 'infrastructure' = 'repository',
  extra: Partial<ArnikoConfig> = {}
) {
  const db = await database();
  await db.execute(
    `INSERT INTO arniko_organisations (id, slug, name) VALUES ('${ORGANISATION}', 'acme', 'Acme') ON CONFLICT DO NOTHING`
  );
  await db.execute(
    `INSERT INTO arniko_projects (id, organisation_id, slug, name) VALUES ('${PROJECT}', '${ORGANISATION}', 'web', 'Web') ON CONFLICT DO NOTHING`
  );
  const orchestrator = new StubOrchestrator({ scanners: { opengrep: { enabled: true } }, ...extra }, db);
  const scanId = await orchestrator.startScan(USER, targetType, target, ['opengrep'], {
    organisationId: ORGANISATION,
    projectId: PROJECT,
  });
  let details = await orchestrator.getScanDetails(scanId);
  for (let i = 0; i < 200 && details?.status === 'running'; i++) {
    await new Promise((resolve) => setTimeout(resolve, 10));
    details = await orchestrator.getScanDetails(scanId);
  }
  const row = await db.query.scans.findFirst({ where: (scans, { eq }) => eq(scans.id, scanId) });
  return { db, orchestrator, scanId, details: details!, row };
}

describe('the census a scan writes', () => {
  it('records the source files it saw, and that no analysis ran', async () => {
    const target = tree({ 'src/run.py': 'print("x")\n', 'src/util.ts': 'export const x = 1;\n' });
    const { details } = await scan(target);

    expect(details.status).toBe('completed');
    expect(details.analysis?.kind).toBe('measured');
    const coverage = details.analysis?.kind === 'measured' ? details.analysis.coverage : undefined;
    expect(CENSUS_RECORD_VERSION).toBe(1);
    expect(coverage?.seen).toBe(2);
    expect(coverage?.indexed).toBe(0);
    expect(coverage?.graph.status).toBe('off');
    expect(coverage?.notAnalysed).toEqual([
      { reason: 'analysis_not_run', files: ['src/run.py', 'src/util.ts'], count: 2 },
    ]);
  });

  it('writes the census into the row, not only into this process', async () => {
    const target = tree({ 'a.py': 'print("a")\n' });
    const { row } = await scan(target);

    const stored = row?.metadata?.['analysis'] as { version: number; kind: string } | undefined;
    expect(stored?.version).toBe(CENSUS_RECORD_VERSION);
    expect(stored?.kind).toBe('measured');
  });

  it('records why a container target has no file census', async () => {
    const { details } = await scan('alpine:3.19', 'container');

    expect(details.analysis?.kind).toBe('not_measured');
    expect(details.analysis?.kind === 'not_measured' ? details.analysis.reason : '').toContain(
      'a container target has no source tree'
    );
  });

  it('carries the census on the history row, so the list needs no second derivation', async () => {
    const target = tree({ 'a.py': 'print("a")\n', 'b.py': 'print("b")\n' });
    const { orchestrator } = await scan(target);

    const page = await orchestrator.scanHistory(ORGANISATION);
    const row = page.rows[0]!;
    expect(row.census.files.measured).toBe(true);
    expect(row.census.files.seen).toBe(2);
    expect(row.census.verdict).toBe('partial');
    expect(row.census.line).toContain('Code: 0 of 2 source files analysed.');
    expect(row.census.line).toContain('Coverage: 1 of 1 scanners completed.');
    expect(row.census.findings.byState.unstated).toBe(0);
  });

  it('gives a finding the state and the evidence for it in one read', async () => {
    const target = tree({ 'src/run.py': 'print("x")\n' });
    const { orchestrator, scanId } = await scan(target);

    const read = await orchestrator.getFindings(scanId);
    const finding = read?.findings[0];
    // This deployment runs no code graph, so nothing was asked about this place
    // and the finding stands on the scanner's word: `present`, with no analysis
    // answer to show because there is none. `unreachable` would be the claim that
    // an analysis excluded it, which nobody made.
    expect(finding?.state).toBe('present');
    expect(finding?.stateEvidence).toBeUndefined();
  });

  it('counts every finding in the row census under the state the record carries', async () => {
    const target = tree({ 'src/run.py': 'print("x")\n' });
    const { orchestrator } = await scan(target);

    const page = await orchestrator.scanHistory(ORGANISATION);
    // `scanHistory` applies the same state derivation as `getFindings`, so a
    // finding whose state the record carries is never counted as unstated.
    expect(page.rows[0]!.census.findings.byState.present).toBe(1);
    expect(page.rows[0]!.census.findings.byState.unstated).toBe(0);
    expect(page.rows[0]!.census.findings.total).toBe(1);
  });
});

describe('a state carries the evidence a page has to show', () => {
  it('hands back the graph path behind a `reachable` verdict', async () => {
    const target = tree({ 'src/run.py': 'print("x")\n' });
    const graph = {
      id: 'graph',
      version: 'test',
      async probe() {
        return {
          status: 'analysed' as const,
          analysisId: 'an-test',
          reachable: true,
          sinkConfirmed: false,
          path: [
            { qualifiedName: 'handler', file: 'src/app.py', line: 12, inference: 'static' as const, bindingId: null },
            { qualifiedName: 'run', file: 'src/run.py', line: 9, inference: 'static' as const, bindingId: null },
          ],
        };
      },
    };
    const { orchestrator, scanId } = await scan(target, 'repository', { graph: graph as never });

    const read = await orchestrator.getFindings(scanId);
    const finding = read?.findings[0];
    expect(finding?.state).toBe('reachable');
    expect(finding?.stateEvidence?.status).toBe('analysed');
    expect(finding?.stateEvidence?.evidence).toContain('path: handler (src/app.py:12) → run (src/run.py:9)');
  });

  it('keeps a failed analysis as `unknown` on the finding rather than as `unreachable`', async () => {
    const target = tree({ 'src/run.py': 'print("x")\n' });
    const graph = {
      id: 'graph',
      version: 'test',
      async probe(): Promise<never> {
        throw new Error('the index could not be opened');
      },
    };
    const { orchestrator, details, scanId } = await scan(target, 'repository', { graph: graph as never });

    // A broken analysis is not evidence about the code: the finding stays
    // `unknown` with the graph's own reason beside it, and the census counts no
    // file as analysed because nothing indexed one.
    const read = await orchestrator.getFindings(scanId);
    expect(read?.findings[0]?.state).toBe('unknown');
    expect(read?.findings[0]?.stateEvidence?.evidence).toContain('the index could not be opened');
    const coverage = details.analysis?.kind === 'measured' ? details.analysis.coverage : undefined;
    expect(coverage?.indexed).toBe(0);
    expect(coverage?.notAnalysed[0]?.reason).toBe('analysis_not_run');
  });
});
