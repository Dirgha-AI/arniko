/**
 * Development-only dependency findings are excluded on every surface, not only
 * in the CLI: the orchestrator marks them `not_applicable` with the
 * `dev-dependency` exclusion, the state survives the database, and
 * `--include-dev` lifts the exclusion.
 */

import { describe, it, expect } from 'vitest';
import { PGlite } from '@electric-sql/pglite';
import { drizzle as drizzlePgLite } from 'drizzle-orm/pglite';
import { readFileSync } from 'fs';
import { ArnikoOrchestrator } from '../../src/orchestrator.js';
import type { ArnikoConfig } from '../../src/orchestrator.js';
import * as schema from '../../src/db/schema.js';
import { excludeDevDependencyFindings, DEV_DEPENDENCY_EXCLUSION } from '../../src/dependencies/findings.js';

const SCHEMA_SQL = readFileSync(new URL('../../src/db/schema.sql', import.meta.url), 'utf8');

const FINDINGS = [
  {
    id: 'dep-runtime',
    tool: 'dependencies',
    severity: 'high',
    title: 'lodash@4.17.15: Prototype Pollution',
    description: 'lodash@4.17.15 falls inside CVE-2020-8203',
    ruleId: 'CVE-2020-8203',
    metadata: { devOnly: false, scope: 'runtime', package: 'lodash' },
  },
  {
    id: 'dep-dev',
    tool: 'dependencies',
    severity: 'high',
    title: 'lodash.pick@4.4.0: Prototype Pollution',
    description: 'lodash.pick@4.4.0 falls inside CVE-2020-8203',
    ruleId: 'CVE-2020-8203',
    metadata: { devOnly: true, scope: 'development', package: 'lodash.pick' },
  },
];

const stub = { run: async () => ({ status: 'completed', findings: FINDINGS }) };

class StubOrchestrator extends ArnikoOrchestrator {
  constructor(config: ArnikoConfig, db: unknown) {
    super(config, db as never);
  }

  protected override createScanner(): never {
    return stub as never;
  }
}

async function scan(db: unknown) {
  const config: ArnikoConfig = { scanners: { dependencies: { enabled: true } } };
  const orchestrator = new StubOrchestrator(config, db);
  const scanId = await orchestrator.startScan('user-1', 'repository', '/repo', ['dependencies']);
  let details = await orchestrator.getScanDetails(scanId);
  for (let i = 0; i < 100 && details && details.status === 'running'; i++) {
    await new Promise((resolve) => setTimeout(resolve, 20));
    details = await orchestrator.getScanDetails(scanId);
  }
  return { orchestrator, scanId, details: details! };
}

describe('development-only dependency findings on every surface', () => {
  it('excludes the development finding in memory and keeps the runtime one present', async () => {
    const { orchestrator, scanId } = await scan(null);
    const read = await orchestrator.getFindings(scanId);
    const dev = read?.findings.find((finding) => finding.metadata?.['package'] === 'lodash.pick');
    const runtime = read?.findings.find((finding) => finding.metadata?.['package'] === 'lodash');

    expect(dev?.state).toBe('not_applicable');
    expect(dev?.stateSupport).toEqual({ kind: 'exclusion_rule', ref: DEV_DEPENDENCY_EXCLUSION });
    expect(dev?.exclusion).toEqual({ kind: 'exclusion_rule', ref: DEV_DEPENDENCY_EXCLUSION });
    expect(runtime?.state).toBe('present');
    expect(runtime?.exclusion).toBeUndefined();
    expect(dev?.risk?.sla).toBe('excluded');
    expect(dev?.risk?.score).toBe(0);
    expect(read?.risk.bySla.excluded).toBe(1);
  });

  it('persists the exclusion so a stored scan reads back the same state', async () => {
    const client = new PGlite();
    await client.exec(SCHEMA_SQL);
    const db = drizzlePgLite(client, { schema });
    const { orchestrator, scanId } = await scan(db);

    const read = await orchestrator.getFindings(scanId);
    const dev = read?.findings.find((finding) => finding.metadata?.['package'] === 'lodash.pick');
    expect(dev?.state).toBe('not_applicable');
    expect(dev?.exclusion).toEqual({ kind: 'exclusion_rule', ref: DEV_DEPENDENCY_EXCLUSION });

    const details = await orchestrator.getScanDetails(scanId);
    const stored = details?.findings.find((finding) => finding.metadata?.['package'] === 'lodash.pick');
    expect(stored?.exclusion).toEqual({ kind: 'exclusion_rule', ref: DEV_DEPENDENCY_EXCLUSION });
  });

  it('lifts the exclusion and re-scores when include-dev is asked for', async () => {
    const { orchestrator, scanId } = await scan(null);
    const read = await orchestrator.getFindings(scanId);
    const lifted = excludeDevDependencyFindings(read?.findings ?? [], true);
    const dev = lifted.find((finding) => finding.metadata?.['package'] === 'lodash.pick');
    expect(dev?.exclusion).toBeUndefined();
    expect(dev?.state).toBeUndefined();
    expect(lifted.find((finding) => finding.metadata?.['package'] === 'lodash')?.exclusion).toBeUndefined();

    const rescored = orchestrator.rescore(lifted);
    expect(rescored.score).toBeGreaterThan(0);
    expect(rescored.bySla.excluded).toBe(0);
  });
});
