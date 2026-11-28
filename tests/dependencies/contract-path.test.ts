/**
 * The contract path, end to end.
 *
 * `tests/contract/unanalysed.test.ts` proves the seam works. This file proves the
 * seam is *reached*: it drives the real scanner and the real exporter that a scan
 * uses, because a verdict that only exists when a helper is called directly is
 * not a verdict a customer ever sees.
 */

import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { DependencyScanner } from '../../src/scanners/dependencies.js';
import { contractForScan } from '../../src/exporters/sarif.js';

const tree = fileURLToPath(new URL('../fixtures/dependencies/tree', import.meta.url));

describe('a dependency scan with no advisory database', () => {
  it('reaches the contract as unknown, not present', async () => {
    const scanner = new DependencyScanner({ databasePath: join(tmpdir(), 'arniko-no-such-database.sqlite') });
    const result = await scanner.run({ type: 'codebase', identifier: tree });

    const document = contractForScan(result);
    expect(document.findings.length).toBeGreaterThan(0);
    expect(document.findings.every((finding) => finding.state === 'unknown')).toBe(true);
    expect(document.states.unknown).toBe(document.findings.length);
    expect(document.states.present).toBe(0);
    for (const finding of document.findings) {
      expect(finding.stateSupport.kind).toBe('unanalysed');
      expect(finding.stateSupport.ref).toMatch(/^(no_advisory_database|dependency_unresolved):/);
    }
    // The declarations the adapters could not resolve are named too, so the
    // document says what was never asked about.
    expect(document.findings.some((finding) => finding.category === 'dependency_unresolved')).toBe(true);
  });

  it('reports the scanner as failed rather than clean when nothing could be checked', async () => {
    const scanner = new DependencyScanner({ databasePath: null });
    const result = await scanner.run({ type: 'codebase', identifier: tree });
    expect(result.status).toBe('failed');
    expect(result.reason).toMatch(/no package could be checked/);
  });

  it('skips a directory that holds no manifest at all, and says so', async () => {
    const empty = await mkdtemp(join(tmpdir(), 'arniko-deps-nomanifest-'));
    try {
      const { writeFile } = await import('node:fs/promises');
      await writeFile(join(empty, 'README.md'), '# nothing\n');
      const result = await new DependencyScanner({ databasePath: null }).run({
        type: 'codebase',
        identifier: empty,
      });
      expect(result.status).toBe('skipped');
      expect(result.reason).toMatch(/no manifest or lockfile/);
    } finally {
      await rm(empty, { recursive: true, force: true });
    }
  });
});

describe('a dependency scan with a fresh database', () => {
  let root: string;
  let database: string;

  beforeAll(async () => {
    const { updateAdvisoryDatabase } = await import('../../src/dependencies/database/update.js');
    const osv = fileURLToPath(new URL('../fixtures/dependencies/osv', import.meta.url));
    root = await mkdtemp(join(tmpdir(), 'arniko-deps-contract-'));
    database = join(root, 'advisories.sqlite');
    await updateAdvisoryDatabase({
      output: database,
      fromPaths: {
        npm: join(osv, 'npm'),
        PyPI: join(osv, 'PyPI'),
        Go: join(osv, 'Go'),
        'crates.io': join(osv, 'crates.io'),
      },
      now: new Date(),
    });
  });

  afterAll(async () => {
    await rm(root, { recursive: true, force: true });
  });

  it('reports matched advisories as present and unchecked packages as unknown', async () => {
    const result = await new DependencyScanner({ databasePath: database }).run({
      type: 'codebase',
      identifier: tree,
    });
    expect(result.status).toBe('completed');

    const document = contractForScan(result);
    // `contractForScan` files each finding under its id, which for a dependency
    // finding is `osv:<CVE>:<purl>`; an unchecked package is filed under
    // `unchecked:<purl>`.
    const lodash = document.findings.find((finding) => finding.rule?.includes('CVE-2020-8203'));
    expect(lodash?.state).toBe('present');
    expect(lodash?.stateSupport.kind).toBe('scanner_output');

    const unchecked = document.findings.find((finding) => finding.category === 'dependency_unresolved');
    expect(unchecked?.state).toBe('unknown');
    expect(unchecked?.stateSupport.kind).toBe('unanalysed');
  });
});
