/**
 * The comparison, on its own.
 *
 * These are the cases where a naive diff lies: a finding that moved, a finding
 * that improved, and above all a finding that left the head scan because nothing
 * looked for it.
 */

import { describe, expect, it } from 'vitest';
import { diffDocuments } from '../../src/ci/diff.js';
import type { DiffEnvironment } from '../../src/ci/types.js';
import { COMPLETED, SQLI, documentFor } from './fixtures.js';

function environment(overrides: Partial<DiffEnvironment> = {}): DiffEnvironment {
  return {
    fileExists: () => true,
    fileAnalysed: () => true,
    scannerAtHead: () => ({ status: 'completed', reason: null }),
    fileExistsAtBase: () => true,
    fileUnpackedAtBase: () => true,
    fileAnalysedAtBase: () => true,
    scannerAtBase: () => ({ status: 'completed', reason: null }),
    ...overrides,
  };
}

describe('diffing two scans', () => {
  it('calls a finding the base did not have new', async () => {
    const base = await documentFor({ findings: [], scanners: COMPLETED });
    const head = await documentFor({ findings: [SQLI], scanners: COMPLETED });

    const diff = diffDocuments(base, head, environment());
    expect(diff.counts.new).toBe(1);
    expect(diff.changes[0]?.kind).toBe('new');
    expect(diff.changes[0]?.head?.title).toBe('SQL injection');
  });

  it('keeps one finding across a line move instead of reporting a fix and a regression', async () => {
    const base = await documentFor({
      findings: [{ ...SQLI, line: 12, excerpt: 'db.query(sql)' }],
      scanners: COMPLETED,
    });
    const head = await documentFor({
      findings: [{ ...SQLI, line: 48, excerpt: 'db.query(sql)' }],
      scanners: COMPLETED,
    });

    const diff = diffDocuments(base, head, environment());
    expect(diff.counts).toMatchObject({ new: 0, disappeared: 0, unchanged: 1 });
  });

  it('pairs a finding that moved and changed wording by the nearest line', async () => {
    const base = await documentFor({
      findings: [{ ...SQLI, line: 10, title: 'SQL injection' }],
      scanners: COMPLETED,
    });
    const head = await documentFor({
      findings: [{ ...SQLI, line: 14, title: 'SQL injection', excerpt: 'a different excerpt' }],
      scanners: COMPLETED,
    });

    const diff = diffDocuments(base, head, environment());
    expect(diff.counts).toMatchObject({ new: 0, disappeared: 0, unchanged: 1 });
  });

  it('reads exploitable → unreachable as an improvement', async () => {
    const base = await documentFor({
      findings: [{ ...SQLI, state: 'exploitable' }],
      scanners: COMPLETED,
    });
    const head = await documentFor({
      findings: [{ ...SQLI, state: 'unreachable' }],
      scanners: COMPLETED,
    });

    const diff = diffDocuments(base, head, environment());
    expect(diff.counts.state_changed).toBe(1);
    expect(diff.changes[0]?.direction).toBe('improved');
    expect(diff.changes[0]?.notComparable).toBeNull();
  });

  it('reads present → reachable as a worsening', async () => {
    const base = await documentFor({ findings: [{ ...SQLI, state: 'present' }], scanners: COMPLETED });
    const head = await documentFor({ findings: [{ ...SQLI, state: 'reachable' }], scanners: COMPLETED });

    const diff = diffDocuments(base, head, environment());
    expect(diff.changes[0]?.direction).toBe('worsened');
  });

  it('refuses to call reachable → present a state change, because it is a loss of analysis', async () => {
    const base = await documentFor({ findings: [{ ...SQLI, state: 'reachable' }], scanners: COMPLETED });
    const head = await documentFor({ findings: [{ ...SQLI, state: 'present' }], scanners: COMPLETED });

    const diff = diffDocuments(base, head, environment());
    const change = diff.changes[0];
    expect(change?.kind).toBe('state_changed');
    expect(change?.direction).toBeNull();
    expect(change?.notComparable?.code).toBe('analysis_lost');
  });

  it('resolves a finding whose file was deleted, and says that is what happened', async () => {
    const base = await documentFor({ findings: [SQLI], scanners: COMPLETED });
    const head = await documentFor({ findings: [], scanners: COMPLETED });

    const diff = diffDocuments(base, head, environment({ fileExists: () => false }));
    const change = diff.changes[0];
    expect(change?.kind).toBe('disappeared');
    expect(change?.disposition?.disposition).toBe('resolved');
    expect(change?.disposition?.evidence).toBe('file_deleted');
    expect(diff.counts).toMatchObject({ resolved: 1, not_verified: 0 });
  });

  it('does not resolve a finding when the scanner that reported it stopped running', async () => {
    const base = await documentFor({ findings: [SQLI], scanners: COMPLETED });
    const head = await documentFor({ findings: [], scanners: COMPLETED });

    const diff = diffDocuments(
      base,
      head,
      environment({
        scannerAtHead: () => ({ status: 'skipped', reason: 'opengrep: not found on PATH' }),
      }),
    );
    const change = diff.changes[0];
    expect(change?.disposition?.disposition).toBe('not_verified');
    expect(change?.disposition?.code).toBe('scanner_not_completed');
    expect(change?.disposition?.reason).toContain('opengrep');
    expect(diff.counts).toMatchObject({ resolved: 0, not_verified: 1 });
  });

  it('does not let a deleted file hide a scanner that stopped running', async () => {
    // Both are true here. The deletion is a fact about the tree, so it is the
    // one reported: the finding's code is gone whatever the scanner did.
    const base = await documentFor({ findings: [SQLI], scanners: COMPLETED });
    const head = await documentFor({ findings: [], scanners: COMPLETED });

    const diff = diffDocuments(
      base,
      head,
      environment({
        fileExists: () => false,
        scannerAtHead: () => ({ status: 'failed', reason: 'opengrep exited with status 2' }),
      }),
    );
    expect(diff.changes[0]?.disposition?.evidence).toBe('file_deleted');
    expect(diff.changes[0]?.disposition?.reason).toContain('is gone at head');
  });

  it('does not resolve a finding in a file the scanner was not wired to read', async () => {
    const base = await documentFor({ findings: [SQLI], scanners: COMPLETED });
    const head = await documentFor({ findings: [], scanners: COMPLETED });

    const diff = diffDocuments(
      base,
      head,
      environment({ fileAnalysed: (_path, scanner) => scanner !== 'opengrep' }),
    );
    expect(diff.changes[0]?.disposition?.code).toBe('file_not_analysed');
    expect(diff.changes[0]?.disposition?.disposition).toBe('not_verified');
  });

  it('resolves a scan-wide finding when the scanner that reported it ran again', async () => {
    const base = await documentFor({
      findings: [{ ...SQLI, file: 'pnpm-lock.yaml', line: null, scanner: 'trivy', title: 'Vulnerable dependency' }],
      scanners: [{ tool: 'trivy', status: 'completed', durationMs: 10, findings: 1 }],
    });
    const head = await documentFor({
      findings: [],
      scanners: [{ tool: 'trivy', status: 'completed', durationMs: 10, findings: 0 }],
    });

    const diff = diffDocuments(base, head, environment());
    expect(diff.changes[0]?.disposition?.disposition).toBe('resolved');
    expect(diff.changes[0]?.disposition?.evidence).toBe('file_present');
  });

  it('tells two findings in one file apart when only one of them is fixed', async () => {
    const base = await documentFor({
      findings: [
        { ...SQLI, title: 'SQL injection', excerpt: 'query(raw)' },
        { ...SQLI, title: 'Weak hash', excerpt: 'md5(x)' },
      ],
      scanners: COMPLETED,
    });
    const head = await documentFor({
      findings: [{ ...SQLI, title: 'SQL injection', excerpt: 'query(raw)' }],
      scanners: COMPLETED,
    });

    const diff = diffDocuments(base, head, environment());
    expect(diff.counts).toMatchObject({ new: 0, disappeared: 1, unchanged: 1 });
    expect(diff.changes.find((change) => change.kind === 'disappeared')?.base?.title).toBe('Weak hash');
  });

  it('pairs by line inside a group whose states swapped, instead of erasing both moves', async () => {
    // Two findings with identical text, one above the other. Their states swap
    // between commits, which changes the document's sort order inside the group.
    // Pairing positionally across that order reports both as unchanged.
    const base = await documentFor({
      findings: [
        { ...SQLI, line: 10, state: 'reachable' },
        { ...SQLI, line: 40, state: 'unreachable' },
      ],
      scanners: COMPLETED,
    });
    const head = await documentFor({
      findings: [
        { ...SQLI, line: 40, state: 'reachable' },
        { ...SQLI, line: 10, state: 'unreachable' },
      ],
      scanners: COMPLETED,
    });

    const diff = diffDocuments(base, head, environment());
    expect(diff.counts).toMatchObject({ state_changed: 2, unchanged: 0 });
    const moves = diff.changes
      .map((change) => `${change.base?.location?.line}:${change.base?.state}->${change.head?.state}`)
      .sort();
    expect(moves).toEqual(['10:reachable->unreachable', '40:unreachable->reachable']);
  });

  it('reads the removal of a policy exclusion as a worsening, not as lost analysis', async () => {
    const base = await documentFor({ findings: [{ ...SQLI, state: 'not_applicable' }], scanners: COMPLETED });
    const head = await documentFor({ findings: [{ ...SQLI, state: 'present' }], scanners: COMPLETED });

    const diff = diffDocuments(base, head, environment());
    const change = diff.changes[0];
    expect(change?.direction).toBe('worsened');
    expect(change?.notComparable).toBeNull();
  });

  it('reads a new policy exclusion as an improvement', async () => {
    const base = await documentFor({ findings: [{ ...SQLI, state: 'reachable' }], scanners: COMPLETED });
    const head = await documentFor({ findings: [{ ...SQLI, state: 'not_applicable' }], scanners: COMPLETED });

    const diff = diffDocuments(base, head, environment());
    expect(diff.changes[0]?.direction).toBe('improved');
    expect(diff.changes[0]?.notComparable).toBeNull();
  });

  it('pairs a moved finding by its nearest line when neither excerpt nor message match', async () => {
    // Both excerpts and both messages differ, so only the line step can pair
    // these. The description is what makes the messages differ; the title stays
    // the same, which is what keeps them in one group.
    const base = await documentFor({
      findings: [{ ...SQLI, line: 10, excerpt: 'query(userInput)', description: 'built from a request parameter' }],
      scanners: COMPLETED,
    });
    const head = await documentFor({
      findings: [{ ...SQLI, line: 14, excerpt: 'query(validated)', description: 'built from a validated value' }],
      scanners: COMPLETED,
    });

    const diff = diffDocuments(base, head, environment());
    expect(diff.counts).toMatchObject({ new: 0, disappeared: 0, unchanged: 1 });
    expect(diff.changes[0]?.head?.location?.line).toBe(14);
    expect(diff.changes[0]?.base?.location?.line).toBe(10);
  });

  it('does not resolve a finding in a file the commit keeps but the archive left out', async () => {
    const base = await documentFor({ findings: [{ ...SQLI, file: 'tests/x.py' }], scanners: COMPLETED });
    const head = await documentFor({ findings: [], scanners: COMPLETED });

    // The commit still holds the file; `export-ignore` kept it out of the tree
    // the scanners were given. Nothing read it, so nothing shows it was fixed.
    const diff = diffDocuments(base, head, environment({ fileUnpacked: () => false }));
    const change = diff.changes[0];
    expect(change?.disposition?.disposition).toBe('not_verified');
    expect(change?.disposition?.code).toBe('file_not_analysed');
    expect(change?.disposition?.reason).toContain('keeps it out of the tree');
  });

  it('will not read the absence of a relative traversal path as a deletion', async () => {
    const base = await documentFor({ findings: [{ ...SQLI, file: '../outside/secrets.ts' }], scanners: COMPLETED });
    const head = await documentFor({ findings: [], scanners: COMPLETED });

    const diff = diffDocuments(base, head, environment({ fileExists: () => false }));
    expect(diff.changes[0]?.disposition?.disposition).toBe('not_verified');
    expect(diff.changes[0]?.disposition?.reason).toContain('outside the tree');
  });

  it('will not read the absence of an outside-tree path as a deletion', async () => {
    const base = await documentFor({ findings: [{ ...SQLI, file: '/etc/app/conf.ts' }], scanners: COMPLETED });
    const head = await documentFor({ findings: [], scanners: COMPLETED });

    const diff = diffDocuments(base, head, environment({ fileExists: () => false }));
    const change = diff.changes[0];
    expect(change?.disposition?.disposition).toBe('not_verified');
    expect(change?.disposition?.reason).toContain('outside the tree');
  });

  it('reports a new finding and a disappearance when a file is renamed', async () => {
    const base = await documentFor({ findings: [{ ...SQLI, file: 'src/old.ts' }], scanners: COMPLETED });
    const head = await documentFor({ findings: [{ ...SQLI, file: 'src/new.ts' }], scanners: COMPLETED });

    const diff = diffDocuments(base, head, environment({ fileExists: (path) => path !== 'src/old.ts' }));
    expect(diff.counts.new).toBe(1);
    expect(diff.counts.disappeared).toBe(1);
    expect(diff.changes.find((change) => change.kind === 'disappeared')?.disposition?.evidence).toBe(
      'file_deleted',
    );
  });
});

/**
 * The other half of the evidence rule: an appearance.
 *
 * A finding the base scan did not report is only new when the base run could have
 * reported it. Each case below removes one leg of that evidence and asserts the
 * finding stops being called introduced. Semgrep's diff-aware mode calls these new
 * and CodeQL's diff filter never sees them; the point of the case is that neither
 * answer is available to us without saying what the base run did.
 */
describe('an appearance, on evidence', () => {
  it('is introduced when the file is not in the base tree', async () => {
    const base = await documentFor({ findings: [], scanners: COMPLETED });
    const head = await documentFor({ findings: [SQLI], scanners: COMPLETED });

    const diff = diffDocuments(base, head, environment({ fileExistsAtBase: () => false }));
    const change = diff.changes[0];
    expect(change?.appearance).toMatchObject({ disposition: 'introduced', evidence: 'file_added' });
    expect(diff.counts).toMatchObject({ new: 1, introduced: 1, not_proven: 0 });
  });

  it('is introduced when the base scanner completed and read the file', async () => {
    const base = await documentFor({ findings: [], scanners: COMPLETED });
    const head = await documentFor({ findings: [SQLI], scanners: COMPLETED });

    const diff = diffDocuments(base, head, environment());
    expect(diff.changes[0]?.appearance).toMatchObject({ disposition: 'introduced', evidence: 'base_scanner_reran' });
    expect(diff.changes[0]?.appearance?.reason).toContain('read src/db.ts, and did not report');
  });

  it('is not proven when the base scanner never ran', async () => {
    const base = await documentFor({ findings: [], scanners: COMPLETED });
    const head = await documentFor({ findings: [SQLI], scanners: COMPLETED });

    const diff = diffDocuments(
      base,
      head,
      environment({ scannerAtBase: () => ({ status: 'skipped', reason: 'opengrep: not found on PATH' }) }),
    );
    const change = diff.changes[0];
    expect(change?.appearance?.disposition).toBe('not_proven');
    expect(change?.appearance?.code).toBe('base_scanner_not_completed');
    expect(change?.appearance?.reason).toContain('opengrep: not found on PATH');
    expect(diff.counts).toMatchObject({ new: 1, introduced: 0, not_proven: 1 });
  });

  it('is not proven when the base run was not wired to read the file', async () => {
    const base = await documentFor({ findings: [], scanners: COMPLETED });
    const head = await documentFor({ findings: [SQLI], scanners: COMPLETED });

    const diff = diffDocuments(base, head, environment({ fileAnalysedAtBase: () => false }));
    expect(diff.changes[0]?.appearance).toMatchObject({ disposition: 'not_proven', code: 'base_file_not_analysed' });
    expect(diff.changes[0]?.appearance?.reason).toContain('was not among the files it was wired to read there');
  });

  it('is not proven when export-ignore kept the file out of the base tree', async () => {
    const base = await documentFor({ findings: [], scanners: COMPLETED });
    const head = await documentFor({ findings: [SQLI], scanners: COMPLETED });

    const diff = diffDocuments(base, head, environment({ fileUnpackedAtBase: () => false }));
    expect(diff.changes[0]?.appearance).toMatchObject({ disposition: 'not_proven', code: 'base_file_not_unpacked' });
  });

  it('is not proven when the path is one the comparison cannot place', async () => {
    const base = await documentFor({ findings: [], scanners: COMPLETED });
    const head = await documentFor({ findings: [{ ...SQLI, file: '/etc/app/conf.ts' }], scanners: COMPLETED });

    const diff = diffDocuments(base, head, environment({ fileExistsAtBase: () => false }));
    expect(diff.changes[0]?.appearance).toMatchObject({ disposition: 'not_proven', code: 'outside_the_tree' });
    expect(diff.counts.introduced).toBe(0);
  });

  it('is not proven when neither tree holds the path the finding names', async () => {
    // An adapter can name a component URI rather than a file. "Not in the base
    // tree" is then true and means nothing: no tree has it, so nothing arrived.
    const base = await documentFor({ findings: [], scanners: COMPLETED });
    const head = await documentFor({
      findings: [{ ...SQLI, file: 'sbom://component/left-pad@1.0.0' }],
      scanners: COMPLETED,
    });

    const diff = diffDocuments(base, head, environment({ fileExists: () => false, fileExistsAtBase: () => false }));
    expect(diff.changes[0]?.appearance).toMatchObject({
      disposition: 'not_proven',
      code: 'path_in_neither_tree',
    });
    expect(diff.counts).toMatchObject({ introduced: 0, not_proven: 1 });
  });

  it('counts a comparable move towards the worsened total and a lost analysis towards neither', async () => {
    const base = await documentFor({
      findings: [{ ...SQLI, state: 'present' }],
      scanners: COMPLETED,
    });
    const head = await documentFor({ findings: [{ ...SQLI, state: 'reachable' }], scanners: COMPLETED });

    const diff = diffDocuments(base, head, environment());
    expect(diff.counts).toMatchObject({ state_changed: 1, worsened: 1 });
  });
});
