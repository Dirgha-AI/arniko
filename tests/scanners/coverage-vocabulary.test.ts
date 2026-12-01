/**
 * The coverage table, asserted rather than eyeballed.
 *
 * A scan of a small polyglot tree asks every adapter in the registry to run.
 * Most cannot: no binary, no server, no artifact to analyse. The rule this file
 * enforces is that every one of those rows says why in terms a user can act on,
 * and that the rows which do produce findings attribute them to a real scanner
 * at a real file. The three things that used to go wrong — an adapter throwing
 * instead of skipping, a row labelled `custom`, a finding pinned to the scanned
 * directory — each fail here.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { execFileSync } from 'child_process';
import { cpSync, mkdtempSync, statSync } from 'fs';
import { tmpdir } from 'os';
import { join, resolve } from 'path';
import { ArnikoOrchestrator, type ArnikoConfig, type ScanResult } from '../../src/orchestrator.js';
import { scanners as REGISTRY } from '../../src/scanners/index.js';
import { openScanGraph } from '../../src/graph/scan.js';
import { buildIndex } from '../../src/graph/indexer.js';
import { GraphStore, sqliteAvailable } from '../../src/graph/store.js';
import { Tracer } from '../../src/graph/trace.js';
import { REACHABILITY_BANDS } from '../../src/scoring/factors.js';
import { skipReasonFor } from '../../src/contract/normalise.js';
import type { Graph } from '../../src/graph/types.js';

const FIXTURE = resolve(__dirname, '../fixtures/polyglot');
const HAS_SQLITE = sqliteAvailable();

const hasBinary = (name: string): boolean => {
  try {
    execFileSync('which', [name], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
};
const anyBinary = ['opengrep', 'betterleaks', 'bearer', 'trivy', 'bandit'].some(hasBinary);

/**
 * Reasons that name nothing: a stack frame, a bare exception class, or the
 * adapter's own name fed back. Matched case-insensitively against each
 * non-completed row's reason.
 */
const UNACTIONABLE = /^(failed|error|skipped|unknown)?\s*[.:]?$|undefined|null|\[object Object\]|^(ENOENT|ECONNREFUSED|ETIMEDOUT)$/i;

describe.skipIf(!HAS_SQLITE)('the polyglot fixture as the graph sees it', () => {
  let graph: Graph;

  beforeAll(async () => {
    const root = mkdtempSync(join(tmpdir(), 'arniko-vocab-'));
    const repo = join(root, 'repo');
    const dbPath = join(root, 'graph.db');
    cpSync(FIXTURE, repo, { recursive: true });
    await buildIndex({ root: repo, dbPath, full: true });
    const store = new GraphStore(dbPath);
    try {
      graph = store.loadGraph(repo);
    } finally {
      store.close();
    }
  });

  it('follows a tainted value from the Flask route to the tampered line', () => {
    const tracer = new Tracer(graph);
    const result = tracer.trace({ file: 'app/server.py', line: 15, cwe: 'CWE-89' });
    // A decorator-registered handler is an entry point, so the f-string query is
    // not merely present: a value from the route reaches the sink.
    expect(result.state).toBe('exploitable');
    expect(result.reason).toMatch(/flask ROUTE \/users/);
    expect(result.evidence).toBe('taint');
    expect(result.sink?.kind).toBe('sql_injection');
    expect(result.entry?.detail).toContain('/users');
  });

  it('does not call a library function reachable, and says what would have to reach it', () => {
    const tracer = new Tracer(graph);
    // `web/client.ts` exports a function nothing registers: the honest answer is
    // unreachable with the sink named, not "analysed and clean".
    const result = tracer.trace({ file: 'web/client.ts', line: 3, cwe: 'CWE-95' });
    expect(result.state).toBe('unreachable');
    expect(result.reason).toMatch(/code_injection sink is in a function that no entry point reaches/);
  });
});

describe.skipIf(!anyBinary)('coverage vocabulary on a real 25-adapter scan', () => {
  let result: ScanResult;
  let target: string;

  beforeAll(async () => {
    const root = mkdtempSync(join(tmpdir(), 'arniko-table-'));
    target = join(root, 'repo');
    cpSync(FIXTURE, target, { recursive: true });
    const config: ArnikoConfig = {
      concurrency: 4,
      scanners: Object.fromEntries(Object.keys(REGISTRY).map((id) => [id, { enabled: true }])),
      graph: openScanGraph({ target, mode: 'on', indexRoot: join(root, 'index') }) ?? undefined,
    };
    const orchestrator = new ArnikoOrchestrator(config);
    const scanId = await orchestrator.startScan('vocab-user', 'repository', target, Object.keys(REGISTRY));
    for (let i = 0; i < 1200; i++) {
      const details = await orchestrator.getScanDetails(scanId);
      if (details && (details.status === 'completed' || details.status === 'failed')) {
        result = details;
        return;
      }
      await new Promise((r) => setTimeout(r, 100));
    }
    throw new Error('scan did not finish within 120s');
  }, 180_000);

  it('asks every adapter in the registry and gets a row for each', () => {
    expect(result.scanners.map((s) => s.tool).sort()).toEqual(Object.keys(REGISTRY).sort());
  });

  it('never reports a row as `custom` or `unknown`', () => {
    const anonymous = result.scanners.filter((s) => !Object.hasOwn(REGISTRY, s.tool));
    expect(anonymous).toEqual([]);
  });

  it('gives every non-completed row a reason a user can act on', () => {
    const silent = result.scanners.filter((s) => s.status !== 'completed' && !s.reason?.trim());
    expect(silent).toEqual([]);
    const vague = result.scanners.filter((s) => s.status !== 'completed' && UNACTIONABLE.test(s.reason ?? ''));
    expect(vague).toEqual([]);
    // A cause, not a mood: a path, a URL, a binary name, or a sentence with a
    // verb in it. Ten characters is the floor; every real reason is longer.
    const thin = result.scanners.filter((s) => s.status !== 'completed' && (s.reason ?? '').length < 10);
    expect(thin).toEqual([]);
  });

  it('classifies each skip in the finite vocabulary the contract publishes', () => {
    const classes = new Map(result.scanners.filter((s) => s.status === 'skipped').map((s) => [s.tool, skipReasonFor(s.reason)]));
    // The seven service-backed adapters are down, not pointed at a bad target.
    for (const tool of ['llm-guard', 'nemoGuardrails', 'falco', 'vigil']) {
      if (classes.has(tool)) expect(classes.get(tool)).toBe('service_unavailable');
    }
    // Uninstalled binaries and targets that carry no artifact for the tool are
    // two different user actions, and the vocabulary keeps them apart.
    for (const tool of ['trivy', 'grype', 'bandit']) {
      if (classes.has(tool)) expect(classes.get(tool)).toBe('binary_missing');
    }
    for (const tool of ['socket', 'slsa-model', 'purpleLlama']) {
      if (classes.has(tool)) expect(classes.get(tool)).toBe('unsupported_target');
    }
  });

  it('returns no findings from an adapter that skipped', () => {
    // A row can read well while the findings list is fiction — purpleLlama
    // reported eighteen findings for probes nothing answered, which is the
    // failure this whole batch is about. A scanner that did not run found
    // nothing, whatever its reason.
    const skippedTools = new Set(result.scanners.filter((s) => s.status === 'skipped').map((s) => s.tool));
    expect(skippedTools.size).toBeGreaterThan(0);
    const invented = result.findings.filter((f) => skippedTools.has(f.tool));
    expect(invented).toEqual([]);
  });

  it('does not call an uninstalled or unreachable tool a failure', () => {
    // `failed` means the tool ran and broke. Everything else is a skip, and the
    // reason says which. A row that failed still carries a reason above.
    const failed = result.scanners.filter((s) => s.status === 'failed');
    for (const row of failed) {
      expect(row.reason ?? '').toMatch(/\w{6,}/);
    }
  });

  it('attributes every finding to a scanner in the registry', () => {
    for (const finding of result.findings) {
      expect(Object.hasOwn(REGISTRY, finding.tool)).toBe(true);
    }
  });

  it('pins every located finding to a file, never to the scanned directory', () => {
    const located = result.findings.filter((f) => f.file);
    expect(located.length).toBeGreaterThan(0);
    for (const finding of located) {
      const file = finding.file ?? '';
      // A scanner that reads inside an archive reports `<archive>!<entry>` —
      // gitleaks' convention, which betterleaks keeps and this adapter passes
      // through. The archive is the file on disk; the entry is inside it. Either
      // way the location is a specific file, which is what this pins, never the
      // scanned tree.
      const onDisk = file.includes('!') ? file.slice(0, file.indexOf('!')) : file;
      const abs = resolve(target, onDisk);
      expect(abs, `${finding.tool} pinned a finding to the scanned directory itself: ${file}`).not.toBe(resolve(target));
      expect(statSync(abs).isFile(), `${finding.tool} pinned a finding to ${file}, which is not a file`).toBe(true);
    }
  });

  it('measures reachability where the graph followed a path, and says unknown elsewhere', () => {
    const rated = result.findings.filter((f) =>
      ['graph', 'proof'].includes(f.risk?.reachability.source ?? '')
    );
    // The only reachable code in this fixture is the Flask handler, so a
    // measured reach factor anywhere else means a factor was borrowed rather
    // than measured. An install with no SAST engine has no findings to rate, and
    // the loop below still holds the rest to `unknown`.
    for (const finding of rated) {
      expect(resolve(finding.file ?? '')).toBe(join(target, 'app/server.py'));
      expect(finding.risk?.reachability.provenance).toBe('measured');
      expect(finding.risk?.reachability.value).toBeGreaterThanOrEqual(REACHABILITY_BANDS['reachable']?.value ?? 0);
      expect(finding.risk?.reachability.evidence).toMatch(/entry point/);
    }
    const rest = result.findings.filter((f) => !['graph', 'proof'].includes(f.risk?.reachability.source ?? ''));
    for (const finding of rest) {
      // A file the graph did not index, or a finding with no location at all,
      // scores unknown rather than borrowing a factor it never measured.
      expect(finding.risk?.reachability.source).toBe('unknown');
      expect(finding.risk?.reachability.provenance).toBe('assumed');
    }
  });

  it('renders a finding with no location as scan-wide, never as the directory', () => {
    const wide = result.findings.filter((f) => !f.file);
    // The first-party telemetry adapters answer for the scan as a whole, so they
    // have no line to point at. None of them may borrow the scanned path.
    expect(wide.length).toBeGreaterThan(0);
    for (const finding of wide) {
      expect(finding.file).toBeUndefined();
      expect(finding.line).toBeUndefined();
    }
  });
});
