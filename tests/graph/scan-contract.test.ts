/**
 * The code graph, wired into a scan (ARNI-24).
 *
 * These cases assert on the contract document, not on prose: a scan of a real
 * fixture repository has to come back carrying a state and, where the value path
 * was proven, the route through the actual functions. The CLI is driven as a
 * process with a stand-in `opengrep`, so the path exercised is the one a user
 * runs — orchestrator, normaliser, judge protocol, graph provider, tracer — and
 * the JSON asserted on is the document a consumer parses.
 *
 * The three cases the brief asks for:
 *
 * 1. a planted command injection is `reachable`, with the expected hops;
 * 2. with the graph off, the same finding is `present` and no index is written;
 * 3. a finding in a file the graph cannot parse is `unknown`, with the reason,
 *    rather than a guess in either direction.
 *
 * The mapping table itself is asserted without SQLite, so the four translations
 * are covered on Node 20 too.
 */

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { contractIssues } from '../../src/contract/validate.js';
import { buildScanReport } from '../../src/exporters/findings.js';
import { indexLocation } from '../../src/graph/index-location.js';
import { INDEX_INSIDE_TARGET, isInside, processIndexLocation } from '../../src/graph/scan.js';
import { openGraphProvider, reachabilityFromTrace, repoRelative } from '../../src/graph/provider.js';
import { buildIndex } from '../../src/graph/indexer.js';
import { openScanGraph } from '../../src/graph/scan.js';
import { sqliteAvailable } from '../../src/graph/store.js';
import type { ContractDocument, ReachableFinding, UnknownFinding } from '../../src/contract/types.js';
import type { TraceResult } from '../../src/graph/types.js';
import { standInOpengrep } from './stand-in-opengrep.js';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));

/** Compare a reported path to a repo-relative one without assuming a separator. */
function endsWithPath(file: string | undefined, suffix: string): boolean {
  return file !== undefined && path.normalize(file).endsWith(path.normalize(suffix));
}

const HAS_SQLITE = sqliteAvailable();
/**
 * `node:sqlite` exists from 22.5 but needs `--experimental-sqlite` until 22.13,
 * so 22.13 is the first release where the store works unflagged. Gate on the
 * runtime version, not on a successful load: a load failure on a supported Node
 * must fail these cases rather than skip them.
 */
const NODE_HAS_SQLITE = (() => {
  const [major = 0, minor = 0] = process.versions.node.split('.').map((part) => Number(part));
  return major > 22 || (major === 22 && minor >= 13);
})();

if (NODE_HAS_SQLITE && !HAS_SQLITE) {
  throw new Error('node:sqlite is missing on a Node version that should have it');
}

/**
 * A three-function route to a shell: an express handler hands a query parameter
 * to a service function that interpolates it into `exec`. This is the shape that
 * earns a proven value path, so the contract should record a route rather than a
 * call path.
 */
const ROUTES_TS = `import express from 'express';
import { runCommand } from './service';

const app = express();

app.post('/convert', (req, res) => {
  const target = req.query.target as string;
  runCommand(target);
  res.send('ok');
});
`;

const SERVICE_TS = `import { child_process } from 'node:child_process';

export function runCommand(cmd: string): void {
  child_process.exec(\`convert \${cmd}\`, () => undefined);
}
`;

/** The planted sink, as opengrep would report it. */
const SINK_LINE = 4;

function writeFixture(root: string): void {
  for (const [rel, content] of Object.entries({
    'package.json': JSON.stringify({ name: 'graph-scan-fixture', dependencies: { express: '^4' } }),
    'app/routes.ts': ROUTES_TS,
    'app/service.ts': SERVICE_TS,
  })) {
    const abs = path.join(root, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content);
  }
}

/**
 * A stand-in `opengrep` that reports two findings: the planted command injection
 * at the sink, by absolute path (opengrep does that when it is given an absolute
 * scan root), and one in a file the graph does not parse.
 */
async function standInOpenGrep(target: string): Promise<string> {
  const payload = {
    results: [
      {
        check_id: 'javascript.lang.security.detect-child-process.detect-child-process',
        path: path.join(target, 'app/service.ts'),
        start: { line: SINK_LINE, col: 3 },
        extra: {
          severity: 'ERROR',
          message: 'Detected child_process.exec with a non-literal command.',
          lines: '  child_process.exec(`convert ${cmd}`, () => undefined);',
          metadata: {
            cwe: "CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
          },
        },
      },
      {
        check_id: 'python.django.security.audit.xss.view',
        path: 'app/legacy.rb',
        start: { line: 3, col: 1 },
        extra: {
          severity: 'WARNING',
          message: 'Legacy view interpolates a request value.',
          lines: 'render(raw)',
          metadata: { cwe: 'CWE-79: Improper Neutralization of Input' },
        },
      },
    ],
  };
  return standInOpengrep('arniko-graph-scan-bin-', payload, '1.50.0');
}

/** The real CLI, with no inherited graph environment of its own. */
function runScan(args: string[], binDirectory: string) {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    PATH: `${binDirectory}${path.delimiter}${process.env['PATH'] ?? ''}`,
  };
  delete env['ARNIKO_GRAPH'];
  delete env['ARNIKO_GRAPH_INDEX'];
  // `pnpm exec tsx` is the dev-run form, but pnpm is an ambient dependency and
  // its shim is not present on every machine. Running the checked-in tsx CLI
  // with this Node keeps the process shape the user's `arniko` run has without
  // assuming a package manager on PATH.
  return spawnSync(
    process.execPath,
    [path.join(repoRoot, 'node_modules', 'tsx', 'dist', 'cli.mjs'), 'src/cli.ts', ...args],
    {
      cwd: repoRoot,
      encoding: 'utf8',
      maxBuffer: 32 * 1024 * 1024,
      env,
    },
  );
}

let root: string;

beforeEach(() => {
  root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-graph-scan-'));
  writeFixture(root);
});

afterEach(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

describe.skipIf(!HAS_SQLITE)('a scan carries a route, end to end through the contract', () => {
  it('reports the planted command injection as reachable, with the functions it walks', async () => {
    const bin = await standInOpenGrep(root);
    const result = runScan(['scan', '--tools', 'opengrep', '--format', 'json', '--target', root], bin);

    expect(result.status).toBe(0);
    const document = JSON.parse(result.stdout) as ContractDocument;

    // The document a consumer receives, checked against the published schema
    // and the invariants a schema cannot state.
    expect(contractIssues(document)).toEqual([]);
    expect(document.schema).toBe('arniko.findings/2');
    expect(document.findings).toHaveLength(2);

    // opengrep was handed an absolute root and reported absolute paths; the
    // graph resolves that against the scan target, the finding keeps what the
    // scanner said.
    const reachable = document.findings.find(
      (finding): finding is ReachableFinding => endsWithPath(finding.location?.file, 'app/service.ts'),
    );
    expect(reachable?.state).toBe('reachable');
    expect(reachable?.stateSupport.kind).toBe('graph_path');
    // The route through the code, not a summary of it.
    expect(reachable?.path.hops.map((hop) => hop.qualifiedName)).toEqual([
      'POST /convert',
      'runCommand',
      'runCommand',
    ]);
    expect(reachable?.path.hops.map((hop) => hop.file)).toEqual([
      'app/routes.ts',
      'app/service.ts',
      'app/service.ts',
    ]);
    expect(reachable?.path.hops.at(-1)?.line).toBe(SINK_LINE);
    expect(reachable?.path.sinkConfirmed).toBe(true);
    expect(reachable?.path.inferredEdges).toBe(0);
    expect(reachable?.judgement.rule).toBe('graph_reachable');
    expect(reachable?.judgement.confidence).toBe('medium');

    // The graph answered, not a refusal: J0 carries the provider's version.
    expect(document.engine.judges).toHaveLength(1);
    expect(document.engine.judges[0]?.version).toBe('3');

    // The scan did not write inside the tree it was reading: the index lives in
    // the per-target cache, unless a `graph build` already put one there.
    expect(fs.existsSync(path.join(root, '.arniko'))).toBe(false);
    expect(fs.existsSync(processIndexLocation(root, { ...process.env, XDG_CACHE_HOME: undefined }).dbPath)).toBe(true);
    expect(document.states.reachable).toBe(1);
  }, 240_000);

  it('reports a file the graph cannot parse as unknown, with the reason', async () => {
    const bin = await standInOpenGrep(root);
    const result = runScan(['scan', '--tools', 'opengrep', '--format', 'json', '--target', root], bin);

    expect(result.status).toBe(0);
    const document = JSON.parse(result.stdout) as ContractDocument;
    const unknown = document.findings.find(
      (finding): finding is UnknownFinding => endsWithPath(finding.location?.file, 'app/legacy.rb'),
    );

    expect(unknown?.state).toBe('unknown');
    expect(unknown?.path).toBeNull();
    expect(unknown?.stateSupport.kind).toBe('unanalysed');
    // The graph's own words, carried as the support reference rather than
    // paraphrased into a guess.
    expect(unknown?.stateSupport.ref).toContain('inconclusive:unknown:');
    expect(unknown?.judgement.rule).toBe('unanalysed');
  }, 240_000);

  it('carries the state and the verdict provenance into SARIF', async () => {
    const bin = await standInOpenGrep(root);
    const result = runScan(['scan', '--tools', 'opengrep', '--format', 'sarif', '--target', root], bin);

    expect(result.status).toBe(0);
    const sarif = JSON.parse(result.stdout) as {
      runs: Array<{ results: Array<Record<string, unknown>> }>;
    };
    const results = sarif.runs[0]?.results ?? [];
    const located = (needle: string) =>
      results.find((entry) =>
        JSON.stringify(entry['locations'] ?? '').replace(/\\\\/g, '/').includes(needle),
      );

    expect(located('app/service.ts')?.['properties']).toMatchObject({
      'arniko/state': 'reachable',
      'arniko/rule': 'graph_reachable',
    });
    expect(located('app/legacy.rb')?.['properties']).toMatchObject({ 'arniko/state': 'unknown' });

    const provenance = (located('app/service.ts')?.['properties'] as { 'arniko/provenance'?: { verdict?: string; judges?: Array<{ version?: string }> } })
      ?.['arniko/provenance'];
    expect(provenance?.verdict).toBe('reachable');
    expect(provenance?.judges?.[0]?.version).toBe('3');
  }, 240_000);
});

describe.skipIf(!HAS_SQLITE)('the escape hatch leaves the scan alone', () => {
  it('falls back to present and writes no index when the graph is off', async () => {
    const bin = await standInOpenGrep(root);
    const result = runScan(
      ['scan', '--tools', 'opengrep', '--format', 'json', '--target', root, '--no-graph'],
      bin,
    );

    expect(result.status).toBe(0);
    const document = JSON.parse(result.stdout) as ContractDocument;
    expect(contractIssues(document)).toEqual([]);

    expect(document.findings.map((finding) => finding.state)).toEqual(['present', 'present']);
    for (const finding of document.findings) {
      expect(finding.path).toBeNull();
      expect(finding.judgement.rule).toBe('scanner_reported');
      // A scanner reported this and reachability was not determined. That is
      // not a claim that the finding is harmless.
      expect(finding.judgement.evidence[0]).toEqual({ kind: 'scanner_output', ref: 'opengrep' });
    }
    expect(document.engine.judges[0]?.version).toBe('0');
    // Nothing was indexed, so a plain scan pays nothing for the graph.
    expect(fs.existsSync(path.join(root, '.arniko'))).toBe(false);
  }, 240_000);
});

describe.skipIf(!HAS_SQLITE)('the provider answers from the index it built', () => {
  it('indexes on the first question, records a route, and reuses the index next time', async () => {
    const { dbPath } = indexLocation({ root });
    const provider = openGraphProvider({ root, dbPath });
    // Nothing is indexed until something asks: a scan with no findings never
    // pays for an analysis.
    expect(provider.describe()).toEqual({ status: 'idle' });

    const probe = await provider.probe({
      findingId: 'fnd_x',
      scanner: 'opengrep',
      rule: 'CWE-78',
      file: path.join(root, 'app/service.ts'),
      line: SINK_LINE,
      title: 'Command injection',
    });
    expect(probe).toMatchObject({ status: 'analysed', reachable: true, sinkConfirmed: true });

    const description = provider.describe();
    expect(description.status).toBe('ready');
    expect(description.status === 'ready' && description.entries).toBe(1);

    // The second provider over the same directory parses nothing and derives
    // the same analysis, so a repeated scan is cheap and byte-identical.
    const second = openGraphProvider({ root, dbPath });
    const again = await second.prepare();
    expect(again.status === 'ready' && again.incremental).toBe(true);
    expect(again.status === 'ready' && again.reparsed).toBe(0);
    expect(again.status === 'ready' && again.analysisId).toBe(
      description.status === 'ready' ? description.analysisId : 'none',
    );
  }, 120_000);

  it('re-reads a tree that changed, and the analysis id changes with it', async () => {
    const { dbPath } = indexLocation({ root });
    const probeOf = (provider: ReturnType<typeof openGraphProvider>): Promise<unknown> =>
      provider.probe({
        findingId: 'fnd_edit',
        scanner: 'opengrep',
        rule: 'CWE-78',
        file: 'app/service.ts',
        line: SINK_LINE,
        title: 'Command injection',
      });

    const before = openGraphProvider({ root, dbPath });
    const reachable = await probeOf(before);
    expect(reachable).toMatchObject({ status: 'analysed', reachable: true });

    // Drop the call that carries the request value into the sink. Files,
    // functions, entry points and sinks are all unchanged — only the call edge
    // and one file's contents differ, which is exactly the change a count-based
    // analysis id would miss.
    fs.writeFileSync(path.join(root, 'app/routes.ts'), ROUTES_TS.replace('runCommand(target);', 'void target;'));

    const after = openGraphProvider({ root, dbPath });
    const unreachable = await probeOf(after);
    expect(unreachable).toMatchObject({ status: 'analysed', reachable: false });

    const idOf = (probe: unknown): string => (probe as { analysisId: string }).analysisId;
    expect(idOf(unreachable)).not.toBe(idOf(reachable));
  }, 120_000);

  it('answers a finding with no location as not applicable, not as a failed analysis', async () => {
    const { dbPath } = indexLocation({ root });
    const provider = openGraphProvider({ root, dbPath });
    const probe = await provider.probe({
      findingId: 'fnd_y',
      scanner: 'opengrep',
      rule: null,
      file: null,
      line: null,
      title: 'Something the scanner could not place',
    });

    // Reachability is not applicable to a finding with no place in the code: the
    // scanner's claim stands and no path is claimed or denied. `inconclusive`
    // would read as an analysis that came up empty, which is a different and
    // worse statement.
    expect(probe).toMatchObject({ status: 'not_located' });
    expect(probe.status === 'not_located' && probe.reason).toContain('no file and line');
  }, 120_000);

  it('refuses when the index cannot be written, rather than reporting nothing reachable', async () => {
    // A directory used as the database file: opening it fails, and the failure
    // has to surface as "the analysis did not run".
    const provider = openGraphProvider({ root, dbPath: root });
    const probe = await provider.probe({
      findingId: 'fnd_z',
      scanner: 'opengrep',
      rule: 'CWE-78',
      file: 'app/service.ts',
      line: SINK_LINE,
      title: 'Command injection',
    });

    expect(probe.status).toBe('unavailable');
    expect(probe.status === 'unavailable' && probe.reason).toContain('graph_index_failed');
  }, 120_000);
});

describe.skipIf(!HAS_SQLITE)('the MCP report carries the same state and route', () => {
  it('projects the graph verdict into the agent report', async () => {
    const { dbPath } = indexLocation({ root });
    const report = await buildScanReport({
      scanId: 'mcp-fixture',
      status: 'completed',
      target: root,
      reachability: openGraphProvider({ root, dbPath }),
      findings: [
        {
          tool: 'opengrep',
          severity: 'high',
          title: 'Command injection',
          description: 'A request value reaches exec',
          message: 'Command injection: A request value reaches exec',
          file: 'app/service.ts',
          line: SINK_LINE,
          ruleId: 'javascript.lang.security.detect-child-process',
          cwe: 'CWE-78: OS Command Injection',
        },
      ],
      scanners: [{ tool: 'opengrep', status: 'completed', durationMs: 5, findings: 1 }],
    });

    const finding = report.findings[0];
    expect(finding?.state).toBe('reachable');
    expect(finding?.path?.hops.map((hop) => hop.qualifiedName)).toEqual(['POST /convert', 'runCommand', 'runCommand']);
    expect(report.states.reachable).toBe(1);
    expect(report.engine.judges[0]?.version).toBe('3');
  }, 120_000);
});

describe('the mapping from the graph to the contract', () => {
  const trace = (overrides: Partial<TraceResult>): TraceResult => ({
    state: 'not_analysed',
    evidence: 'none',
    file: 'app/service.ts',
    line: 4,
    reason: 'unknown: no reason',
    path: [],
    ...overrides,
  });

  it('turns the graph unreachable into analysed with reachable false', () => {
    const result = reachabilityFromTrace(trace({ state: 'unreachable', evidence: 'callgraph' }), 'graph_x');
    expect(result).toEqual({ status: 'analysed', analysisId: 'graph_x', reachable: false, sinkConfirmed: false, path: [] });
  });

  it('turns a proven value path into reachable with the sink confirmed', () => {
    const result = reachabilityFromTrace(
      trace({
        state: 'exploitable',
        evidence: 'taint',
        path: [
          { function: 'POST /convert', file: 'app/routes.ts', line: 6, via: 'entry' },
          { function: 'runCommand', file: 'app/service.ts', line: 4, via: 'sink' },
        ],
      }),
      'graph_x',
    );
    expect(result).toMatchObject({ status: 'analysed', reachable: true, sinkConfirmed: true });
    expect(result.status === 'analysed' && result.path.map((hop) => hop.qualifiedName)).toEqual([
      'POST /convert',
      'runCommand',
    ]);
    expect(result.status === 'analysed' && result.path.every((hop) => hop.inference === 'static')).toBe(true);
    expect(result.status === 'analysed' && result.path.every((hop) => hop.bindingId === null)).toBe(true);
  });

  it('keeps a call-graph hit as present, because control reaches but the value path is not proven', () => {
    const result = reachabilityFromTrace(
      trace({ state: 'reachable', evidence: 'callgraph', path: [{ function: 'runCommand', file: 'app/service.ts', line: 3, via: 'entry' }] }),
      'graph_x',
    );
    expect(result).toMatchObject({ status: 'analysed', reachable: true, sinkConfirmed: false });
  });

  it('refuses to guess when the graph could not analyse the place', () => {
    const result = reachabilityFromTrace(trace({ state: 'not_analysed', reason: 'unknown: file was not indexed' }), 'graph_x');
    expect(result).toEqual({
      status: 'inconclusive',
      analysisId: 'graph_x',
      reason: 'unknown: file was not indexed',
    });
  });
});

describe('a finding path is resolved against the scan root', () => {
  const files = new Set(['app/service.ts', 'app/routes.ts']);

  it('accepts an absolute path, a repo-relative path and a cwd-relative one', () => {
    expect(repoRelative('/repo/app/service.ts', '/repo', files)).toBe('app/service.ts');
    expect(repoRelative('app/service.ts', '/repo', files)).toBe('app/service.ts');
    expect(repoRelative('./app/service.ts', '/repo', files)).toBe('app/service.ts');
  });

  it('keeps the file it was given when the index does not cover it, so the answer is unanalysed', () => {
    expect(repoRelative('app/legacy.rb', '/repo', files)).toBe('app/legacy.rb');
  });
});

describe('a read-only caller indexes outside the tree it reads', () => {
  it('keeps the MCP index in the user cache, one directory per target', () => {
    const first = processIndexLocation('/work/repo', { XDG_CACHE_HOME: '/cache' });
    expect(first.dbPath.startsWith(`${path.join(path.resolve('/cache'), 'arniko', 'graph')}${path.sep}`)).toBe(true);
    expect(first.dbPath.includes(path.resolve('/work/repo'))).toBe(false);
    // The shared, predictable temp directory is not good enough: another local
    // user can create a path there first and symlink the database file.
    expect(first.dbPath.startsWith(os.tmpdir())).toBe(false);
    // The same target resolves to the same directory, so repeated scans of it
    // are incremental; a different target does not collide with it.
    expect(processIndexLocation('/work/repo', { XDG_CACHE_HOME: '/cache' }).dbPath).toBe(first.dbPath);
    expect(processIndexLocation('/work/other', { XDG_CACHE_HOME: '/cache' }).dbPath).not.toBe(first.dbPath);
  });

  it('reuses the index a graph build wrote in the tree, and writes none of its own', async () => {
    const { dbPath } = indexLocation({ root });
    await buildIndex({ root, dbPath, full: true });

    const cache = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-scan-cache-'));
    const provider = openScanGraph({ target: root, env: { XDG_CACHE_HOME: cache } });
    expect(provider).not.toBeNull();
    const probe = await provider!.probe({
      findingId: 'fnd_built',
      scanner: 'opengrep',
      rule: 'CWE-78',
      file: 'app/service.ts',
      line: SINK_LINE,
      title: 'Command injection',
    });
    expect(probe).toMatchObject({ status: 'analysed', reachable: true });

    // The build's index answered, so nothing was created in the cache — and the
    // scan never wrote inside the scanned tree beyond the build's own file.
    expect(fs.existsSync(cache) ? fs.readdirSync(cache) : []).toEqual([]);
    fs.rmSync(cache, { recursive: true, force: true });
  });

  it('still honours an explicit index root', () => {
    expect(processIndexLocation('/work/repo', { ARNIKO_GRAPH_INDEX: '/var/index' }).dbPath).toBe(
      path.join(path.resolve('/var/index'), 'graph.db'),
    );
  });

  it('follows a symlinked target and reads .. as a segment, not a prefix', async (ctx) => {
    // A scan of a home directory (or of `/`) contains the cache, so there is no
    // index location that is both usable and outside the tree.
    expect(isInside('/home/u/.cache/arniko/graph', '/home/u')).toBe(true);
    expect(isInside('/home/u', '/home/u')).toBe(true);
    expect(isInside('/home/u/repo', '/home/u/repo/.cache')).toBe(false);

    // `..cache` is a directory name, not the parent directory.
    expect(isInside('/home/u/..cache/arniko/graph', '/home/u')).toBe(true);
    expect(isInside('/work/repo/..idx/graph.db', '/work/repo')).toBe(true);
    expect(isInside('/work/repository/x', '/work/repo')).toBe(false);

    // A target that is a symlink to the directory holding the cache is the same
    // tree, and the index would land inside the tree that was scanned.
    const real = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-real-'));
    const link = `${real}-link`;
    try {
      fs.symlinkSync(real, link);
    } catch (error) {
      if (process.platform === 'win32') {
        // Creating a symlink on Windows needs Developer Mode or an elevated
        // token; a machine without either cannot run this case and must say so
        // rather than fail as though the code were wrong.
        console.warn(
          `scan-contract: skipped the symlinked-target case: Windows refused fs.symlinkSync (${(error as Error).message})`,
        );
        fs.rmSync(real, { recursive: true, force: true });
        ctx.skip();
        return;
      }
      throw error;
    }
    try {
      expect(isInside(path.join(real, '.cache', 'arniko'), link)).toBe(true);
      expect(isInside(path.join(real, '.cache'), real)).toBe(true);
    } finally {
      fs.rmSync(link, { force: true });
      fs.rmSync(real, { recursive: true, force: true });
    }
  });

  it('refuses instead of writing an index into the scanned tree', async () => {
    const { dbPath } = processIndexLocation('/work/repo', { XDG_CACHE_HOME: '/cache' });
    const provider = openGraphProvider({ root, dbPath, refuse: INDEX_INSIDE_TARGET });
    const probe = await provider.probe({
      findingId: 'fnd_refused',
      scanner: 'opengrep',
      rule: 'CWE-78',
      file: 'app/service.ts',
      line: SINK_LINE,
      title: 'Command injection',
    });
    // A refusal is a failed analysis, not an analysis nobody asked for: the
    // contract turns `attempted` into `unknown` with the reason, never `present`.
    expect(probe).toEqual({ status: 'unavailable', reason: INDEX_INSIDE_TARGET, attempted: true });
    // A refusal happens before any store is opened, so it leaves no database
    // behind — the point of refusing rather than picking another location.
    expect(fs.existsSync(dbPath)).toBe(false);
  });
});

describe('the index location does not depend on the working directory', () => {
  it('puts the index under the target by default', () => {
    const root = path.resolve('/work/repo');
    expect(indexLocation({ root: '/work/repo', env: {} })).toEqual({
      dbPath: path.join(root, '.arniko', 'graph.db'),
      indexRoot: path.join(root, '.arniko'),
    });
  });

  it('honours an explicit root, an explicit file and the environment', () => {
    const indexRoot = path.resolve('/var/index');
    const otherRoot = path.resolve('/var/other');
    expect(indexLocation({ root: '/work/repo', indexRoot: '/var/index', env: {} }).dbPath).toBe(
      path.join(indexRoot, 'graph.db'),
    );
    expect(indexLocation({ root: '/work/repo', indexRoot: '/var/index', db: '/tmp/x.db', env: {} }).dbPath).toBe(
      path.resolve('/tmp/x.db'),
    );
    expect(indexLocation({ root: '/work/repo', env: { ARNIKO_GRAPH_INDEX: '/var/index' } }).dbPath).toBe(
      path.join(indexRoot, 'graph.db'),
    );
    // An explicit root wins over the environment.
    expect(
      indexLocation({ root: '/work/repo', indexRoot: '/var/other', env: { ARNIKO_GRAPH_INDEX: '/var/index' } }).dbPath,
    ).toBe(path.join(otherRoot, 'graph.db'));
  });
});
