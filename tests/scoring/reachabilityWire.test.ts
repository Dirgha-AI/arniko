/**
 * The graph's answers, as the reachability factor reads them.
 *
 * The graph answers asynchronously and scoring does not, so a scan probes every
 * location once and keeps the answers with the scan record. These tests fail if
 * a proven sink stops scoring as exploitable, if an analysis that never ran is
 * mistaken for "nothing reaches this", if a read of a finished scan forgets what
 * the graph said, or if a location is probed twice.
 */

import { describe, it, expect, afterEach } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { PGlite } from '@electric-sql/pglite';
import { drizzle as drizzlePgLite } from 'drizzle-orm/pglite';
import { readFileSync } from 'fs';
import { ArnikoOrchestrator } from '../../src/orchestrator.js';
import type { ArnikoConfig } from '../../src/orchestrator.js';
import * as schema from '../../src/db/schema.js';
import type { ReachabilityProvider, ReachabilityQuery, ReachabilityResult } from '../../src/judge/types.js';
import {
  captureReachability,
  capturedReachability,
  fromGraphAnswer,
  parseReachabilitySnapshot,
  stateFromStoredReachability,
} from '../../src/scoring/index.js';

const SCHEMA_SQL = readFileSync(new URL('../../src/db/schema.sql', import.meta.url), 'utf8');

const PROVEN: ReachabilityResult = {
  status: 'analysed',
  analysisId: 'a-1',
  reachable: true,
  sinkConfirmed: true,
  path: [
    { qualifiedName: 'handle', file: 'src/server.py', line: 12, inference: 'static', bindingId: null },
    { qualifiedName: 'run', file: 'src/exec.py', line: 40, inference: 'static', bindingId: null },
  ],
};

const REACHED_ONLY: ReachabilityResult = {
  status: 'analysed',
  analysisId: 'a-2',
  reachable: true,
  sinkConfirmed: false,
  path: [{ qualifiedName: 'run', file: 'src/exec.py', line: 40, inference: 'static', bindingId: null }],
};

const NOT_REACHED: ReachabilityResult = { status: 'analysed', analysisId: 'a-3', reachable: false, sinkConfirmed: false, path: [] };

/** A provider that answers from a table and records what it was asked. */
function graphProviding(answers: (query: ReachabilityQuery) => ReachabilityResult): ReachabilityProvider & {
  asked: ReachabilityQuery[];
} {
  const asked: ReachabilityQuery[] = [];
  return {
    id: 'graph',
    version: 'test',
    asked,
    async probe(query) {
      asked.push(query);
      return answers(query);
    },
  };
}

describe('a graph answer as a factor state', () => {
  it('calls a proven value path exploitable and names the route', () => {
    const answer = fromGraphAnswer(PROVEN);

    expect(answer.state).toBe('exploitable');
    expect(answer.evidence).toContain('value path');
    expect(answer.evidence).toContain('handle (src/server.py:12) → run (src/exec.py:40)');
  });

  it('separates a reachable sink from a proven one', () => {
    expect(fromGraphAnswer(REACHED_ONLY).state).toBe('reachable');
  });

  it('calls an analysed absence unreachable', () => {
    const answer = fromGraphAnswer(NOT_REACHED);

    expect(answer.state).toBe('unreachable');
    expect(answer.evidence).toContain('no entry point');
  });

  it('never turns a refusal or an indecision into unreachable', () => {
    const inconclusive = fromGraphAnswer({ status: 'inconclusive', analysisId: 'a-4', reason: 'dynamic dispatch' });
    const unavailable = fromGraphAnswer({ status: 'unavailable', reason: 'index_not_built' });

    expect(inconclusive.state).toBe('unknown');
    expect(inconclusive.evidence).toContain('dynamic dispatch');
    expect(unavailable.state).toBe('unknown');
    expect(unavailable.evidence).toContain('index_not_built');
  });
});

describe('capturing a scan’s locations', () => {
  it('asks about each place once, and only about places with a line', async () => {
    const graph = graphProviding(() => PROVEN);

    const snapshot = await captureReachability(graph, [
      { tool: 'opengrep', title: 'Command injection', file: 'src/run.py', line: 9 },
      { tool: 'opengrep', title: 'Command injection (duplicate rule)', file: 'src/run.py', line: 9 },
      { tool: 'betterleaks', title: 'AWS key', file: 'src/key.env', line: 3 },
      { tool: 'trivy', title: 'Outdated image', file: 'Dockerfile' },
      { tool: 'grype', title: 'CVE without a location' },
    ]);

    expect(graph.asked.map((q) => `${q.file}:${q.line}`)).toEqual(['src/run.py:9', 'src/key.env:3']);
    expect(Object.keys(snapshot).sort()).toEqual(['src/key.env:3:', 'src/run.py:9:']);
    expect(snapshot['src/run.py:9:']?.state).toBe('exploitable');
  });

  it('answers unknown, with the error, when the analysis throws', async () => {
    const snapshot = await captureReachability(
      graphProviding(() => {
        throw new Error('index is corrupt');
      }),
      [{ tool: 'opengrep', title: 'SQL injection', file: 'src/db.py', line: 2 }]
    );

    expect(snapshot['src/db.py:2:']?.state).toBe('unknown');
    expect(snapshot['src/db.py:2:']?.evidence).toContain('index is corrupt');
  });
});

describe('reading a captured snapshot', () => {
  it('answers from the snapshot and stays unknown elsewhere', () => {
    const provider = capturedReachability({
      'src/run.py:9:python.command-injection': { state: 'exploitable', evidence: 'graph: proven' },
    });

    const hit = provider.resolve({
      tool: 'opengrep',
      title: 'Command injection',
      ruleId: 'python.command-injection',
      file: 'src/run.py',
      line: 9,
    });
    const miss = provider.resolve({ tool: 'opengrep', title: 'Command injection', file: 'src/other.py', line: 9 });
    const nowhere = provider.resolve({ tool: 'opengrep', title: 'Command injection' });

    expect(hit).toEqual({ state: 'exploitable', evidence: 'graph: proven' });
    expect(miss.state).toBe('unknown');
    expect(nowhere.state).toBe('unknown');
  });

  it('drops a malformed stored record instead of trusting it', () => {
    expect(parseReachabilitySnapshot(undefined)).toBeUndefined();
    expect(parseReachabilitySnapshot({})).toBeUndefined();
    expect(parseReachabilitySnapshot({ 'a.py:1': { state: 'extremely-bad' }, 'b.py:2': 'nonsense' })).toBeUndefined();

    const parsed = parseReachabilitySnapshot({
      'a.py:1': { state: 'unreachable', evidence: 'graph: none' },
      'b.py:2': { state: 'exploitable' },
    });
    expect(parsed).toEqual({ 'a.py:1': { state: 'unreachable', evidence: 'graph: none' }, 'b.py:2': { state: 'exploitable' } });
  });
});

const MIXED = [
  {
    id: 's-1',
    tool: 'opengrep',
    severity: 'critical',
    title: 'Command injection',
    ruleId: 'python.command-injection',
    metadata: { service: 'api' },
    location: { file: '/repo/src/run.py', line: 9 },
  },
  {
    id: 's-2',
    tool: 'opengrep',
    severity: 'critical',
    title: 'Dead code path',
    ruleId: 'python.dead-path',
    metadata: { service: 'api' },
    location: { file: '/repo/src/dead.py', line: 4 },
  },
];

class StubOrchestrator extends ArnikoOrchestrator {
  findings: unknown[];

  constructor(config: ArnikoConfig, db?: unknown, findings: unknown[] = MIXED) {
    super(config, (db ?? null) as never);
    this.findings = findings;
  }

  protected override createScanner(): never {
    return { run: async () => ({ status: 'completed', findings: this.findings }) } as never;
  }
}

const tempDirs: string[] = [];

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

/** Proven at `src/run.py`, analysed as unreachable at `src/dead.py`. */
const SPLIT_GRAPH = graphProviding((query) =>
  query.file === '/repo/src/run.py' ? PROVEN : NOT_REACHED
);

/** A target the deployment reader can see the service in, worth production. */
function productionTarget(): string {
  const target = mkdtempSync(join(tmpdir(), 'arniko-graph-target-'));
  tempDirs.push(target);
  writeFileSync(join(target, 'docker-compose.yml'), 'services:\n  api:\n    ports:\n      - "3000:3000"\n');
  return target;
}

async function runWithGraph(db?: unknown, target = '/repo') {
  const config: ArnikoConfig = {
    scanners: { opengrep: { enabled: true } },
    graph: SPLIT_GRAPH,
    risk: { assetValue: 'production' },
  };
  const orchestrator = new StubOrchestrator(config, db);
  const scanId = await orchestrator.startScan('user-1', 'repository', target, ['opengrep']);
  let details = await orchestrator.getScanDetails(scanId);
  for (let i = 0; i < 100 && details && details.status === 'running'; i++) {
    await new Promise((resolve) => setTimeout(resolve, 20));
    details = await orchestrator.getScanDetails(scanId);
  }
  return { orchestrator, scanId, details: details! };
}

describe('the graph inside a scan', () => {
  it('scores a proven sink on the graph rather than on the unknown default', async () => {
    const { details } = await runWithGraph(undefined, productionTarget());

    const injection = details.findings.find((f) => f.title === 'Command injection');
    const dead = details.findings.find((f) => f.title === 'Dead code path');

    expect(injection?.risk?.reachability).toMatchObject({ value: 1, source: 'proof', provenance: 'measured' });
    expect(injection?.risk?.reachability.evidence).toContain('value path');
    expect(dead?.risk?.reachability).toMatchObject({ value: 0.1, provenance: 'measured' });
    // A proven sink in an internet-facing production service is the most urgent
    // class there is; a sink the analysis walked and found nothing reaching is
    // tracked with no deadline, at the same severity.
    expect(injection?.risk?.sla).toBe('P0');
    expect(dead?.risk?.sla).toBe('P4');
  });

  it('probes and keeps the answer per location and rule, so one line cannot answer for another', async () => {
    const asked: string[] = [];
    const byRule = graphProviding((query) => {
      asked.push(`${query.file}:${query.line}:${query.rule}`);
      return query.rule?.includes('command') ? PROVEN : NOT_REACHED;
    });
    const orchestrator = new StubOrchestrator(
      { scanners: { opengrep: { enabled: true } }, graph: byRule, risk: { assetValue: 'production' } },
      undefined,
      [
        {
          id: 's-1',
          tool: 'opengrep',
          severity: 'critical',
          title: 'Command injection',
          ruleId: 'python.command-injection',
          location: { file: '/repo/src/shared.py', line: 7 },
        },
        {
          id: 's-2',
          tool: 'opengrep',
          severity: 'critical',
          title: 'SQL injection',
          ruleId: 'python.sql-injection',
          location: { file: '/repo/src/shared.py', line: 7 },
        },
      ]
    );

    const scanId = await orchestrator.startScan('user-1', 'repository', '/repo', ['opengrep']);
    let details = await orchestrator.getScanDetails(scanId);
    for (let i = 0; i < 100 && details && details.status === 'running'; i++) {
      await new Promise((resolve) => setTimeout(resolve, 20));
      details = await orchestrator.getScanDetails(scanId);
    }

    expect(asked).toHaveLength(2);
    const command = details!.findings.find((f) => f.title === 'Command injection');
    const sql = details!.findings.find((f) => f.title === 'SQL injection');
    expect(command?.risk?.reachability.value).toBe(1);
    expect(sql?.risk?.reachability.value).toBe(0.1);
  });

  it('scores an interrupted read from what the scan captured, not from a fresh guess', async () => {
    const client = new PGlite();
    await client.exec(SCHEMA_SQL);
    const db = drizzlePgLite(client, { schema });

    const { scanId } = await runWithGraph(db, productionTarget());

    // A reader with no graph open, because the machine that runs the read is not
    // the machine that ran the scan.
    const reader = new ArnikoOrchestrator({ scanners: { opengrep: { enabled: true } } }, db as never);
    const readBack = await reader.getFindings(scanId);

    const injection = readBack?.findings.find((f) => f.title === 'Command injection');
    expect(injection?.risk?.reachability).toMatchObject({ value: 1, source: 'proof' });
    expect(injection?.risk?.sla).toBe('P0');
    expect(readBack?.risk.bySla.P0).toBe(1);
  });

  it('does not rescore a stored scan against configuration it did not see', async () => {
    const client = new PGlite();
    await client.exec(SCHEMA_SQL);
    const db = drizzlePgLite(client, { schema });

    // A scan that captured nothing but still stored a context: no deployment
    // descriptors, no declared asset value, no graph.
    const orchestrator = new StubOrchestrator({ scanners: { opengrep: { enabled: true } } }, db, [
      {
        id: 's-1',
        tool: 'opengrep',
        severity: 'critical',
        title: 'Command injection',
        ruleId: 'python.command-injection',
        location: { file: '/repo/src/run.py', line: 9 },
      },
    ]);
    const scanId = await orchestrator.startScan('user-1', 'repository', '/repo', ['opengrep']);
    let details = await orchestrator.getScanDetails(scanId);
    for (let i = 0; i < 100 && details && details.status === 'running'; i++) {
      await new Promise((resolve) => setTimeout(resolve, 20));
      details = await orchestrator.getScanDetails(scanId);
    }

    // A reader that knows the code is production, and holds the same database.
    const reader = new ArnikoOrchestrator(
      { scanners: { opengrep: { enabled: true } }, risk: { assetValue: 'production' } },
      db as never
    );
    const readBack = await reader.getFindings(scanId);

    const finding = readBack?.findings[0];
    expect(finding?.risk?.assetValue).toMatchObject({ value: 0.5, provenance: 'assumed' });
    expect(finding?.risk?.reachability).toMatchObject({ value: 0.5, source: 'unknown' });
    expect(readBack?.risk.score).toBe(details?.risk?.score);
  });

  it('keeps the rule identity a stored finding was scored under, empty id included', async () => {
    const client = new PGlite();
    await client.exec(SCHEMA_SQL);
    const db = drizzlePgLite(client, { schema });

    // OpenGrep reports `ruleId: String(check_id || '')`, so an empty id is real
    // output. It used to be dropped on the way to the database, and the read
    // rebuilt the rule from the finding's CWE instead — a different question to
    // the graph, answered as unknown.
    const orchestrator = new StubOrchestrator(
      { scanners: { opengrep: { enabled: true } }, graph: graphProviding(() => PROVEN) },
      db,
      [
        {
          id: 's-1',
          tool: 'opengrep',
          severity: 'critical',
          title: 'Unlabelled injection',
          ruleId: '',
          cwe: 'CWE-89',
          location: { file: '/repo/src/run.py', line: 9 },
        },
      ]
    );
    const scanId = await orchestrator.startScan('user-1', 'repository', '/repo', ['opengrep']);
    let details = await orchestrator.getScanDetails(scanId);
    for (let i = 0; i < 100 && details && details.status === 'running'; i++) {
      await new Promise((resolve) => setTimeout(resolve, 20));
      details = await orchestrator.getScanDetails(scanId);
    }

    const readBack = await orchestrator.getFindings(scanId);
    expect(readBack?.findings[0]?.risk?.reachability).toMatchObject({ value: 1, source: 'proof' });
    expect(readBack?.findings[0]?.ruleId).toBe('');
  });
});


/**
 * The state an API consumer reads per finding.
 *
 * The factor a scan scores with folds a missing analysis and a weakness class
 * with no path into the same `unknown`. A consumer asking for a verdict needs the
 * difference, so the graph's own answer kind travels beside the factor and decides
 * the state. These cases pin the mapping against `src/judge/resolver.ts`: a
 * completed analysis decides between `reachable` and `unreachable`, an analysis
 * that could not answer is `unknown`, and a class with no path to walk is
 * `present`.
 */
describe('a finding state read from what the scan recorded', () => {
  const located = { located: true, analysed: true };
  const unlocated = { located: false, analysed: true };

  it('reads a completed analysis as reachable or unreachable', () => {
    expect(stateFromStoredReachability(fromGraphAnswer(PROVEN), located)).toBe('reachable');
    expect(
      stateFromStoredReachability(
        fromGraphAnswer({ status: 'analysed', analysisId: 'a-1', reachable: false, sinkConfirmed: false, path: [] }),
        located
      )
    ).toBe('unreachable');
  });

  it('never calls a proven taint path exploitable, because only execution earns that', () => {
    const stored = fromGraphAnswer(PROVEN);
    expect(stored.state, 'the factor still scores a proven sink at full value').toBe('exploitable');
    expect(stateFromStoredReachability(stored, located)).toBe('reachable');
  });

  it('reads an analysis that could not answer as unknown, and a class with no path as present', () => {
    const inconclusive: ReachabilityResult = { status: 'inconclusive', analysisId: 'a-1', reason: 'no entry point' };
    const notModelled: ReachabilityResult = { status: 'not_modelled', analysisId: 'a-1', reason: 'CWE-798' };
    expect(stateFromStoredReachability(fromGraphAnswer(inconclusive), located)).toBe('unknown');
    expect(stateFromStoredReachability(fromGraphAnswer(notModelled), located)).toBe('present');
  });

  it('returns unknown for a located finding with no recorded answer, whether or not the graph ran', () => {
    // The graph never ran, and this place has no answer: the analysis did not
    // happen, so `present` (the analysis was not applicable) would be wrong.
    expect(stateFromStoredReachability(undefined, { located: true, analysed: false })).toBe('unknown');
    // An analysis ran and never answered this place: that is not a verdict.
    expect(stateFromStoredReachability(undefined, located)).toBe('unknown');
    // Nothing to ask about, so no code-path claim either way.
    expect(stateFromStoredReachability(undefined, unlocated)).toBe('present');
  });

  it('maps a legacy exploitable record to reachable, because a scan record holds no proof', () => {
    const legacy = { state: 'exploitable' as const, evidence: 'graph: a value path was proven' };
    expect(stateFromStoredReachability(legacy, located)).toBe('reachable');
  });

  it('keeps the answer kind through the store, so a read-back scan still separates them', () => {
    const snapshot = { 'src/a.py:12:CWE-78': fromGraphAnswer({ status: 'not_modelled', analysisId: 'a-1', reason: 'CWE-798' }) };
    const parsed = parseReachabilitySnapshot(snapshot);
    expect(parsed?.['src/a.py:12:CWE-78']?.status).toBe('not_modelled');
    expect(stateFromStoredReachability(parsed?.['src/a.py:12:CWE-78'], located)).toBe('present');
  });

  it('reads a record written before the answer kind was kept without inventing present', () => {
    const old = { state: 'unknown' as const, evidence: 'graph: inconclusive, no entry point' };
    expect(stateFromStoredReachability(old, located)).toBe('unknown');
  });
});
