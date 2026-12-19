/**
 * The API-lite against a real server: the routes, the refusals and the JSON.
 *
 * The server binds an ephemeral port on loopback, so the test speaks HTTP to the
 * same handler a deployment runs, and closes it afterwards.
 */

import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { startAggregateApi, type AggregateApi } from '../../src/aggregate/api.js';
import { RunStore } from '../../src/aggregate/history.js';
import { makeFinding, makeRun } from './fixtures.js';

let directory: string;
let api: AggregateApi;
let url: string;

const shared = makeFinding({ id: 'agg_shared', ruleId: 'A', package: 'pkg:npm/x@1' });
const added = makeFinding({
  id: 'agg_added',
  ruleId: 'B',
  package: 'pkg:npm/y@1',
  suppressions: [
    {
      kind: 'vex',
      source: 'vex:doc/0',
      status: 'not_affected',
      justification: 'code_not_reachable',
      vulnerabilityId: 'CVE-2024-1',
      product: null,
      recordedAt: null,
    },
  ],
});

beforeEach(async () => {
  directory = mkdtempSync(join(tmpdir(), 'arniko-api-'));
  const store = new RunStore(directory);
  store.append(makeRun('run_1', [shared]));
  store.append(makeRun('run_2', [shared, added]));
  api = await startAggregateApi({ store, port: 0 });
  url = api.url;
});

afterEach(async () => {
  await api.close();
  rmSync(directory, { recursive: true, force: true });
});

async function get(path: string): Promise<{ status: number; body: any; headers: Headers }> {
  const response = await fetch(`${url}${path}`);
  const body = response.headers.get('content-type')?.includes('json') ? await response.json() : await response.text();
  return { status: response.status, body, headers: response.headers };
}

describe('the aggregate API', () => {
  it('answers health and an index of its read-only routes', async () => {
    expect((await get('/healthz')).body).toEqual({ status: 'ok' });
    const index = await get('/');
    expect(index.status).toBe(200);
    expect(index.body.readOnly).toBe(true);
    expect(index.body.endpoints.diff).toContain('/api/diff');
  });

  it('lists runs and serves one by id', async () => {
    const list = await get('/api/runs');
    expect(list.status).toBe(200);
    expect(list.body.runs.map((run: { id: string }) => run.id)).toEqual(['run_1', 'run_2']);
    expect(list.body.issues).toEqual([]);

    const one = await get('/api/runs/run_2');
    expect(one.status).toBe(200);
    expect(one.body.run.summary).toMatchObject({ total: 2, suppressed: 1, actionable: 1 });
    expect(one.body.run.complete).toBe(true);
  });

  it('serves findings, filtered by suppression without dropping the summary', async () => {
    const all = await get('/api/runs/run_2/findings');
    expect(all.body.findings).toHaveLength(2);
    expect(all.body.summary.total).toBe(2);

    const suppressed = await get('/api/runs/run_2/findings?suppressed=true');
    expect(suppressed.body.findings.map((finding: { id: string }) => finding.id)).toEqual(['agg_added']);
    expect(suppressed.body.summary).toEqual(all.body.summary);

    const actionable = await get('/api/runs/run_2/findings?suppressed=false');
    expect(actionable.body.findings.map((finding: { id: string }) => finding.id)).toEqual(['agg_shared']);

    expect((await get('/api/runs/run_2/findings?suppressed=maybe')).status).toBe(400);
  });

  it('diffs two runs and refuses a request that names only one', async () => {
    const diff = await get('/api/diff?from=run_1&to=run_2');
    expect(diff.status).toBe(200);
    expect(diff.body.counts.added).toBe(1);
    expect(diff.body.counts.unchanged).toBe(1);
    expect(diff.body.comparable).toBe(true);

    const missing = await get('/api/diff?from=run_1');
    expect(missing.status).toBe(400);
    expect(missing.body.message).toMatch(/from=<run> and to=<run>/);

    expect((await get('/api/diff?from=run_1&to=run_nope')).status).toBe(404);
  });

  it('serves a trend by rule or package and refuses another dimension', async () => {
    const byRule = await get('/api/trend?by=rule');
    expect(byRule.status).toBe(200);
    expect(byRule.body.series.map((series: { key: string }) => series.key)).toEqual(['A', 'B']);
    const b = byRule.body.series.find((series: { key: string }) => series.key === 'B');
    expect(b.points.map((point: { total: number }) => point.total)).toEqual([0, 1]);

    expect((await get('/api/trend')).body.by).toBe('rule');
    expect((await get('/api/trend?by=package')).body.series.map((series: { key: string }) => series.key)).toEqual([
      'pkg:npm/x@1',
      'pkg:npm/y@1',
    ]);
    expect((await get('/api/trend?by=severity')).status).toBe(400);
  });

  it('is read-only and answers unknown routes as JSON 404s', async () => {
    const post = await fetch(`${url}/api/runs`, { method: 'POST', body: '{}' });
    expect(post.status).toBe(405);
    expect(post.headers.get('allow')).toBe('GET, HEAD');

    const missing = await get('/api/nope');
    expect(missing.status).toBe(404);
    expect(missing.body.error).toBe('Not Found');
    expect(missing.headers.get('content-type')).toContain('application/json');
  });

  it('answers HEAD with the headers and no body', async () => {
    const response = await fetch(`${url}/api/runs`, { method: 'HEAD' });
    expect(response.status).toBe(200);
    expect(await response.text()).toBe('');
  });
});
