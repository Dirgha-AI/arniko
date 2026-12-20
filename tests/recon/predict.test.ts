/**
 * Prediction reuses the graph's route extraction and is labelled as such.
 *
 * Two routes to the same claim: hand the module parsed files (the unit seam)
 * and index a real source tree through `src/graph` (the integration). In both
 * cases a predicted operation a crawl already observed — including through a
 * path-template match — is dropped from `predicted`, and everything predicted
 * carries state `predicted`, never `present` or `reachable`.
 */

import { afterEach, describe, expect, it } from 'vitest';
import { createServer, type Server } from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { predictFromGraph, predictRoutes, recon } from '../../src/recon/index.js';
import type { Mandate } from '../../src/scope/types.js';
import type { EntryPoint, ParsedFile } from '../../src/graph/types.js';

const servers: Server[] = [];
const scratchDirs: string[] = [];

afterEach(async () => {
  await Promise.all(
    servers.splice(0).map(
      (server) =>
        new Promise<void>((resolve) => {
          server.close(() => resolve());
          server.closeAllConnections?.();
        }),
    ),
  );
  for (const dir of scratchDirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

function mandate(port: number): Mandate {
  return {
    version: 1,
    id: 'predict-test-mandate',
    authorisedBy: { name: 'Test Signer', keyId: 'test-key' },
    issuedAt: '2026-01-01T00:00:00.000Z',
    notBefore: '2026-01-01T00:00:00.000Z',
    notAfter: '2999-01-01T00:00:00.000Z',
    selectors: [{ kind: 'host', value: '127.0.0.1' }],
    methods: ['GET', 'POST'],
    paths: [],
    ports: [port],
    allowInsecure: true,
    blastRadius: 'read-only',
    rateLimitPerMinute: 600,
    signature: 'test-signature',
  };
}

const APP_FILE = {
  path: 'src/app.ts',
  routes: [
    { framework: 'express', verb: 'GET', path: '/api/items/:id', handlerName: 'getItem', router: 'app', line: 7 },
    { framework: 'express', verb: 'POST', path: '/api/items/:id/run', handlerName: 'runItem', router: 'app', line: 9 },
    { framework: 'express', verb: 'GET', path: '/api/items/:id', handlerName: 'getItem', router: 'app', line: 7 },
    { framework: 'express', verb: 'DELETE', path: '/api/admin/reset', handlerName: 'reset', router: 'app', line: 12 },
  ],
} as unknown as ParsedFile;

async function startTiny(): Promise<{ base: string; port: number }> {
  const server = createServer((_request, response) => {
    response.writeHead(200, { 'content-type': 'text/html' });
    response.end('<html><body><a href="/api/items/42">item 42</a></body></html>');
  });
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('no address');
  return { base: `http://127.0.0.1:${address.port}/`, port: address.port };
}

describe('predictFromGraph', () => {
  it('normalises RouteRecs as predicted operations with path parameters', () => {
    const ops = predictFromGraph([APP_FILE]);
    // The duplicate registration at the same line collapses to one.
    expect(ops).toHaveLength(3);
    const run = ops.find((op) => op.method === 'POST' && op.path === '/api/items/:id/run');
    expect(run?.state).toBe('predicted');
    expect(run?.source).toBe('graph');
    expect(run?.auth).toBe('unknown');
    expect(run?.file).toBe('src/app.ts');
    expect(run?.line).toBe(9);
    expect(run?.parameters).toContainEqual({ name: 'id', in: 'path', required: true });
  });

  it('includes file-convention HTTP entries such as Next.js routes', () => {
    const entry: EntryPoint = {
      fnId: 'app/x/route.ts::GET',
      file: 'app/x/route.ts',
      line: 3,
      kind: 'http',
      detail: 'nextjs GET /x',
      paramsTainted: true,
    };
    const ops = predictFromGraph([], [entry]);
    expect(ops).toHaveLength(1);
    expect(ops[0]?.method).toBe('GET');
    expect(ops[0]?.path).toBe('/x');
    expect(ops[0]?.state).toBe('predicted');
  });
});

describe('recon with source prediction', () => {
  it('excludes predicted routes the crawl already observed, template-aware', async () => {
    const { base, port } = await startTiny();
    const result = await recon(base, mandate(port), { parsedFiles: [APP_FILE], skipOpenApi: true, skipGraphql: true });

    expect(result.observed.some((op) => op.path === '/api/items/42')).toBe(true);
    // GET /api/items/:id was reached live as /api/items/42: not predicted again.
    expect(result.predicted.some((op) => op.method === 'GET' && op.path === '/api/items/:id')).toBe(false);
    // Deeper and admin routes were not reached: predicted, and labelled so.
    const run = result.predicted.find((op) => op.path === '/api/items/:id/run');
    expect(run?.state).toBe('predicted');
    expect(result.predicted.some((op) => op.path === '/api/admin/reset')).toBe(true);
    for (const op of result.predicted) expect(op.state).toBe('predicted');
  }, 30_000);
});

describe('predictRoutes over a real source tree (src/graph indexing)', () => {
  it('finds the routes the graph extractor declares', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-recon-fixture-'));
    scratchDirs.push(dir);
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'fixture', dependencies: { express: '*' } }));
    fs.writeFileSync(
      path.join(dir, 'app.ts'),
      [
        "import express from 'express';",
        'const app = express();',
        "app.get('/api/health', (_req, res) => { res.json({ ok: true }); });",
        "app.post('/api/items/:id/run', (_req, res) => { res.status(202).json({}); });",
        'export default app;',
        '',
      ].join('\n'),
    );

    const ops = await predictRoutes({ sourceRoot: dir });
    const health = ops.find((op) => op.method === 'GET' && op.path === '/api/health');
    expect(health?.state).toBe('predicted');
    expect(health?.file).toContain('app.ts');
    expect(ops.some((op) => op.method === 'POST' && op.path === '/api/items/:id/run')).toBe(true);
  }, 60_000);
});
