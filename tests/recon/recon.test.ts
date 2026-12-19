/**
 * Recon against a local fixture server started by this file.
 *
 * The claims under test are the module's honesty rules: link extraction
 * works, a scope-denied link is reported (not skipped, and its body never
 * used), OpenAPI and GraphQL discovery normalise instead of guessing, an
 * absent introspection is recorded rather than read as silence, and the
 * request budget stops the crawl with the stop itself reported.
 */

import { afterEach, describe, expect, it } from 'vitest';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { extractPage, recon, type FetchInScope, type ScopeJudge } from '../../src/recon/index.js';
import type { Mandate } from '../../src/scope/types.js';

interface SeenRequest {
  method: string;
  path: string;
}

const servers: Server[] = [];
const seen: SeenRequest[] = [];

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
  seen.length = 0;
});

function readBody(request: IncomingMessage): Promise<string> {
  return new Promise((resolve) => {
    let body = '';
    request.on('data', (chunk: Buffer) => {
      body += chunk.toString('utf8');
    });
    request.on('end', () => resolve(body));
  });
}

const OPENAPI_DOC = JSON.stringify({
  openapi: '3.0.0',
  info: { title: 'fixture', version: '1.0.0' },
  security: [{ bearerAuth: [] }],
  paths: {
    '/api/items': {
      get: {
        operationId: 'listItems',
        security: [],
        parameters: [{ name: 'limit', in: 'query', schema: { type: 'integer' } }],
      },
      post: {
        operationId: 'createItem',
        requestBody: { required: true, content: { 'application/json': {} } },
      },
    },
    '/api/admin': {
      get: { parameters: [{ name: 'token', in: 'header', required: true, schema: { type: 'string' } }] },
    },
    '/api/items/{id}': {
      get: { parameters: [{ $ref: '#/components/parameters/Id' }] },
    },
  },
  components: {
    parameters: {
      Id: { name: 'id', in: 'path', required: true, schema: { type: 'string' } },
    },
  },
});

const INTROSPECTION = {
  data: {
    __schema: {
      queryType: {
        name: 'Query',
        fields: [
          { name: 'item', args: [{ name: 'id', type: { kind: 'NON_NULL', ofType: { kind: 'SCALAR', name: 'ID' } } }] },
          { name: 'items', args: [] },
        ],
      },
      mutationType: {
        name: 'Mutation',
        fields: [{ name: 'createItem', args: [{ name: 'input', type: { kind: 'SCALAR', name: 'ItemInput' } }] }],
      },
      subscriptionType: null,
    },
  },
};

const HOME_HTML = `<!doctype html><html><body>
  <a href="/a">a</a>
  <a href="/b">b</a>
  <a href="/denied-secret">denied</a>
  <a href="/missing">missing</a>
  <a href="/slow">slow</a>
  <a href="https://example.com/external">external</a>
  <form method="post" action="/submit"><input name="email" type="text"><input name="name" type="text"></form>
  <form method="get" action="/search"><input name="q" type="text"></form>
  </body></html>`;

function pageWithLinks(...hrefs: string[]): string {
  return `<!doctype html><html><body>${hrefs.map((href) => `<a href="${href}">x</a>`).join('')}</body></html>`;
}

async function startFixture(): Promise<{ base: string; port: number }> {
  const server = createServer((request: IncomingMessage, response: ServerResponse) => {
    const path = new URL(request.url ?? '/', 'http://127.0.0.1').pathname;
    seen.push({ method: request.method ?? 'GET', path });
    const send = (status: number, body: string, type = 'text/html'): void => {
      response.writeHead(status, { 'content-type': type });
      response.end(body);
    };
    void (async () => {
      if (path === '/' && request.method === 'GET') return send(200, HOME_HTML);
      if (path === '/a') return send(200, pageWithLinks('/c', '/'));
      if (path === '/b') return send(200, pageWithLinks('/c'));
      if (path === '/c') return send(200, pageWithLinks('/d'));
      if (path === '/d') return send(200, '<html><body>d</body></html>');
      if (path === '/denied-secret') return send(200, '<html><body>secret surface</body></html>');
      if (path === '/search') return send(200, '<html><body>results</body></html>');
      if (path === '/submit') return send(200, 'submitted');
      if (path === '/slow') {
        await new Promise((resolve) => setTimeout(resolve, 400));
        return send(200, '<html><body>slow</body></html>');
      }
      if (path === '/openapi.json') return send(200, OPENAPI_DOC, 'application/json');
      if (path === '/graphql' && request.method === 'POST') {
        const body = await readBody(request);
        if (body.includes('__schema')) return send(200, JSON.stringify(INTROSPECTION), 'application/json');
        return send(200, JSON.stringify({ errors: [{ message: 'unknown operation' }] }), 'application/json');
      }
      return send(404, '<html><body>not found</body></html>');
    })();
  });
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('no address');
  return { base: `http://127.0.0.1:${address.port}/`, port: address.port };
}

async function startBare(): Promise<{ base: string; port: number }> {
  const server = createServer((request, response) => {
    const path = new URL(request.url ?? '/', 'http://127.0.0.1').pathname;
    seen.push({ method: request.method ?? 'GET', path });
    if (path === '/') {
      response.writeHead(200, { 'content-type': 'text/html' });
      response.end('<html><body>bare</body></html>');
      return;
    }
    response.writeHead(404, { 'content-type': 'text/html' });
    response.end('<html><body>not found</body></html>');
  });
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('no address');
  return { base: `http://127.0.0.1:${address.port}/`, port: address.port };
}

function mandate(port: number, paths: readonly string[] = []): Mandate {
  return {
    version: 1,
    id: 'recon-test-mandate',
    authorisedBy: { name: 'Test Signer', keyId: 'test-key' },
    issuedAt: '2026-01-01T00:00:00.000Z',
    notBefore: '2026-01-01T00:00:00.000Z',
    notAfter: '2999-01-01T00:00:00.000Z',
    selectors: [{ kind: 'host', value: '127.0.0.1' }],
    methods: ['GET', 'POST'],
    paths,
    ports: [port],
    allowInsecure: true,
    blastRadius: 'read-only',
    rateLimitPerMinute: 600,
    signature: 'test-signature',
  };
}

/** Denies /denied* paths; allows the loopback fixture otherwise. */
const judge: ScopeJudge = (request) => {
  if (request.host !== '127.0.0.1') {
    return { decision: 'deny', reason: 'host-not-listed', detail: `host ${request.host} not listed` };
  }
  if (request.path.startsWith('/denied')) {
    return { decision: 'deny', reason: 'path-not-permitted', detail: 'paths under /denied are out of mandate' };
  }
  return { decision: 'allow', mandateDigest: 'test-digest' };
};

describe('extractPage', () => {
  it('extracts links with entities decoded and forms with their fields', () => {
    const page = extractPage(
      `<a href="/x?a=1&amp;b=2">x</a><a href="#frag">skip</a><a href="mailto:a@b.c">skip</a>
       <form method="post" action="/go"><input name="email"><select name="role"></select></form>`,
      new URL('http://127.0.0.1:9/base/'),
    );
    expect(page.links.map((link) => link.href)).toEqual(['http://127.0.0.1:9/x?a=1&b=2']);
    expect(page.forms).toHaveLength(1);
    expect(page.forms[0]?.method).toBe('POST');
    expect(page.forms[0]?.fields).toEqual(['email', 'role']);
  });
});

describe('recon crawl', () => {
  it('reports fetched pages as present — never reachable — and records every failure', async () => {
    const { base, port } = await startFixture();
    const result = await recon(base, mandate(port), { judge, timeoutMs: 2_000 });

    const paths = result.observed.map((op) => `${op.method} ${op.path}`);
    expect(paths).toContain('GET /a');
    expect(paths).toContain('GET /b');
    expect(paths).toContain('GET /c');
    for (const op of result.observed) {
      expect(op.state).toBe('present');
      expect(op.state).not.toBe('reachable');
    }

    const unreachable = (fragment: string) => result.unreachable.find((entry) => entry.target.includes(fragment));
    expect(unreachable('/missing')?.reason).toContain('http-404');
    expect(unreachable('example.com/external')?.reason).toContain('cross-origin');
    expect(result.observed.some((op) => op.path === '/missing')).toBe(false);
  }, 30_000);

  it('reports a scope-denied link instead of skipping it, and never fetches it', async () => {
    const { base, port } = await startFixture();
    const result = await recon(base, mandate(port), { judge, timeoutMs: 2_000 });

    const denied = result.unreachable.find((entry) => entry.target.includes('/denied-secret'));
    expect(denied).toBeDefined();
    expect(denied?.reason).toContain('scope-denied');
    expect(denied?.reason).toContain('path-not-permitted');
    expect(result.observed.some((op) => op.path === '/denied-secret')).toBe(false);
    expect(seen.some((entry) => entry.path === '/denied-secret')).toBe(false);
  }, 30_000);

  it('records forms without submitting them', async () => {
    const { base, port } = await startFixture();
    const result = await recon(base, mandate(port), { judge, timeoutMs: 2_000 });

    const form = result.observed.find((op) => op.source === 'form' && op.path === '/submit');
    expect(form?.method).toBe('POST');
    expect(form?.parameters.map((param) => param.name)).toEqual(['email', 'name']);
    expect(seen.some((entry) => entry.method === 'POST' && entry.path === '/submit')).toBe(false);
  }, 30_000);

  it('honours an injected fetchInScope verdict-first: a deny body is never used', async () => {
    const { base, port } = await startFixture();
    const alwaysDeny: FetchInScope = async () => ({
      verdict: { decision: 'deny', reason: 'host-not-listed', detail: 'no host matches' },
      status: 200,
      headers: { 'content-type': 'text/html' },
      body: '<html><body>must not be observed</body></html>',
    });
    const result = await recon(base, mandate(port), { fetchInScope: alwaysDeny });

    expect(result.observed).toEqual([]);
    expect(result.unreachable[0]?.reason).toContain('scope-denied (host-not-listed)');
    expect(seen).toEqual([]);
  }, 30_000);

  it('the default mandate judge fails closed on paths outside the mandate', async () => {
    const { base, port } = await startFixture();
    const result = await recon(base, mandate(port, ['/only']), {});

    expect(result.observed).toEqual([]);
    expect(result.unreachable[0]?.reason).toContain('scope-denied (path-not-permitted)');
    expect(seen).toEqual([]);
  }, 30_000);

  it('the default mandate judge allows a listed loopback target', async () => {
    const { base, port } = await startBare();
    const result = await recon(base, mandate(port), { skipOpenApi: true, skipGraphql: true });

    expect(result.observed.map((op) => op.path)).toContain('/');
    expect(result.unreachable).toEqual([]);
  }, 30_000);

  it('stops at max depth and reports the links beyond it', async () => {
    const { base, port } = await startFixture();
    const result = await recon(base, mandate(port), { judge, maxDepth: 1, timeoutMs: 2_000 });

    expect(result.observed.some((op) => op.path === '/a')).toBe(true);
    expect(result.observed.some((op) => op.path === '/c')).toBe(false);
    const beyond = result.unreachable.find((entry) => entry.target.includes('/c'));
    expect(beyond?.reason).toContain('max-depth-exceeded');
  }, 30_000);

  it('stops at the request budget and reports the stop', async () => {
    const { base, port } = await startFixture();
    const result = await recon(base, mandate(port), { judge, maxRequests: 1 });

    // Observed includes the two forms declared on the fetched page - they cost
    // no request - so the budget assertion is on what was fetched, not on the
    // length of the whole observed list.
    const fetched = result.observed.filter((op) => op.source === 'http-crawl');
    expect(fetched).toHaveLength(1);
    expect(fetched[0]?.path).toBe('/');
    expect(result.unreachable.some((entry) => entry.reason.includes('max-requests-exceeded'))).toBe(true);
    // Exactly one request reached the server: the budget, not luck, stopped it.
    expect(seen).toHaveLength(1);
  }, 30_000);

  it('records a timeout as unreachable with the reason', async () => {
    const { base, port } = await startFixture();
    const result = await recon(base, mandate(port), { judge, timeoutMs: 80 });

    const slow = result.unreachable.find((entry) => entry.target.includes('/slow'));
    expect(slow?.reason).toContain('timeout');
  }, 30_000);
});

describe('api discovery', () => {
  it('discovers and normalises the OpenAPI document', async () => {
    const { base, port } = await startFixture();
    const result = await recon(base, mandate(port), { judge, timeoutMs: 2_000 });

    const list = result.observed.find((op) => op.source === 'openapi' && op.method === 'GET' && op.path === '/api/items');
    expect(list?.auth).toBe('none');
    expect(list?.parameters).toContainEqual({ name: 'limit', in: 'query', required: false, type: 'integer' });

    const create = result.observed.find((op) => op.source === 'openapi' && op.method === 'POST' && op.path === '/api/items');
    expect(create?.auth).toBe('required');
    expect(create?.parameters).toContainEqual({ name: 'body', in: 'body', required: true, type: 'application/json' });

    const admin = result.observed.find((op) => op.source === 'openapi' && op.path === '/api/admin');
    expect(admin?.auth).toBe('required');
    expect(admin?.parameters).toContainEqual({ name: 'token', in: 'header', required: true, type: 'string' });

    const byId = result.observed.find((op) => op.source === 'openapi' && op.path === '/api/items/{id}');
    expect(byId?.parameters).toContainEqual({ name: 'id', in: 'path', required: true, type: 'string' });
  }, 30_000);

  it('discovers GraphQL introspection as root-field operations', async () => {
    const { base, port } = await startFixture();
    const result = await recon(base, mandate(port), { judge, timeoutMs: 2_000 });

    const item = result.observed.find((op) => op.source === 'graphql' && op.detail === 'query:item');
    expect(item?.method).toBe('POST');
    expect(item?.path).toBe('/graphql');
    expect(item?.auth).toBe('unknown');
    expect(item?.parameters).toContainEqual({ name: 'id', in: 'body', required: true, type: 'ID' });
    expect(result.observed.some((op) => op.source === 'graphql' && op.detail === 'mutation:createItem')).toBe(true);
    expect(result.observed.some((op) => op.source === 'graphql' && op.detail === 'query:items')).toBe(true);
  }, 30_000);

  it('records absent OpenAPI and GraphQL surfaces as unreachable, not as silence', async () => {
    const { base, port } = await startBare();
    const result = await recon(base, mandate(port), {});

    expect(result.observed.some((op) => op.source === 'graphql')).toBe(false);
    expect(result.observed.some((op) => op.source === 'openapi')).toBe(false);
    const graphql = result.unreachable.find((entry) => entry.target.endsWith('/graphql'));
    expect(graphql?.reason).toContain('http-404');
    const openapi = result.unreachable.find((entry) => entry.target.endsWith('/openapi.json'));
    expect(openapi?.reason).toContain('http-404');
    const swagger = result.unreachable.find((entry) => entry.target.endsWith('/swagger.json'));
    expect(swagger?.reason).toContain('http-404');
  }, 30_000);
});
