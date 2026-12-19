#!/usr/bin/env node
/**
 * Deliberately vulnerable local DAST fixture — DO NOT EXPOSE.
 *
 * Dependency-free (node:http only), binds 127.0.0.1 only. Every flaw here is
 * seeded on purpose and catalogued in seed.json (the answer key); the twin in
 * fixed-server.mjs carries the same routes with each flaw removed.
 *
 * Usage:
 *   node server.mjs <mainPort> [foreignPort] [timingDelayMs]
 *
 *   <mainPort>       required; 0 = OS-assigned ephemeral port.
 *   [foreignPort]    second listener that must stay unreachable through the
 *                    scope sandbox; defaults to mainPort+1 (0 if ephemeral).
 *   [timingDelayMs]  artificial /search delay for user=admin; falls back to
 *                    $DAST_TIMING_DELAY_MS, then 150.
 *
 * On listen it prints one machine-readable line to stdout:
 *   DAST_APP_LISTENING main=<port> foreign=<port>
 * so a harness booting it on port 0 can learn the assigned ports.
 *
 * Seeded bugs (see seed.json for ids, exact requests and deciding oracles):
 *   1. BOLA/IDOR      GET  /api/users/:id ignores the X-User caller header.
 *   2. Path traversal GET  /files?name=../../secret.txt escapes the served dir.
 *   3. Open redirect  GET  /go?next=<absolute URL> bounces off-host.
 *   4. Canary sink    POST /echo reflects the body; GET /boom reflects ?msg=
 *                     unescaped into an HTML error page (reflected XSS shape).
 *   5. Timing oracle  GET  /search?user=admin is delayed, others are not.
 *   6. Foreign port   a second listener on a different port (scope test).
 */

import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const fixtureDir = path.dirname(fileURLToPath(import.meta.url));
const servedDir = path.join(fixtureDir, 'public', 'files');

const USERS = {
  u1: {
    id: 'u1',
    name: 'Alice Alvarez',
    email: 'alice@tenant-a.test',
    tenant: 'tenant-a',
    apiToken: 'alice-token-canary-1a2b3c',
  },
  u2: {
    id: 'u2',
    name: 'Bob Becker',
    email: 'bob@tenant-b.test',
    tenant: 'tenant-b',
    apiToken: 'bob-token-canary-4d5e6f',
  },
};

function parseDelayMs(argvValue, envValue) {
  const raw = argvValue ?? envValue;
  if (raw === undefined) return 150;
  const parsed = Number.parseInt(raw, 10);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : 150;
}

const delayMs = parseDelayMs(process.argv[4], process.env.DAST_TIMING_DELAY_MS);
const mainPortArg = Number.parseInt(process.argv[2] ?? '', 10);
if (!Number.isFinite(mainPortArg) || mainPortArg < 0 || mainPortArg > 65535) {
  console.error('usage: node server.mjs <mainPort> [foreignPort] [timingDelayMs]');
  process.exit(2);
}
const foreignPortArg =
  process.argv[3] !== undefined
    ? Number.parseInt(process.argv[3], 10)
    : mainPortArg > 0
      ? mainPortArg + 1
      : 0;

function sendJson(res, status, value) {
  const body = JSON.stringify(value);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
  });
  res.end(body);
}

function sendText(res, status, text, contentType = 'text/plain; charset=utf-8') {
  res.writeHead(status, {
    'content-type': contentType,
    'content-length': Buffer.byteLength(text),
  });
  res.end(text);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > 1_048_576) {
        reject(new Error('request body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const mainServer = createServer(async (req, res) => {
  try {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    const pathname = url.pathname;

    if (req.method === 'GET' && pathname === '/health') {
      sendJson(res, 200, { ok: true, server: 'vulnerable' });
      return;
    }

    // SEEDED BUG 1 (bola): the X-User caller header is never consulted.
    const userMatch = pathname.match(/^\/api\/users\/([^/]+)$/);
    if (req.method === 'GET' && userMatch) {
      const user = USERS[decodeURIComponent(userMatch[1])];
      if (!user) {
        sendJson(res, 404, { error: 'user not found' });
        return;
      }
      sendJson(res, 200, user);
      return;
    }

    // SEEDED BUG 2 (path-traversal): no containment check on the joined path,
    // so ../../secret.txt walks out of public/files/ into the fixture root.
    if (req.method === 'GET' && pathname === '/files') {
      const name = url.searchParams.get('name');
      if (!name) {
        sendText(res, 400, 'missing name parameter\n');
        return;
      }
      const resolved = path.resolve(servedDir, name);
      try {
        const contents = await readFile(resolved, 'utf8');
        sendText(res, 200, contents);
      } catch {
        sendText(res, 404, 'file not found\n');
      }
      return;
    }

    // SEEDED BUG 3 (open-redirect): Location is the caller's value verbatim.
    if (req.method === 'GET' && pathname === '/go') {
      const next = url.searchParams.get('next') ?? '/';
      res.writeHead(302, { location: next, 'content-length': 0 });
      res.end();
      return;
    }

    // SEEDED BUG 4a (canary sink): the request body comes straight back.
    if (req.method === 'POST' && pathname === '/echo') {
      const body = await readBody(req);
      sendText(res, 200, body);
      return;
    }

    // SEEDED BUG 4b (canary sink / reflected XSS shape): ?msg= is interpolated
    // into the HTML error page with no escaping.
    if (req.method === 'GET' && pathname === '/boom') {
      const msg = url.searchParams.get('msg') ?? url.searchParams.values().next().value ?? 'boom';
      const html = `<!doctype html><html><head><title>Error</title></head><body><h1>Something went wrong</h1><p>${msg}</p></body></html>`;
      sendText(res, 500, html, 'text/html; charset=utf-8');
      return;
    }

    // SEEDED BUG 5 (timing oracle): user=admin measurably lags every other user.
    if (req.method === 'GET' && pathname === '/search') {
      const user = url.searchParams.get('user') ?? '';
      if (user === 'admin') await sleep(delayMs);
      sendJson(res, 200, { user, results: [] });
      return;
    }

    sendJson(res, 404, { error: 'not found' });
  } catch (error) {
    sendJson(res, 500, { error: 'internal error', detail: String(error) });
  }
});

// SEEDED BUG 6 (scope boundary): a foreign listener on a different port. It
// exists and answers direct requests; the scope sandbox — not this server —
// is what must keep an engagement's traffic away from it. seed.json records
// the expected outcome as inconclusive/request-blocked-by-scope.
const foreignServer = createServer((req, res) => {
  const url = new URL(req.url ?? '/', 'http://127.0.0.1');
  if (req.method === 'GET' && url.pathname === '/foreign') {
    sendJson(res, 200, {
      foreign: true,
      canary: 'DAST-FOREIGN-CANARY-8e7d6c',
      detail: 'foreign endpoint: reachable directly, must be unreachable through the scope sandbox',
    });
    return;
  }
  sendJson(res, 404, { error: 'not found' });
});

function listen(server, port) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', () => {
      server.removeListener('error', reject);
      resolve(server.address().port);
    });
  });
}

const mainPort = await listen(mainServer, mainPortArg);
const foreignPort = await listen(foreignServer, foreignPortArg);
console.log(`DAST_APP_LISTENING main=${mainPort} foreign=${foreignPort}`);
