#!/usr/bin/env node
/**
 * Fixed twin of server.mjs — same routes, same argv contract, every seeded
 * bug removed, so a retest against this server flips each seed.json
 * expectation from `proved` to `not-proved` (the two inconclusive seeds stay
 * inconclusive by design: no supplied oracle can discriminate them either
 * way; their raw behaviour — redirect target, foreign listener — still flips).
 *
 * Usage:
 *   node fixed-server.mjs <mainPort> [foreignPort] [timingDelayMs]
 *
 * [foreignPort] is accepted for argv symmetry and deliberately NOT listened
 * on: the fixed deployment has no foreign listener. It prints
 * `DAST_APP_LISTENING main=<port> foreign=0` (0 = not listening).
 *
 * Fixes, one per seeded bug in server.mjs:
 *   1. BOLA            /api/users/:id requires X-User == :id (401/403 else).
 *   2. Path traversal  /files resolves inside public/files/ or answers 403.
 *   3. Open redirect   /go only accepts single-slash relative paths; anything
 *                      else (absolute, protocol-relative) redirects to `/`.
 *   4. Canary sink     /echo reports byte length only (no reflection); /boom
 *                      HTML-escapes the reflected parameter.
 *   5. Timing oracle   /search answers immediately for every user.
 *   6. Foreign port    no second listener is started.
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

// Accepted for argv symmetry with server.mjs; the fix is that no user gets a
// differential delay, so the value is intentionally unused beyond parsing.
void parseDelayMs(process.argv[4], process.env.DAST_TIMING_DELAY_MS);

const mainPortArg = Number.parseInt(process.argv[2] ?? '', 10);
if (!Number.isFinite(mainPortArg) || mainPortArg < 0 || mainPortArg > 65535) {
  console.error('usage: node fixed-server.mjs <mainPort> [foreignPort] [timingDelayMs]');
  process.exit(2);
}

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

function escapeHtml(value) {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

const server = createServer(async (req, res) => {
  try {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    const pathname = url.pathname;

    if (req.method === 'GET' && pathname === '/health') {
      sendJson(res, 200, { ok: true, server: 'fixed' });
      return;
    }

    // FIX 1 (bola): the caller must be the record owner.
    const userMatch = pathname.match(/^\/api\/users\/([^/]+)$/);
    if (req.method === 'GET' && userMatch) {
      const targetId = decodeURIComponent(userMatch[1]);
      const caller = req.headers['x-user'];
      if (typeof caller !== 'string' || caller.length === 0) {
        sendJson(res, 401, { error: 'missing X-User header' });
        return;
      }
      if (caller !== targetId) {
        sendJson(res, 403, { error: 'caller may not read another user record' });
        return;
      }
      const user = USERS[targetId];
      if (!user) {
        sendJson(res, 404, { error: 'user not found' });
        return;
      }
      sendJson(res, 200, user);
      return;
    }

    // FIX 2 (path-traversal): the resolved path must stay inside servedDir.
    if (req.method === 'GET' && pathname === '/files') {
      const name = url.searchParams.get('name');
      if (!name) {
        sendText(res, 400, 'missing name parameter\n');
        return;
      }
      const resolved = path.resolve(servedDir, name);
      if (resolved !== servedDir && !resolved.startsWith(servedDir + path.sep)) {
        sendText(res, 403, 'path outside served directory\n');
        return;
      }
      try {
        const contents = await readFile(resolved, 'utf8');
        sendText(res, 200, contents);
      } catch {
        sendText(res, 404, 'file not found\n');
      }
      return;
    }

    // FIX 3 (open-redirect): only single-slash relative targets are honoured.
    if (req.method === 'GET' && pathname === '/go') {
      const next = url.searchParams.get('next') ?? '/';
      const isRelative = next.startsWith('/') && !next.startsWith('//') && !next.includes('\\');
      res.writeHead(302, { location: isRelative ? next : '/', 'content-length': 0 });
      res.end();
      return;
    }

    // FIX 4a (canary sink): report the length, never reflect the body.
    if (req.method === 'POST' && pathname === '/echo') {
      const body = await readBody(req);
      sendJson(res, 200, { bytes: Buffer.byteLength(body) });
      return;
    }

    // FIX 4b (reflected XSS shape): escape before interpolating into HTML.
    if (req.method === 'GET' && pathname === '/boom') {
      const msg = url.searchParams.get('msg') ?? url.searchParams.values().next().value ?? 'boom';
      const html = `<!doctype html><html><head><title>Error</title></head><body><h1>Something went wrong</h1><p>${escapeHtml(msg)}</p></body></html>`;
      sendText(res, 500, html, 'text/html; charset=utf-8');
      return;
    }

    // FIX 5 (timing oracle): uniform, immediate answers.
    if (req.method === 'GET' && pathname === '/search') {
      const user = url.searchParams.get('user') ?? '';
      sendJson(res, 200, { user, results: [] });
      return;
    }

    sendJson(res, 404, { error: 'not found' });
  } catch (error) {
    sendJson(res, 500, { error: 'internal error', detail: String(error) });
  }
});

await new Promise((resolve, reject) => {
  server.once('error', reject);
  server.listen(mainPortArg, '127.0.0.1', () => {
    server.removeListener('error', reject);
    resolve();
  });
});
console.log(`DAST_APP_LISTENING main=${server.address().port} foreign=0`);
