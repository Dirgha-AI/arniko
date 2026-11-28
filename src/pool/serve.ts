/**
 * The public tier's read surface, as a function rather than a server.
 *
 * Three routes and no writes. That is the whole security story of the surface:
 * there is no code path from a stored item to an action, no tool argument built
 * from a stored string, and nothing to fetch. URLs inside an item are inert text
 * and this module never dereferences one.
 *
 * Written as a pure request-to-response function so the routes can be tested
 * without a database, a port or a network, and mounted by the API server with
 * three lines.
 */

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { canonicalJson } from '../contract/canonical.js';
import { queryBundle } from './query.js';
import { CAPS } from './sanitise.js';
import type { PoolState } from './types.js';

export interface PoolRequest {
  method: string;
  /** The path after the mount point, such as `/bundle` or `/items/pli_ab12cd34ef56ab78`. */
  path: string;
  query?: Record<string, string | undefined>;
  ifNoneMatch?: string;
}

export interface PoolResponse {
  status: number;
  headers: Record<string, string>;
  body: string;
}

const ID_PATTERN = /^\/items\/(pli_[0-9a-f]{16})$/;
const STATE_PATTERN = /^(exploitable|reachable|present|unreachable|not_applicable|unknown)$/;
const CVE_PATTERN = /^(CVE-[0-9]{4}-[0-9]{4,}|GHSA(-[0-9a-z]{4}){3})$/i;
const PURL_PATTERN = /^pkg:[a-z]+\/[\w.@/+-]*$/i;

function json(status: number, body: unknown, headers: Record<string, string> = {}): PoolResponse {
  return {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers },
    body: JSON.stringify(body, null, 2),
  };
}

function etagOf(text: string): string {
  return `"${createHash('sha256').update(text).digest('hex').slice(0, 32)}"`;
}

export interface PoolServeOptions {
  /** The issuer keys this deployment trusts, so `verify=true` means something. */
  trustedKeys?: string[];
}

/** The mount point. `dir` is the bundle directory this server publishes from. */
export function handlePoolRequest(dir: string, request: PoolRequest, options: PoolServeOptions = {}): PoolResponse {
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    // R6: the surface has no write path, so it says so rather than pretending.
    return json(405, { error: 'the pool is read-only', method: request.method }, { allow: 'GET, HEAD' });
  }

  if (request.path === '/' || request.path === '/bundle') {
    let text: string;
    try {
      text = readFileSync(join(dir, 'manifest.json'), 'utf8');
    } catch {
      return json(503, { error: 'no bundle is published at this location' });
    }
    const etag = etagOf(text);
    if (request.ifNoneMatch === etag) return { status: 304, headers: { etag }, body: '' };
    return {
      status: 200,
      headers: {
        'content-type': 'application/json; charset=utf-8',
        etag,
        'cache-control': 'public, max-age=60',
      },
      body: text,
    };
  }

  if (request.path === '/findings') {
    const vulnerability = request.query?.['vulnerability'] ?? request.query?.['cve'];
    if (vulnerability !== undefined && !CVE_PATTERN.test(vulnerability)) {
      // R7: a selector is closed and typed, so an injected string can do no more
      // than fail a pattern.
      return json(400, { error: 'vulnerability must be a CVE or GHSA id' });
    }
    const purl = request.query?.['purl'];
    if (purl !== undefined && !PURL_PATTERN.test(purl)) {
      return json(400, { error: 'purl must start with pkg:<type>/' });
    }
    const state = request.query?.['state'];
    if (state !== undefined && !STATE_PATTERN.test(state)) {
      return json(400, { error: `state must be one of exploitable, reachable, present, unreachable, not_applicable, unknown` });
    }
    const limitRaw = request.query?.['limit'];
    const limit = limitRaw === undefined ? undefined : Number(limitRaw);
    if (limit !== undefined && (!Number.isInteger(limit) || limit < 1 || limit > CAPS.queryItems)) {
      return json(400, { error: `limit must be an integer between 1 and ${CAPS.queryItems}` });
    }

    const result = queryBundle(dir, {
      ...(vulnerability ? { vulnerability } : {}),
      ...(purl ? { purl } : {}),
      ...(state ? { state: [state as PoolState] } : {}),
      ...(limit === undefined ? {} : { limit }),
      verified: request.query?.['verify'] === 'true',
      ...(options.trustedKeys ? { trustedKeys: options.trustedKeys } : {}),
    });
    return json(200, result, { 'cache-control': 'public, max-age=300' });
  }

  const itemMatch = ID_PATTERN.exec(request.path);
  if (itemMatch?.[1]) {
    const id = itemMatch[1];
    let text: string;
    try {
      text = readFileSync(join(dir, 'items', `${id}.json`), 'utf8');
    } catch {
      return json(404, { error: `no item ${id} in this bundle` });
    }
    // Immutable per-item URL: the id is a content digest, so the bytes behind it
    // never change and a consumer may cache it forever.
    const etag = etagOf(canonicalJson(JSON.parse(text) as unknown));
    if (request.ifNoneMatch === etag) return { status: 304, headers: { etag }, body: '' };
    return {
      status: 200,
      headers: {
        'content-type': 'application/json; charset=utf-8',
        etag,
        'cache-control': 'public, max-age=31536000, immutable',
      },
      body: text,
    };
  }

  return json(404, { error: 'not a pool route', routes: ['/v1/live/bundle', '/v1/live/findings', '/v1/live/items/<id>'] });
}
