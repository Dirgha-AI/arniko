/**
 * Recon: surface mapping, honestly reported.
 *
 * `recon` crawls a target's HTML, discovers its OpenAPI document and GraphQL
 * introspection when present, and — when source is available — predicts the
 * endpoints the graph extractor declares. The result keeps three lists apart:
 *
 *   observed     fetched over the wire or declared in a fetched document.
 *                State is `present` at most, never `reachable`: a 200 says a
 *                surface exists, not that an attacker can reach a sink behind
 *                it, and only an oracle may promote a finding past `present`.
 *   predicted    declared in source, not reached live. Marked `predicted` so
 *                a report can never confuse the two.
 *   unreachable  everything that could not be fetched, with the reason:
 *                scope-denied, timeout, 404, auth wall, budget or depth stop,
 *                cross-origin, or a graph that would not build. A target that
 *                silently vanishes from the report is the failure mode this
 *                module exists to prevent (decisions 0002/0022 in spirit).
 *
 * Every fetch goes through the injected `fetchInScope` (or a judge wrapped by
 * `createFetchInScope`), which returns a `ScopeVerdict` first; see `http.ts`.
 */

import type { Mandate } from '../scope/types.js';
import type { Graph, ParsedFile } from '../graph/types.js';
import { discoverGraphql, DEFAULT_GRAPHQL_PATHS } from './graphql.js';
import {
  addUnreachable,
  createFetchInScope,
  crawlHttp,
  judgeFromMandate,
  type FetchContext,
  type FetchInScope,
  type ReconOperation,
  type ScopeJudge,
  type UnreachableTarget,
} from './http.js';
import { discoverOpenApi, DEFAULT_OPENAPI_PATHS } from './openapi.js';
import { isObserved, predictRoutes } from './predict.js';

export * from './http.js';
export { discoverOpenApi, normalizeOpenApi, DEFAULT_OPENAPI_PATHS } from './openapi.js';
export { discoverGraphql, normalizeIntrospection, INTROSPECTION_QUERY, DEFAULT_GRAPHQL_PATHS } from './graphql.js';
export { predictRoutes, predictFromGraph, isObserved, pathTemplateMatches } from './predict.js';
export type { PredictOptions } from './predict.js';

export interface ReconOptions {
  /** Scope predicate. Wrap your verified mandate predicate here. */
  readonly judge?: ScopeJudge;
  /** Full fetch seam, verdict first. Takes precedence over `judge`. */
  readonly fetchInScope?: FetchInScope;
  readonly maxDepth?: number;
  /** Total request budget shared by crawl and discovery probes. */
  readonly maxRequests?: number;
  readonly timeoutMs?: number;
  readonly sourceRoot?: string;
  readonly graph?: Graph;
  readonly parsedFiles?: Iterable<ParsedFile>;
  readonly openApiPaths?: readonly string[];
  readonly graphqlPaths?: readonly string[];
  readonly skipOpenApi?: boolean;
  readonly skipGraphql?: boolean;
}

export interface ReconResult {
  readonly observed: readonly ReconOperation[];
  readonly predicted: readonly ReconOperation[];
  readonly unreachable: readonly UnreachableTarget[];
}

function dedupeObserved(operations: readonly ReconOperation[]): ReconOperation[] {
  const byKey = new Map<string, ReconOperation>();
  for (const op of operations) {
    const pathKey = op.path.length > 1 ? op.path.replace(/\/+$/, '') : op.path;
    const key = `${op.method} ${pathKey}${op.source === 'graphql' ? ` ${op.detail ?? ''}` : ''}`;
    const existing = byKey.get(key);
    if (!existing) {
      byKey.set(key, op);
      continue;
    }
    byKey.set(key, {
      ...existing,
      parameters: existing.parameters.length > 0 ? existing.parameters : op.parameters,
      auth: existing.auth === 'unknown' && op.auth !== 'unknown' ? op.auth : existing.auth,
    });
  }
  return [...byKey.values()];
}

const byPathThenMethod = (a: ReconOperation, b: ReconOperation): number =>
  a.path.localeCompare(b.path) || a.method.localeCompare(b.method) || (a.file ?? '').localeCompare(b.file ?? '');

/**
 * Map a target's surface under a mandate. Never throws for a target problem:
 * an unfetchable target is an `unreachable` entry, not an exception.
 */
export async function recon(target: string, mandate: Mandate, opts: ReconOptions = {}): Promise<ReconResult> {
  const unreachable: UnreachableTarget[] = [];
  let startUrl: URL;
  try {
    startUrl = new URL(target);
  } catch (error) {
    return {
      observed: [],
      predicted: [],
      unreachable: [{ target, reason: `invalid-target: ${error instanceof Error ? error.message : String(error)}` }],
    };
  }
  if (startUrl.protocol !== 'http:' && startUrl.protocol !== 'https:') {
    return {
      observed: [],
      predicted: [],
      unreachable: [{ target, reason: `unsupported-scheme: ${startUrl.protocol} targets cannot be crawled` }],
    };
  }

  const timeoutMs = opts.timeoutMs ?? 10_000;
  const ctx: FetchContext = {
    fetchInScope: opts.fetchInScope ?? createFetchInScope(opts.judge ?? judgeFromMandate(mandate), timeoutMs),
    budget: { max: Math.max(0, opts.maxRequests ?? 50), used: 0 },
    unreachable,
    timeoutMs,
  };

  const maxDepth = Math.max(0, opts.maxDepth ?? 2);
  const observed: ReconOperation[] = [];
  observed.push(...(await crawlHttp(startUrl, ctx, maxDepth)));

  if (!opts.skipOpenApi) {
    try {
      observed.push(...(await discoverOpenApi(startUrl, ctx, opts.openApiPaths ?? DEFAULT_OPENAPI_PATHS)));
    } catch (error) {
      addUnreachable(ctx, new URL('/openapi.json', startUrl.href).href, `discovery-failed: ${error instanceof Error ? error.message : String(error)}`);
    }
  }
  if (!opts.skipGraphql) {
    try {
      observed.push(...(await discoverGraphql(startUrl, ctx, opts.graphqlPaths ?? DEFAULT_GRAPHQL_PATHS)));
    } catch (error) {
      addUnreachable(ctx, new URL('/graphql', startUrl.href).href, `discovery-failed: ${error instanceof Error ? error.message : String(error)}`);
    }
  }

  const deduped = dedupeObserved(observed);

  let predicted: ReconOperation[] = [];
  if (opts.sourceRoot || opts.graph || opts.parsedFiles) {
    try {
      const all = await predictRoutes({ sourceRoot: opts.sourceRoot, graph: opts.graph, parsedFiles: opts.parsedFiles });
      predicted = all.filter((op) => !isObserved(op, deduped)).sort(byPathThenMethod);
    } catch (error) {
      addUnreachable(ctx, opts.sourceRoot ?? 'source', `prediction-failed: ${error instanceof Error ? error.message : String(error)}`);
    }
  }

  return { observed: deduped, predicted, unreachable };
}
