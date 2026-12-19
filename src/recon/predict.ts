/**
 * Predicted endpoints: what the source declares but the live crawl did not
 * reach.
 *
 * The route extractor is not reimplemented here. `src/graph` already predicts
 * routes from source — every `RouteRec` a parser found (`app.get('/x', …)`,
 * decorators, attributes, routers) and every resolved HTTP entry point,
 * including Next.js file-convention routes, which exist only as entries.
 * This module reads both, normalises them to operations marked `predicted`,
 * and leaves the `observed`/`predicted` distinction — and the claim ceiling,
 * `present` at most — to the caller. A predicted route has never been
 * fetched; saying it is reachable would be inventing evidence.
 *
 * CLI entries are deliberately excluded: a command is not an HTTP endpoint,
 * and folding it into a surface map of a web target would misname it.
 *
 * Known limit: the graph records the path as registered. A router mounted at
 * `/api` whose routes are registered as `/users` predicts `/users`; mount
 * prefixes the framework resolves at runtime are not in the registration.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildIndex } from '../graph/indexer.js';
import { GraphStore } from '../graph/store.js';
import type { EntryPoint, Graph, ParsedFile, RouteRec } from '../graph/types.js';
import type { ReconOperation, ReconParam } from './http.js';

export interface PredictOptions {
  /** Directory to index with the graph indexer. A throwaway index is built and removed. */
  readonly sourceRoot?: string;
  /** An already-assembled graph (its files carry the routes). */
  readonly graph?: Graph;
  /** Already-parsed files, for callers who indexed themselves. */
  readonly parsedFiles?: Iterable<ParsedFile>;
}

function pathParams(routePath: string): ReconParam[] {
  const params: ReconParam[] = [];
  for (const segment of routePath.split('/')) {
    const braced = /^\{(.+)\}$/.exec(segment);
    const colon = /^:([A-Za-z_][\w]*)/.exec(segment);
    const name = braced?.[1] ?? colon?.[1];
    if (name) params.push({ name: name.replace(/[?+*]$/, ''), in: 'path', required: true });
  }
  return params;
}

function normalisePath(raw: string): string {
  const noQuery = raw.split('?')[0] ?? raw;
  const trimmed = noQuery.trim();
  if (!trimmed) return '/';
  return trimmed.startsWith('/') ? trimmed : `/${trimmed}`;
}

function routeOperation(file: ParsedFile, route: RouteRec): ReconOperation {
  const verb = (route.verb || 'GET').toUpperCase();
  const routePath = normalisePath(route.path || '/');
  return {
    method: verb,
    path: routePath,
    state: 'predicted',
    source: 'graph',
    parameters: pathParams(routePath),
    auth: 'unknown',
    file: file.path,
    line: route.line,
    detail: `${route.framework} ${verb} ${routePath} (${file.path}:${route.line})${route.handlerName ? ` handler ${route.handlerName}` : ''}`,
  };
}

const VERB_WORD = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|ANY)$/;

/**
 * Entries carry `detail` as `<framework> <verb> <path>` (and `nextjs …` for
 * file-convention routes). An entry whose detail does not parse that way is
 * skipped rather than guessed at — its route registration, if any, is already
 * in the file's `routes`.
 */
function entryOperation(entry: EntryPoint): ReconOperation | null {
  const tokens = entry.detail.split(/\s+/).filter(Boolean);
  const verb = tokens[1]?.toUpperCase() ?? '';
  const rawPath = tokens[2] ?? '';
  if (tokens.length < 3 || !VERB_WORD.test(verb) || !rawPath) return null;
  const routePath = normalisePath(rawPath);
  return {
    method: verb,
    path: routePath,
    state: 'predicted',
    source: 'graph',
    parameters: pathParams(routePath),
    auth: 'unknown',
    file: entry.file,
    line: entry.line,
    detail: `${entry.detail} (${entry.file}:${entry.line})`,
  };
}

/** Predict operations from parsed files and/or a graph's entries. Pure. */
export function predictFromGraph(files: Iterable<ParsedFile>, entries: readonly EntryPoint[] = []): ReconOperation[] {
  const operations: ReconOperation[] = [];
  const seen = new Set<string>();
  const push = (op: ReconOperation): void => {
    const key = `${op.method} ${op.path} ${op.file ?? ''}`;
    if (seen.has(key)) return;
    seen.add(key);
    operations.push(op);
  };
  for (const file of files) {
    for (const route of file.routes ?? []) push(routeOperation(file, route));
  }
  for (const entry of entries) {
    if (entry.kind !== 'http') continue;
    const op = entryOperation(entry);
    if (op) push(op);
  }
  return operations;
}

/**
 * Predict the endpoints of a source tree by indexing it with `src/graph`.
 * Throws when the graph cannot be built (no SQLite, unreadable root): the
 * caller records that in `unreachable` rather than reporting "no predicted
 * routes", which would be a silence dressed as an answer.
 */
export async function predictRoutes(options: PredictOptions): Promise<ReconOperation[]> {
  if (options.parsedFiles) return predictFromGraph(options.parsedFiles);
  if (options.graph) return predictFromGraph(options.graph.files.values(), options.graph.entries);
  if (!options.sourceRoot) return [];

  const root = path.resolve(options.sourceRoot);
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-recon-graph-'));
  try {
    const dbPath = path.join(scratch, 'graph.db');
    await buildIndex({ root, dbPath, full: true });
    const store = new GraphStore(dbPath);
    try {
      const graph = store.loadGraph(root);
      return predictFromGraph(graph.files.values(), graph.entries);
    } finally {
      store.close();
    }
  } finally {
    fs.rmSync(scratch, { recursive: true, force: true });
  }
}

/** Segment-wise match: a predicted `{id}`/`":id"` segment matches any observed segment. */
export function pathTemplateMatches(predictedPath: string, observedPath: string): boolean {
  const clean = (p: string): string => (p.length > 1 ? p.replace(/\/+$/, '') : p);
  const predicted = clean(predictedPath).split('/').filter((s, i) => !(i === 0 && s === ''));
  const observed = clean(observedPath).split('/').filter((s, i) => !(i === 0 && s === ''));
  if (predicted.length !== observed.length) return false;
  return predicted.every((segment, i) => {
    const other = observed[i] ?? '';
    const isParam = /^\{[^}]+\}$/.test(segment) || segment.startsWith(':') || /^\{[^}]+\}$/.test(other) || other.startsWith(':');
    return isParam || segment === other;
  });
}

/** True when an observed operation already covers this predicted one. */
export function isObserved(predicted: ReconOperation, observed: readonly ReconOperation[]): boolean {
  return observed.some((op) => {
    const methodMatches = predicted.method === 'ANY' || op.method === predicted.method;
    return methodMatches && pathTemplateMatches(predicted.path, op.path);
  });
}
