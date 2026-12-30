/**
 * Request targets.
 *
 * A function-level template has to construct a caller; an HTTP handler is
 * already called, by the framework, with a request. So the target for this
 * mechanism is not a symbol and a parameter list — it is a URL, a verb, and the
 * names the handler reads out of the request.
 *
 * Two things are discovered from the file itself, never from a table:
 *
 * - **The route.** `ParsedFile.routes` already records every Flask decorator, so
 *   the URL to drive comes from the graph the scan built. A finding whose file
 *   registers no route is not targetable this way and says so.
 * - **The parameter names.** The graph records the route but not whether the
 *   payload belongs in a cookie, a query string or a form field. That is read
 *   from the handler's own request accessors — `request.cookies.get("x")` names
 *   a cookie, `request.args.get("x")` a query parameter, `request.form.get("x")`
 *   a form field — and the order the channels are tried in is the driver's
 *   convention, not this module's business.
 */

import { readFileSync, realpathSync } from 'fs';
import { isAbsolute, relative, resolve } from 'path';
import { parsePyFile } from '../../graph/parse/python.js';
import type { RouteRec } from '../../graph/types.js';

/** The input channels the driver can put a payload in. */
export type RequestChannel = 'cookie' | 'query' | 'form' | 'header';

/**
 * Cookie first, then query, then form, then a request header.
 *
 * OWASP Python's cases read `request.cookies.get("BenchmarkTestNNNNN")` in most
 * categories, so a cookie is the most likely channel and trying it first keeps
 * the attempt count down; a header is last because it is the rarest and it is the
 * one channel where the payload is most likely to be ignored by a proxy in front
 * of a real target. The order is fixed for every finding, so which channel fired
 * is comparable across cases.
 */
export const CHANNEL_ORDER: readonly RequestChannel[] = ['cookie', 'query', 'form', 'header'];

export interface ChannelNames {
  channel: RequestChannel;
  /** Parameter names the handler file reads from this channel. */
  names: string[];
}

export interface RequestTarget {
  /** Path of the handler file, relative to the project root. */
  file: string;
  /** URL path of the route to drive. */
  path: string;
  /** Verb of the route that carries the handler. */
  verb: string;
  /** Line of the route registration, for the record. */
  routeLine: number;
  /** Handler name, when the decorator sits on a named function. */
  handler?: string;
  /** Channels that have at least one name, in the order they will be tried. */
  channels: ChannelNames[];
  /** Where the parameter names came from. */
  namesFrom: 'request-accessors' | 'file-stem';
}

export interface TargetFailure {
  ok: false;
  reason: string;
}

/** `request.cookies.get("x")`, `request.args["x"]`, `request.form.getlist("x")`. */
const ACCESSOR =
  /request\s*\.\s*(cookies|args|form|headers)\s*(?:\?\.)?\s*(?:\.\s*(?:get|getlist)\s*\(\s*|\[\s*)['"]([^'"]+)['"]/g;

const CHANNEL_OF: Record<string, RequestChannel> = { cookies: 'cookie', args: 'query', form: 'form', headers: 'header' };

/**
 * Names read out of one handler, or out of the whole file when the handler's
 * extent is unknown.
 *
 * Scoped to the handler on purpose: a file with several routes would otherwise
 * have every route's parameters tried against every finding, which is noise in
 * the record and a wrong channel attributed to a proof.
 */
function namesFromSource(source: string, range?: { from: number; to: number }): ChannelNames[] {
  const found = new Map<RequestChannel, string[]>();
  const text = range ? source.split('\n').slice(range.from - 1, range.to).join('\n') : source;
  for (const match of text.matchAll(ACCESSOR)) {
    const channel = CHANNEL_OF[match[1] ?? ''];
    const name = match[2] ?? '';
    if (!channel || !name) continue;
    const list = found.get(channel) ?? [];
    if (!list.includes(name)) list.push(name);
    found.set(channel, list);
  }
  return CHANNEL_ORDER.filter((channel) => (found.get(channel) ?? []).length > 0).map((channel) => ({
    channel,
    names: found.get(channel) ?? [],
  }));
}

/**
 * Which verb to drive the route with.
 *
 * The extractor records the decorator's method name, so `@app.route(...,
 * methods=['GET'])` arrives as `route` rather than `get`, and picking POST for it
 * earns a 405 from the framework — an attempt that tested nothing. So the
 * decorator's own `methods=[...]` is read where it is present: POST when the
 * route allows it, because a handler that writes a response to a request body is
 * the common case for a sink, and otherwise the first method it declares.
 */
function verbFor(route: RouteRec, source: string): string {
  const lines = source.split('\n');
  // A decorator can wrap; read from the registration line to the handler's body.
  const window = lines.slice(Math.max(0, route.line - 3), route.line + 3).join(' ');
  const declared = /methods\s*=\s*\[([^\]]*)\]/.exec(window)?.[1];
  if (declared) {
    const methods = [...declared.matchAll(/['"]([A-Za-z]+)['"]/g)].map((match) => (match[1] ?? '').toUpperCase());
    if (methods.includes('POST')) return 'POST';
    if (methods.length > 0) return methods[0] ?? 'POST';
  }
  return route.verb === 'GET' ? 'GET' : 'POST';
}

/** The route whose handler contains `line`, else the file's only route. */
function chooseRoute(routes: RouteRec[], line: number | null, functions: { id: string; startLine: number; endLine: number }[]): RouteRec | null {
  const withPath = routes.filter((route) => route.path.startsWith('/'));
  if (withPath.length === 0) return null;
  if (line !== null) {
    for (const route of withPath) {
      const fn = functions.find((candidate) => candidate.id === route.handlerId);
      if (fn && line >= fn.startLine && line <= fn.endLine) return route;
    }
  }
  if (withPath.length === 1) return withPath[0] ?? null;
  // Several routes in one file and none of them encloses the sink: take the one
  // declared first, which is the file's own view before any nested handler.
  return withPath.sort((a, b) => a.line - b.line)[0] ?? null;
}

/**
 * Resolve the request target for one finding.
 *
 * A file with no route, a language with no driver, or a route with no path each
 * fail with a reason: an untargetable finding is `inconclusive` and the reason
 * is the record, not a silence.
 */
export async function requestTarget(options: {
  projectRoot: string;
  absolutePath: string;
  line: number | null;
  language: string;
}): Promise<{ ok: true; target: RequestTarget } | TargetFailure> {
  if (options.language !== 'python') {
    return {
      ok: false,
      reason: `no request driver for ${options.language} yet: v1 drives Flask targets only, so this finding cannot be proven by making the request`,
    };
  }

  const root = resolve(options.projectRoot);
  const abs = resolve(root, options.absolutePath);
  const lexicalRel = relative(root, abs);
  const lexicalSegments = lexicalRel.split(/[\\/]/);
  if (lexicalRel.length === 0 || isAbsolute(lexicalRel) || lexicalSegments[0] === '..') {
    return { ok: false, reason: `${options.absolutePath} is outside the project root` };
  }
  let realRoot: string;
  let realAbs: string;
  try {
    realRoot = realpathSync(root);
    realAbs = realpathSync(abs);
  } catch (error) {
    return { ok: false, reason: `cannot read ${options.absolutePath}: ${error instanceof Error ? error.message : String(error)}` };
  }
  const rel = relative(realRoot, realAbs);
  const segments = rel.split(/[\\/]/);
  if (rel.length === 0 || isAbsolute(rel) || segments[0] === '..') {
    return { ok: false, reason: `${options.absolutePath} is outside the project root` };
  }
  let source: string;
  try {
    source = readFileSync(realAbs, 'utf8');
  } catch (error) {
    return { ok: false, reason: `cannot read ${options.absolutePath}: ${error instanceof Error ? error.message : String(error)}` };
  }

  const parsed = await parsePyFile(rel, source);
  const functions = parsed.functions.map((fn) => ({ id: fn.id, startLine: fn.startLine, endLine: fn.endLine }));
  const route = chooseRoute(parsed.routes, options.line, functions);
  if (!route) {
    return { ok: false, reason: 'the file registers no HTTP route, so there is no entry point to drive; a module-level template is the only mechanism left for it' };
  }

  const handlerRange = route ? functions.find((fn) => fn.id === route.handlerId) : undefined;
  const accessors = namesFromSource(source, handlerRange ? { from: handlerRange.startLine, to: handlerRange.endLine } : undefined);
  if (accessors.length === 0) {
    // The suite names its parameter after the case; a handler that reads the
    // request through a wrapper names nothing we can see. Saying which
    // convention was assumed keeps the record honest.
    const stem = rel.split('/').pop()?.replace(/\.py$/, '') ?? '';
    return {
      ok: true,
      target: {
        file: rel,
        path: route.path,
        verb: verbFor(route, source),
        routeLine: route.line,
        ...(route.handlerName ? { handler: route.handlerName } : {}),
        channels: CHANNEL_ORDER.map((channel) => ({ channel, names: [stem] })),
        namesFrom: 'file-stem',
      },
    };
  }

  return {
    ok: true,
    target: {
      file: rel,
      path: route.path,
      verb: verbFor(route, source),
      routeLine: route.line,
      ...(route.handlerName ? { handler: route.handlerName } : {}),
      channels: accessors,
      namesFrom: 'request-accessors',
    },
  };
}

/** Absolute path for a project-relative file. */
export function absoluteFor(projectRoot: string, file: string): string {
  return resolve(projectRoot, file);
}
