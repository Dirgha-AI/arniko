/**
 * Request observability middleware: one correlation id, one JSON log line per
 * request, and the HTTP metrics.
 *
 * This replaces Hono's text access log. That logger wrote a line like
 * `GET /api/arniko/scans/8f14e45f... 200 12ms`, which cannot be parsed back
 * into fields, puts a request path (and any secret in it) into the log, and
 * leaves no id to join against the scanner logs written while the request ran.
 *
 * The id is accepted from the caller when it looks like one — a proxy or a
 * gateway usually generates it first — and generated here otherwise. It comes
 * back in the response header, so a client can quote the id when reporting a
 * failure.
 */

import { randomUUID } from 'node:crypto';
import type { MiddlewareHandler } from 'hono';
import type { ApiEnv } from '../auth/types.js';
import { runWithRequest } from './context.js';
import { looksLikeSecret } from './logger.js';
import { httpRequestDuration, httpRequests } from './instruments.js';
import type { Logger } from './logger.js';

export const REQUEST_ID_HEADER = 'x-request-id';

/**
 * What an accepted inbound id may look like.
 *
 * It is written to a header and to every log line the request writes, so it
 * stays short and plain: no spaces, no control characters, no underscores. The
 * underscore matters — every credential Arniko issues and every provider token
 * it recognises is distinguished by one (`arniko_sk_…`, `ghp_…`, `xoxb-…`), so
 * refusing the character removes the whole class of "caller sent their key as a
 * correlation id" before the second check below is even needed.
 */
const VALID_REQUEST_ID = /^[A-Za-z0-9][A-Za-z0-9.:-]{7,127}$/;

/**
 * The correlation id for a request.
 *
 * An inbound id from a gateway is kept when it is well formed and carries no
 * secret shape; anything else is replaced. A request id is ours to assign: an
 * id that can only be trusted after redaction is not a correlation id, it is a
 * caller's data with a job.
 */
export function requestIdFrom(headerValue: string | undefined): string {
  const candidate = headerValue?.trim();
  if (candidate && VALID_REQUEST_ID.test(candidate) && !looksLikeSecret(candidate)) return candidate;
  return randomUUID();
}

/**
 * The route pattern the request matched, as a bounded label value.
 *
 * A raw path would make one time series per scan id. Hono resolves the matched
 * route before the handler runs, so the pattern (`/api/arniko/scans/:id`) is
 * available; anything that matched no route collapses to `unmatched`.
 */
export function routeLabel(routePath: string | undefined): string {
  if (!routePath || routePath === '*' || routePath === '/*') return 'unmatched';
  return routePath.startsWith('/') ? routePath : 'unmatched';
}

/**
 * The matched route for a request, as far as the installed Hono exposes it.
 *
 * Hono 4 had `routePath` on the request and typed it; Hono 5 removed the field
 * and keeps the match result private. Read `routePath` when it is there, and
 * otherwise fall back to the request path with id-shaped segments collapsed, so
 * the log line still names a route, the metrics keep a bounded label set and a
 * credential pasted into a path does not reach the log.
 */
function matchedRoutePath(req: unknown): string | undefined {
  const candidate = req as { routePath?: unknown; path?: unknown };
  if (typeof candidate.routePath === 'string' && candidate.routePath.length > 0) {
    return candidate.routePath;
  }
  if (typeof candidate.path !== 'string') return undefined;
  return candidate.path
    .split('/')
    .map((segment) => (ID_SEGMENT.test(segment) ? ':id' : segment))
    .join('/');
}

/** A path segment that is an id or a token rather than a route word. */
const ID_SEGMENT = /^(?:[0-9a-fA-F]{8,}|[A-Za-z0-9_-]{16,})$/;

export function httpObservability(log: Logger): MiddlewareHandler<ApiEnv> {
  return async (c, next) => {
    const requestId = requestIdFrom(c.req.header(REQUEST_ID_HEADER));
    const method = c.req.method;
    const startedAt = process.hrtime.bigint();

    c.header(REQUEST_ID_HEADER, requestId);

    await runWithRequest({ requestId }, async () => {
      const finish = (status: number | undefined, route: string): void => {
        const seconds = Number(process.hrtime.bigint() - startedAt) / 1e9;
        const statusCode = status ?? 499;
        const labels = { method, route };

        httpRequests.inc({ ...labels, status: String(statusCode) });
        httpRequestDuration.observe(labels, seconds);

        const fields = {
          method,
          route,
          status: statusCode,
          duration_ms: Math.round(seconds * 1000),
        };
        // A refused or unauthenticated request is not an error of this service;
        // a 5xx is.
        if (statusCode >= 500) log.error('http.request', fields);
        else if (statusCode >= 400) log.warn('http.request', fields);
        else log.info('http.request', fields);
      };

      try {
        await next();
        finish(c.res.status, routeLabel(matchedRoutePath(c.req)));
      } catch (error) {
        finish(500, routeLabel(matchedRoutePath(c.req)));
        throw error;
      }
    });
  };
}
