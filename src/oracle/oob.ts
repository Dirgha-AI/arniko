/**
 * Out-of-band callback listener.
 *
 * One loopback HTTP server per listener, started lazily on the first `issue()`.
 * A callback is matched only when its path (`/cb/<id>`) or query (`?id=<id>`)
 * carries a correlation id this listener issued. Unknown ids are answered 404
 * and never matched, so two listeners or two engagements cannot cross-match.
 */

import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { randomBytes } from 'node:crypto';
import type { OobAddress, OobCallback, OobListener } from './observation.js';

const CORRELATION_PREFIX = 'arniko-oob-';
const RAW_LIMIT = 256;

export interface OobListenerOptions {
  /** Clock used for `issuedAt` and `receivedAt`; defaults to wall time. */
  readonly now?: () => Date;
}

/** Anything carrying a request target: a URL, a raw string, or an HTTP request. */
export type OobCorrelationSource =
  | string
  | URL
  | {
      readonly url?: string;
      readonly path?: string;
      readonly originalUrl?: string;
    };

/**
 * Extract a correlation id from an incoming request target. Looks for
 * `/cb/<id>` in the path and `?id=<id>` in the query. Returns the raw candidate
 * (which may not be one this listener issued), or `null` when none is present.
 */
export function oobCorrelationFrom(request: OobCorrelationSource): string | null {
  let target: string | undefined;
  if (typeof request === 'string') {
    target = request;
  } else if (request instanceof URL) {
    target = `${request.pathname}${request.search}`;
  } else {
    target = request.originalUrl ?? request.url ?? request.path;
  }
  if (typeof target !== 'string' || target.length === 0) return null;

  let parsed: URL;
  try {
    parsed = new URL(target, 'http://127.0.0.1');
  } catch {
    return null;
  }

  const pathMatch = /^\/cb\/([^/]+)\/?$/.exec(parsed.pathname);
  if (pathMatch?.[1] !== undefined) {
    const candidate = safeDecode(pathMatch[1]);
    if (candidate !== null) return candidate;
  }

  const fromQuery = parsed.searchParams.get('id');
  if (fromQuery !== null && fromQuery.length > 0) return fromQuery;

  return null;
}

function safeDecode(value: string): string | null {
  try {
    return decodeURIComponent(value);
  } catch {
    return null;
  }
}

function normalizeSource(incoming: IncomingMessage): string {
  const address = incoming.socket.remoteAddress ?? '';
  return address.startsWith('::ffff:') ? address.slice('::ffff:'.length) : address;
}

interface PendingWait {
  readonly resolve: (callback: OobCallback | null) => void;
  readonly timer: NodeJS.Timeout;
}

export function createOobListener(options: OobListenerOptions = {}): OobListener {
  const now = options.now ?? (() => new Date());
  const issued = new Set<string>();
  const callbacks = new Map<string, OobCallback>();
  const pending = new Map<string, PendingWait[]>();
  const ignored: Array<{ receivedAt: string; source: string; raw: string }> = [];

  let server: Server | null = null;
  let starting: Promise<number> | null = null;
  let port: number | null = null;
  let closed = false;
  let closing: Promise<void> | null = null;

  function ensureServer(): Promise<number> {
    if (closed) return Promise.reject(new Error('oob listener is closed'));
    if (port !== null) return Promise.resolve(port);
    if (starting !== null) return starting;

    starting = new Promise<number>((resolve, reject) => {
      const httpServer = createServer(handleRequest);
      httpServer.once('error', (error) => {
        starting = null;
        reject(error);
      });
      httpServer.listen(0, '127.0.0.1', () => {
        const address = httpServer.address();
        if (address === null || typeof address === 'string') {
          httpServer.close();
          starting = null;
          reject(new Error('oob listener did not bind a TCP port'));
          return;
        }
        server = httpServer;
        port = address.port;
        starting = null;
        resolve(address.port);
      });
    });
    return starting;
  }

  function handleRequest(request: IncomingMessage, response: ServerResponse): void {
    const target = request.url ?? '/';
    const raw = target.slice(0, RAW_LIMIT);
    const receivedAt = now().toISOString();
    const source = normalizeSource(request);
    const candidate = oobCorrelationFrom(target);

    if (candidate === null || !issued.has(candidate)) {
      ignored.push({ receivedAt, source, raw });
      writeResponse(response, 404, 'unknown correlation id');
      return;
    }

    const callback: OobCallback = {
      correlationId: candidate,
      receivedAt,
      source,
      raw,
    };
    callbacks.set(candidate, callback);
    writeResponse(response, 200, 'ok');

    const waiters = pending.get(candidate);
    if (waiters !== undefined) {
      pending.delete(candidate);
      for (const waiter of waiters) {
        clearTimeout(waiter.timer);
        waiter.resolve(callback);
      }
    }
  }

  function writeResponse(response: ServerResponse, status: number, body: string): void {
    response.writeHead(status, {
      'content-type': 'text/plain; charset=utf-8',
      'content-length': String(Buffer.byteLength(body)),
      connection: 'close',
    });
    response.end(body);
  }

  return {
    async issue(): Promise<OobAddress> {
      if (closed) throw new Error('oob listener is closed');
      const listenPort = await ensureServer();
      if (closed) throw new Error('oob listener is closed');
      let correlationId: string;
      do {
        correlationId = `${CORRELATION_PREFIX}${randomBytes(16).toString('hex')}`;
      } while (issued.has(correlationId));
      issued.add(correlationId);
      return {
        correlationId,
        host: `127.0.0.1:${listenPort}`,
        issuedAt: now().toISOString(),
      };
    },

    waitFor(correlationId: string, windowMs: number): Promise<OobCallback | null> {
      const arrived = callbacks.get(correlationId);
      if (arrived !== undefined) return Promise.resolve(arrived);
      if (closed || !issued.has(correlationId)) return Promise.resolve(null);
      if (!Number.isFinite(windowMs) || windowMs <= 0) return Promise.resolve(null);

      return new Promise<OobCallback | null>((resolve) => {
        const timer = setTimeout(() => {
          const waiters = pending.get(correlationId);
          if (waiters !== undefined) {
            const remaining = waiters.filter((waiter) => waiter.timer !== timer);
            if (remaining.length === 0) pending.delete(correlationId);
            else pending.set(correlationId, remaining);
          }
          resolve(null);
        }, windowMs);
        const waiters = pending.get(correlationId) ?? [];
        waiters.push({ resolve, timer });
        pending.set(correlationId, waiters);
      });
    },

    close(): Promise<void> {
      if (closing !== null) return closing;
      closed = true;
      for (const [correlationId, waiters] of pending) {
        pending.delete(correlationId);
        for (const waiter of waiters) {
          clearTimeout(waiter.timer);
          waiter.resolve(null);
        }
      }
      const active = server;
      server = null;
      port = null;
      closing = new Promise<void>((resolve) => {
        if (active === null) {
          resolve();
          return;
        }
        active.close(() => resolve());
        if (typeof active.closeAllConnections === 'function') active.closeAllConnections();
      });
      return closing;
    },
  };
}
