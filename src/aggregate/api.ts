/**
 * The API-lite: the history over HTTP, in JSON, from the standard library.
 *
 * `node:http` and nothing else, because this face exists to be run beside an
 * air-gapped install, not to be another service to deploy. It is read-only: no
 * route writes, and a method other than GET or HEAD is refused with 405 before
 * the store is touched.
 *
 * It binds to the loopback address unless a caller says otherwise. A store of
 * findings is not something to publish by accident, so reaching the network is
 * a decision the operator makes on the command line, never a default.
 */

import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { HistoryError, RunStore } from './history.js';
import { runRef, type TrendDimension } from './types.js';

export interface AggregateApiOptions {
  store: RunStore;
  host?: string;
  /** Defaults to 0, an ephemeral port, which is what a test wants. The CLI passes its own. */
  port?: number;
}

export interface AggregateApi {
  server: Server;
  /** The address actually bound, with the port the OS chose. */
  url: string;
  close(): Promise<void>;
}

type Json = Record<string, unknown>;

function send(
  req: IncomingMessage,
  res: ServerResponse,
  status: number,
  body: Json,
  headers: Record<string, string> = {},
): void {
  const payload = `${JSON.stringify(body, null, 2)}\n`;
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(payload),
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    ...headers,
  });
  res.end(req.method === 'HEAD' ? undefined : payload);
}

function fail(
  req: IncomingMessage,
  res: ServerResponse,
  status: number,
  error: string,
  message: string,
  headers: Record<string, string> = {},
): void {
  send(req, res, status, { error, message }, headers);
}

/** The path segments, decoded. A malformed escape is a 400, not a thrown route. */
function segmentsOf(pathname: string): string[] | null {
  try {
    return pathname
      .split('/')
      .filter((segment) => segment !== '')
      .map((segment) => decodeURIComponent(segment));
  } catch {
    return null;
  }
}

/**
 * The request handler, exported so a test can mount it on its own server and so
 * the routes are readable without the listening code around them.
 */
export function createAggregateHandler(store: RunStore) {
  return async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      fail(req, res, 405, 'Method Not Allowed', 'this API is read-only; use GET', { allow: 'GET, HEAD' });
      return;
    }

    const url = new URL(req.url ?? '/', `http://${req.headers.host ?? 'localhost'}`);
    const segments = segmentsOf(url.pathname);
    if (!segments) {
      fail(req, res, 400, 'Bad Request', 'the path is not valid percent-encoding');
      return;
    }

    const [first, second, third, fourth] = segments;
    try {
      if (segments.length === 0) {
        send(req, res, 200, {
          name: 'arniko aggregate api',
          readOnly: true,
          endpoints: {
            runs: '/api/runs',
            run: '/api/runs/:id',
            findings: '/api/runs/:id/findings',
            diff: '/api/diff?from=<run>&to=<run>',
            trend: '/api/trend?by=rule|package',
          },
        });
        return;
      }
      if (first === 'healthz' && segments.length === 1) {
        send(req, res, 200, { status: 'ok' });
        return;
      }
      if (first !== 'api') {
        fail(req, res, 404, 'Not Found', `no route ${url.pathname}`);
        return;
      }

      if (second === 'runs' && third === undefined) {
        const history = store.read();
        send(req, res, 200, {
          runs: history.runs.map(runRef),
          issues: history.issues,
        });
        return;
      }

      if (second === 'runs' && third !== undefined && fourth === undefined) {
        const run = store.get(third);
        if (!run) {
          fail(req, res, 404, 'Not Found', `no run ${third}`);
          return;
        }
        send(req, res, 200, {
          run: {
            ...runRef(run),
            source: run.source,
            complete: run.complete,
            incompleteness: run.incompleteness,
          },
        });
        return;
      }

      if (second === 'runs' && third !== undefined && fourth === 'findings') {
        const run = store.get(third);
        if (!run) {
          fail(req, res, 404, 'Not Found', `no run ${third}`);
          return;
        }
        const requested = url.searchParams.get('suppressed');
        if (requested !== null && requested !== 'true' && requested !== 'false') {
          fail(req, res, 400, 'Bad Request', 'suppressed must be true or false');
          return;
        }
        const findings =
          requested === null
            ? run.findings
            : run.findings.filter((finding) => finding.suppressed === (requested === 'true'));
        send(req, res, 200, {
          runId: run.id,
          summary: run.summary,
          filtered: requested === null ? null : { suppressed: requested === 'true' },
          findings,
        });
        return;
      }

      if (second === 'diff' && third === undefined) {
        const from = url.searchParams.get('from');
        const to = url.searchParams.get('to');
        if (!from || !to) {
          fail(req, res, 400, 'Bad Request', 'diff needs from=<run> and to=<run>');
          return;
        }
        try {
          send(req, res, 200, store.diff(from, to) as unknown as Json);
        } catch (error) {
          if (error instanceof HistoryError) {
            fail(req, res, 404, 'Not Found', error.message);
            return;
          }
          throw error;
        }
        return;
      }

      if (second === 'trend' && third === undefined) {
        const by = url.searchParams.get('by') ?? 'rule';
        if (by !== 'rule' && by !== 'package') {
          fail(req, res, 400, 'Bad Request', 'by must be rule or package');
          return;
        }
        send(req, res, 200, { by, series: store.trend(by as TrendDimension) as unknown as Json[] });
        return;
      }

      fail(req, res, 404, 'Not Found', `no route ${url.pathname}`);
    } catch (error) {
      // The message is the store's own words for a broken history file; a stack
      // is not something an API should leak.
      fail(req, res, 500, 'Internal Server Error', error instanceof Error ? error.message : String(error));
    }
  };
}

/** Starts the API and resolves once it is listening. */
export async function startAggregateApi(options: AggregateApiOptions): Promise<AggregateApi> {
  const host = options.host ?? '127.0.0.1';
  const server = createServer((req, res) => {
    void createAggregateHandler(options.store)(req, res);
  });
  await new Promise<void>((resolve, reject) => {
    const onError = (error: Error): void => {
      server.off('listening', onListening);
      reject(error);
    };
    const onListening = (): void => {
      server.off('error', onError);
      resolve();
    };
    server.once('error', onError);
    server.once('listening', onListening);
    server.listen(options.port ?? 0, host);
  });
  const address = server.address() as AddressInfo;
  return {
    server,
    url: `http://${host}:${address.port}`,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.closeIdleConnections();
        server.close((error) => (error ? reject(error) : resolve()));
      }),
  };
}
