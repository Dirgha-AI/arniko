/**
 * The egress proxy's judgement, without Docker.
 *
 * `sandbox/egress-proxy.mjs` is started in-process against a fake upstream on
 * loopback, a stub DNS lookup, and a stub scope predicate, so the three
 * behaviours that matter are asserted against real sockets:
 *
 *   - allow: an in-scope host is forwarded (plain HTTP and CONNECT tunnel),
 *     and the predicate saw the frozen `ScopeRequest` shape;
 *   - deny-with-reason: an out-of-scope host gets a 403 naming the
 *     `ScopeReason` and detail, the log carries the same structured deny
 *     line, and the upstream is never touched;
 *   - fail closed: a predicate that throws (or is absent) denies everything.
 *
 * Two more cases pin the brief's hard edges: a hostname the mandate allows
 * must not resolve its way to an address the mandate denies (DNS rebinding),
 * and a host that cannot be resolved is never forwarded to.
 */

import http, { type Server } from 'node:http';
import net from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import {
  createEgressProxy,
  type InScopePredicate,
  type ScopeJudgementContext,
} from '../../sandbox/egress-proxy.mjs';
import type { ScopeRequest, ScopeVerdict } from '../../src/scope/types.js';

const MANDATE_DIGEST = 'test-mandate-digest';

function allow(): ScopeVerdict {
  return { decision: 'allow', mandateDigest: MANDATE_DIGEST };
}

type DenyReason = Extract<ScopeVerdict, { decision: 'deny' }>['reason'];

function deny(reason: DenyReason, detail: string): ScopeVerdict {
  return { decision: 'deny', reason, detail };
}

interface RecordedCall {
  request: ScopeRequest;
  stage: string | null;
  resolvedFrom: string | null;
}

/** Wraps a decision function and records every judgement, stage included. */
function recordingPredicate(
  decide: (request: ScopeRequest, context?: ScopeJudgementContext) => ScopeVerdict,
): { inScope: InScopePredicate; calls: RecordedCall[] } {
  const calls: RecordedCall[] = [];
  const inScope: InScopePredicate = (request, context) => {
    calls.push({ request, stage: context?.stage ?? null, resolvedFrom: context?.resolvedFrom ?? null });
    return decide(request, context);
  };
  return { inScope, calls };
}

/** DNS stub: listed names resolve, everything else is ENOTFOUND. */
function lookupFor(map: Record<string, string>): (hostname: string) => Promise<{ address: string; family: number }> {
  return async (hostname) => {
    const address = map[hostname];
    if (!address) throw new Error(`getaddrinfo ENOTFOUND ${hostname}`);
    return { address, family: net.isIP(address) };
  };
}

function listen(server: Server): Promise<number> {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      resolve(address && typeof address === 'object' ? address.port : 0);
    });
  });
}

interface Rig {
  proxyPort: number;
  upstreamPort: number;
  upstreamHits: string[];
  logs: string[];
}

const openServers: Server[] = [];

afterEach(async () => {
  const closing = openServers.splice(0).map(
    (server) =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  );
  await Promise.all(closing);
});

/** A fake upstream plus a proxy under test, both on ephemeral loopback ports. */
async function rig(options: {
  inScope?: InScopePredicate;
  lookup?: (hostname: string) => Promise<{ address: string; family: number } | string>;
}): Promise<Rig> {
  const upstreamHits: string[] = [];
  const upstream = http.createServer((req, res) => {
    upstreamHits.push(`${req.method} ${req.url}`);
    res.setHeader('content-type', 'text/plain');
    res.end(`upstream ${req.method} ${req.url} host=${req.headers.host ?? ''}\n`);
  });
  openServers.push(upstream);
  const upstreamPort = await listen(upstream);

  const logs: string[] = [];
  const proxy = createEgressProxy({
    inScope: options.inScope,
    lookup: options.lookup,
    logger: (line) => logs.push(line),
  });
  openServers.push(proxy);
  const proxyPort = await listen(proxy);
  return { proxyPort, upstreamPort, upstreamHits, logs };
}

/** One plain-HTTP request in absolute-form, the way a proxy client sends it. */
function plainViaProxy(proxyPort: number, target: string): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const url = new URL(target);
    const req = http.request(
      {
        host: '127.0.0.1',
        port: proxyPort,
        method: 'GET',
        path: target,
        headers: { host: url.host },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer) => chunks.push(chunk));
        res.on('end', () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8') }));
      },
    );
    req.on('error', reject);
    req.end();
  });
}

/**
 * One CONNECT through the proxy. Resolves with the proxy/upstream status
 * line and body; on a 200 the inner HTTP request is sent through the tunnel.
 */
function connectViaProxy(
  proxyPort: number,
  authority: string,
): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const socket = net.connect({ host: '127.0.0.1', port: proxyPort });
    socket.setTimeout(10_000, () => socket.destroy(new Error('connectViaProxy timed out')));
    let buffer = Buffer.alloc(0);
    let headerDone = false;
    let status = 0;
    let bodyParts: Buffer[] = [];
    socket.on('connect', () => {
      socket.write(`CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n\r\n`);
    });
    socket.on('data', (chunk: Buffer) => {
      if (!headerDone) {
        buffer = Buffer.concat([buffer, chunk]);
        const split = buffer.indexOf('\r\n\r\n');
        if (split === -1) return;
        const head = buffer.subarray(0, split).toString('utf8');
        const match = /^HTTP\/1\.1 (\d{3})/.exec(head);
        status = match ? Number(match[1]) : 0;
        bodyParts = [buffer.subarray(split + 4)];
        headerDone = true;
        if (status === 200) {
          socket.write(`GET /tunneled HTTP/1.1\r\nHost: ${authority}\r\nConnection: close\r\n\r\n`);
        }
        return;
      }
      bodyParts.push(chunk);
    });
    socket.on('end', () => resolve({ status, body: Buffer.concat(bodyParts).toString('utf8') }));
    socket.on('error', (error) => {
      // A refused CONNECT may end with the proxy closing the socket.
      if (status !== 0) resolve({ status, body: Buffer.concat(bodyParts).toString('utf8') });
      else reject(error);
    });
    socket.on('close', () => {
      if (status !== 0) resolve({ status, body: Buffer.concat(bodyParts).toString('utf8') });
    });
  });
}

function denyLines(logs: string[]): Array<Record<string, unknown>> {
  return logs
    .map((line) => {
      try {
        return JSON.parse(line) as Record<string, unknown>;
      } catch {
        return null;
      }
    })
    .filter((record): record is Record<string, unknown> => record !== null && record['event'] === 'egress-deny');
}

describe('egress proxy', () => {
  it('allows plain HTTP and judges the frozen ScopeRequest shape', async () => {
    const { inScope, calls } = recordingPredicate((request) =>
      request.host === 'upstream.test' || request.host === '127.0.0.1'
        ? allow()
        : deny('host-not-listed', `host ${request.host} is not listed`),
    );
    const { proxyPort, upstreamPort, upstreamHits } = await rig({
      inScope,
      lookup: lookupFor({ 'upstream.test': '127.0.0.1' }),
    });

    const target = `http://upstream.test:${upstreamPort}/hello?x=1`;
    const { status, body } = await plainViaProxy(proxyPort, target);

    expect(status).toBe(200);
    expect(body).toContain('upstream GET /hello?x=1');
    expect(upstreamHits).toEqual(['GET /hello?x=1']);
    // Host stage saw the request as the mandate defines it...
    expect(calls[0]?.request).toEqual({
      method: 'GET',
      host: 'upstream.test',
      path: '/hello?x=1',
      port: upstreamPort,
      insecure: true,
    });
    expect(calls[0]?.stage).toBe('host');
    // ...and the resolved address was judged again, as its own request.
    expect(calls[1]?.request.host).toBe('127.0.0.1');
    expect(calls[1]?.stage).toBe('resolved-ip');
    expect(calls[1]?.resolvedFrom).toBe('upstream.test');
  });

  it('allows a CONNECT tunnel to an in-scope authority', async () => {
    const { inScope, calls } = recordingPredicate((request) =>
      request.host === 'upstream.test' || request.host === '127.0.0.1'
        ? allow()
        : deny('host-not-listed', `host ${request.host} is not listed`),
    );
    const { proxyPort, upstreamPort, upstreamHits } = await rig({
      inScope,
      lookup: lookupFor({ 'upstream.test': '127.0.0.1' }),
    });

    const { status, body } = await connectViaProxy(proxyPort, `upstream.test:${upstreamPort}`);

    expect(status).toBe(200);
    expect(body).toContain('upstream GET /tunneled');
    expect(upstreamHits).toEqual(['GET /tunneled']);
    expect(calls[0]?.request).toEqual({
      method: 'CONNECT',
      host: 'upstream.test',
      path: '/',
      port: upstreamPort,
      insecure: false,
    });
  });

  it('denies with the ScopeReason and detail, logs the deny line, and never forwards', async () => {
    const { inScope } = recordingPredicate((request) =>
      deny('host-not-listed', `host ${request.host} is not in the mandate`),
    );
    const { proxyPort, upstreamPort, upstreamHits, logs } = await rig({
      inScope,
      lookup: lookupFor({ 'denied.test': '127.0.0.1' }),
    });

    const { status, body } = await plainViaProxy(proxyPort, `http://denied.test:${upstreamPort}/secret`);

    expect(status).toBe(403);
    const refusal = JSON.parse(body) as Record<string, unknown>;
    expect(refusal['decision']).toBe('deny');
    expect(refusal['reason']).toBe('host-not-listed');
    expect(String(refusal['detail'])).toContain('denied.test');
    expect(upstreamHits).toEqual([]);
    const lines = denyLines(logs);
    expect(lines).toHaveLength(1);
    expect(lines[0]?.['reason']).toBe('host-not-listed');
    expect(lines[0]?.['host']).toBe('denied.test');
    expect(String(lines[0]?.['detail'])).toContain('not in the mandate');
  });

  it('denies CONNECT with a 403 naming the reason', async () => {
    const { inScope } = recordingPredicate(() => deny('port-not-permitted', 'port 443 is not in the mandate'));
    const { proxyPort, upstreamHits } = await rig({ inScope, lookup: lookupFor({}) });

    const { status, body } = await connectViaProxy(proxyPort, 'denied.test:443');

    expect(status).toBe(403);
    expect(JSON.parse(body)['reason']).toBe('port-not-permitted');
    expect(upstreamHits).toEqual([]);
  });

  it('fails closed when the predicate throws', async () => {
    const { inScope } = recordingPredicate(() => {
      throw new Error('mandate store exploded');
    });
    const { proxyPort, upstreamPort, upstreamHits, logs } = await rig({
      inScope,
      lookup: lookupFor({ 'upstream.test': '127.0.0.1' }),
    });

    const { status, body } = await plainViaProxy(proxyPort, `http://upstream.test:${upstreamPort}/`);

    expect(status).toBe(403);
    const refusal = JSON.parse(body) as Record<string, unknown>;
    expect(refusal['reason']).toBe('mandate-unverified');
    expect(String(refusal['detail'])).toContain('mandate store exploded');
    expect(String(refusal['detail'])).toContain('denying by default');
    expect(upstreamHits).toEqual([]);
    expect(denyLines(logs)[0]?.['reason']).toBe('mandate-unverified');
  });

  it('fails closed when no predicate is configured', async () => {
    const { proxyPort, upstreamPort, upstreamHits } = await rig({
      lookup: lookupFor({ 'upstream.test': '127.0.0.1' }),
    });

    const { status, body } = await plainViaProxy(proxyPort, `http://upstream.test:${upstreamPort}/`);

    expect(status).toBe(403);
    const refusal = JSON.parse(body) as Record<string, unknown>;
    expect(refusal['reason']).toBe('mandate-unverified');
    expect(String(refusal['detail'])).toContain('no scope predicate configured');
    expect(upstreamHits).toEqual([]);
  });

  it('blocks DNS rebinding: an allowed name resolving to a denied address is refused', async () => {
    const { inScope, calls } = recordingPredicate((request) => {
      // The mandate lists the name, and a CIDR that does not include loopback.
      if (request.host === 'rebind.test') return allow();
      if (request.host === '127.0.0.1') return deny('cidr-miss', `address ${request.host} is in no listed CIDR`);
      return deny('host-not-listed', `host ${request.host} is not listed`);
    });
    const { proxyPort, upstreamPort, upstreamHits } = await rig({
      inScope,
      lookup: lookupFor({ 'rebind.test': '127.0.0.1' }),
    });

    const { status, body } = await plainViaProxy(proxyPort, `http://rebind.test:${upstreamPort}/admin`);

    expect(status).toBe(403);
    const refusal = JSON.parse(body) as Record<string, unknown>;
    expect(refusal['reason']).toBe('cidr-miss');
    expect(String(refusal['detail'])).toContain('127.0.0.1');
    expect(String(refusal['detail'])).toContain('rebind.test');
    expect(upstreamHits).toEqual([]);
    expect(calls.map((call) => call.stage)).toEqual(['host', 'resolved-ip']);
  });

  it('never forwards a host it could not resolve and verify', async () => {
    const { inScope } = recordingPredicate(() => allow());
    const { proxyPort, upstreamPort, upstreamHits } = await rig({ inScope, lookup: lookupFor({}) });

    const { status, body } = await plainViaProxy(proxyPort, `http://ghost.test:${upstreamPort}/`);

    expect(status).toBe(403);
    const refusal = JSON.parse(body) as Record<string, unknown>;
    expect(refusal['reason']).toBe('host-not-listed');
    expect(String(refusal['detail'])).toContain('could not resolve');
    expect(String(refusal['detail'])).toContain('not verified');
    expect(upstreamHits).toEqual([]);
  });
});
