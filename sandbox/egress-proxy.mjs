/**
 * The scope-enforcing egress proxy.
 *
 * A tool container has no route to the internet (see
 * `docker-compose.sandbox.yml`: the tool sits on an `internal: true` network).
 * Its only way out is this proxy, on a shared internal network, and this proxy
 * is the only container on a network with a NAT route out. So every byte that
 * leaves passes through one judgement:
 *
 *   1. Build a `ScopeRequest` (`src/scope/types.ts`: method, lowercase host
 *      without port, path, port, and `insecure` for plain HTTP) from the
 *      request as it arrives — absolute-form for plain HTTP, the authority
 *      for `CONNECT`.
 *   2. Ask the injected `inScope(request, context)` predicate. `allow` carries
 *      a mandate digest; `deny` carries a `ScopeReason` and a detail string.
 *   3. Resolve the host, then ask the predicate again about the *resolved IP*
 *      as a fresh `ScopeRequest`. That second judgement is the DNS-rebinding
 *      guard: a name the mandate allows must not quietly resolve somewhere
 *      the mandate does not. The connection is then opened to the resolved
 *      address directly, so no second, unchecked resolution happens at
 *      connect time.
 *   4. Only then forward. Anything else is a `403` whose body, and whose log
 *      line, are structured and name the `ScopeReason` and the detail.
 *
 * Failure is closed in every direction:
 *
 *   - no predicate configured, a predicate that throws or rejects, or a
 *     malformed verdict  -> deny `mandate-unverified`;
 *   - a host that cannot be resolved -> deny, because its host was never
 *     verified; this proxy never forwards to a name it could not resolve and
 *     re-check.
 *
 * `context` is `{ stage: 'host' | 'resolved-ip', resolvedFrom }`, passed as a
 * second argument the frozen single-argument predicate may ignore. It exists
 * so an implementation can tell a direct request for an IP literal from the
 * resolved-address re-check, and can avoid double-counting a rate limit.
 *
 * Seam (a4): the real predicate lives in `src/scope/` and is not landed yet,
 * so the predicate is a constructor argument here. When it lands, replace
 * `createEnvPredicate` in `main()` with an import of the real one (compiled,
 * e.g. from `dist/scope/`) and delete the env predicate; nothing else in this
 * file changes. Until then `main()` builds a predicate from
 * `EGRESS_ALLOW_HOSTS` / `EGRESS_ALLOW_CIDRS` so the stack can be demonstrated,
 * and refuses everything when neither is set. That env predicate is a demo
 * seam, not a signed mandate.
 *
 * Run standalone:
 *   EGRESS_ALLOW_HOSTS=example.com node sandbox/egress-proxy.mjs   # :3128
 * Import (tests, embeddings):
 *   import { createEgressProxy } from './egress-proxy.mjs';
 */

import dns from 'node:dns';
import http from 'node:http';
import net from 'node:net';
import { pathToFileURL } from 'node:url';

/** The frozen `ScopeReason` union (`src/scope/types.ts`), for verdict validation. */
const SCOPE_REASONS = new Set([
  'host-not-listed',
  'suffix-mismatch',
  'cidr-miss',
  'method-not-permitted',
  'path-not-permitted',
  'port-not-permitted',
  'insecure-forbidden',
  'window-expired',
  'window-not-started',
  'mandate-unverified',
  'mandate-revoked',
  'rate-exceeded',
  'destructive-without-quorum',
]);

export const HEALTH_PATH = '/__egress_health';

/** Node's resolver as injected by default: one address, verbatim order. */
async function defaultLookup(hostname) {
  const { address, family } = await dns.promises.lookup(hostname, { verbatim: true });
  return { address, family };
}

/** Lowercase, unbracketed, trailing-dot-stripped host, or `''` when unusable. */
function normalizeHost(host) {
  if (typeof host !== 'string') return '';
  let value = host.trim().toLowerCase();
  if (value.startsWith('[') && value.endsWith(']')) value = value.slice(1, -1);
  if (value.endsWith('.')) value = value.slice(0, -1);
  return value;
}

function errorMessage(error) {
  return error instanceof Error ? error.message : String(error);
}

/**
 * Judges one verdict object. Returns `{ allow: true }` or the deny to send.
 * Anything that is not a well-formed allow/deny fails closed.
 */
function judgeVerdict(verdict, request) {
  if (!verdict || typeof verdict !== 'object') {
    return {
      allow: false,
      reason: 'mandate-unverified',
      detail: `scope predicate returned no verdict for ${request.method} ${request.host}; denying by default`,
    };
  }
  if (verdict.decision === 'allow') {
    if (typeof verdict.mandateDigest !== 'string' || verdict.mandateDigest === '') {
      return {
        allow: false,
        reason: 'mandate-unverified',
        detail: `scope predicate allowed ${request.method} ${request.host} without a mandate digest; denying by default`,
      };
    }
    return { allow: true, mandateDigest: verdict.mandateDigest };
  }
  if (verdict.decision === 'deny') {
    const reason = SCOPE_REASONS.has(verdict.reason) ? verdict.reason : 'mandate-unverified';
    const detail =
      typeof verdict.detail === 'string' && verdict.detail !== ''
        ? verdict.detail
        : `scope predicate denied ${request.method} ${request.host} (${reason})`;
    return { allow: false, reason, detail };
  }
  return {
    allow: false,
    reason: 'mandate-unverified',
    detail: `scope predicate returned a malformed verdict for ${request.method} ${request.host}; denying by default`,
  };
}

/** Split `host[:port]` (bracketed IPv6 tolerated). `port` is null when absent or invalid. */
function splitAuthority(authority, fallbackPort) {
  const raw = typeof authority === 'string' ? authority.trim() : '';
  if (raw === '') return { host: '', port: null };
  if (raw.startsWith('[')) {
    const close = raw.indexOf(']');
    if (close === -1) return { host: '', port: null };
    const host = raw.slice(1, close);
    const rest = raw.slice(close + 1);
    if (rest === '') return { host: normalizeHost(host), port: fallbackPort };
    if (!rest.startsWith(':')) return { host: '', port: null };
    return { host: normalizeHost(host), port: parsePort(rest.slice(1)) };
  }
  // An unbracketed IP literal carries no port.
  if (net.isIP(raw)) return { host: normalizeHost(raw), port: fallbackPort };
  const colon = raw.lastIndexOf(':');
  if (colon === -1) return { host: normalizeHost(raw), port: fallbackPort };
  return { host: normalizeHost(raw.slice(0, colon)), port: parsePort(raw.slice(colon + 1)) };
}

function parsePort(value) {
  if (value === '' || value === null || value === undefined) return null;
  const port = Number(value);
  return Number.isInteger(port) && port >= 1 && port <= 65535 ? port : null;
}

/** A bare `address`, `{ address, family }`, or `[{ address, family }]` — all normalised. */
function normalizeLookupResult(result) {
  if (typeof result === 'string') return { address: result, family: net.isIP(result) || undefined };
  if (Array.isArray(result)) return normalizeLookupResult(result[0]);
  if (result && typeof result.address === 'string') {
    return { address: result.address, family: result.family ?? net.isIP(result.address) };
  }
  return null;
}

/**
 * The proxy. `options.inScope` is the injected scope predicate;
 * `options.lookup` overrides resolution (tests stub DNS rebinding with it);
 * `options.logger` receives one structured JSON line per decision — denies
 * always, allows only with `options.logAllow`.
 */
export function createEgressProxy(options = {}) {
  const inScope = options.inScope ?? null;
  const lookupHost = options.lookup ?? defaultLookup;
  const logger = options.logger ?? ((line) => console.error(line));
  const logAllow = options.logAllow ?? false;

  function emit(record) {
    try {
      logger(JSON.stringify(record));
    } catch {
      // A broken logger must never widen egress or crash the judgement path.
    }
  }

  function denyRecord(request, reason, detail) {
    return {
      event: 'egress-deny',
      decision: 'deny',
      reason,
      detail,
      method: request.method,
      host: request.host,
      path: request.path,
      port: request.port,
      insecure: request.insecure,
      ts: new Date().toISOString(),
    };
  }

  function denyBody(record) {
    return JSON.stringify({
      decision: 'deny',
      reason: record.reason,
      detail: record.detail,
      host: record.host,
      method: record.method,
      path: record.path,
      port: record.port,
      insecure: record.insecure,
    });
  }

  function sendDenyHttp(res, request, reason, detail) {
    const record = denyRecord(request, reason, detail);
    emit(record);
    const body = denyBody(record);
    if (!res.headersSent) {
      res.writeHead(403, {
        'content-type': 'application/json',
        'content-length': Buffer.byteLength(body),
        connection: 'close',
      });
    }
    res.end(body);
  }

  function sendDenyConnect(socket, request, reason, detail) {
    const record = denyRecord(request, reason, detail);
    emit(record);
    const body = denyBody(record);
    if (socket.writable && !socket.destroyed) {
      socket.write(
        'HTTP/1.1 403 Forbidden\r\n' +
          'Content-Type: application/json\r\n' +
          `Content-Length: ${Buffer.byteLength(body)}\r\n` +
          'Connection: close\r\n\r\n' +
          body,
      );
    }
    socket.end();
  }

  /**
   * The whole judgement for one request: host predicate, resolution, then the
   * resolved-address predicate. Resolves to `{ ok: true, address, family, digest }`
   * only when every step allowed; anything else is the deny to send.
   */
  async function judge(request) {
    if (typeof inScope !== 'function') {
      return {
        ok: false,
        reason: 'mandate-unverified',
        detail: 'no scope predicate configured (inScope absent); denying by default',
      };
    }

    let verdict;
    try {
      verdict = await inScope(request, { stage: 'host', resolvedFrom: null });
    } catch (error) {
      return {
        ok: false,
        reason: 'mandate-unverified',
        detail: `scope predicate threw for ${request.method} ${request.host}: ${errorMessage(error)}; denying by default`,
      };
    }
    const hostJudgement = judgeVerdict(verdict, request);
    if (!hostJudgement.allow) return { ok: false, reason: hostJudgement.reason, detail: hostJudgement.detail };

    let resolved;
    if (net.isIP(request.host)) {
      // Already an address: the host judgement above was about this exact address.
      resolved = { address: request.host, family: net.isIP(request.host) };
    } else {
      let lookedUp;
      try {
        lookedUp = await lookupHost(request.host);
      } catch (error) {
        return {
          ok: false,
          reason: 'host-not-listed',
          detail: `could not resolve host "${request.host}" (${errorMessage(error)}); host not verified, refusing to forward`,
        };
      }
      resolved = normalizeLookupResult(lookedUp);
      if (!resolved || !net.isIP(resolved.address)) {
        return {
          ok: false,
          reason: 'host-not-listed',
          detail: `resolution of host "${request.host}" returned no usable address; host not verified, refusing to forward`,
        };
      }
    }

    if (resolved.address !== request.host) {
      const ipRequest = { ...request, host: resolved.address };
      let ipVerdict;
      try {
        ipVerdict = await inScope(ipRequest, { stage: 'resolved-ip', resolvedFrom: request.host });
      } catch (error) {
        return {
          ok: false,
          reason: 'mandate-unverified',
          detail: `scope predicate threw for resolved address ${resolved.address} of ${request.host}: ${errorMessage(error)}; denying by default`,
        };
      }
      const ipJudgement = judgeVerdict(ipVerdict, ipRequest);
      if (!ipJudgement.allow) {
        return {
          ok: false,
          reason: ipJudgement.reason,
          detail: `${ipJudgement.detail} (resolved ${request.host} -> ${resolved.address})`,
        };
      }
    }

    if (logAllow) {
      emit({
        event: 'egress-allow',
        decision: 'allow',
        mandateDigest: hostJudgement.mandateDigest,
        method: request.method,
        host: request.host,
        path: request.path,
        port: request.port,
        insecure: request.insecure,
        resolvedAddress: resolved.address,
        ts: new Date().toISOString(),
      });
    }
    return {
      ok: true,
      address: resolved.address,
      family: resolved.family || undefined,
      mandateDigest: hostJudgement.mandateDigest,
    };
  }

  /** `{ request, hostHeader }` for a plain-HTTP proxy request, or null when malformed. */
  function parsePlainRequest(req) {
    const rawUrl = typeof req.url === 'string' && req.url !== '' ? req.url : '/';
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(rawUrl)) {
      // Absolute-form: `GET http://host/path HTTP/1.1`. An https absolute-form in a
      // plain request is a client error — TLS belongs in a CONNECT tunnel, and
      // forwarding it as plain HTTP would corrupt it.
      let url;
      try {
        url = new URL(rawUrl);
      } catch {
        return null;
      }
      if (url.protocol !== 'http:') return null;
      const host = normalizeHost(url.hostname);
      const port = url.port === '' ? 80 : parsePort(url.port);
      if (host === '' || port === null) return null;
      return {
        request: {
          method: req.method || 'GET',
          host,
          path: `${url.pathname || '/'}${url.search}`,
          port,
          insecure: true,
        },
        hostHeader: url.host,
      };
    }
    // Origin-form: `/path` with the authority in the Host header (what a
    // healthcheck, or a non-proxy-aware client, sends).
    const { host, port } = splitAuthority(req.headers.host ?? '', 80);
    if (host === '' || port === null) return null;
    return {
      request: { method: req.method || 'GET', host, path: rawUrl, port, insecure: true },
      hostHeader: req.headers.host,
    };
  }

  async function handlePlainRequest(req, res) {
    // Origin-form health probe from inside the proxy container (Compose
    // healthcheck). It forwards nowhere and discloses nothing but liveness;
    // an absolute-form request can never take this branch.
    if (req.method === 'GET' && req.url === HEALTH_PATH) {
      const body = '{"ok":true}\n';
      res.writeHead(200, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) });
      res.end(body);
      return;
    }

    const parsed = parsePlainRequest(req);
    if (!parsed) {
      const body = JSON.stringify({
        decision: 'deny',
        reason: 'mandate-unverified',
        detail: 'malformed proxy request: no verifiable host; refusing to forward',
      });
      res.writeHead(400, {
        'content-type': 'application/json',
        'content-length': Buffer.byteLength(body),
        connection: 'close',
      });
      res.end(body);
      return;
    }

    const { request, hostHeader } = parsed;
    let judgement;
    try {
      judgement = await judge(request);
    } catch (error) {
      judgement = {
        ok: false,
        reason: 'mandate-unverified',
        detail: `internal judgement error for ${request.host}: ${errorMessage(error)}; denying by default`,
      };
    }
    if (!judgement.ok) {
      sendDenyHttp(res, request, judgement.reason, judgement.detail);
      return;
    }

    const headers = { ...req.headers };
    delete headers['proxy-connection'];
    delete headers['proxy-authorization'];
    headers.host = hostHeader || request.host;

    // Connect to the resolved address, never back through a name.
    const upstream = http.request(
      {
        host: judgement.address,
        port: request.port,
        method: request.method,
        path: request.path,
        headers,
        family: judgement.family,
      },
      (upstreamRes) => {
        res.writeHead(upstreamRes.statusCode ?? 502, upstreamRes.headers);
        upstreamRes.pipe(res);
      },
    );
    upstream.on('error', (error) => {
      if (!res.headersSent && !res.writableEnded) {
        const body = JSON.stringify({
          decision: 'error',
          detail: `upstream ${request.host} (${judgement.address}:${request.port}) unreachable: ${errorMessage(error)}`,
        });
        res.writeHead(502, {
          'content-type': 'application/json',
          'content-length': Buffer.byteLength(body),
          connection: 'close',
        });
        res.end(body);
      } else {
        res.destroy(error);
      }
    });
    req.on('error', (error) => upstream.destroy(error));
    req.pipe(upstream);
  }

  async function handleConnect(req, socket, head) {
    socket.on('error', () => {});
    const { host, port } = splitAuthority(req.url ?? '', 443);
    const request = { method: 'CONNECT', host, path: '/', port: port ?? 443, insecure: false };
    if (host === '' || port === null) {
      sendDenyConnect(socket, request, 'mandate-unverified', 'malformed CONNECT authority; refusing to forward');
      return;
    }

    let judgement;
    try {
      judgement = await judge(request);
    } catch (error) {
      judgement = {
        ok: false,
        reason: 'mandate-unverified',
        detail: `internal judgement error for ${request.host}: ${errorMessage(error)}; denying by default`,
      };
    }
    if (!judgement.ok) {
      sendDenyConnect(socket, request, judgement.reason, judgement.detail);
      return;
    }

    let tunneled = false;
    const upstream = net.connect({
      host: judgement.address,
      port: request.port,
      family: judgement.family,
    });
    upstream.on('error', (error) => {
      if (!tunneled && socket.writable && !socket.destroyed) {
        const body = JSON.stringify({
          decision: 'error',
          detail: `upstream ${request.host} (${judgement.address}:${request.port}) unreachable: ${errorMessage(error)}`,
        });
        socket.write(
          'HTTP/1.1 502 Bad Gateway\r\n' +
            'Content-Type: application/json\r\n' +
            `Content-Length: ${Buffer.byteLength(body)}\r\n` +
            'Connection: close\r\n\r\n' +
            body,
        );
        socket.end();
      } else {
        socket.destroy();
      }
    });
    upstream.on('connect', () => {
      tunneled = true;
      socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head && head.length > 0) upstream.write(head);
      upstream.pipe(socket);
      socket.pipe(upstream);
    });
    socket.on('error', () => upstream.destroy());
    socket.on('close', () => upstream.destroy());
  }

  const server = http.createServer((req, res) => {
    handlePlainRequest(req, res).catch((error) => {
      // Last resort: fail closed, forward nothing.
      if (!res.headersSent && !res.writableEnded) {
        const request = { method: req.method || 'GET', host: '', path: req.url || '/', port: 0, insecure: true };
        sendDenyHttp(res, request, 'mandate-unverified', `internal error: ${errorMessage(error)}; denying by default`);
      } else if (!res.writableEnded) {
        res.destroy(error);
      }
    });
  });
  server.on('connect', (req, socket, head) => {
    handleConnect(req, socket, head).catch(() => socket.destroy());
  });
  return server;
}

// ---------------------------------------------------------------------------
// Standalone seam: an env-allowlist predicate for `main()` only.

function ipv4ToBigInt(ip) {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let value = 0n;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const octet = Number(part);
    if (octet > 255) return null;
    value = (value << 8n) | BigInt(octet);
  }
  return value;
}

/** IPv4 (and exact IPv6) CIDR membership for the standalone env predicate. */
export function ipInCidr(ip, cidr) {
  const host = normalizeHost(ip);
  const [range, prefixText] = String(cidr).trim().toLowerCase().split('/');
  const rangeHost = normalizeHost(range);
  if (net.isIP(host) === 4 && net.isIP(rangeHost) === 4) {
    const prefix = prefixText === undefined ? 32 : Number(prefixText);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false;
    const hostValue = ipv4ToBigInt(host);
    const rangeValue = ipv4ToBigInt(rangeHost);
    if (hostValue === null || rangeValue === null) return false;
    if (prefix === 0) return true;
    const mask = (0xffffffffn << BigInt(32 - prefix)) & 0xffffffffn;
    return (hostValue & mask) === (rangeValue & mask);
  }
  return host === rangeHost;
}

function ipv4Octets(ip) {
  const parts = ip.split('.').map(Number);
  return parts.length === 4 && parts.every((part) => Number.isInteger(part) && part >= 0 && part <= 255)
    ? parts
    : null;
}

/**
 * Whether an address is a routable public unicast address. The standalone
 * predicate uses it only to judge the resolved-address re-check: a public
 * resolved address passes, a private/reserved one must be explicitly listed
 * in `EGRESS_ALLOW_CIDRS`. This is a demo-seam guard, not the mandate.
 */
export function isPublicIp(ip) {
  const host = normalizeHost(ip);
  // IPv4-mapped IPv6 (`::ffff:127.0.0.1`) is judged as the IPv4 address.
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(host);
  if (mapped) return isPublicIp(mapped[1]);
  const octets = ipv4Octets(host);
  if (octets) {
    const [a, b] = octets;
    if (a === 0 || a === 10 || a === 127) return false;
    if (a === 100 && b >= 64 && b <= 127) return false; // CGNAT 100.64.0.0/10
    if (a === 169 && b === 254) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 168) return false;
    if (a === 192 && b === 0) return false; // 192.0.0.0/29 + TEST-NET-1
    if (a === 198 && (b === 18 || b === 19 || b === 51)) return false; // benchmarking / TEST-NET-2
    if (a === 203 && b === 0) return false; // TEST-NET-3
    if (a >= 224) return false; // multicast + reserved
    return true;
  }
  if (net.isIP(host) === 6) {
    if (host === '::1' || host === '::') return false;
    if (host.startsWith('fe8') || host.startsWith('fe9') || host.startsWith('fea') || host.startsWith('feb')) return false;
    if (host.startsWith('fc') || host.startsWith('fd')) return false;
    if (host.startsWith('ff')) return false;
    if (host.startsWith('2001:db8:') || host === '2001:db8') return false;
    if (host.startsWith('fec')) return false; // deprecated site-local
    return true;
  }
  return false;
}

function asList(value) {
  if (Array.isArray(value)) return value.map((entry) => String(entry).trim()).filter(Boolean);
  if (typeof value === 'string') return value.split(',').map((entry) => entry.trim()).filter(Boolean);
  return [];
}

/**
 * The standalone predicate behind `main()` (see the seam note at the top):
 * names match `EGRESS_ALLOW_HOSTS` exactly or as `*.suffix`; addresses must
 * be in `EGRESS_ALLOW_CIDRS`, except that a *public resolved* address passes
 * the re-check — the name that produced it already passed the host stage,
 * while a direct request for a public IP literal must still be listed.
 * Remove this when a4 lands the real mandate predicate.
 */
export function createEnvPredicate(options = {}) {
  const allowHosts = asList(options.allowHosts).map((entry) => entry.toLowerCase());
  const allowCidrs = asList(options.allowCidrs);
  const digest = 'standalone-env (not a signed mandate)';
  return function envInScope(request, context) {
    const host = normalizeHost(request.host);
    if (net.isIP(host)) {
      if (allowCidrs.some((cidr) => ipInCidr(host, cidr))) return { decision: 'allow', mandateDigest: digest };
      if (context?.stage === 'resolved-ip' && isPublicIp(host)) {
        return { decision: 'allow', mandateDigest: digest };
      }
      return {
        decision: 'deny',
        reason: 'cidr-miss',
        detail: `address ${host} is not in EGRESS_ALLOW_CIDRS`,
      };
    }
    const listed = allowHosts.some((entry) => {
      if (entry.startsWith('*.')) return host.endsWith(entry.slice(1)) && host !== entry.slice(2);
      if (entry.startsWith('.')) return host.endsWith(entry) && host !== entry.slice(1);
      return host === entry;
    });
    if (listed) return { decision: 'allow', mandateDigest: digest };
    return {
      decision: 'deny',
      reason: 'host-not-listed',
      detail: `host ${host} is not in EGRESS_ALLOW_HOSTS`,
    };
  };
}

function parseEnvList(name) {
  const value = process.env[name];
  return value ? value.split(',').map((entry) => entry.trim()).filter(Boolean) : [];
}

/** Standalone entrypoint: `node egress-proxy.mjs` (the proxy container's command). */
export function main() {
  const allowHosts = parseEnvList('EGRESS_ALLOW_HOSTS');
  const allowCidrs = parseEnvList('EGRESS_ALLOW_CIDRS');
  const configured = allowHosts.length > 0 || allowCidrs.length > 0;
  // No allowlist configured -> no predicate -> the proxy denies everything.
  const inScope = configured ? createEnvPredicate({ allowHosts, allowCidrs }) : undefined;
  const port = Number(process.env.EGRESS_PROXY_PORT || process.env.PORT || 3128);
  const host = process.env.EGRESS_PROXY_HOST || process.env.HOST || '0.0.0.0';
  const server = createEgressProxy({ inScope });
  server.listen(port, host, () => {
    console.log(
      JSON.stringify({
        event: 'egress-proxy-listening',
        host,
        port,
        predicate: configured
          ? 'env allowlist (standalone seam, not a signed mandate)'
          : 'ABSENT — denying all egress (fail closed)',
      }),
    );
  });
  for (const signal of ['SIGTERM', 'SIGINT']) {
    process.on(signal, () => server.close(() => process.exit(0)));
  }
  return server;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main();
}
