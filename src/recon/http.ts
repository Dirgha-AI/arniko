/**
 * Scope-judged HTTP fetching and same-origin HTML crawling.
 *
 * Every request this module makes goes through an injected `FetchInScope`,
 * which must return a `ScopeVerdict` before any byte is sent: a deny means the
 * response (if a careless implementation supplies one anyway) is discarded and
 * the target lands in `unreachable` with the verdict's reason. When no
 * `fetchInScope` is injected, `createFetchInScope` wraps the global fetch
 * behind a `ScopeJudge`; `judgeFromMandate` is the fail-closed default judge
 * built from the mandate's plain fields. It does not verify the mandate
 * signature — no verifier exists in the tree yet — so a caller who has one
 * should inject its predicate instead and say so.
 *
 * Honesty rules enforced here: a fetched page is at most `present`, never
 * `reachable`; a denied, timed-out, missing or auth-walled target is recorded
 * in `unreachable` with its reason rather than silently skipped; the crawl
 * follows same-origin links only and stops at a depth and request budget.
 */

import { isIP } from 'node:net';
import type { Mandate, ScopeRequest, ScopeVerdict } from '../scope/types.js';

export type ParamIn = 'query' | 'header' | 'path' | 'cookie' | 'body' | 'form';

export interface ReconParam {
  readonly name: string;
  readonly in: ParamIn;
  readonly required?: boolean;
  readonly type?: string;
}

/** `present` is the strongest claim a fetch can make. `reachable` is never used. */
export type ReconState = 'present' | 'predicted';
export type ReconSource = 'http-crawl' | 'form' | 'openapi' | 'graphql' | 'graph';
export type ReconAuth = 'required' | 'none' | 'unknown';

export interface ReconOperation {
  readonly method: string;
  readonly path: string;
  readonly state: ReconState;
  readonly source: ReconSource;
  readonly parameters: readonly ReconParam[];
  readonly auth: ReconAuth;
  /** Absolute URL, for operations observed over the wire. */
  readonly url?: string;
  readonly detail?: string;
  /** Source file for graph-predicted operations. */
  readonly file?: string;
  readonly line?: number;
}

export interface UnreachableTarget {
  readonly target: string;
  readonly reason: string;
}

/** A request plus everything a fetcher needs to make it. Judged as a `ScopeRequest`. */
export interface ScopedFetchRequest extends ScopeRequest {
  readonly url: string;
  readonly headers?: Readonly<Record<string, string>>;
  readonly body?: string;
}

export interface ScopedFetchResponse {
  readonly verdict: ScopeVerdict;
  readonly status?: number;
  readonly headers?: Readonly<Record<string, string>>;
  readonly body?: string;
  readonly finalUrl?: string;
  /** Set when the verdict allowed the request but the fetch itself failed. */
  readonly error?: string;
}

export type FetchInScope = (request: ScopedFetchRequest) => Promise<ScopedFetchResponse>;
export type ScopeJudge = (request: ScopeRequest) => ScopeVerdict | Promise<ScopeVerdict>;

export interface RequestBudget {
  readonly max: number;
  used: number;
}

export interface FetchContext {
  readonly fetchInScope: FetchInScope;
  readonly budget: RequestBudget;
  readonly unreachable: UnreachableTarget[];
  readonly timeoutMs: number;
}

export interface ScopedResponse {
  readonly status: number;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: string;
  readonly finalUrl: string;
}

/** Record a target we could not fetch, with its reason. Deduped per target+reason-code. */
export function addUnreachable(ctx: FetchContext, target: string, reason: string): void {
  const code = reason.split(/[:\s—]/)[0] ?? reason;
  const dupe = ctx.unreachable.some((entry) => entry.target === target && (entry.reason.split(/[:\s—]/)[0] ?? entry.reason) === code);
  if (!dupe) ctx.unreachable.push({ target, reason });
}

/** The request the scope predicate judges, derived from a URL and method. */
export function scopeRequestFor(url: URL, method: string): ScopeRequest {
  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const port = url.port ? Number(url.port) : url.protocol === 'https:' ? 443 : 80;
  return {
    method: method.toUpperCase(),
    host,
    path: url.pathname || '/',
    port,
    insecure: url.protocol === 'http:',
  };
}

function ipv4ToInt(host: string): number | null {
  if (isIP(host) !== 4) return null;
  const parts = host.split('.').map(Number);
  if (parts.some((p) => !Number.isInteger(p) || p < 0 || p > 255)) return null;
  return ((parts[0] ?? 0) << 24) | ((parts[1] ?? 0) << 16) | ((parts[2] ?? 0) << 8) | (parts[3] ?? 0);
}

function inCidr(host: string, cidr: string): boolean {
  const [network, bitsText] = cidr.split('/');
  const bits = bitsText === undefined ? 32 : Number(bitsText);
  const hostInt = ipv4ToInt(host);
  const netInt = network === undefined ? null : ipv4ToInt(network);
  if (hostInt === null || netInt === null || !Number.isInteger(bits) || bits < 0 || bits > 32) return false;
  if (bits === 0) return true;
  const mask = bits === 32 ? 0xffffffff : ~0 << (32 - bits);
  return (hostInt & mask) === (netInt & mask);
}

/**
 * The default judge: the mandate's plain fields, fail-closed (an empty method
 * or port list permits nothing). Signature verification is not done here; the
 * returned digest names the mandate id until a verifier supplies the real one.
 */
export function judgeFromMandate(mandate: Mandate, now: Date = new Date()): ScopeJudge {
  return (request: ScopeRequest): ScopeVerdict => {
    const deny = (reason: Extract<ScopeVerdict, { decision: 'deny' }>['reason'], detail: string): ScopeVerdict => ({
      decision: 'deny',
      reason,
      detail,
    });
    const t = now.getTime();
    if (Number.isNaN(Date.parse(mandate.notBefore)) || Number.isNaN(Date.parse(mandate.notAfter))) {
      return deny('mandate-unverified', `mandate ${mandate.id} has unparseable validity dates`);
    }
    if (t < Date.parse(mandate.notBefore)) return deny('window-not-started', `mandate ${mandate.id} is not valid before ${mandate.notBefore}`);
    if (t > Date.parse(mandate.notAfter)) return deny('window-expired', `mandate ${mandate.id} expired at ${mandate.notAfter}`);

    const host = request.host.toLowerCase();
    let listed = false;
    let missReason: Extract<ScopeVerdict, { decision: 'deny' }>['reason'] = 'host-not-listed';
    for (const selector of mandate.selectors) {
      const value = selector.value.toLowerCase();
      if (selector.kind === 'host' && host === value) listed = true;
      if (selector.kind === 'suffix') {
        const suffix = value.startsWith('*.') ? value.slice(1) : value;
        if (host.endsWith(suffix) && host.length > suffix.length) listed = true;
        else missReason = 'suffix-mismatch';
      }
      if (selector.kind === 'cidr') {
        if (inCidr(host, value)) listed = true;
        else missReason = 'cidr-miss';
      }
    }
    if (!listed) return deny(missReason, `host ${host} is not listed by mandate ${mandate.id}`);
    if (!mandate.methods.map((m) => m.toUpperCase()).includes(request.method.toUpperCase())) {
      return deny('method-not-permitted', `method ${request.method} is not permitted by mandate ${mandate.id}`);
    }
    if (!mandate.ports.includes(request.port)) {
      return deny('port-not-permitted', `port ${request.port} is not permitted by mandate ${mandate.id}`);
    }
    if (request.insecure && !mandate.allowInsecure) {
      return deny('insecure-forbidden', `plain-http request to ${host} is forbidden by mandate ${mandate.id}`);
    }
    if (mandate.paths.length > 0 && !mandate.paths.some((prefix) => request.path.startsWith(prefix))) {
      return deny('path-not-permitted', `path ${request.path} is outside the mandate's permitted paths`);
    }
    return { decision: 'allow', mandateDigest: mandate.id };
  };
}

/** Wrap the global fetch behind a judge. Redirects are not followed automatically. */
export function createFetchInScope(judge: ScopeJudge, timeoutMs: number): FetchInScope {
  return async (request: ScopedFetchRequest): Promise<ScopedFetchResponse> => {
    const verdict = await judge(request);
    if (verdict.decision === 'deny') return { verdict };
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), Math.max(1, timeoutMs));
    try {
      const response = await fetch(request.url, {
        method: request.method,
        headers: request.headers,
        body: request.body,
        redirect: 'manual',
        signal: controller.signal,
      });
      const headers: Record<string, string> = {};
      response.headers.forEach((value, key) => {
        headers[key.toLowerCase()] = value;
      });
      const finalUrl = response.url || request.url;
      const body = response.type === 'opaqueredirect' ? '' : await response.text();
      return { verdict, status: response.status, headers, body, finalUrl };
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      const name = error instanceof Error ? error.name : '';
      return { verdict, error: name === 'AbortError' ? `timeout after ${timeoutMs}ms` : message };
    } finally {
      clearTimeout(timer);
    }
  };
}

class FetchTimeout extends Error {}

/**
 * Make one scoped request. Returns the response, or null after recording why
 * not in `unreachable`: budget exhausted, scope denied, timeout, or fetch error.
 * HTTP status classification is the caller's job (`httpFailureReason`).
 */
export async function fetchScoped(
  ctx: FetchContext,
  url: URL,
  method: string,
  init?: { headers?: Readonly<Record<string, string>>; body?: string },
): Promise<ScopedResponse | null> {
  const target = url.href;
  if (ctx.budget.used >= ctx.budget.max) {
    addUnreachable(ctx, target, `max-requests-exceeded: budget of ${ctx.budget.max} requests exhausted`);
    return null;
  }
  ctx.budget.used += 1;
  const base = scopeRequestFor(url, method);
  const request: ScopedFetchRequest = { ...base, url: target, headers: init?.headers, body: init?.body };

  let result: ScopedFetchResponse;
  try {
    if (ctx.timeoutMs > 0) {
      let timer: ReturnType<typeof setTimeout> | undefined;
      const timeout = new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => reject(new FetchTimeout(`timeout after ${ctx.timeoutMs}ms`)), ctx.timeoutMs);
      });
      try {
        result = await Promise.race([ctx.fetchInScope(request), timeout]);
      } finally {
        if (timer) clearTimeout(timer);
      }
    } else {
      result = await ctx.fetchInScope(request);
    }
  } catch (error) {
    if (error instanceof FetchTimeout) addUnreachable(ctx, target, error.message);
    else addUnreachable(ctx, target, `fetch-failed: ${error instanceof Error ? error.message : String(error)}`);
    return null;
  }

  if (result.verdict.decision === 'deny') {
    addUnreachable(ctx, target, `scope-denied (${result.verdict.reason}): ${result.verdict.detail}`);
    return null;
  }
  if (result.error) {
    addUnreachable(ctx, target, result.error.startsWith('timeout') ? result.error : `fetch-failed: ${result.error}`);
    return null;
  }
  if (result.status === undefined) {
    addUnreachable(ctx, target, 'fetch-failed: the scoped fetch allowed the request but returned no response');
    return null;
  }
  return {
    status: result.status,
    headers: result.headers ?? {},
    body: result.body ?? '',
    finalUrl: result.finalUrl ?? target,
  };
}

/** Why an HTTP status is a failure, or null when it is a successful response. */
export function httpFailureReason(status: number): string | null {
  if (status >= 200 && status < 300) return null;
  if (status === 401 || status === 403) return `auth-wall: HTTP ${status}`;
  if (status === 404) return 'http-404: target not found';
  return `http-${status}`;
}

export interface ExtractedForm {
  readonly method: string;
  readonly action: URL;
  readonly fields: readonly string[];
}

export interface ExtractedPage {
  readonly links: readonly URL[];
  readonly forms: readonly ExtractedForm[];
}

function decodeEntities(text: string): string {
  return text
    .replace(/&amp;/g, '&')
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>');
}

function attribute(tag: string, name: string): string | null {
  const match = new RegExp(`\\b${name}\\s*=\\s*("[^"]*"|'[^']*'|[^\\s>]+)`, 'i').exec(tag);
  if (!match?.[1]) return null;
  const raw = match[1];
  const unquoted = raw.startsWith('"') || raw.startsWith("'") ? raw.slice(1, -1) : raw;
  return decodeEntities(unquoted).trim();
}

/** Extract links and forms from HTML. Pure: no fetching, no scope involved. */
export function extractPage(html: string, pageUrl: URL): ExtractedPage {
  const links: URL[] = [];
  const seenLink = new Set<string>();
  for (const match of html.matchAll(/<a\b[^>]*>/gi)) {
    const href = attribute(match[0], 'href');
    if (!href || href.startsWith('#')) continue;
    let resolved: URL;
    try {
      resolved = new URL(href, pageUrl);
    } catch {
      continue;
    }
    if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') continue;
    resolved.hash = '';
    if (!seenLink.has(resolved.href)) {
      seenLink.add(resolved.href);
      links.push(resolved);
    }
  }

  const forms: ExtractedForm[] = [];
  for (const match of html.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)) {
    const attrs = match[1] ?? '';
    const inner = match[2] ?? '';
    const actionText = attribute(`<form${attrs}>`, 'action');
    let action: URL;
    try {
      action = actionText ? new URL(actionText, pageUrl) : new URL(pageUrl.href);
    } catch {
      continue;
    }
    if (action.protocol !== 'http:' && action.protocol !== 'https:') continue;
    action.hash = '';
    const method = (attribute(`<form${attrs}>`, 'method') ?? 'GET').toUpperCase();
    const fields: string[] = [];
    for (const input of inner.matchAll(/<(?:input|select|textarea)\b[^>]*>/gi)) {
      const name = attribute(input[0], 'name');
      if (name && !fields.includes(name)) fields.push(name);
    }
    forms.push({ method: method === 'GET' || method === 'POST' ? method : 'GET', action, fields });
  }
  return { links, forms };
}

function stripFragment(url: URL): URL {
  const copy = new URL(url.href);
  copy.hash = '';
  return copy;
}

/**
 * Breadth-first same-origin crawl from `startUrl`. Pages fetched with a 2xx
 * become `present` operations; forms are recorded but never submitted.
 */
export async function crawlHttp(startUrl: URL, ctx: FetchContext, maxDepth: number): Promise<ReconOperation[]> {
  const observed: ReconOperation[] = [];
  const origin = startUrl.origin;
  const seen = new Set<string>([stripFragment(startUrl).href]);
  const queue: Array<{ url: URL; depth: number }> = [{ url: stripFragment(startUrl), depth: 0 }];

  for (let head = 0; head < queue.length; head += 1) {
    const item = queue[head];
    if (!item) continue;
    const { url, depth } = item;
    const response = await fetchScoped(ctx, url, 'GET');
    if (!response) continue;

    if (response.status >= 300 && response.status < 400) {
      const location = response.headers['location'];
      observed.push({
        method: 'GET',
        path: url.pathname || '/',
        state: 'present',
        source: 'http-crawl',
        parameters: [],
        auth: 'unknown',
        url: url.href,
        detail: location ? `redirect -> ${location}` : `HTTP ${response.status}`,
      });
      if (!location) {
        addUnreachable(ctx, url.href, `http-${response.status}: redirect without a Location header`);
        continue;
      }
      let next: URL;
      try {
        next = new URL(location, url.href);
      } catch {
        addUnreachable(ctx, url.href, `http-${response.status}: unparseable Location header`);
        continue;
      }
      next.hash = '';
      if (next.origin !== origin) {
        addUnreachable(ctx, next.href, 'cross-origin-not-followed: redirect leaves the crawl origin');
      } else if (depth + 1 > maxDepth) {
        addUnreachable(ctx, next.href, `max-depth-exceeded: redirect beyond depth ${maxDepth}`);
      } else if (!seen.has(next.href)) {
        seen.add(next.href);
        queue.push({ url: next, depth: depth + 1 });
      }
      continue;
    }

    const failure = httpFailureReason(response.status);
    if (failure) {
      addUnreachable(ctx, url.href, failure);
      continue;
    }

    observed.push({
      method: 'GET',
      path: url.pathname || '/',
      state: 'present',
      source: 'http-crawl',
      parameters: [],
      auth: 'unknown',
      url: url.href,
    });

    const contentType = response.headers['content-type'] ?? '';
    const looksHtml = contentType.includes('text/html') || !contentType.includes('application/json');
    if (!looksHtml || !response.body.includes('<')) continue;

    const page = extractPage(response.body, url);
    for (const link of page.links) {
      if (link.origin !== origin) {
        addUnreachable(ctx, link.href, 'cross-origin-not-followed: same-origin crawl only');
        continue;
      }
      if (seen.has(link.href)) continue;
      if (depth + 1 > maxDepth) {
        addUnreachable(ctx, link.href, `max-depth-exceeded: link on ${url.href} is beyond depth ${maxDepth}`);
        continue;
      }
      seen.add(link.href);
      queue.push({ url: link, depth: depth + 1 });
    }
    for (const form of page.forms) {
      if (form.action.origin !== origin) {
        addUnreachable(ctx, form.action.href, 'cross-origin-not-followed: form action leaves the crawl origin');
        continue;
      }
      observed.push({
        method: form.method,
        path: form.action.pathname || '/',
        state: 'present',
        source: 'form',
        parameters: form.fields.map((name) => ({ name, in: form.method === 'GET' ? ('query' as const) : ('body' as const) })),
        auth: 'unknown',
        url: form.action.href,
        detail: `form on ${url.href}`,
      });
      // A GET form is navigation; a POST form is never submitted by a crawler.
      if (form.method === 'GET' && !seen.has(form.action.href)) {
        if (depth + 1 > maxDepth) {
          addUnreachable(ctx, form.action.href, `max-depth-exceeded: form on ${url.href} is beyond depth ${maxDepth}`);
        } else {
          seen.add(form.action.href);
          queue.push({ url: form.action, depth: depth + 1 });
        }
      }
    }
  }
  return observed;
}
