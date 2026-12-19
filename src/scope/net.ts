/**
 * Host, suffix and CIDR primitives.
 *
 * The scope predicate is only as good as its string comparison, so the
 * comparisons live here, in one place, and are wrong in only the ways written
 * down below.
 *
 * The one rule that matters most: a suffix selector `*.example.com` is matched
 * as `.example.com` at the *end* of a hostname, never as `example.com` anywhere
 * inside it. `api.example.com.evil.tld` contains `example.com` and is not under
 * `example.com`, and the two must not be confused. Matching on a boundary rather
 * than a substring is the whole defence.
 *
 * CIDRs are IPv4 only. IPv6 is refused at parse time rather than half-supported:
 * a selector that silently never matches is worse than one that refuses to
 * parse, because the first looks like a verdict and the second looks like a
 * configuration error. The same reasoning applies to a CIDR whose host bits are
 * set (`10.0.0.5/24`): there is more than one reading of it, so it is refused
 * instead of guessed.
 */

const HOST_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const CONTROL = /[\u0000-\u001f\u007f]/;

/** Lowercase DNS name, one or more labels, no trailing dot. */
export function isHostname(value: string, minimumLabels = 1): boolean {
  if (value.length === 0 || value.length > 253) return false;
  // Case is folded before parsing, never after: two spellings of one host must
  // not be able to reach different verdicts.
  if (value !== value.toLowerCase()) return false;
  if (value.endsWith('.')) return false;
  const labels = value.split('.');
  if (labels.length < minimumLabels) return false;
  return labels.every((label) => HOST_LABEL.test(label));
}

/** A dotted quad as an unsigned 32-bit integer, or null. Leading zeros are refused. */
export function parseIPv4(value: string): number | null {
  const parts = value.split('.');
  if (parts.length !== 4) return null;
  let address = 0;
  for (const part of parts) {
    if (!/^(?:0|[1-9][0-9]{0,2})$/.test(part)) return null;
    const octet = Number(part);
    if (octet > 255) return null;
    address = address * 256 + octet;
  }
  return address >>> 0;
}

export interface Cidr {
  /** The network address, host bits already zero. */
  readonly network: number;
  readonly prefix: number;
  readonly mask: number;
}

function maskFor(prefix: number): number {
  return prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
}

/**
 * A canonical IPv4 CIDR.
 *
 * Returns null for anything else, including a CIDR whose address has host bits
 * set (`10.0.0.5/24`): it would still be a legal selector to some readers and a
 * different one to others, so it is not accepted as either.
 */
export function parseCidr(value: string): Cidr | null {
  if (value.includes(':')) return null;
  const parts = value.split('/');
  if (parts.length !== 2) return null;
  const [addressPart, prefixPart] = parts as [string, string];
  if (!/^(?:0|[1-9][0-9]?)$/.test(prefixPart)) return null;
  const prefix = Number(prefixPart);
  if (prefix < 0 || prefix > 32) return null;
  const address = parseIPv4(addressPart);
  if (address === null) return null;
  const mask = maskFor(prefix);
  if ((address & mask) >>> 0 !== address) return null;
  return { network: address, prefix, mask };
}

/** Whether a hostname that is an IPv4 literal falls inside the selector. */
export function ipv4InCidr(host: string, cidr: string): boolean {
  const address = parseIPv4(host);
  const parsed = parseCidr(cidr);
  if (address === null || parsed === null) return false;
  return ((address & parsed.mask) >>> 0) === parsed.network;
}

/** The base of a `*.example.com` selector, which is `example.com`. */
export function suffixBase(value: string): string {
  return value.startsWith('*.') ? value.slice(2) : value;
}

/**
 * Whether a hostname is strictly under a suffix selector.
 *
 * `example.com` itself is *not* matched by `*.example.com`: the apex is a
 * different system with different cookies, and a mandate that wants it can name
 * it. `api.example.com.evil.tld` is not matched either, because the suffix has
 * to land on a label boundary at the end of the host.
 */
export function suffixMatchesHost(host: string, value: string): boolean {
  const base = suffixBase(value);
  if (base.length === 0) return false;
  return host.length > base.length + 1 && host.endsWith(`.${base}`);
}

/** A path rule: absolute, no traversal, and `*` only as a trailing whole segment. */
export function isPathRule(value: string): boolean {
  if (!value.startsWith('/')) return false;
  if (CONTROL.test(value)) return false;
  if (value.includes('\\') || value.includes('?') || value.includes('#')) return false;
  if (value.includes('*')) {
    if (!value.endsWith('*')) return false;
    // `/api/*` is a prefix; `/api*` is a typo with two plausible readings.
    if (value.length > 2 && value[value.length - 2] !== '/') return false;
  }
  return !hasDotSegment(value);
}

/**
 * Whether a decoded path has a dot segment, at any depth.
 *
 * A `.` or `..` segment is unsafe whether it arrives whole, percent-encoded or
 * through a mixed spelling such as `%2e.` - decoding to a stable form first is
 * what makes those one case instead of three.
 */
function hasDotSegment(value: string): boolean {
  const normalised = value.replace(/\\/g, '/');
  return normalised.split('/').some((segment) => segment === '.' || segment === '..');
}

/**
 * The path a server resolves is not necessarily the path it was given.
 *
 * A request path is refused when any decoding depth reaches a form that can
 * resolve somewhere other than where it is written - a dot segment, a backslash,
 * a control character - or when it cannot be decoded to a stable form at all.
 *
 * Decoding runs to a fixpoint (bounded): `%252e%252e%252f` is `%2e%2e%2f` after
 * one pass and `../` after two, and a server that decodes twice would resolve
 * the traversal this predicate exists to refuse. A path that still carries a
 * `%` after the last pass is one whose meaning depends on how many times the
 * server decodes it, and that is not a path to authorise.
 */
export function isUnsafeRequestPath(rawPath: string): boolean {
  if (typeof rawPath !== 'string' || !rawPath.startsWith('/')) return true;
  // Control characters anywhere in the request-target are refused: they are
  // how a path smuggles a new header or a new request line, and no payload
  // needs them.
  if (CONTROL.test(rawPath)) return true;

  // Scope judges the route. The query string is data - it is where a pentest
  // payload legitimately lives - so a dot segment or backslash inside a query
  // value is not an unsafe ROUTE, and decoding it here would refuse the very
  // probes this product exists to send (a traversal payload in ?name=...).
  const route = pathOnly(rawPath);
  if (route.includes('\\')) return true;
  if (hasDotSegment(route)) return true;

  let current = route;
  for (let pass = 0; pass < 4; pass += 1) {
    let next: string;
    try {
      next = decodeURIComponent(current);
    } catch {
      // A route the server may decode differently from us is not one to authorise.
      return true;
    }
    if (CONTROL.test(next) || next.includes('\\')) return true;
    if (hasDotSegment(next)) return true;
    if (next === current) break;
    current = next;
  }
  // A route still encoded after the bounded passes has a meaning that depends
  // on the decoder; refuse it. The query is not part of this decision.
  return current.includes('%');
}

/** The path a rule is compared against: the part a server routes on. */
export function pathOnly(rawPath: string): string {
  const query = rawPath.search(/[?#]/);
  return query === -1 ? rawPath : rawPath.slice(0, query);
}

/** Whether a path is covered by one rule. `*` is a prefix, everything else exact. */
export function pathMatchesRule(rule: string, rawPath: string): boolean {
  const path = pathOnly(rawPath);
  if (rule.endsWith('*')) return path.startsWith(rule.slice(0, -1));
  return path === rule;
}
