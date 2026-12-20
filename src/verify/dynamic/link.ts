/**
 * The bridge from a static finding to a dynamic result — and back.
 *
 * A scan reports a defect at a file and line, under a CWE. A dynamic run
 * reports an oracle's answer about an attack class it actually tried. These
 * are two different vocabularies for what may be the same defect, and this
 * module is the only place that decides they are.
 *
 * The rule is deliberately narrow. A dynamic result links to a finding only
 * when **all** of the following hold:
 *
 * - the attack class matches (the finding's CWE, mapped to a class id, equals
 *   the probe's class), and
 * - **either** the route recorded in the graph path matches the route the
 *   probe actually tested, **or** the probe's provenance names the finding's
 *   exact file and line.
 *
 * A class match with neither a route match nor a location match is
 * `ambiguous`, never a link. Class alone says "a path-traversal was proved
 * somewhere in this target"; it does not say it was proved at this sink, and
 * promoting the finding on that basis would manufacture an `exploitable`
 * the evidence never named. `ambiguous` must not promote state — see
 * `promote.ts`, which enforces that in one place.
 */

import type { AttackProbe, OracleResult } from '../../oracle/types.js';

/** One hop of the graph path recorded for a finding, as the bridge reads it. */
export interface GraphPathHopLike {
  /** Route recorded for this hop, when the graph named one. */
  readonly route?: string | null;
  /** Free-form hop detail, e.g. the entry's `flask GET /files`. */
  readonly detail?: string | null;
  readonly file?: string | null;
  readonly line?: number | null;
  readonly qualifiedName?: string | null;
  readonly function?: string | null;
}

/**
 * The static side of the bridge: a scan finding, plus whatever the graph
 * recorded about how input reaches it. `route`/`entryDetail`/`graphPath` are
 * the graph's own words — this module normalises them, it does not invent a
 * route the graph never recorded.
 */
export interface StaticFinding {
  /** Path relative to the project root, as reported by the scanner. */
  readonly file: string;
  /** 1-based line of the vulnerable sink call. */
  readonly line: number;
  readonly cwe?: string | null;
  /** Explicit attack class id, e.g. `path-traversal`. Wins over the CWE map. */
  readonly class?: string | null;
  /** Scanner category; used as a class id when `class` is absent. */
  readonly category?: string | null;
  readonly rule?: string | null;
  /** Route recorded in the graph path for this finding, when known. */
  readonly route?: string | null;
  /** Entry detail recorded by the graph, e.g. `flask GET /files`. */
  readonly entryDetail?: string | null;
  /** The graph path hops, when the caller has them. */
  readonly graphPath?: readonly GraphPathHopLike[] | null;
}

/**
 * What the probe itself says about where it was aimed. A result whose
 * provenance does not name this finding's file and line has not been tied to
 * this finding by anything but its class.
 */
export interface DynamicProvenance {
  readonly file?: string | null;
  readonly line?: number | null;
  readonly route?: string | null;
}

/**
 * One dynamic result, wrapped with the probe that produced it. The probe
 * carries the two things the link test reads: its class and the route it
 * actually requested (`request.path`).
 */
export interface DynamicResultLike {
  readonly probe: AttackProbe;
  readonly result: OracleResult;
  readonly provenance?: DynamicProvenance | null;
}

/**
 * Dynamic results grouped by attack class, as an engagement produces them.
 * A plain array is also accepted; in every shape the probe's own `class` is
 * authoritative, never the key it happened to be filed under.
 */
export type DynamicResultsByClass =
  | Readonly<Record<string, DynamicResultLike | readonly DynamicResultLike[]>>
  | ReadonlyMap<string, DynamicResultLike | readonly DynamicResultLike[]>
  | readonly DynamicResultLike[];

/** How a link was established. Class alone is never one of these. */
export type LinkVia = 'route' | 'location';

export type LinkFailureReason = 'ambiguous' | 'class-mismatch' | 'no-dynamic-result' | 'unclassed-finding';

/**
 * The link decision. `ambiguous` is a failure: a class match with no route
 * and no location match. It is spelled out so a caller cannot mistake
 * "same class" for "same defect" by accident.
 */
export type LinkResult =
  | { readonly linked: true; readonly dynamic: DynamicResultLike; readonly via: LinkVia; readonly detail: string }
  | { readonly linked: false; readonly reason: LinkFailureReason; readonly detail: string };

/**
 * CWE to attack-class id, for the classes an oracle can actually try.
 * Deliberately short: a CWE with no entry here cannot be classed from its
 * number alone, and the finding must then name its class/category/rule —
 * or honestly fail to link.
 */
export const CLASS_FOR_CWE: Readonly<Record<string, string>> = {
  'CWE-22': 'path-traversal',
  'CWE-89': 'sql-injection',
  'CWE-78': 'command-injection',
  'CWE-95': 'code-injection',
  'CWE-79': 'xss',
  'CWE-918': 'ssrf',
  'CWE-862': 'bola',
  'CWE-863': 'bola',
  'CWE-639': 'bola',
};

const KNOWN_CLASSES: readonly string[] = [...new Set(Object.values(CLASS_FOR_CWE))];

function normaliseClass(value: string): string {
  return value.trim().toLowerCase().replace(/[\s_]+/g, '-');
}

function classFromCwe(cwe: string | null | undefined): string | null {
  if (!cwe) return null;
  const digits = /(?:cwe[-_ ]?)?(\d+)/i.exec(cwe.trim())?.[1];
  if (!digits) return null;
  return CLASS_FOR_CWE[`CWE-${digits}`] ?? null;
}

/**
 * The attack class a finding belongs to, or null when neither its explicit
 * class/category, its CWE, nor its rule names one. This only decides which
 * dynamic results are *candidates*; the route/location test still decides
 * the link, so a class read off a rule id cannot promote anything by itself.
 */
export function attackClassForFinding(finding: StaticFinding): string | null {
  const explicit = finding.class ?? finding.category;
  if (explicit && explicit.trim()) return normaliseClass(explicit);
  const fromCwe = classFromCwe(finding.cwe);
  if (fromCwe) return fromCwe;
  if (finding.rule) {
    const rule = finding.rule.toLowerCase();
    for (const known of KNOWN_CLASSES) {
      if (rule.includes(known)) return known;
    }
  }
  return null;
}

/** `/a/b?x=1#frag`, `http://host/a/b/` and `a/b` all normalise to `/a/b`. */
function normaliseRoute(raw: string): string | null {
  let text = raw.trim();
  if (!text) return null;
  text = text.split('?')[0] ?? text;
  text = text.split('#')[0] ?? text;
  const scheme = text.indexOf('://');
  if (scheme >= 0) {
    const rest = text.slice(scheme + 3);
    const slash = rest.indexOf('/');
    text = slash >= 0 ? rest.slice(slash) : '/';
  }
  if (!text.startsWith('/')) text = `/${text}`;
  text = text.replace(/\/{2,}/g, '/');
  if (text.length > 1) text = text.replace(/\/+$/, '');
  return text || '/';
}

/** Routes the graph recorded for this finding: its own, its entry's, its hops'. */
function graphRoutes(finding: StaticFinding): ReadonlySet<string> {
  const routes = new Set<string>();
  const add = (raw: string | null | undefined): void => {
    if (!raw) return;
    const route = normaliseRoute(raw);
    if (route) routes.add(route);
  };
  const addDetail = (detail: string | null | undefined): void => {
    if (!detail) return;
    for (const token of detail.match(/\/[^\s"']*/g) ?? []) {
      add(token.replace(/[.,;:)]+$/, ''));
    }
  };
  add(finding.route);
  addDetail(finding.entryDetail);
  for (const hop of finding.graphPath ?? []) {
    add(hop.route);
    addDetail(hop.detail);
  }
  return routes;
}

function normaliseFile(file: string): string {
  return file.trim().replace(/\\/g, '/').replace(/^\.\//, '').replace(/^\//, '');
}

function locationMatches(finding: StaticFinding, provenance: DynamicProvenance | null | undefined): boolean {
  if (!provenance) return false;
  const { file, line } = provenance;
  if (typeof file !== 'string' || typeof line !== 'number') return false;
  return normaliseFile(file) === normaliseFile(finding.file) && line === finding.line;
}

function flatten(dynamics: DynamicResultsByClass): DynamicResultLike[] {
  const out: DynamicResultLike[] = [];
  // An explicit predicate: `Array.isArray` does not narrow a `readonly` array
  // out of a union in the false branch, and the else branch would still be the
  // union.
  const isResultArray = (
    value: DynamicResultLike | readonly DynamicResultLike[],
  ): value is readonly DynamicResultLike[] => Array.isArray(value);
  const push = (value: DynamicResultLike | readonly DynamicResultLike[]): void => {
    if (isResultArray(value)) out.push(...value);
    else out.push(value);
  };
  if (dynamics instanceof Map) {
    for (const value of dynamics.values()) push(value);
  } else if (Array.isArray(dynamics)) {
    for (const value of dynamics) out.push(value);
  } else {
    for (const value of Object.values(dynamics)) push(value);
  }
  return out;
}

/**
 * Decide whether a dynamic result and a static finding are the same defect.
 *
 * Same class is necessary and never sufficient. The result links only if the
 * route the graph recorded for the finding is the route the probe tested, or
 * the probe's provenance names the finding's exact file and line. Anything
 * short of that is reported, with the reason, rather than guessed.
 */
export function linkFinding(finding: StaticFinding, dynamics: DynamicResultsByClass): LinkResult {
  const findingClass = attackClassForFinding(finding);
  if (!findingClass) {
    return {
      linked: false,
      reason: 'unclassed-finding',
      detail: `the finding at ${finding.file}:${finding.line} names no attack class (cwe '${finding.cwe ?? '(none)'}', rule '${finding.rule ?? '(none)'}'), so no dynamic result can be tied to it`,
    };
  }

  const all = flatten(dynamics);
  if (all.length === 0) {
    return {
      linked: false,
      reason: 'no-dynamic-result',
      detail: `no dynamic results were supplied for class '${findingClass}'`,
    };
  }

  const candidates = all.filter((candidate) => normaliseClass(candidate.probe.class) === findingClass);
  if (candidates.length === 0) {
    const tried = [...new Set(all.map((candidate) => normaliseClass(candidate.probe.class)))].join(', ');
    return {
      linked: false,
      reason: 'class-mismatch',
      detail: `the finding is class '${findingClass}' but the dynamic results cover ${tried}`,
    };
  }

  const recordedRoutes = graphRoutes(finding);
  for (const dynamic of candidates) {
    const tested = [dynamic.provenance?.route, dynamic.probe.request.path]
      .map((raw) => (raw ? normaliseRoute(raw) : null))
      .filter((route): route is string => route !== null);
    const routeHit = tested.find((route) => recordedRoutes.has(route));
    if (routeHit) {
      return {
        linked: true,
        dynamic,
        via: 'route',
        detail: `class '${findingClass}' and route '${routeHit}' match: the graph recorded that route for ${finding.file}:${finding.line} and probe '${dynamic.probe.id}' tested it`,
      };
    }
    if (locationMatches(finding, dynamic.provenance)) {
      return {
        linked: true,
        dynamic,
        via: 'location',
        detail: `class '${findingClass}' and the probe's provenance names ${finding.file}:${finding.line} exactly`,
      };
    }
  }

  const recorded = recordedRoutes.size > 0 ? [...recordedRoutes].join(', ') : '(none recorded)';
  return {
    linked: false,
    reason: 'ambiguous',
    detail: `${candidates.length} dynamic result(s) match class '${findingClass}' but none tested a route the graph recorded for ${finding.file}:${finding.line} (${recorded}) and none names that file and line in its provenance; a class match alone never links`,
  };
}
