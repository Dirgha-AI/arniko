/**
 * The Binder: a model that proposes call edges, not verdicts.
 *
 * The graph thread measured what happens when you let static name matching fill
 * in unresolved call sites: repo-internal call binding rose from 54.7% to 83.4%,
 * neither of the two missed CVEs was recovered, and one exploitable verdict
 * became ten, at least three of them plainly wrong. A name match is not a call
 * edge.
 *
 * What did work was a model naming one ambiguous binding: five identical
 * `createColumn` methods across five SQL dialect helpers, chosen at runtime.
 * Naming the right one produced a real six-hop route. So a binder proposes an
 * edge as data, the deterministic graph must still find a path through it, and
 * every path that depends on one is marked hop by hop.
 *
 * The invariant: **exploitable always means a route a human can walk.** A path
 * that only exists because a model asserted an edge is `reachable` with
 * inference at most, never `exploitable`, until verification executes.
 */

import { createHash } from 'node:crypto';
import { digest } from '../contract/canonical.js';
import type { Binding, BinderSummary } from '../contract/types.js';

/** A call site static analysis could not resolve to exactly one target. */
export interface UnresolvedCallSite {
  file: string;
  line: number;
  /** The enclosing symbol, when the graph knows it. */
  qualifiedName: string | null;
  /** The name as it appears at the call site. */
  calleeName: string;
}

/** One binding the call site could resolve to. */
export interface CallTarget {
  qualifiedName: string;
  file: string;
  line: number;
}

/**
 * A binder. It answers exactly one question — which of these candidates is the
 * call? — and it answers with data. Nothing it returns is a verdict, and the
 * protocol has no path from its answer to a finding's state except through a
 * graph walk.
 */
export interface Binder {
  readonly id: string;
  readonly version: string;
  /** Digest of the question put to it, so a proposal is re-derivable. */
  readonly promptHash: string;
  bind(site: UnresolvedCallSite, candidates: readonly CallTarget[]): Promise<CallTarget | null>;
}

/** A binder is only asked when a name match would be a guess. */
export function isAmbiguous(candidates: readonly CallTarget[]): boolean {
  return candidates.length > 1;
}

/** `bind_` plus 16 hex characters, derived from the call site and the target. */
export function bindingId(site: UnresolvedCallSite, selected: CallTarget): string {
  const key = [
    site.file,
    site.line,
    site.qualifiedName ?? '',
    site.calleeName,
    selected.qualifiedName,
    selected.file,
    selected.line,
  ].join('\u0000');
  return `bind_${createHash('sha256').update(key, 'utf8').digest('hex').slice(0, 16)}`;
}

/**
 * Records a binder's answer in contract form, with the provenance a route that
 * depends on it needs: who proposed it, at which version, against which prompt,
 * and a digest of the response.
 */
export function recordBinding(
  site: UnresolvedCallSite,
  candidates: readonly CallTarget[],
  selected: CallTarget,
  binder: Binder,
  status: Binding['status'] = 'proposed',
): Binding {
  return {
    id: bindingId(site, selected),
    callSite: { qualifiedName: site.qualifiedName, file: site.file, line: site.line },
    candidatesConsidered: candidates.length,
    selected: { ...selected },
    proposer: {
      id: binder.id,
      version: binder.version,
      promptHash: binder.promptHash,
      responseHash: digest({ site, candidates: [...candidates], selected }),
    },
    status,
  };
}

/**
 * The bindings file a resolution pass writes and a scan reads: the proposals,
 * as data, so a route that depends on one can be re-derived.
 */
export interface BindingsFile {
  readonly schema: 'arniko.bindings/1';
  readonly bindings: Binding[];
}

export function bindingsFile(bindings: readonly Binding[]): BindingsFile {
  return {
    schema: 'arniko.bindings/1',
    bindings: [...bindings].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)),
  };
}

export function binderSummary(binder: Binder): BinderSummary {
  return { id: binder.id, kind: 'model', version: binder.version, promptHash: binder.promptHash };
}
