/**
 * Finding classification.
 *
 * `annotateFinding` keeps the normalised `Finding` object intact and adds a
 * `graph` field, so a result stream that already carries `tool`, `severity`,
 * `file`, `line` and `cwe` gains reachability without any other change:
 *
 *   exploitable   a value path from an entry point to the sink was proven
 *   reachable     the sink sits in a function an entry point reaches, but the
 *                 value path is not proven (a constant, a config value, a
 *                 boundary the graph cannot see through)
 *   unreachable   no entry point reaches the function holding the finding, and
 *                 no unresolved call in reachable code could have reached it
 *   not_modelled  the graph has no sink kind for this weakness class, so no
 *                 path was analysed and reachability does not apply
 *   not_analysed  the graph cannot answer — unsupported file, unparsed line,
 *                 no entry points discovered, or an unresolved call naming it
 *
 * The reason string always says which of those it is and why.
 */

import type { PathHop, ReachState, TraceResult } from './types.js';
import { stateLabel, Tracer } from './trace.js';

export interface FindingLike {
  file?: string;
  line?: number;
  cwe?: unknown;
  [key: string]: unknown;
}

export interface GraphAnnotation {
  state: ReachState;
  label: string;
  evidence: 'taint' | 'callgraph' | 'none';
  reason: string;
  sink?: TraceResult['sink'];
  entry?: TraceResult['entry'];
  path: PathHop[];
}

export type AnnotatedFinding<T extends FindingLike> = T & { graph: GraphAnnotation };

export function annotateFinding<T extends FindingLike>(tracer: Tracer, finding: T): AnnotatedFinding<T> {
  if (typeof finding.file !== 'string' || typeof finding.line !== 'number' || !Number.isFinite(finding.line)) {
    return {
      ...finding,
      graph: {
        state: 'not_analysed',
        label: stateLabel('not_analysed'),
        evidence: 'none',
        reason: 'unknown: the finding carries no file and line, so there is nothing to locate in the graph',
        path: [],
      },
    };
  }
  const result = tracer.trace({ file: finding.file, line: finding.line, cwe: finding.cwe });
  return {
    ...finding,
    graph: {
      state: result.state,
      label: stateLabel(result.state),
      evidence: result.evidence,
      reason: result.reason,
      sink: result.sink,
      entry: result.entry,
      path: result.path,
    },
  };
}

export function annotateFindings<T extends FindingLike>(tracer: Tracer, findings: T[]): AnnotatedFinding<T>[] {
  return findings.map((finding) => annotateFinding(tracer, finding));
}

export interface StateSummary {
  totals: Record<ReachState, number>;
  withPath: number;
  total: number;
}

export function summarize(annotated: Array<{ graph: GraphAnnotation }>): StateSummary {
  const totals: Record<ReachState, number> = {
    exploitable: 0,
    reachable: 0,
    unreachable: 0,
    not_modelled: 0,
    not_analysed: 0,
  };
  for (const finding of annotated) totals[finding.graph.state] += 1;
  return {
    totals,
    withPath: annotated.filter((f) => f.graph.path.length > 0).length,
    total: annotated.length,
  };
}
