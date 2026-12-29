/** A source coordinate already present in supplied path evidence. */
export interface TaintSourcePoint {
  file: string;
  line: number;
}

export interface TaintPathHop extends TaintSourcePoint {
  via?: 'entry' | 'call' | 'param' | 'return' | 'assign' | 'sink' | 'global';
}

export type TaintPathEvidence =
  | readonly TaintPathHop[]
  | { hops: readonly TaintPathHop[]; sinkConfirmed?: boolean };

export interface TaintPathFinding {
  id: string;
  rule: string | null;
  path?: TaintPathEvidence | null;
  entry?: TaintSourcePoint | null;
  evidence?: 'taint' | 'callgraph' | 'none';
}

export interface TaintSourceDirective {
  ref: string;
  rule: string | null;
  pathStart: TaintSourcePoint;
}

interface AssessmentBase {
  findingId: string;
  rule: string | null;
  pathStart: TaintSourcePoint | null;
}

export type TaintSuppressionAssessment =
  | (AssessmentBase & {
      status: 'admit';
      reason: 'source_path_covered';
      pathStart: TaintSourcePoint;
      directiveRef: string;
    })
  | (AssessmentBase & {
      status: 'retain';
      reason: 'source_path_not_covered';
      pathStart: TaintSourcePoint;
    })
  | (AssessmentBase & {
      status: 'unknown';
      reason:
        | 'path_provenance_missing'
        | 'path_provenance_incomplete'
        | 'path_provenance_not_taint'
        | 'path_provenance_conflict';
    });

export interface TaintSuppressionRefusal {
  status: 'refused';
  directiveRef: string | null;
  reason: 'malformed_source_directive';
}

export interface TaintSuppressionAssessmentResult {
  assessments: TaintSuppressionAssessment[];
  refusals: TaintSuppressionRefusal[];
}

type UnknownReason = Extract<TaintSuppressionAssessment, { status: 'unknown' }>['reason'];

type PathRead =
  | { ok: true; pathStart: TaintSourcePoint }
  | { ok: false; reason: UnknownReason };

const GRAPH_VIAS: ReadonlySet<string> = new Set(['entry', 'call', 'param', 'return', 'assign', 'sink', 'global']);

function nonEmpty(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0;
}

function isSourcePoint(value: unknown): value is TaintSourcePoint {
  if (!value || typeof value !== 'object') return false;
  const point = value as Partial<TaintSourcePoint>;
  return nonEmpty(point.file) && typeof point.line === 'number' && Number.isInteger(point.line) && point.line > 0;
}

function samePoint(left: TaintSourcePoint, right: TaintSourcePoint): boolean {
  // Exact coordinates only. Canonicalising aliases here would invent provenance.
  return left.file === right.file && left.line === right.line;
}

function readPathStart(finding: TaintPathFinding): PathRead {
  if (finding.evidence !== undefined && finding.evidence !== 'taint') {
    return { ok: false, reason: 'path_provenance_not_taint' };
  }

  const rawPath: unknown = finding.path;
  if (!rawPath || typeof rawPath !== 'object') return { ok: false, reason: 'path_provenance_missing' };

  const graphPath = Array.isArray(rawPath);
  const hops: unknown = graphPath ? rawPath : (rawPath as { hops?: unknown }).hops;
  if (!Array.isArray(hops) || hops.length === 0) return { ok: false, reason: 'path_provenance_missing' };
  if (hops.length < 2 || !hops.every(isSourcePoint)) return { ok: false, reason: 'path_provenance_incomplete' };

  const pathHops = hops as TaintPathHop[];
  const first = pathHops[0] as TaintPathHop | undefined;
  const last = pathHops[pathHops.length - 1] as TaintPathHop | undefined;
  if (!first || !last) return { ok: false, reason: 'path_provenance_incomplete' };

  if (graphPath) {
    // Every hop must satisfy TraceResult's PathHop shape, not just its endpoints.
    const viasSupported = pathHops.every((hop) => hop.via !== undefined && GRAPH_VIAS.has(hop.via));
    if (!viasSupported || first.via !== 'entry' || last.via !== 'sink') {
      return { ok: false, reason: 'path_provenance_incomplete' };
    }
  } else {
    // FindingPath's structural sink confirmation replaces graph-only hop labels.
    const confirmed = (rawPath as { sinkConfirmed?: unknown }).sinkConfirmed === true;
    const entryOk = first.via === undefined || first.via === 'entry';
    const sinkOk = last.via === undefined || last.via === 'sink';
    if (!confirmed || !entryOk || !sinkOk) return { ok: false, reason: 'path_provenance_incomplete' };
  }

  const pathStart = { file: first.file, line: first.line };
  if (finding.entry !== undefined && finding.entry !== null) {
    if (!isSourcePoint(finding.entry) || !samePoint(finding.entry, pathStart)) {
      return { ok: false, reason: 'path_provenance_conflict' };
    }
  }
  return { ok: true, pathStart };
}

function isSourceDirective(value: unknown): value is TaintSourceDirective {
  if (!value || typeof value !== 'object') return false;
  const candidate = value as Partial<TaintSourceDirective>;
  return (
    nonEmpty(candidate.ref) &&
    (candidate.rule === null || nonEmpty(candidate.rule)) &&
    isSourcePoint(candidate.pathStart)
  );
}

function directiveRef(value: unknown): string | null {
  if (!value || typeof value !== 'object') return null;
  const ref = (value as { ref?: unknown }).ref;
  return nonEmpty(ref) ? ref : null;
}

/**
 * Assess source suppression independently for every supplied path witness.
 *
 * `admit` is admission evidence, not a finding state or a removal instruction.
 * A caller must keep every retained or unknown witness visible. In particular,
 * an admitted witness never covers another witness with the same id or rule.
 */
export function assessTaintSuppressionLimit(
  findings: readonly TaintPathFinding[],
  directives: readonly TaintSourceDirective[],
): TaintSuppressionAssessmentResult {
  const valid: TaintSourceDirective[] = [];
  const refusals: TaintSuppressionRefusal[] = [];
  for (const directive of directives) {
    if (isSourceDirective(directive)) valid.push(directive);
    else refusals.push({ status: 'refused', directiveRef: directiveRef(directive), reason: 'malformed_source_directive' });
  }

  const assessments = findings.map((finding): TaintSuppressionAssessment => {
    const read = readPathStart(finding);
    const base = { findingId: finding.id, rule: finding.rule };
    if (!read.ok) return { ...base, status: 'unknown', reason: read.reason, pathStart: null };

    let matched: TaintSourceDirective | null = null;
    for (const candidate of valid) {
      if (!samePoint(candidate.pathStart, read.pathStart)) continue;
      if (candidate.rule !== null && candidate.rule !== finding.rule) continue;
      if (matched === null || candidate.ref < matched.ref) matched = candidate;
    }

    if (matched) {
      return {
        ...base,
        status: 'admit',
        reason: 'source_path_covered',
        pathStart: read.pathStart,
        directiveRef: matched.ref,
      };
    }
    return { ...base, status: 'retain', reason: 'source_path_not_covered', pathStart: read.pathStart };
  });

  refusals.sort((left, right) => {
    const leftRef = left.directiveRef ?? '';
    const rightRef = right.directiveRef ?? '';
    return leftRef === rightRef ? 0 : leftRef < rightRef ? -1 : 1;
  });
  return { assessments, refusals };
}
