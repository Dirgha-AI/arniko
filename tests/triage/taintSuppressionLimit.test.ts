import { describe, expect, it } from 'vitest';
import type { FindingPath } from '../../src/contract/types.js';
import type { TraceResult } from '../../src/graph/types.js';
import { assessTaintSuppressionLimit } from '../../src/triage/taintSuppressionLimit.js';
import type {
  TaintPathEvidence, TaintPathFinding, TaintPathHop, TaintSourceDirective, TaintSourcePoint,
  TaintSuppressionAssessment, TaintSuppressionAssessmentResult, TaintSuppressionRefusal,
} from '../../src/index.js';

const RULE = 'arniko.injection';

/** Independently supplied trace witnesses; this is not an all-source trace fixture. */
function trace(entryFile: string, entryLine: number, evidence: 'taint' | 'callgraph' = 'taint'): TraceResult {
  return {
    state: evidence === 'taint' ? 'exploitable' : 'reachable',
    evidence,
    file: 'src/sink.ts',
    line: 90,
    reason: 'path witness supplied to the admission guard',
    entry: { function: 'handler', file: entryFile, line: entryLine, kind: 'http', detail: 'request' },
    path: [
      { function: 'handler', file: entryFile, line: entryLine, via: 'entry' },
      { function: 'run', file: 'src/sink.ts', line: 90, via: 'sink' },
    ],
  };
}

function witness(result: TraceResult, id = 'fnd_one', rule: string | null = RULE): TaintPathFinding {
  return { ...result, id, rule };
}

function directive(file: string, line: number, rule: string | null = RULE, ref = `${file}:${line}`): TaintSourceDirective {
  return { ref, rule, pathStart: { file, line } };
}

function graphWithMiddle(hop: object): TaintPathFinding {
  const result = trace('src/input.ts', 4);
  return { ...witness(result), path: [result.path[0], hop, result.path[1]] } as TaintPathFinding;
}

describe('assessTaintSuppressionLimit', () => {
  it('consumes the complete guard API through the root public index', async () => {
    const api = await import('../../src/index.js');
    const start: TaintSourcePoint = { file: 'src/input.ts', line: 4 };
    const hops: TaintPathHop[] = [{ ...start, via: 'entry' }, { file: 'src/sink.ts', line: 90, via: 'sink' }];
    const path: TaintPathEvidence = hops;
    const finding: TaintPathFinding = { id: 'fnd_public', rule: RULE, evidence: 'taint', path };
    const sourceDirective: TaintSourceDirective = directive('src/input.ts', 4);

    const result: TaintSuppressionAssessmentResult = api.assessTaintSuppressionLimit([finding], [sourceDirective]);
    const assessment: TaintSuppressionAssessment | undefined = result.assessments[0];
    const refusals: TaintSuppressionRefusal[] = result.refusals;
    expect(api.assessTaintSuppressionLimit).toBe(assessTaintSuppressionLimit);
    expect(assessment).toMatchObject({ status: 'admit', findingId: 'fnd_public' });
    expect(refusals).toEqual([]);
  });

  it('admits only the annotated source path across independently supplied traces', () => {
    const result = assessTaintSuppressionLimit(
      [witness(trace('src/first.ts', 4), 'fnd_first'), witness(trace('src/second.ts', 8), 'fnd_second')],
      [directive('src/first.ts', 4)],
    );

    expect(result.assessments).toHaveLength(2);
    expect(result.assessments[0]).toMatchObject({ status: 'admit', findingId: 'fnd_first', directiveRef: 'src/first.ts:4' });
    expect(result.assessments[1]).toMatchObject({
      status: 'retain',
      findingId: 'fnd_second',
      reason: 'source_path_not_covered',
      pathStart: { file: 'src/second.ts', line: 8 },
    });
  });

  it('does not collapse alternative paths that share a finding id', () => {
    const result = assessTaintSuppressionLimit(
      [witness(trace('src/first.ts', 4), 'fnd_shared'), witness(trace('src/second.ts', 8), 'fnd_shared')],
      [directive('src/second.ts', 8)],
    );

    expect(result.assessments.map((entry) => entry.status)).toEqual(['retain', 'admit']);
  });

  it('enforces rule scope independently at the same path start', () => {
    const result = assessTaintSuppressionLimit(
      [witness(trace('src/input.ts', 4), 'fnd_one', 'rule.one'), witness(trace('src/input.ts', 4), 'fnd_two', 'rule.two')],
      [directive('src/input.ts', 4, 'rule.one')],
    );

    expect(result.assessments.map((entry) => entry.status)).toEqual(['admit', 'retain']);
  });

  it('checks every witness for an explicitly unscoped directive', () => {
    const result = assessTaintSuppressionLimit(
      [witness(trace('src/input.ts', 4), 'fnd_one', 'rule.one'), witness(trace('src/input.ts', 4), 'fnd_two', 'rule.two')],
      [directive('src/input.ts', 4, null)],
    );

    expect(result.assessments.map((entry) => entry.status)).toEqual(['admit', 'admit']);
  });

  it('retains a supported path when no directives are supplied', () => {
    const result = assessTaintSuppressionLimit([witness(trace('src/input.ts', 4))], []);
    expect(result).toMatchObject({ assessments: [{ status: 'retain', reason: 'source_path_not_covered' }], refusals: [] });
  });

  it('accepts a confirmed contract-shaped finding path', () => {
    const path: FindingPath = {
      hops: [
        { qualifiedName: 'handler', file: 'src/input.ts', line: 4, inference: 'static', bindingId: null },
        { qualifiedName: 'run', file: 'src/sink.ts', line: 90, inference: 'static', bindingId: null },
      ],
      sinkConfirmed: true,
      inferredEdges: 0,
    };

    const result = assessTaintSuppressionLimit(
      [{ id: 'fnd_contract', rule: RULE, path }],
      [directive('src/input.ts', 4)],
    );
    expect(result.assessments[0]).toMatchObject({ status: 'admit', findingId: 'fnd_contract' });
  });

  it('does not treat an intermediate hop as the path source', () => {
    const result = assessTaintSuppressionLimit(
      [witness(trace('src/input.ts', 4))],
      [directive('src/sink.ts', 90)],
    );
    expect(result.assessments[0]).toMatchObject({ status: 'retain', reason: 'source_path_not_covered' });
  });

  it.each([
    ['missing coordinates', { function: 'broken', via: 'call' }],
    ['an unknown via', { function: 'broken', file: 'src/middle.ts', line: 8, via: 'teleport' }],
  ])('keeps a graph path with a malformed middle hop unknown: %s', (_name, hop) => {
    const result = assessTaintSuppressionLimit([graphWithMiddle(hop)], [directive('src/input.ts', 4)]);
    expect(result.assessments[0]).toMatchObject({ status: 'unknown', reason: 'path_provenance_incomplete' });
  });

  it('accepts the supported intermediate graph via shapes', () => {
    for (const via of ['call', 'param', 'return', 'assign', 'global'] as const) {
      const result = assessTaintSuppressionLimit([graphWithMiddle({ function: 'middle', file: 'src/middle.ts', line: 8, via })], []);
      expect(result.assessments[0]).toMatchObject({ status: 'retain', pathStart: { file: 'src/input.ts', line: 4 } });
    }
  });

  it('keeps a pathless sink location and taint-labeled strings unknown', () => {
    const finding = {
      ...witness({ ...trace('src/input.ts', 4), path: [] }, 'fnd_pathless'),
      location: { file: 'src/input.ts', line: 4 },
      title: 'taint finding',
      path: null,
    };
    const result = assessTaintSuppressionLimit([finding], [directive('src/input.ts', 4)]);

    expect(result.assessments[0]).toMatchObject({
      status: 'unknown',
      reason: 'path_provenance_missing',
      pathStart: null,
    });
  });

  it.each(['callgraph', 'none'] as const)('keeps %s evidence unknown', (evidence) => {
    const finding = { ...witness(trace('src/input.ts', 4)), evidence };
    const result = assessTaintSuppressionLimit([finding], [directive('src/input.ts', 4)]);
    expect(result.assessments[0]).toMatchObject({ status: 'unknown', reason: 'path_provenance_not_taint' });
  });

  it.each([
    ['an unterminated graph path', { ...witness(trace('src/input.ts', 4)), path: trace('src/input.ts', 4).path.slice(0, 1) }],
    [
      'an unconfirmed contract path',
      {
        id: 'fnd_unconfirmed',
        rule: RULE,
        path: { hops: [{ file: 'src/input.ts', line: 4 }], sinkConfirmed: false },
      },
    ],
    ['a single-hop confirmed contract path', {
      id: 'fnd_single', rule: RULE,
      path: { hops: [{ file: 'src/input.ts', line: 4 }], sinkConfirmed: true },
    }],
  ])('keeps %s unknown', (_name, finding) => {
    const result = assessTaintSuppressionLimit([finding], [directive('src/input.ts', 4)]);
    expect(result.assessments[0]).toMatchObject({ status: 'unknown', reason: 'path_provenance_incomplete' });
  });

  it('keeps conflicting entry and path provenance unknown', () => {
    const finding = { ...witness(trace('src/input.ts', 4)), entry: { file: 'src/other.ts', line: 4 } };
    const result = assessTaintSuppressionLimit([finding], [directive('src/input.ts', 4)]);
    expect(result.assessments[0]).toMatchObject({ status: 'unknown', reason: 'path_provenance_conflict' });
  });

  it('separates malformed-directive refusal from path assessment', () => {
    const malformed = { ref: 'src/input.ts:3', rule: RULE, pathStart: { file: 'src/input.ts', line: 0 } };
    const result = assessTaintSuppressionLimit([witness(trace('src/input.ts', 4))], [malformed]);

    expect(result.assessments[0]).toMatchObject({ status: 'retain' });
    expect(result.refusals).toEqual([
      { status: 'refused', directiveRef: 'src/input.ts:3', reason: 'malformed_source_directive' },
    ]);
  });

  it('does not attest source revision from a stale same-point annotation', () => {
    const staleDirective = { ...directive('src/input.ts', 4), annotationDigest: 'sha256:old' };
    const result = assessTaintSuppressionLimit([witness(trace('src/input.ts', 4))], [staleDirective]);
    expect(result.assessments[0]).toEqual({
      findingId: 'fnd_one', rule: RULE, pathStart: { file: 'src/input.ts', line: 4 },
      status: 'admit', reason: 'source_path_covered', directiveRef: 'src/input.ts:4',
    });
    expect(result.assessments[0]).not.toHaveProperty('revisionAttested');
  });

  it('does not infer source coverage from a directive label', () => {
    const malformed = { ref: 'taint source at src/input.ts:4', rule: RULE } as TaintSourceDirective;
    const result = assessTaintSuppressionLimit([witness(trace('src/input.ts', 4))], [malformed]);

    expect(result.assessments[0]).toMatchObject({ status: 'retain' });
    expect(result.refusals[0]).toMatchObject({ status: 'refused', directiveRef: 'taint source at src/input.ts:4' });
  });

  it('does not invent path equivalence for a directive', () => {
    const result = assessTaintSuppressionLimit(
      [witness(trace('src/input.ts', 4))],
      [directive('./src/input.ts', 4)],
    );
    expect(result.assessments[0]).toMatchObject({ status: 'retain', pathStart: { file: 'src/input.ts', line: 4 } });
  });

  it.each([
    { ref: '', rule: RULE, pathStart: { file: 'src/input.ts', line: 4 } },
    { ref: 'bad-rule', rule: '', pathStart: { file: 'src/input.ts', line: 4 } },
    { ref: 'missing-rule', pathStart: { file: 'src/input.ts', line: 4 } },
  ])('refuses malformed directive ref or rule %#', (malformed) => {
    const result = assessTaintSuppressionLimit([], [malformed as TaintSourceDirective]);
    expect(result.refusals).toHaveLength(1);
    expect(result.refusals[0]).toMatchObject({ status: 'refused', reason: 'malformed_source_directive' });
  });

  it('chooses matching directive provenance deterministically', () => {
    const finding = witness(trace('src/input.ts', 4));
    const first = directive('src/input.ts', 4, RULE, 'z-directive');
    const second = directive('src/input.ts', 4, RULE, 'a-directive');

    const forward = assessTaintSuppressionLimit([finding], [first, second]);
    const reversed = assessTaintSuppressionLimit([finding], [second, first]);
    expect(forward).toEqual(reversed);
    expect(forward.assessments[0]).toMatchObject({ status: 'admit', directiveRef: 'a-directive' });
  });

  it('orders multiple refusals deterministically, including equal refs', () => {
    const malformed = [
      { ref: 'z', rule: '', pathStart: { file: 'z', line: 1 } },
      { ref: 'a', rule: '', pathStart: { file: 'a', line: 1 } },
      { ref: 'a', rule: '', pathStart: { file: 'b', line: 1 } },
      { ref: '', rule: RULE, pathStart: { file: 'n', line: 1 } },
    ] as TaintSourceDirective[];
    const result = assessTaintSuppressionLimit([], malformed);
    expect(result.refusals.map((entry) => entry.directiveRef)).toEqual([null, 'a', 'a', 'z']);
    expect(result).toEqual(assessTaintSuppressionLimit([], [...malformed].reverse()));
  });

  it('does not mutate findings, paths or directives', () => {
    const inputs = { findings: [witness(trace('src/input.ts', 4))], directives: [directive('src/input.ts', 4)] };
    const snapshot = structuredClone(inputs);
    const first = assessTaintSuppressionLimit(inputs.findings, inputs.directives);
    expect(assessTaintSuppressionLimit(inputs.findings, inputs.directives)).toEqual(first);
    expect(inputs).toEqual(snapshot);
  });
});
