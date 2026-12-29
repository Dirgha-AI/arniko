import { describe, expect, it } from 'vitest';
import type {
  ContractFinding,
  PresentFinding,
  UnknownFinding,
} from '../../src/contract/types.js';
import {
  classifyCodeLifecycle,
  filterCodeLifecycleFindings,
  type CodeLifecycleRefContext,
  type CodeLifecycleRunContext,
} from '../../src/triage/codeLifecycle.js';

function run(ref: CodeLifecycleRefContext | null): CodeLifecycleRunContext {
  return { ref };
}

function invalidRun(value: unknown): CodeLifecycleRunContext {
  return value as CodeLifecycleRunContext;
}

function presentFinding(id = 'fnd_0123456789abcdef'): PresentFinding {
  return {
    id,
    scanner: 'native-scanner',
    rule: 'first-party-rule',
    severity: 'high',
    title: 'Observed issue',
    message: 'The scanner evidence is retained.',
    location: null,
    path: null,
    excerpt: null,
    remediation: null,
    cwe: null,
    owasp: null,
    category: 'security',
    ruleSource: { id: 'local', origin: 'first-party', licence: 'Apache-2.0', redistributable: true, commercialUse: true, ref: 'rules/local.yml' },
    ruleSources: [{ id: 'local', origin: 'first-party', licence: 'Apache-2.0', redistributable: true, commercialUse: true, ref: 'rules/local.yml' }],
    fixes: [{ remediationClass: 'upgrade', fixedVersion: '2.0.0', firstPatched: '2.0.0',
      upgradePath: [{ from: '1.0.0', to: '2.0.0', delta: 'major', satisfiesDeclaredRange: true }],
      remediation: 'Upgrade to 2.0.0', acceptanceReference: 'local-fix-1', scope: 'runtime',
      devOnly: false, direct: true, declaredRange: '^1.0.0', satisfiesDeclaredRange: false }],
    judgement: {
      verdict: 'present',
      confidence: 'high',
      rule: 'scanner_reported',
      evidence: [{ kind: 'scanner_output', ref: 'run-1:rule-1' }, { kind: 'scanner_output', ref: 'nested-evidence' }],
      model: { agreement: 'none', verdict: null, dissent: [] },
      disagreement: null,
      judges: [],
    },
    suppression: null,
    state: 'present',
    stateSupport: { kind: 'scanner_output', ref: 'run-1:rule-1' },
  };
}

function unknownFinding(): UnknownFinding {
  return {
    ...presentFinding('fnd_fedcba9876543210'),
    judgement: {
      verdict: 'unknown',
      confidence: 'low',
      rule: 'unanalysed',
      evidence: [{ kind: 'unanalysed', ref: 'execution_not_attempted' }],
      model: { agreement: 'none', verdict: null, dissent: [] },
      disagreement: null,
      judges: [],
    },
    state: 'unknown',
    stateSupport: { kind: 'unanalysed', ref: 'execution_not_attempted' },
  };
}

describe('classifyCodeLifecycle', () => {
  it('classifies only an explicitly primary branch as production', () => {
    expect(classifyCodeLifecycle(run({ kind: 'branch', ref: 'trunk', primary: true }))).toEqual({
      lifecycle: 'production',
      reason: 'explicit_primary_branch',
    });
  });

  it('does not infer production from a conventional branch name', () => {
    expect(classifyCodeLifecycle(run({ kind: 'branch', ref: 'main', primary: false }))).toEqual({
      lifecycle: 'unknown',
      reason: 'non_primary_branch',
    });
    expect(classifyCodeLifecycle(run({ kind: 'branch', ref: 'main' }))).toEqual({
      lifecycle: 'unknown',
      reason: 'missing_primary_flag',
    });
  });

  it('classifies a change request as pre-production without requiring a target', () => {
    expect(classifyCodeLifecycle(run({ kind: 'change_request', ref: 'refs/changes/17' }))).toEqual({
      lifecycle: 'pre_production',
      reason: 'change_request',
    });
  });

  it('gives change-request scope priority over primary labels and a primary target', () => {
    expect(classifyCodeLifecycle(run({
      kind: 'change_request',
      ref: 'refs/changes/18',
      primary: true,
      target: { kind: 'branch', ref: 'main', primary: true },
    }))).toEqual({ lifecycle: 'pre_production', reason: 'change_request' });
  });

  it.each(['tag', 'commit', 'other'] as const)('keeps a %s ref unknown even when labelled primary', (kind) => {
    expect(classifyCodeLifecycle(run({ kind, ref: 'release-1', primary: true }))).toEqual({
      lifecycle: 'unknown',
      reason: 'unsupported_ref_kind',
    });
  });

  it.each([
    [undefined, 'missing_run_context'],
    [null, 'missing_run_context'],
    [{}, 'missing_ref'],
    [{ ref: null }, 'missing_ref'],
    [{ ref: 'main' }, 'invalid_ref_context'],
    ['invalid-run', 'invalid_run_context'],
    [42, 'invalid_run_context'],
  ])('gives missing or invalid context an explicit reason', (context, reason) => {
    expect(classifyCodeLifecycle(context as CodeLifecycleRunContext | null | undefined)).toEqual({
      lifecycle: 'unknown',
      reason,
    });
  });

  it.each([
    [{ ref: { kind: 'branch', ref: '', primary: true } }, 'invalid_ref_name'],
    [{ ref: { kind: 'branch', ref: '   ', primary: true } }, 'invalid_ref_name'],
    [{ ref: { kind: 'branch', ref: 42, primary: true } }, 'invalid_ref_name'],
    [{ ref: { kind: 'branch', ref: 'main', primary: 'yes' } }, 'invalid_primary_flag'],
    [{ ref: { kind: 'future', ref: 'main', primary: true } }, 'unsupported_ref_kind'],
    [{ ref: { ref: 'main', primary: true } }, 'invalid_ref_context'],
    [{ ref: { kind: 42, ref: 'main', primary: true } }, 'invalid_ref_context'],
    [{ ref: { kind: 'branch', ref: 'main', primary: true, target: null } }, 'conflicting_ref_scope'],
  ])('refuses malformed ref data instead of defaulting it', (context, reason) => {
    expect(classifyCodeLifecycle(invalidRun(context))).toEqual({ lifecycle: 'unknown', reason });
  });

  it('accepts a change request whose omitted target is explicitly null', () => {
    expect(classifyCodeLifecycle(run({ kind: 'change_request', ref: 'refs/changes/19', target: null })))
      .toEqual({ lifecycle: 'pre_production', reason: 'change_request' });
  });

  it.each([
    [{ kind: 'branch', ref: 'main', primary: 'yes' }, 'invalid_change_request_target'],
    [{ kind: 'change_request', ref: 'main', primary: true }, 'conflicting_change_request_target'],
    [{ kind: 'tag', ref: 'release-1', primary: true }, 'conflicting_change_request_target'],
  ])('handles an invalid or conflicting change-request target', (target, reason) => {
    const context = invalidRun({
      ref: { kind: 'change_request', ref: 'refs/changes/19', target },
    });
    expect(classifyCodeLifecycle(context)).toEqual({ lifecycle: 'unknown', reason });
  });
});

describe('filterCodeLifecycleFindings', () => {
  it('returns original findings for a selected lifecycle, including duplicate selections', () => {
    const present = presentFinding();
    const unknown = unknownFinding();
    const findings: ContractFinding[] = [present, unknown];
    const before = structuredClone(findings);

    const result = filterCodeLifecycleFindings(
      findings,
      run({ kind: 'branch', ref: 'trunk', primary: true }),
      ['production', 'production'],
    );

    expect(result.findings).toHaveLength(2);
    expect(result.findings[0]).toBe(present);
    expect(result.findings[1]).toBe(unknown);
    expect(result.excluded).toEqual([]);
    expect(findings).toEqual(before);
    expect(present.stateSupport).toEqual({ kind: 'scanner_output', ref: 'run-1:rule-1' });
    expect(unknown.stateSupport).toEqual({ kind: 'unanalysed', ref: 'execution_not_attempted' });
    expect(present.scanner).toBe('native-scanner');
    expect(present).toEqual(before[0]);
    expect(unknown).toEqual(before[1]);
    for (const field of ['ruleSource', 'ruleSources', 'fixes', 'judgement'] as const) {
      expect(result.findings[0]?.[field]).toBe(present[field]);
    }
    expect(result.findings[0]?.judgement.evidence[0]).toBe(present.judgement.evidence[0]);
    expect(result.findings[0]?.judgement.confidence).toBe('high');
  });

  it('filters production out of a pre-production-only selection with a reason', () => {
    const finding = presentFinding();
    const result = filterCodeLifecycleFindings(
      [finding],
      run({ kind: 'branch', ref: 'trunk', primary: true }),
      ['pre_production'],
    );
    expect(result.findings).toEqual([]);
    expect(result.excluded).toEqual([{
      finding,
      lifecycle: 'production',
      reason: 'lifecycle_not_selected',
    }]);
    expect(result.excluded[0]?.finding).toBe(finding);
  });

  it('filters pre-production out of a production-only selection', () => {
    const finding = presentFinding();
    const result = filterCodeLifecycleFindings(
      [finding],
      run({ kind: 'change_request', ref: 'refs/changes/20' }),
      ['production'],
    );
    expect(result.findings).toEqual([]);
    expect(result.excluded).toEqual([{
      finding,
      lifecycle: 'pre_production',
      reason: 'lifecycle_not_selected',
    }]);
  });

  it.each([
    { kind: 'branch', ref: 'trunk', primary: true },
    { kind: 'change_request', ref: 'refs/changes/21' },
  ] as const)('retains $kind when both lifecycles are selected', (ref) => {
    const finding = presentFinding();
    expect(filterCodeLifecycleFindings([finding], run(ref), ['production', 'pre_production']).findings)
      .toEqual([finding]);
  });

  it('honours an empty selection rather than defaulting to either lifecycle', () => {
    const finding = presentFinding();
    const result = filterCodeLifecycleFindings(
      [finding],
      run({ kind: 'branch', ref: 'trunk', primary: true }),
      [],
    );
    expect(result.findings).toEqual([]);
    expect(result.excluded[0]?.reason).toBe('lifecycle_not_selected');
  });

  it.each([
    [run({ kind: 'branch', ref: 'trunk', primary: true }), 'production', 'explicit_primary_branch'],
    [invalidRun('bad'), 'unknown', 'invalid_run_context'],
    [undefined, 'unknown', 'missing_run_context'],
  ])('returns an assessment and empty projections %#', (context, lifecycle, reason) => {
    expect(filterCodeLifecycleFindings([], context, ['production', 'pre_production'])).toEqual({
      assessment: { lifecycle, reason },
      findings: [],
      excluded: [],
    });
  });

  it.each([null, 'production', {}, ['unknown'], ['production', 1]])
    ('rejects invalid selection %# without classifying missing context', (selected) => {
      expect(() => filterCodeLifecycleFindings([], undefined, selected as unknown as ['production']))
        .toThrow(TypeError);
    });

  it.each([
    { selected: new Array(1) }, { selected: ['production', ,] }, { selected: ['production', , 'production'] },
  ])('rejects sparse selection %# on empty findings and before other reads', ({ selected }) => {
      const malformed = selected as unknown as ['production'];
      expect(() => filterCodeLifecycleFindings([], undefined, malformed)).toThrow(TypeError);
      const unreadable = new Proxy({}, { get: () => { throw new Error('read before validation'); } });
      expect(() => filterCodeLifecycleFindings(
        unreadable as unknown as ContractFinding[], unreadable as unknown as CodeLifecycleRunContext, malformed,
      )).toThrow(TypeError);
    });

  it('validates selection before reading context or findings', () => {
    const unreadable = new Proxy({}, { get: () => { throw new Error('read before validation'); } });
    expect(() => filterCodeLifecycleFindings(
      unreadable as unknown as ContractFinding[], undefined,
      unreadable as unknown as ['production'],
    )).toThrow(TypeError);
  });

  it('excludes unknown context with the classification reason, even when both lifecycles are selected', () => {
    const finding = presentFinding();
    const result = filterCodeLifecycleFindings(
      [finding],
      run({ kind: 'branch', ref: 'feature/lifecycle', primary: false }),
      ['production', 'pre_production'],
    );
    expect(result.findings).toEqual([]);
    expect(result.excluded).toEqual([{
      finding,
      lifecycle: 'unknown',
      reason: 'non_primary_branch',
    }]);
  });

  it('keeps exclusion order and finding/source identity across repeated calls', () => {
    const findings: ContractFinding[] = [presentFinding(), unknownFinding(), presentFinding('fnd_1111111111111111')];
    const excluded = () => filterCodeLifecycleFindings(
      findings, run({ kind: 'tag', ref: 'release-1', primary: true }), ['production', 'pre_production'],
    );
    const first = excluded();
    expect(first).toEqual(excluded());
    expect(first.findings).toEqual([]);
    expect(first.excluded.map(({ finding }) => finding)).toEqual(findings);
    expect(first.excluded.every(({ reason }) => reason === 'unsupported_ref_kind')).toBe(true);
    findings.forEach((finding, index) => {
      const retained = first.excluded[index]?.finding;
      expect(retained).toBe(finding);
      if (!retained) throw new Error('exclusion order lost the original finding');
      expect(retained.ruleSource).toBe(finding.ruleSource);
      expect(retained.ruleSources).toBe(finding.ruleSources);
      expect(retained.fixes).toBe(finding.fixes);
      expect(retained.judgement).toBe(finding.judgement);
      expect(retained.stateSupport).toBe(finding.stateSupport);
    });
    expect(first.excluded[0]?.finding.judgement.evidence).toBe(findings[0]?.judgement.evidence);
    expect(first.excluded[1]?.finding.judgement.confidence).toBe('low');
  });

});
