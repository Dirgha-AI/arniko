import { describe, expect, it } from 'vitest';
import {
  CODE_LIFECYCLES,
  CODE_LIFECYCLE_SELECTIONS,
  classifyCodeLifecycle,
  filterCodeLifecycleFindings,
  type CodeLifecycle,
  type CodeLifecycleAssessment, type CodeLifecycleExclusion, type CodeLifecycleFilterResult,
  type CodeLifecycleRefContext, type CodeLifecycleRunContext, type CodeLifecycleSelection,
  type CodeLifecycleTargetContext, type ContractFinding,
} from '../../src/index.js';

export type PackageLifecycleTypeSurface = [
  CodeLifecycle, CodeLifecycleSelection, CodeLifecycleTargetContext, CodeLifecycleRefContext,
  CodeLifecycleRunContext, CodeLifecycleAssessment, CodeLifecycleExclusion, CodeLifecycleFilterResult,
];

describe('package-root code lifecycle API', () => {
  it('exports the vocabulary and classifier', () => {
    expect(CODE_LIFECYCLES).toEqual(['production', 'pre_production', 'unknown']);
    expect(CODE_LIFECYCLE_SELECTIONS).toEqual(['production', 'pre_production']);
    expect(classifyCodeLifecycle({ ref: { kind: 'branch', ref: 'trunk', primary: true } }))
      .toEqual({ lifecycle: 'production', reason: 'explicit_primary_branch' });
  });

  it('retains native confidence, evidence and object identity through the public filter', () => {
    const finding = {
      id: 'fnd_0123456789abcdef',
      scanner: 'native-scanner',
      judgement: { verdict: 'present', confidence: 'high',
        evidence: [{ kind: 'scanner_output', ref: 'nested-evidence' }] },
      state: 'present',
      stateSupport: { kind: 'scanner_output', ref: 'nested-evidence' },
    } as ContractFinding;
    const result = filterCodeLifecycleFindings(
      [finding], { ref: { kind: 'branch', ref: 'trunk', primary: true } }, ['production'],
    );
    expect(result.findings[0]).toBe(finding);
    expect(result.excluded).toEqual([]);
    expect(result.findings[0]?.judgement.confidence).toBe('high');
    expect(result.findings[0]?.judgement.evidence).toBe(finding.judgement.evidence);
    expect(result.findings[0]?.judgement.evidence).toEqual([
      { kind: 'scanner_output', ref: 'nested-evidence' },
    ]);
  });
});
