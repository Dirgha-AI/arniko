/**
 * `unknown` from a scanner that knows it could not look.
 *
 * Before this seam existed, an adapter had exactly two ways to influence the
 * state: a proof, or an exclusion. Everything else became `present`, so an
 * adapter that knew it had not checked something had no way to say so — and a
 * package with no advisory database would have been reported as a finding at
 * best and as silence at worst.
 */

import { describe, expect, it } from 'vitest';
import { buildContractDocument, normaliseScan } from '../../src/contract/normalise.js';
import type { Citation } from '../../src/contract/types.js';
import { JudgementProtocol } from '../../src/judge/protocol.js';
import type { Judge, JudgeInput, JudgeVerdict } from '../../src/judge/types.js';

const UNANALYSED: Citation = { kind: 'unanalysed', ref: 'no_advisory_database:npm' };

const CITE: Citation[] = [{ kind: 'scanner_output', ref: 'dependencies' }];

class FixedJudge implements Judge {
  readonly kind = 'model' as const;
  readonly version = 'fixed-1';
  readonly promptHash = 'sha256:' + '0'.repeat(64);

  constructor(
    readonly id: string,
    private readonly verdict: JudgeVerdict['verdict'],
  ) {}

  async judge(_input: JudgeInput): Promise<JudgeVerdict> {
    return { verdict: this.verdict, confidence: 'high', evidence: CITE };
  }
}

function dependencyInput(unanalysed: Citation | undefined) {
  return {
    tool: 'dependencies',
    severity: 'info' as const,
    title: 'lodash@4.17.15: no advisory database for this ecosystem',
    description: 'this database holds no npm records',
    message: 'lodash was not checked',
    ruleId: 'no_advisory_database',
    category: 'dependency_unchecked',
    metadata: { ecosystem: 'npm' },
    ...(unanalysed ? { unanalysed } : {}),
  };
}

describe('an unanalysed citation', () => {
  it('makes the finding unknown, with the reason as its evidence', () => {
    const document = buildContractDocument({
      scanId: 'scan-unanalysed',
      status: 'completed',
      findings: [dependencyInput(UNANALYSED)],
      scanners: [{ tool: 'dependencies', status: 'completed', durationMs: 1, findings: 1 }],
    });

    const finding = document.findings[0];
    expect(finding?.state).toBe('unknown');
    expect(finding?.stateSupport).toEqual({ kind: 'unanalysed', ref: 'no_advisory_database:npm' });
    expect(finding?.judgement.rule).toBe('unanalysed');
    expect(document.states.unknown).toBe(1);
  });

  it('is not raised by a model vote, however confident', async () => {
    const protocol = new JudgementProtocol({
      judges: [new FixedJudge('optimist', 'present'), new FixedJudge('optimist-2', 'exploitable')],
    });

    const document = await normaliseScan(
      {
        scanId: 'scan-unanalysed-model',
        status: 'completed',
        findings: [dependencyInput(UNANALYSED)],
        scanners: [{ tool: 'dependencies', status: 'completed', durationMs: 1, findings: 1 }],
      },
      protocol,
    );

    expect(document.findings[0]?.state).toBe('unknown');
    expect(document.findings[0]?.judgement.model.agreement).toBe('capped');
    expect(document.findings[0]?.judgement.model.verdict).toBe('unknown');
  });

  it('leaves a finding that states nothing unchanged', () => {
    const document = buildContractDocument({
      scanId: 'scan-present',
      status: 'completed',
      findings: [dependencyInput(undefined)],
      scanners: [{ tool: 'dependencies', status: 'completed', durationMs: 1, findings: 1 }],
    });
    expect(document.findings[0]?.state).toBe('present');
  });

  it('outranks a reachability probe that never ran', () => {
    // The graph has no route to analyse for a package, so `unknown` must win over
    // the `present` a missing probe would otherwise produce.
    const document = buildContractDocument({
      scanId: 'scan-no-graph',
      status: 'completed',
      findings: [dependencyInput(UNANALYSED)],
      scanners: [{ tool: 'dependencies', status: 'completed', durationMs: 1, findings: 1 }],
    });
    expect(document.findings[0]?.state).toBe('unknown');
  });

  it('still lets a proof win', () => {
    const document = buildContractDocument({
      scanId: 'scan-proof',
      status: 'completed',
      findings: [
        {
          ...dependencyInput(UNANALYSED),
          proof: { kind: 'executable_proof', ref: 'poc:replay-1' },
        },
      ],
      scanners: [{ tool: 'dependencies', status: 'completed', durationMs: 1, findings: 1 }],
    });
    expect(document.findings[0]?.state).toBe('exploitable');
  });
});
