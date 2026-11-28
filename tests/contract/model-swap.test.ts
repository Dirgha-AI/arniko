/**
 * Model-swap invariance: the test the contract exists to pass.
 *
 * Two judge sets are registered that disagree with each other, in a scan whose
 * verdicts are otherwise fixed by the deterministic layer. Run through both,
 * every consumer-visible field must be identical. Only the recorded provenance
 * may differ: which judges ran, what each said, and how the model layer settled
 * among itself.
 *
 * The provenance is exactly four places, and this file names them:
 *   - `engine.judges`                 which judges were registered
 *   - `finding.judgement.judges`      what each one answered, with hashes
 *   - `finding.judgement.model`       the model layer's own resolved opinion
 *   - `finding.judgement.disagreement` who dissented
 *
 * Everything else — state, severity, confidence, the resolution rule, the
 * evidence, the path, the ids, the counts, the coverage — is contractual and
 * must not move. If this test cannot pass, a consumer's answer depends on which
 * model ran, and the contract is not doing its job.
 */

import { describe, expect, it } from 'vitest';
import { canonicalJson } from '../../src/contract/canonical.js';
import { normaliseScan } from '../../src/contract/normalise.js';
import type { ContractDocument } from '../../src/contract/types.js';
import { contractIssues } from '../../src/contract/validate.js';
import { JudgementProtocol } from '../../src/judge/protocol.js';
import {
  BINDING,
  baseInput,
  fakeBinder,
  INFERRED,
  JUDGE_SET_A,
  JUDGE_SET_B,
  providerReturning,
  REACHABLE,
} from './fixtures.js';

/** The four provenance fields, removed so the rest can be compared. */
function consableView(document: ContractDocument): unknown {
  const copy = structuredClone(document) as unknown as Record<string, unknown>;

  const engine = copy['engine'] as { judges?: unknown };
  delete engine.judges;

  for (const finding of copy['findings'] as Array<{ judgement: Record<string, unknown> }>) {
    delete finding.judgement['judges'];
    delete finding.judgement['model'];
    delete finding.judgement['disagreement'];
  }
  return copy;
}

const protocols = {
  none: () => new JudgementProtocol({ reachability: providerReturning(REACHABLE) }),
  setA: () => new JudgementProtocol({ reachability: providerReturning(REACHABLE), judges: JUDGE_SET_A }),
  setB: () => new JudgementProtocol({ reachability: providerReturning(REACHABLE), judges: JUDGE_SET_B }),
};

describe('swapping the judges changes nothing a consumer sees', () => {
  it('leaves an inferred route and its binding untouched', async () => {
    const inferred = (judges: typeof JUDGE_SET_A) =>
      new JudgementProtocol({
        reachability: providerReturning(INFERRED),
        judges,
        binders: [fakeBinder('binder-1')],
      });

    const withA = await normaliseScan(baseInput({ bindings: [BINDING] }), inferred(JUDGE_SET_A));
    const withB = await normaliseScan(baseInput({ bindings: [BINDING] }), inferred(JUDGE_SET_B));

    expect(canonicalJson(consableView(withB))).toBe(canonicalJson(consableView(withA)));
    expect(canonicalJson(withA.findings[0]?.path)).toBe(canonicalJson(withB.findings[0]?.path));
    expect(withA.findings[0]?.judgement.rule).toBe('graph_reachable_inferred');
    expect(withA.bindings).toEqual(withB.bindings);
  });

  it('produces the same document for two judge sets that disagree with each other', async () => {
    const withA = await normaliseScan(baseInput(), protocols.setA());
    const withB = await normaliseScan(baseInput(), protocols.setB());

    expect(contractIssues(withA)).toEqual([]);
    expect(contractIssues(withB)).toEqual([]);

    // The sets really do disagree: their recorded provenance differs.
    expect(canonicalJson(withA.engine.judges)).not.toBe(canonicalJson(withB.engine.judges));
    expect(canonicalJson(withA.findings[0]?.judgement.model)).not.toBe(
      canonicalJson(withB.findings[0]?.judgement.model),
    );

    // Everything else is byte-identical.
    expect(canonicalJson(consableView(withB))).toBe(canonicalJson(consableView(withA)));
  });

  it('produces the same document with no model judges at all', async () => {
    const withoutModels = await normaliseScan(baseInput(), protocols.none());
    const withA = await normaliseScan(baseInput(), protocols.setA());

    expect(canonicalJson(consableView(withoutModels))).toBe(canonicalJson(consableView(withA)));
    expect(withoutModels.engine.judges.map((judge) => judge.id)).toEqual(['J0']);
    expect(withoutModels.findings[0]?.judgement.model).toEqual({ agreement: 'none', verdict: null, dissent: [] });
  });

  it('keeps state, confidence, rule and evidence fixed while the judges move', async () => {
    const withA = await normaliseScan(baseInput(), protocols.setA());
    const withB = await normaliseScan(baseInput(), protocols.setB());

    for (const index of withA.findings.keys()) {
      const a = withA.findings[index];
      const b = withB.findings[index];
      expect(b?.state).toBe(a?.state);
      expect(b?.judgement.verdict).toBe(a?.judgement.verdict);
      expect(b?.judgement.confidence).toBe(a?.judgement.confidence);
      expect(b?.judgement.rule).toBe(a?.judgement.rule);
      expect(canonicalJson(b?.judgement.evidence)).toBe(canonicalJson(a?.judgement.evidence));
    }
  });

  it('records every judge that ran, with its version, prompt hash and response hash', async () => {
    const document = await normaliseScan(baseInput(), protocols.setB());
    const judges = document.findings[0]?.judgement.judges ?? [];

    expect(judges.map((judge) => judge.id)).toEqual(['J0', 'model-b1', 'model-b2', 'model-b3']);
    for (const judge of judges) {
      expect(judge.version).toBeTypeOf('string');
      expect(judge.promptHash).toMatch(/^sha256:[0-9a-f]{64}$/);
      expect(judge.responseHash).toMatch(/^sha256:[0-9a-f]{64}$/);
    }

    // Rule 2: a model claiming exploitability without proof is discarded, not
    // counted, and the record says why.
    const exploitableClaim = judges.find((judge) => judge.id === 'model-b1');
    expect(exploitableClaim?.discarded).toBe(true);
    expect(exploitableClaim?.discardedReason).toBe('exploitable_without_proof');

    const silent = judges.find((judge) => judge.id === 'model-b2');
    expect(silent?.discarded).toBe(true);
    expect(silent?.discardedReason).toBe('no_citation');
  });
});
