/**
 * The Binder: edges, not verdicts.
 *
 * The graph thread measured the alternative. Letting static name matching fill
 * in unresolved call sites lifted repo-internal binding from 54.7% to 83.4%,
 * recovered neither missed CVE, and turned one exploitable verdict into ten —
 * at least three of them wrong. A name match is not a call edge.
 *
 * So a binder proposes an edge as data, the graph must walk a route through it,
 * and the route records which hops came from a proposal. These tests hold that
 * line: an inferred route is `reachable` with inference at most, never
 * `exploitable`, and every inferred hop names a binding that is in the document.
 */

import { describe, expect, it } from 'vitest';
import { normaliseScan } from '../../src/contract/normalise.js';
import { contractIssues } from '../../src/contract/validate.js';
import type { ContractDocument } from '../../src/contract/types.js';
import { JudgementProtocol } from '../../src/judge/protocol.js';
import { bindingId, bindingsFile, isAmbiguous, recordBinding } from '../../src/judge/binder.js';
import {
  BINDING,
  baseInput,
  fakeBinder,
  fakeJudge,
  INFERRED,
  INFERRED_CANDIDATES,
  INFERRED_SITE,
  providerReturning,
  REACHABLE,
} from '../contract/fixtures.js';

const inferredDocument = (options: { judges?: Parameters<typeof fakeJudge>[1][] } = {}) =>
  normaliseScan(
    baseInput({ bindings: [BINDING] }),
    new JudgementProtocol({
      reachability: providerReturning(INFERRED),
      binders: [fakeBinder('binder-1')],
      judges: (options.judges ?? []).map((verdict, index) => fakeJudge(`model-${index + 1}`, verdict)),
    }),
  );

describe('a binding is data with provenance', () => {
  it('is only asked when a name match would be a guess', () => {
    expect(isAmbiguous([])).toBe(false);
    expect(isAmbiguous([INFERRED_CANDIDATES[0] as (typeof INFERRED_CANDIDATES)[number]])).toBe(false);
    expect(isAmbiguous(INFERRED_CANDIDATES)).toBe(true);
  });

  it('derives its id from the call site and the target, so two scans agree', () => {
    const first = bindingId(INFERRED_SITE, INFERRED_CANDIDATES[0] as (typeof INFERRED_CANDIDATES)[number]);
    const second = bindingId(INFERRED_SITE, INFERRED_CANDIDATES[1] as (typeof INFERRED_CANDIDATES)[number]);

    expect(first).toMatch(/^bind_[0-9a-f]{16}$/);
    expect(first).toBe(BINDING.id);
    expect(second).not.toBe(first);
  });

  it('records who proposed it, how many candidates there were, and a digest of the answer', () => {
    expect(BINDING.candidatesConsidered).toBe(3);
    expect(BINDING.selected).toEqual({
      qualifiedName: 'PostgresDialect.createColumn',
      file: 'src/dialect/postgres.ts',
      line: 18,
    });
    expect(BINDING.proposer.id).toBe('binder-1');
    expect(BINDING.proposer.promptHash).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(BINDING.proposer.responseHash).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(BINDING.status).toBe('proposed');
  });

  it('writes a bindings file sorted by id', () => {
    const other = recordBinding(
      INFERRED_SITE,
      INFERRED_CANDIDATES,
      INFERRED_CANDIDATES[2] as (typeof INFERRED_CANDIDATES)[number],
      fakeBinder('binder-2'),
    );
    const file = bindingsFile([other, BINDING]);

    expect(file.schema).toBe('arniko.bindings/1');
    expect(file.bindings.map((binding) => binding.id)).toEqual([BINDING.id, other.id].sort());
  });
});

describe('an inferred route', () => {
  it('is reachable with inference, at lower confidence, and says so in the rule', async () => {
    const document = await inferredDocument();
    const finding = document.findings[0] as NonNullable<ContractDocument['findings'][0]>;

    expect(finding.state).toBe('reachable');
    expect(finding.judgement.rule).toBe('graph_reachable_inferred');
    expect(finding.judgement.confidence).toBe('low');
    expect(finding.path?.inferredEdges).toBe(1);
    expect(finding.path?.hops.map((hop) => hop.inference)).toEqual(['static', 'inferred', 'static']);
    expect(finding.path?.hops[1]?.bindingId).toBe(BINDING.id);
  });

  it('is never exploitable, even when every model judge says it is', async () => {
    const document = await inferredDocument({
      judges: [
        { verdict: 'exploitable', confidence: 'high', evidence: [{ kind: 'graph_node', ref: 'node:9' }] },
        { verdict: 'exploitable', confidence: 'high', evidence: [{ kind: 'graph_node', ref: 'node:9' }] },
      ],
    });
    const finding = document.findings[0] as NonNullable<ContractDocument['findings'][0]>;

    expect(finding.state).toBe('reachable');
    expect(finding.stateSupport.kind).toBe('graph_path');
    expect(finding.judgement.judges.filter((judge) => judge.discarded)).toHaveLength(2);
    expect(contractIssues(document)).toEqual([]);
  });

  it('records the binders registered for the run', async () => {
    const document = await inferredDocument();
    expect(document.engine.binders.map((binder) => binder.id)).toEqual(['binder-1']);
  });

  it('keeps the document identical when the judge set changes', async () => {
    const withJudges = await inferredDocument({
      judges: [{ verdict: 'present', confidence: 'low', evidence: [{ kind: 'file_line', ref: 'src/db.ts:12' }] }],
    });
    const without = await inferredDocument();

    expect(withJudges.findings[0]?.path).toEqual(without.findings[0]?.path);
    expect(withJudges.findings[0]?.state).toBe(without.findings[0]?.state);
    expect(withJudges.bindings).toEqual(without.bindings);
  });

  it('is a path a reader can walk, distinct from a static one', async () => {
    const staticDocument = await normaliseScan(
      baseInput(),
      new JudgementProtocol({ reachability: providerReturning(REACHABLE) }),
    );
    const staticFinding = staticDocument.findings[0] as NonNullable<ContractDocument['findings'][0]>;
    expect(staticFinding.judgement.rule).toBe('graph_reachable');
    expect(staticFinding.judgement.confidence).toBe('medium');
    expect(staticFinding.path?.inferredEdges).toBe(0);
  });
});

describe('the document refuses an unverifiable inference', () => {
  it('rejects an inferred hop that names no binding', async () => {
    const document = await inferredDocument();
    const broken = structuredClone(document) as unknown as ContractDocument;
    const hop = broken.findings[0]?.path?.hops[1];
    if (hop) hop.bindingId = null;

    // The schema rejects this before the semantic pass runs: an inferred hop
    // with a null bindingId fails the hop's own allOf.
    expect(contractIssues(broken)).not.toEqual([]);
  });

  it('rejects an inferred hop whose binding is not in the document', async () => {
    const document = await inferredDocument();
    const broken = structuredClone(document) as unknown as ContractDocument;
    broken.bindings = [];

    expect(contractIssues(broken).join('\n')).toContain('not in the bindings list');
  });

  it('rejects a binding whose proposer is not a registered binder', async () => {
    const document = await inferredDocument();
    const broken = structuredClone(document) as unknown as ContractDocument;
    broken.engine.binders = [];

    expect(contractIssues(broken).join('\n')).toContain('is not among the registered binders');
    expect(contractIssues(broken).join('\n')).toContain('must record the binders that proposed them');
  });

  it('rejects an inferredEdges count that does not match the hops', async () => {
    const document = await inferredDocument();
    const broken = structuredClone(document) as unknown as ContractDocument;
    if (broken.findings[0]?.path) broken.findings[0].path.inferredEdges = 0;

    expect(contractIssues(broken).join('\n')).toContain('does not match 1 inferred hops');
  });
});
