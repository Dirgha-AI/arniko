/**
 * The four resolution rules, one test each.
 *
 * These run the resolver directly with scripted judge runs and scripted graph
 * answers, so each rule is exercised in isolation rather than through whatever
 * a fixture happens to produce.
 */

import { describe, expect, it } from 'vitest';
import type { Citation, FindingState } from '../../src/contract/types.js';
import { JudgementProtocol } from '../../src/judge/protocol.js';
import { deterministicVerdict, resolveJudgement, type ModelRun } from '../../src/judge/resolver.js';
import { j0Verdict } from '../../src/judge/j0.js';
import type { JudgeInput, ReachabilityResult } from '../../src/judge/types.js';
import { INCONCLUSIVE, REACHABLE, UNREACHABLE, fakeJudge } from '../contract/fixtures.js';

const HASH = `sha256:${'b'.repeat(64)}`;
const CITE: Citation[] = [{ kind: 'file_line', ref: 'src/db.ts:12' }];

function input(overrides: Partial<JudgeInput> = {}): JudgeInput {
  return {
    findingId: 'fnd_0123456789abcdef',
    scanner: 'opengrep',
    rule: 'python.lang.security.audit.sqli',
    severity: 'high',
    title: 'SQL injection',
    message: 'SQL injection: User input concatenated into a query',
    location: { file: 'src/db.ts', line: 12, column: null },
    excerpt: null,
    proof: null,
    exclusion: null,
    unanalysed: null,
    ...overrides,
  };
}

function run(id: string, verdict: FindingState, evidence: Citation[] = CITE): ModelRun {
  return {
    judge: { id, version: `fake-${id}`, promptHash: HASH },
    verdict: { verdict, confidence: 'medium', evidence },
  };
}

const UNAVAILABLE: ReachabilityResult = { status: 'unavailable', reason: 'graph_analysis_unavailable' };

describe('rule 1: J0 vetoes on unreachable', () => {
  it('keeps unreachable when every model judge says otherwise', () => {
    const resolved = resolveJudgement(input(), UNREACHABLE, [
      run('model-1', 'exploitable', [...CITE, { kind: 'graph_node', ref: 'node:9' }]),
      run('model-2', 'reachable'),
    ]);

    expect(resolved.judgement.verdict).toBe('unreachable');
    expect(resolved.judgement.rule).toBe('j0_veto');
    expect(resolved.judgement.confidence).toBe('high');
    expect(resolved.judgement.disagreement?.judges).toEqual(['model-1', 'model-2']);
    // The model layer cannot lift the veto either: its surviving vote is capped
    // at the verdict the analysis supports.
    expect(resolved.judgement.model.agreement).toBe('capped');
    expect(resolved.judgement.model.verdict).toBe('unreachable');
  });

  it('never lets a model vote reach an exclusion without an analysis', () => {
    const resolved = resolveJudgement(input(), UNAVAILABLE, [run('model-1', 'unreachable')]);

    expect(resolved.judgement.verdict).toBe('present');
    expect(resolved.judgement.rule).toBe('scanner_reported');
  });

  it('keeps unreachable when no model judge ran at all', () => {
    const resolved = resolveJudgement(input(), UNREACHABLE, []);
    expect(resolved.judgement.verdict).toBe('unreachable');
    expect(resolved.judgement.model).toEqual({ agreement: 'none', verdict: null, dissent: [] });
  });
});

describe('rule 2: exploitable requires executable proof', () => {
  it('does not grant exploitable from model consensus alone', () => {
    const resolved = resolveJudgement(input(), UNAVAILABLE, [
      run('model-1', 'exploitable'),
      run('model-2', 'exploitable'),
    ]);

    expect(resolved.judgement.verdict).toBe('present');
    const discarded = resolved.judgement.judges.filter((judge) => judge.discarded);
    expect(discarded.map((judge) => judge.id)).toEqual(['model-1', 'model-2']);
    expect(discarded.every((judge) => judge.discardedReason === 'exploitable_without_proof')).toBe(true);
  });

  it('grants exploitable from executable proof, whatever the models say', () => {
    const proof: Citation = { kind: 'executable_proof', ref: 'poc:replay-7' };
    const resolved = resolveJudgement(input({ proof }), UNREACHABLE, [run('model-1', 'present')]);

    expect(resolved.judgement.verdict).toBe('exploitable');
    expect(resolved.judgement.rule).toBe('executable_proof');
    expect(resolved.support).toEqual(proof);
    expect(resolved.judgement.disagreement?.verdict).toBe('present');
  });

  it('caps a model majority that claims more than the evidence supports', () => {
    const resolved = resolveJudgement(input(), UNAVAILABLE, [
      run('model-1', 'reachable'),
      run('model-2', 'reachable'),
      run('model-3', 'present'),
    ]);

    expect(resolved.judgement.verdict).toBe('present');
    expect(resolved.judgement.model.agreement).toBe('capped');
    expect(resolved.judgement.model.verdict).toBe('present');
    // Dissent is against the published verdict: the two judges that wanted to go
    // higher are the dissenting ones, not the judge that was right.
    expect(resolved.judgement.model.dissent).toEqual(['model-1', 'model-2']);
  });
});

describe('rule 3: disagreement lowers, never raises', () => {
  it('settles the model layer on the lower verdict', () => {
    const resolved = resolveJudgement(input(), REACHABLE, [
      run('model-1', 'present'),
      run('model-2', 'present'),
    ]);

    expect(resolved.judgement.model.agreement).toBe('lowered');
    expect(resolved.judgement.model.verdict).toBe('present');
    expect(resolved.judgement.disagreement?.verdict).toBe('present');
    expect(resolved.judgement.disagreement?.judges).toEqual(['model-1', 'model-2']);
    // The state stays what the evidence supports; the dissent is recorded.
    expect(resolved.judgement.verdict).toBe('reachable');
  });

  it('agrees with itself when every judge matches the engine', () => {
    const resolved = resolveJudgement(input(), REACHABLE, [run('model-1', 'reachable')]);
    expect(resolved.judgement.model).toEqual({ agreement: 'unanimous', verdict: 'reachable', dissent: [] });
    expect(resolved.judgement.disagreement).toBeNull();
  });
});

describe('rule 4: a tie is unknown, with the disagreement recorded', () => {
  it('resolves a split model layer to unknown rather than a coin flip', () => {
    const resolved = resolveJudgement(input(), REACHABLE, [
      run('model-1', 'reachable'),
      run('model-2', 'present'),
    ]);

    expect(resolved.judgement.model.agreement).toBe('tie');
    expect(resolved.judgement.model.verdict).toBe('unknown');
    expect(resolved.judgement.model.dissent).toEqual(['model-1', 'model-2']);
    expect(resolved.judgement.verdict).toBe('reachable');
  });
});

describe('a verdict without evidence is not an opinion', () => {
  it('discards a judge that cites nothing', () => {
    const resolved = resolveJudgement(input(), UNAVAILABLE, [run('model-1', 'present', [])]);
    const judge = resolved.judgement.judges.find((record) => record.id === 'model-1');

    expect(judge?.discarded).toBe(true);
    expect(judge?.discardedReason).toBe('no_citation');
    expect(resolved.judgement.model.agreement).toBe('none');
  });

  it('records a judge that throws rather than omitting it', () => {
    const resolved = resolveJudgement(input(), UNAVAILABLE, [
      { judge: { id: 'model-1', version: 'v1', promptHash: HASH }, verdict: null, failure: 'timeout' },
    ]);
    const judge = resolved.judgement.judges.find((record) => record.id === 'model-1');

    expect(judge?.discarded).toBe(true);
    expect(judge?.discardedReason).toBe('judge_failed');
    expect(judge?.responseHash).toMatch(/^sha256:[0-9a-f]{64}$/);
  });
});

describe('the deterministic layer', () => {
  it('marks a policy exclusion not_applicable and names the rule', () => {
    const exclusion: Citation = { kind: 'exclusion_rule', ref: 'policy:exclude-test-fixtures' };
    const resolved = resolveJudgement(input({ exclusion }), UNAVAILABLE, [run('model-1', 'reachable')]);
    expect(resolved.judgement.verdict).toBe('not_applicable');
    expect(resolved.support).toEqual(exclusion);
  });

  it('marks an analysis that could not decide unknown, with the reason', () => {
    const verdict = deterministicVerdict(input(), INCONCLUSIVE);
    expect(verdict.state).toBe('unknown');
    expect(verdict.rule).toBe('unanalysed');
    expect(verdict.support).toEqual({ kind: 'unanalysed', ref: 'inconclusive:dynamic_dispatch' });
  });

  it('produces a path only for a confirmed sink', () => {
    const resolved = resolveJudgement(input(), REACHABLE, []);
    expect(resolved.path?.hops.map((hop) => hop.qualifiedName)).toEqual(['handle_request', 'build_query']);
    expect(resolved.support).toEqual({ kind: 'graph_path', ref: 'analysis-1' });

    const unconfirmed = resolveJudgement(input(), { ...REACHABLE, sinkConfirmed: false } as ReachabilityResult, []);
    expect(unconfirmed.judgement.verdict).toBe('present');
    expect(unconfirmed.path).toBeNull();
  });
});

describe('the protocol works with no model judges', () => {
  it('reports a present finding and a single recorded judge by default', async () => {
    const protocol = new JudgementProtocol();
    const resolved = await protocol.judge(input());

    expect(resolved.judgement.verdict).toBe('present');
    expect(resolved.judgement.judges.map((judge) => judge.id)).toEqual(['J0']);
    expect(protocol.summary()).toEqual([
      { id: 'J0', kind: 'deterministic', version: '0', promptHash: protocol.summary()[0]?.promptHash },
    ]);
  });

  it('treats a graph provider that throws as a broken analysis, not a completed one', async () => {
    const protocol = new JudgementProtocol({
      reachability: {
        id: 'graph-broken',
        version: '1',
        async probe() {
          throw new Error('database is locked');
        },
      },
    });
    const resolved = await protocol.judge(input());

    // The graph was asked and failed. `present` would be a complete-looking
    // answer to a question that was never answered, so the finding is `unknown`
    // with the failure recorded.
    expect(resolved.judgement.verdict).toBe('unknown');
    expect(resolved.judgement.judges[0]?.evidence).toEqual([
      { kind: 'unanalysed', ref: 'graph_failed:reachability_error:database is locked' },
    ]);
  });

  it('runs a model judge that throws and keeps the verdict', async () => {
    const protocol = new JudgementProtocol({
      judges: [
        {
          id: 'model-broken',
          kind: 'model',
          version: 'v1',
          promptHash: HASH,
          async judge() {
            throw new Error('rate limited');
          },
        },
        fakeJudge('model-ok', { verdict: 'present', confidence: 'low', evidence: CITE }),
      ],
    });
    const resolved = await protocol.judge(input());

    expect(resolved.judgement.verdict).toBe('present');
    expect(resolved.judgement.judges.find((judge) => judge.id === 'model-broken')?.discardedReason).toBe(
      'judge_failed',
    );
  });
});

describe('a finding with no code location', () => {
  it('is present with the reason it carries, never unknown', async () => {
    // J0 is the deterministic judge: it reads the graph's answer and nothing
    // else. A probe that says "there is no place to ask about" must not become
    // `unknown`, because `unknown` says the analysis failed and a package
    // advisory never asked it a question.
    const verdict = j0Verdict({
      status: 'not_located',
      reason: 'the finding records no file and line, so no code path can be located or denied',
    });

    expect(verdict.verdict).toBe('present');
    expect(verdict.evidence).toEqual([
      { kind: 'presence_without_location', ref: 'the finding records no file and line, so no code path can be located or denied' },
    ]);
  });

  it('keeps the distinction from a graph that ran and could not answer', () => {
    const inconclusive = j0Verdict({ status: 'inconclusive', analysisId: 'analysis-1', reason: 'the tracer gave up' });
    expect(inconclusive.verdict).toBe('unknown');
  });
});
