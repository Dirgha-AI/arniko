/**
 * The state mapping and the receipt chain.
 *
 * The three claims this file pins are the product's, not this module's:
 * a model stays `present` without a path, `reachable` needs a non-empty path,
 * and `exploitable` goes through the proof chokepoint. The receipt test edits a
 * field and expects the hash check to notice.
 */

import { describe, expect, it } from 'vitest';
import { ExploitabilityRequiresProof } from '../../src/verify/state.js';
import type { ProofRecord } from '../../src/verify/types.js';
import { outcomeFor, recordedPath, reviewedFinding } from '../../src/review/outcome.js';
import { sealReceipt, verifyReceipt, decideVerdict, exitCodeFor, renderReceiptMarkdown } from '../../src/review/receipt.js';
import type { Candidate, GraphAnswer, VerifierRecord } from '../../src/review/types.js';
import type { UnsealedReceipt } from '../../src/review/receipt.js';

const candidate: Candidate = {
  id: 'cand_0123456789abcdef',
  producer: 'model',
  origin: 'provider:test-model',
  title: 'SQL built by concatenation',
  message: 'the query is built from request input',
  severity: 'high',
  cwe: 'CWE-89',
  file: 'src/app.ts',
  line: 3,
  quote: '  return db.query(userInput);',
};

const record: VerifierRecord = {
  candidateId: candidate.id,
  decision: 'confirm',
  reason: 'the quote is verbatim at src/app.ts:3',
  quote: {
    file: 'src/app.ts',
    line: 3,
    status: 'verified',
    locatedAt: 3,
    lines: 1,
    match: 'exact',
    syntax: 'aligned',
    reason: 'the quote is verbatim at src/app.ts:3',
  },
  graph: null,
};

function graph(reachable: boolean, pathLength: number): GraphAnswer {
  return {
    provider: 'fake',
    version: '1',
    status: 'analysed',
    analysisId: 'graph_test',
    reachable,
    sinkConfirmed: reachable,
    path: Array.from({ length: pathLength }, (_, index) => ({
      qualifiedName: `f${index}`,
      file: 'src/app.ts',
      line: 2 + index,
      inference: 'static' as const,
      bindingId: null,
    })),
    reason: null,
  };
}

const proof = {
  runId: 'run_1',
  verdict: 'proven',
  reason: 'the assertion failed as expected',
  mechanism: 'function_call',
  cwe: 'CWE-89',
  finding: { file: 'src/app.ts', line: 3 },
  assertion: { id: 'ARNIKO_PROOF:cwe-89:sql-leak', message: 'marker', test: 'proof' },
  execution: {
    backend: 'docker',
    image: 'arniko/proof',
    argv: ['node', 'check.mjs'],
    network: 'none',
    readOnlySourceMount: true,
    memoryLimitMb: 128,
    wallClockLimitMs: 1000,
    exitCode: 1,
    timedOut: false,
    durationMs: 10,
    stdout: '',
    stderr: '',
  },
  startedAt: '2026-12-04T00:00:00.000Z',
  finishedAt: '2026-12-04T00:00:01.000Z',
} satisfies ProofRecord;

describe('outcomeFor', () => {
  it('keeps a model finding at present with no graph answer', () => {
    const outcome = outcomeFor({ candidate, record });
    expect(outcome.state).toBe('present');
    expect(outcome.reason).toContain('no graph was asked');
  });

  it('keeps a model finding at present when the graph has no path', () => {
    const outcome = outcomeFor({ candidate, record: { ...record, graph: graph(false, 0) } });
    expect(outcome.state).toBe('present');
  });

  it('keeps a model finding at present when the graph says reachable with an empty path', () => {
    const outcome = outcomeFor({ candidate, record: { ...record, graph: graph(true, 0) } });
    expect(outcome.state).toBe('present');
    expect(recordedPath(graph(true, 0))).toBeNull();
  });

  it('allows reachable only with a recorded path', () => {
    const outcome = outcomeFor({ candidate, record: { ...record, graph: graph(true, 2) } });
    expect(outcome.state).toBe('reachable');
    expect(outcome.reason).toContain('2 hop');
  });

  it('refuses to make a finding exploitable on a proven record with no execution', () => {
    const malformed = { ...proof, execution: undefined, assertion: undefined } as unknown as ProofRecord;
    expect(() => outcomeFor({ candidate, record, proof: malformed })).toThrow(ExploitabilityRequiresProof);
  });

  it('allows exploitable only with an executed proof', () => {
    const outcome = outcomeFor({ candidate, record, proof });
    expect(outcome.state).toBe('exploitable');
    expect(outcome.proof).toBe('proof:run_1');
  });

  it('leaves a finding present when the proof did not reproduce', () => {
    const notProven = { ...proof, verdict: 'not-reproducible' } as ProofRecord;
    const outcome = outcomeFor({ candidate, record, proof: notProven });
    expect(outcome.state).toBe('present');
    expect(outcome.reason).toContain('did not prove');
  });

  it('returns no finding for a refutation', () => {
    expect(reviewedFinding(candidate, { ...record, decision: 'refute' })).toBeNull();
  });

  it('turns a verified model finding with no graph into present, not unknown', () => {
    const finding = reviewedFinding(candidate, record);
    expect(finding?.state).toBe('present');
    expect(finding?.decision).toBe('confirm');
  });
});

const unsealed: UnsealedReceipt = {
  version: 'arniko.receipt/1',
  change: { base: 'a', head: 'b', dirty: false, files: 1, added: 1, removed: 0, modified: 0 },
  scan: { document: 'arniko.findings/2', sha256: `sha256:${'a'.repeat(64)}`, coverageComplete: true },
  graph: null,
  dependencies: null,
  review: { engine: 'none', available: false, brief: `sha256:${'b'.repeat(64)}`, units: 1, unitsUnreviewed: 0 },
  findings: [],
  refuted: [],
  verdict: 'advisory_unavailable',
  incomplete: ['reviewer:none'],
};

describe('the receipt chain', () => {
  it('seals and verifies', () => {
    const receipt = sealReceipt(unsealed, null);
    const checked = verifyReceipt(JSON.parse(JSON.stringify(receipt)));
    expect(checked.ok).toBe(true);
  });

  it('links to the previous receipt', () => {
    const first = sealReceipt(unsealed, null);
    const second = sealReceipt({ ...unsealed, verdict: 'pass' }, first.chain.digest);
    expect(second.chain.previous).toBe(first.chain.digest);
    expect(second.chain.digest).not.toBe(first.chain.digest);
  });

  it('notices an edited field', () => {
    const receipt = sealReceipt(unsealed, null);
    const tampered = { ...receipt, verdict: 'pass' };
    const checked = verifyReceipt(tampered);
    expect(checked.ok).toBe(false);
    if (!checked.ok) expect(checked.reason).toContain('was edited');
  });

  it('rejects a document with the wrong shape before trusting its hash', () => {
    const checked = verifyReceipt({ version: 'arniko.receipt/1', verdict: 'pass' });
    expect(checked.ok).toBe(false);
    if (!checked.ok) expect(checked.reason).toContain('shape');
  });

  it('renders the digest and the verdict', () => {
    const receipt = sealReceipt(unsealed, null);
    const markdown = renderReceiptMarkdown(receipt);
    expect(markdown).toContain('Verdict: **advisory_unavailable**');
    expect(markdown).toContain(receipt.chain.digest);
  });
});

describe('decideVerdict', () => {
  const scanFinding = { ...reviewedFinding(candidate, record)!, producer: 'scanner' as const, origin: 'opengrep' };

  it('is advisory_unavailable with no reviewer', () => {
    expect(decideVerdict({ available: false, units: 1, unitsUnreviewed: 0, findings: [] })).toBe('advisory_unavailable');
  });

  it('is incomplete when a unit was not opened', () => {
    expect(decideVerdict({ available: true, units: 2, unitsUnreviewed: 1, findings: [] })).toBe('incomplete');
    expect(exitCodeFor('incomplete')).toBe(3);
  });

  it('does not block on a model present at high', () => {
    const model = reviewedFinding(candidate, record);
    expect(decideVerdict({ available: true, units: 1, unitsUnreviewed: 0, findings: [model!] })).toBe('pass');
  });

  it('blocks on a scanner present at high', () => {
    expect(decideVerdict({ available: true, units: 1, unitsUnreviewed: 0, findings: [scanFinding] })).toBe('blocked');
  });

  it('does not pass over an unsettled candidate', () => {
    const unknown = { ...scanFinding, state: 'unknown' as const, decision: 'unknown' as const };
    expect(decideVerdict({ available: true, units: 1, unitsUnreviewed: 0, findings: [unknown] })).toBe('incomplete');
  });

  it('blocks on a recorded path even at low', () => {
    const reachable = { ...scanFinding, state: 'reachable' as const, severity: 'low' as const };
    expect(decideVerdict({ available: true, units: 1, unitsUnreviewed: 0, findings: [reachable] })).toBe('blocked');
  });
});
