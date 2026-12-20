/**
 * The static-to-dynamic bridge: `link.ts` and `promote.ts`.
 *
 * The cases that matter are the refusals. A proved oracle answer for the
 * same class on some other route must not promote this finding; a linked
 * `not-proved` is `present`, never a clean bill; a linked `inconclusive`
 * is `unknown` with the oracle's own reason. The last block is the
 * regression: the white-box prover in `src/verify/state.ts` still grants
 * `exploitable` on its own complete proof record, and still refuses an
 * incomplete one.
 */

import { describe, expect, it } from 'vitest';
import type { DynamicEvidence, OracleResult } from '../../src/oracle/types.js';
import { linkFinding, type DynamicResultLike, type StaticFinding } from '../../src/verify/dynamic/link.js';
import { promoteFinding, promoteFromLink } from '../../src/verify/dynamic/promote.js';
import { ExploitabilityRequiresProof, stateForRecord, stateForVerdict } from '../../src/verify/state.js';
import type { ProofRecord } from '../../src/verify/types.js';

const evidence = (overrides: Partial<DynamicEvidence> = {}): DynamicEvidence => ({
  oracle: 'canary',
  transcripts: [
    {
      request: { method: 'GET', url: 'http://target/files?path=../../etc/passwd', headers: {} },
      response: { status: 200, headers: {}, bodyDigest: 'sha256:response' },
      evidenceRef: 'evidence:test-1',
    },
  ],
  transcriptDigest: 'sha256:transcripts',
  replayCommand: 'curl -s http://target/files?path=../../etc/passwd',
  scopeVerdicts: [{ decision: 'allow', mandateDigest: 'sha256:mandate' }],
  executedAt: '2026-12-19T00:00:00.000Z',
  ...overrides,
});

const proved = (ev: DynamicEvidence = evidence()): OracleResult => ({ outcome: 'proved', evidence: ev });
const notProved = (ev: DynamicEvidence = evidence()): OracleResult => ({ outcome: 'not-proved', evidence: ev });
const inconclusive = (): OracleResult => ({
  outcome: 'inconclusive',
  reason: 'callback-not-received',
  detail: 'the out-of-band callback never arrived within the window',
});

/** A path-traversal probe against `/files` unless told otherwise. */
const dynamic = (overrides: {
  result?: OracleResult;
  class?: string;
  path?: string;
  provenance?: DynamicResultLike['provenance'];
} = {}): DynamicResultLike => ({
  probe: {
    id: 'probe-files',
    class: overrides.class ?? 'path-traversal',
    oracle: 'canary',
    request: { method: 'GET', path: overrides.path ?? '/files' },
  },
  result: overrides.result ?? proved(),
  ...(overrides.provenance !== undefined ? { provenance: overrides.provenance } : {}),
});

/** The scanner's finding: CWE-22 at `src/files.ts:42`, graph route `/files`. */
const finding = (overrides: Partial<StaticFinding> = {}): StaticFinding => ({
  file: 'src/files.ts',
  line: 42,
  cwe: 'CWE-22',
  route: '/files',
  graphPath: [{ detail: 'express GET /files' }],
  ...overrides,
});

describe('linkFinding', () => {
  it('links on the route the graph recorded', () => {
    const link = linkFinding(finding(), { 'path-traversal': dynamic({ path: '/files?path=../' }) });
    expect(link.linked).toBe(true);
    if (!link.linked) return;
    expect(link.via).toBe('route');
    expect(link.dynamic.probe.request.path).toBe('/files?path=../');
  });

  it('links on the exact file and line named in the provenance', () => {
    // No graph route at all, and a tested route this finding never recorded:
    // only the provenance ties the result to this sink.
    const located = finding({ route: undefined, graphPath: undefined });
    const link = linkFinding(located, new Map([['path-traversal', dynamic({
      path: '/elsewhere',
      provenance: { file: 'src/files.ts', line: 42 },
    })]]));
    expect(link.linked).toBe(true);
    if (!link.linked) return;
    expect(link.via).toBe('location');
  });

  it('never links on class alone: a class match with no route or location match is ambiguous', () => {
    const link = linkFinding(finding(), {
      'path-traversal': dynamic({ path: '/other', provenance: { file: 'src/files.ts', line: 99 } }),
    });
    expect(link.linked).toBe(false);
    if (link.linked) return;
    expect(link.reason).toBe('ambiguous');
    expect(link.detail).toContain('class');
  });

  it('does not link a different class, even on the same route and line', () => {
    const link = linkFinding(finding(), {
      sqli: dynamic({ class: 'sql-injection', provenance: { file: 'src/files.ts', line: 42 } }),
    });
    expect(link.linked).toBe(false);
    if (link.linked) return;
    expect(link.reason).toBe('class-mismatch');
  });

  it('reports that it was never handed a result for the class', () => {
    const link = linkFinding(finding(), {});
    expect(link.linked).toBe(false);
    if (link.linked) return;
    expect(link.reason).toBe('no-dynamic-result');
  });
});

describe('promoteFinding — the dynamic promotion rule', () => {
  it('promotes a linked proved result to exploitable, carrying its evidence', () => {
    const ev = evidence();
    const promotion = promoteFinding(finding(), { 'path-traversal': dynamic({ result: proved(ev) }) });
    expect(promotion.state).toBe('exploitable');
    expect(promotion.linked).toBe(true);
    expect(promotion.outcome).toBe('proved');
    expect(promotion.evidence).toBe(ev);
    expect(promotion.evidence?.transcriptDigest).toBe('sha256:transcripts');
  });

  it('yields present — not a negative claim — for a linked not-proved result', () => {
    const ev = evidence();
    const promotion = promoteFinding(finding(), { 'path-traversal': dynamic({ result: notProved(ev) }) });
    expect(promotion.state).toBe('present');
    expect(promotion.state).not.toBe('unknown');
    expect(promotion.outcome).toBe('not-proved');
    expect(promotion.evidence).toBe(ev);
    expect(promotion.reason).toContain('no dynamic proof');
  });

  it('yields unknown with the oracle reason for a linked inconclusive result', () => {
    const promotion = promoteFinding(finding(), { 'path-traversal': dynamic({ result: inconclusive() }) });
    expect(promotion.state).toBe('unknown');
    expect(promotion.outcome).toBe('inconclusive');
    expect(promotion.oracleReason).toBe('callback-not-received');
    expect(promotion.reason).toBe('the out-of-band callback never arrived within the window');
    expect(promotion.evidence).toBeNull();
  });

  it('promotes nothing on an ambiguous class-only match, even when the result proved', () => {
    // The proved evidence exists and is real; it is simply not tied to this
    // finding. Ambiguous must not promote — that is the whole point of link.ts.
    const promotion = promoteFinding(finding(), {
      'path-traversal': dynamic({ path: '/other', provenance: { file: 'src/other.ts', line: 7 } }),
    });
    expect(promotion.linked).toBe(false);
    expect(promotion.state).toBeNull();
    expect(promotion.evidence).toBeNull();
    expect(promotion.reason).toContain('ambiguous');
    if (promotion.link.linked) throw new Error('an ambiguous link must never be linked');
    expect(promotion.link.reason).toBe('ambiguous');
  });

  it('promoteFromLink applies the same rule to a link decided elsewhere', () => {
    const link = linkFinding(finding(), { 'path-traversal': dynamic({ result: notProved() }) });
    expect(promoteFromLink(link).state).toBe('present');
  });
});

describe('regression: the white-box prove path still owns its own evidence', () => {
  const execution: NonNullable<ProofRecord['execution']> = {
    backend: 'docker',
    image: 'node:24-bookworm-slim',
    argv: [],
    network: 'none',
    readOnlySourceMount: true,
    memoryLimitMb: 512,
    wallClockLimitMs: 60000,
    exitCode: 1,
    timedOut: false,
    durationMs: 10,
    stdout: '',
    stderr: '',
  };

  const provenRecord = (assertion?: ProofRecord['assertion']): ProofRecord => ({
    runId: 'run-whitebox',
    verdict: 'proven',
    reason: 'the check ran, the control passed, and the proof assertion failed',
    mechanism: 'function_call',
    cwe: 'CWE-22',
    finding: { file: 'src/files.ts', line: 42, cwe: 'CWE-22' },
    execution,
    ...(assertion ? { assertion } : {}),
    startedAt: '2026-12-19T00:00:00.000Z',
    finishedAt: '2026-12-19T00:00:01.000Z',
  });

  it('still produces exploitable from a complete proof record, with its assertion', () => {
    const assertion = { id: 'ARNIKO_PROOF:cwe-22:path-traversal', message: 'escaped the root', test: 'proof' };
    const record = provenRecord(assertion);
    expect(stateForRecord(record)).toBe('exploitable');
    expect(record.assertion?.id).toBe(assertion.id);
    expect(stateForVerdict('proven')).toBe('exploitable');
  });

  it('still refuses a proven record with no failing assertion', () => {
    expect(() => stateForRecord(provenRecord())).toThrow(ExploitabilityRequiresProof);
  });

  it('never promotes a not-reproducible white-box record', () => {
    const record = { ...provenRecord(), verdict: 'not-reproducible' as const };
    expect(stateForRecord(record)).toBe('not-reproducible');
  });
});
