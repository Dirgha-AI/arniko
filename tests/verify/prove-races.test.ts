/**
 * Proof-layer races: who a proof attaches to when completions interleave.
 *
 * These are fake-executor unit tests, driven through the `ProveOptions.verify`
 * seam (`src/verify/prove.ts:48`, the same seam `prove.test.ts` uses). No
 * container runs here: the scheduling and attachment policy in
 * `proveScanFindings` is executor-independent, and the real container path has
 * its own suite (`verifier.e2e.test.ts`). Every fake below is a set of
 * pre-created deferreds, so a test decides the completion order exactly —
 * including orders the current sequential loop cannot produce (R1), which is
 * the point: the tests pin that attachment follows the finding being proved,
 * not the order proofs happen to finish in.
 *
 * Execution model under test (`src/verify/prove.ts`):
 * - Scheduling: one `for...of` loop (prove.ts:143) awaiting the provider probe
 *   (:155) and then the verifier (:194) per finding. Concurrency 1, no pool.
 *   The only production caller (`src/cli.ts:1441`) awaits the whole pass
 *   before building the contract document from the same finding objects.
 * - Attachment: synchronously after the await, epoch gate first
 *   (prove.ts:233-247) and then the verdict, by loop-variable object
 *   reference (`finding.proof = ...`, prove.ts:242). A per-finding generation
 *   is minted at pass invocation (:137-141) into a module-private WeakMap
 *   (:81) — never a field on the finding — and an attempt that finishes after
 *   a newer pass over its finding was invoked is `superseded`: it attaches
 *   nothing and lands in no verdict bucket. No finding id or file:line key
 *   is consulted.
 * - Timeout: `timeoutMs` is only forwarded (prove.ts:45,197). The deadline
 *   lives in the sandbox (`src/verify/sandbox.ts:87` execFile timeout +
 *   SIGKILL, :286-288 container kill) and a timeout becomes an `inconclusive`
 *   record (`src/verify/verifier.ts:87-91`). `prove.ts` imposes no deadline
 *   of its own on a hanging executor, and takes no cancellation signal.
 * - Crash: the real verifier maps container failures to `inconclusive`
 *   records (verifier.ts:250-277) per the `Verifier` contract ("Never throws
 *   for a finding it cannot verify", `src/verify/types.ts`). `prove.ts` now
 *   catches per finding, mirroring `src/benchmark/proof.ts`: a throwing
 *   verify becomes an `inconclusive` record for that finding only and the
 *   pass continues (R2 below); a throwing probe attempted no proof, so that
 *   finding is skipped like a non-analysed probe and the pass continues.
 *   Before the fix, at 8925190, prove.ts had no try/catch around either
 *   await, so a throwing executor aborted the whole pass — the original R2
 *   counterexample, kept as a trace in the R2 test below.
 * - Shared state: in `prove.ts` only the generation WeakMap (:81); the
 *   outcome counters are call-local (:114). Below this layer each run gets
 *   a randomUUID runId and a mkdtemp scratch tree (verifier.ts:149,255;
 *   sandbox.ts:231-232); the sandbox module caches one docker probe
 *   promise and one image-id map process-wide (sandbox.ts:101,159), shared
 *   by concurrent `verifyFinding` calls.
 */

import { describe, expect, it } from 'vitest';
import { buildContractDocument } from '../../src/contract/normalise.js';
import type { ReachabilityProvider } from '../../src/judge/types.js';
import type { ProofRecord } from '../../src/verify/types.js';
import { proveLine, proveScanFindings, type ProvableFinding } from '../../src/verify/prove.js';

/** Answers every probe with a proven value path (same helper shape as prove.test.ts). */
function provenProvider(): ReachabilityProvider {
  return {
    id: 'graph',
    version: '1',
    async probe() {
      return {
        status: 'analysed' as const,
        analysisId: 'graph_test',
        reachable: true,
        sinkConfirmed: true,
        path: [],
      };
    },
  };
}

function rec(line: number, verdict: ProofRecord['verdict'], runId: string, reason?: string): ProofRecord {
  return {
    runId,
    verdict,
    reason:
      reason ??
      (verdict === 'proven'
        ? 'the effect occurred'
        : verdict === 'not-reproducible'
          ? 'no effect'
          : 'the check exceeded the 1000ms wall-clock limit and was killed; a timeout proves nothing'),
    mechanism: 'function_call',
    cwe: 'CWE-78',
    finding: { file: 'app.py', line },
    startedAt: '2026-11-24T00:00:00.000Z',
    finishedAt: '2026-11-24T00:00:01.000Z',
  };
}

interface Deferred<T> {
  promise: Promise<T>;
  resolve: (value: T) => void;
  reject: (error: unknown) => void;
}

function deferred<T>(): Deferred<T> {
  let resolve!: (value: T) => void;
  let reject!: (error: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

/** One macrotask: drains every pending microtask (probe -> verify chains). */
async function flush(): Promise<void> {
  await new Promise<void>((resolve) => setImmediate(resolve));
}

function threeFindings(): ProvableFinding[] {
  return [
    { tool: 'opengrep', file: 'app.py', line: 12, cwe: 'CWE-78', title: 'Command injection' },
    { tool: 'opengrep', file: 'app.py', line: 20, cwe: 'CWE-78', title: 'Command injection' },
    { tool: 'opengrep', file: 'app.py', line: 30, cwe: 'CWE-78', title: 'Command injection' },
  ];
}

/** A verify fake keyed by line; records the order verifications start in. */
function deferredByLine(
  deferreds: Map<number, Deferred<ProofRecord>>,
  started: number[],
): NonNullable<Parameters<typeof proveScanFindings>[1]['verify']> {
  return (request) => {
    const line = request.finding.line;
    started.push(line);
    const pending = deferreds.get(line);
    if (!pending) throw new Error(`no deferred registered for line ${line}`);
    return pending.promise;
  };
}

describe('proof-layer races (fake executor, deterministic completion order)', () => {
  it('R1: proofs completing out of order attach to their own findings, never by completion position', async () => {
    // An unsupported-CWE finding leads the array on purpose: it shrinks the
    // attach-by-index bug (attach to findings[completedCount]) to one step,
    // because the first completion must land on findings[1], not findings[0].
    const findings: ProvableFinding[] = [
      { tool: 'opengrep', file: 'app.py', line: 5, cwe: 'CWE-798', title: 'Hard-coded credential' },
      ...threeFindings(),
    ];
    const deferreds = new Map<number, Deferred<ProofRecord>>([
      [12, deferred<ProofRecord>()],
      [20, deferred<ProofRecord>()],
      [30, deferred<ProofRecord>()],
    ]);
    const started: number[] = [];
    const pass = proveScanFindings(findings, {
      target: '/tmp/app',
      limit: 5,
      timeoutMs: 1000,
      provider: provenProvider(),
      verify: deferredByLine(deferreds, started),
    });

    // Completion order inverted ahead of the loop: 30 first, then the
    // not-reproducible 20, then 12. A scheduler that attached by completion
    // index would give line 12 the run-30 ref and line 30 the run-12 ref.
    deferreds.get(30)?.resolve(rec(30, 'proven', 'run-30'));
    deferreds.get(20)?.resolve(rec(20, 'not-reproducible', 'run-20'));
    deferreds.get(12)?.resolve(rec(12, 'proven', 'run-12'));
    const outcome = await pass;

    expect(started).toEqual([12, 20, 30]);
    expect(outcome).toMatchObject({
      candidates: 3,
      attempted: 3,
      proven: 2,
      notReproducible: 1,
      inconclusive: 0,
      unsupportedCwe: 1,
      skippedForCap: 0,
    });
    expect(findings[0]?.proof).toBeUndefined();
    expect(findings[1]?.proof).toEqual({ kind: 'executable_proof', ref: 'run-12' });
    // The PB-ARN-01 oracle under concurrency: not-reproducible attaches nothing.
    expect(findings[2]?.proof).toBeUndefined();
    expect(findings[3]?.proof).toEqual({ kind: 'executable_proof', ref: 'run-30' });
  });

  it('R1: concurrent prove passes for different findings, resolved in reverse, keep their own refs', async () => {
    const findings = threeFindings();
    const deferreds = new Map<number, Deferred<ProofRecord>>([
      [12, deferred<ProofRecord>()],
      [20, deferred<ProofRecord>()],
      [30, deferred<ProofRecord>()],
    ]);
    const started: number[] = [];
    const provider = provenProvider();
    const verify = deferredByLine(deferreds, started);
    const options = { target: '/tmp/app', limit: 5, timeoutMs: 1000, provider, verify };

    // Three independent passes in flight at once — the shape any future
    // parallel caller produces. All three verifications start before any
    // of them resolves.
    const passes = findings.map((finding) => proveScanFindings([finding], options));
    await flush();
    expect([...started].sort((a, b) => a - b)).toEqual([12, 20, 30]);

    deferreds.get(30)?.resolve(rec(30, 'proven', 'run-30'));
    deferreds.get(20)?.resolve(rec(20, 'proven', 'run-20'));
    deferreds.get(12)?.resolve(rec(12, 'proven', 'run-12'));
    const outcomes = await Promise.all(passes);

    expect(outcomes.map((outcome) => outcome.proven)).toEqual([1, 1, 1]);
    expect(findings[0]?.proof).toEqual({ kind: 'executable_proof', ref: 'run-12' });
    expect(findings[1]?.proof).toEqual({ kind: 'executable_proof', ref: 'run-20' });
    expect(findings[2]?.proof).toEqual({ kind: 'executable_proof', ref: 'run-30' });
  });

  it('R1 (scheduling pin): within one pass, the next verification does not start until the previous resolves', async () => {
    // Pins prove.ts:143-248: `for...of` + await probe + await verify, so a
    // single pass has concurrency 1 and cannot complete out of order at all.
    // If this pass is ever parallelised, this test must be rewritten with it.
    const findings = threeFindings();
    const deferreds = new Map<number, Deferred<ProofRecord>>([
      [12, deferred<ProofRecord>()],
      [20, deferred<ProofRecord>()],
      [30, deferred<ProofRecord>()],
    ]);
    const started: number[] = [];
    const pass = proveScanFindings(findings, {
      target: '/tmp/app',
      limit: 5,
      timeoutMs: 1000,
      provider: provenProvider(),
      verify: deferredByLine(deferreds, started),
    });

    await flush();
    expect(started).toEqual([12]);
    deferreds.get(12)?.resolve(rec(12, 'proven', 'run-12'));
    await flush();
    expect(started).toEqual([12, 20]);
    deferreds.get(20)?.resolve(rec(20, 'proven', 'run-20'));
    await flush();
    expect(started).toEqual([12, 20, 30]);
    deferreds.get(30)?.resolve(rec(30, 'proven', 'run-30'));
    const outcome = await pass;

    expect(outcome.proven).toBe(3);
    expect(findings.map((finding) => finding.proof?.ref)).toEqual(['run-12', 'run-20', 'run-30']);
  });

  it('R2: a timed-out proof (inconclusive record) leaves its finding unproven and its siblings untouched', async () => {
    // The timeout shape the real verifier produces: sandbox.ts kills the
    // container at the wall-clock limit, verifier.ts:87-91 classifies it
    // inconclusive. Resolved first, ahead of both proven siblings.
    const findings = threeFindings();
    const deferreds = new Map<number, Deferred<ProofRecord>>([
      [12, deferred<ProofRecord>()],
      [20, deferred<ProofRecord>()],
      [30, deferred<ProofRecord>()],
    ]);
    const started: number[] = [];
    const pass = proveScanFindings(findings, {
      target: '/tmp/app',
      limit: 5,
      timeoutMs: 1000,
      provider: provenProvider(),
      verify: deferredByLine(deferreds, started),
    });

    deferreds.get(20)?.resolve(rec(20, 'inconclusive', 'run-20-timeout'));
    deferreds.get(30)?.resolve(rec(30, 'proven', 'run-30'));
    deferreds.get(12)?.resolve(rec(12, 'proven', 'run-12'));
    const outcome = await pass;

    expect(outcome).toMatchObject({ attempted: 3, proven: 2, notReproducible: 0, inconclusive: 1 });
    expect(proveLine(outcome)).toBe(
      'Prove: attempted 3 of 3 finding(s) with a proven value path, 2 proven, 0 not reproducible, 1 inconclusive.',
    );
    expect(findings[0]?.proof).toEqual({ kind: 'executable_proof', ref: 'run-12' });
    expect(findings[1]?.proof).toBeUndefined();
    expect(findings[2]?.proof).toEqual({ kind: 'executable_proof', ref: 'run-30' });
  });

  it('R2 (fixed): a throwing executor makes only its finding inconclusive — later siblings are still attempted', async () => {
    // Fixed counterexample (pinned failing at 8925190, passing now): prove.ts
    // awaited verify with no try/catch, so the rejection propagated — findings
    // already proved kept their refs, the crashed finding gained none, and
    // every finding after it in the pass was silently unattempted
    // (`started` stopped at [12, 20], the outcome was never returned, and the
    // shipped caller at cli.ts:1441 does not catch either, so the top-level
    // handler exited 1 with no document). The real verifier is contracted
    // never to throw for an unverifiable finding (types.ts `Verifier`), and
    // its ordinary container-failure paths return inconclusive records — so
    // this needs an executor that breaks that contract, e.g. an unexpected
    // throw from the check-writing/scratch paths inside verifier.ts:258-303,
    // which has a finally but no catch. prove.ts now mirrors the benchmark
    // path (src/benchmark/proof.ts:171-175): the throw becomes an
    // `inconclusive` record for that finding, attaches nothing through the
    // unchanged proven gate, and the pass continues with its siblings.
    const findings = threeFindings();
    const deferreds = new Map<number, Deferred<ProofRecord>>([
      [12, deferred<ProofRecord>()],
      [20, deferred<ProofRecord>()],
      [30, deferred<ProofRecord>()],
    ]);
    const started: number[] = [];
    const pass = proveScanFindings(findings, {
      target: '/tmp/app',
      limit: 5,
      timeoutMs: 1000,
      provider: provenProvider(),
      verify: deferredByLine(deferreds, started),
    });

    await flush();
    expect(started).toEqual([12]);
    deferreds.get(12)?.resolve(rec(12, 'proven', 'run-12'));
    await flush();
    expect(started).toEqual([12, 20]);
    deferreds.get(20)?.reject(new Error('container crashed: docker daemon unavailable'));
    await flush();
    // The pass did not abort: the sibling after the crash was attempted too.
    expect(started).toEqual([12, 20, 30]);
    deferreds.get(30)?.resolve(rec(30, 'proven', 'run-30'));
    const outcome = await pass;

    expect(outcome).toMatchObject({
      candidates: 3,
      attempted: 3,
      proven: 2,
      notReproducible: 0,
      inconclusive: 1,
      skippedForCap: 0,
    });
    expect(proveLine(outcome)).toBe(
      'Prove: attempted 3 of 3 finding(s) with a proven value path, 2 proven, 0 not reproducible, 1 inconclusive.',
    );
    expect(findings[0]?.proof).toEqual({ kind: 'executable_proof', ref: 'run-12' });
    // The throwing finding is inconclusive: no proof attaches to it.
    expect(findings[1]?.proof).toBeUndefined();
    expect(findings[2]?.proof).toEqual({ kind: 'executable_proof', ref: 'run-30' });
  });

  it('R2 (fixed, probe): a throwing probe skips only its finding — no proof was attempted, so nothing is counted inconclusive', async () => {
    // The probe/verify split: a probe throw is not a failed proof attempt.
    // prove.ts treats it like a non-analysed probe (the judge protocol's
    // "a provider that errors did not run"): that finding is skipped without
    // inflating candidates/attempted/inconclusive, and later siblings are
    // still attempted and proved.
    const findings = threeFindings();
    const provider: ReachabilityProvider = {
      id: 'graph',
      version: '1',
      async probe(query) {
        if (query.line === 20) throw new Error('graph crashed: index unavailable');
        return {
          status: 'analysed' as const,
          analysisId: 'graph_test',
          reachable: true,
          sinkConfirmed: true,
          path: [],
        };
      },
    };
    const started: number[] = [];
    const outcome = await proveScanFindings(findings, {
      target: '/tmp/app',
      limit: 5,
      timeoutMs: 1000,
      provider,
      verify: async (request) => {
        started.push(request.finding.line);
        return rec(request.finding.line, 'proven', `run-${request.finding.line}`);
      },
    });

    expect(started).toEqual([12, 30]);
    expect(outcome).toMatchObject({ candidates: 2, attempted: 2, proven: 2, notReproducible: 0, inconclusive: 0 });
    expect(findings[0]?.proof).toEqual({ kind: 'executable_proof', ref: 'run-12' });
    expect(findings[1]?.proof).toBeUndefined();
    expect(findings[2]?.proof).toEqual({ kind: 'executable_proof', ref: 'run-30' });
  });

  it('R3: duplicate findings at the same file:line from two scanners, proved concurrently, keep distinct refs', async () => {
    const fromOpengrep: ProvableFinding = {
      tool: 'opengrep',
      file: 'app.py',
      line: 12,
      cwe: 'CWE-78',
      title: 'Command injection',
    };
    const fromBandit: ProvableFinding = {
      tool: 'bandit',
      file: 'app.py',
      line: 12,
      cwe: 'CWE-78',
      title: 'Command injection',
    };
    const pending = new Map<string, Deferred<ProofRecord>>([
      ['opengrep', deferred<ProofRecord>()],
      ['bandit', deferred<ProofRecord>()],
    ]);
    const started: string[] = [];
    const verify: NonNullable<Parameters<typeof proveScanFindings>[1]['verify']> = (request) => {
      const scanner = request.finding.scanner ?? 'unknown';
      started.push(scanner);
      const slot = pending.get(scanner);
      if (!slot) throw new Error(`no deferred registered for scanner ${scanner}`);
      return slot.promise;
    };
    const options = { target: '/tmp/app', limit: 5, timeoutMs: 1000, provider: provenProvider(), verify };

    const opengrepPass = proveScanFindings([fromOpengrep], options);
    const banditPass = proveScanFindings([fromBandit], options);
    await flush();
    expect([...started].sort()).toEqual(['bandit', 'opengrep']);

    // The duplicate proved second finishes first. Attachment must follow
    // the finding object (and its own runId), not the shared file:line.
    pending.get('bandit')?.resolve(rec(12, 'proven', 'run-bandit'));
    pending.get('opengrep')?.resolve(rec(12, 'proven', 'run-opengrep'));
    const [opengrepOutcome, banditOutcome] = await Promise.all([opengrepPass, banditPass]);

    expect(opengrepOutcome.proven).toBe(1);
    expect(banditOutcome.proven).toBe(1);
    expect(fromOpengrep.proof).toEqual({ kind: 'executable_proof', ref: 'run-opengrep' });
    expect(fromBandit.proof).toEqual({ kind: 'executable_proof', ref: 'run-bandit' });
  });

  it('R3: duplicates where one is not reproducible — the proven duplicate gains no ref from its twin', async () => {
    const fromOpengrep: ProvableFinding = {
      tool: 'opengrep',
      file: 'app.py',
      line: 12,
      cwe: 'CWE-78',
      title: 'Command injection',
    };
    const fromBandit: ProvableFinding = {
      tool: 'bandit',
      file: 'app.py',
      line: 12,
      cwe: 'CWE-78',
      title: 'Command injection',
    };
    const pending = new Map<string, Deferred<ProofRecord>>([
      ['opengrep', deferred<ProofRecord>()],
      ['bandit', deferred<ProofRecord>()],
    ]);
    const verify: NonNullable<Parameters<typeof proveScanFindings>[1]['verify']> = (request) => {
      const scanner = request.finding.scanner ?? 'unknown';
      const slot = pending.get(scanner);
      if (!slot) throw new Error(`no deferred registered for scanner ${scanner}`);
      return slot.promise;
    };
    const options = { target: '/tmp/app', limit: 5, timeoutMs: 1000, provider: provenProvider(), verify };

    const opengrepPass = proveScanFindings([fromOpengrep], options);
    const banditPass = proveScanFindings([fromBandit], options);
    await flush();

    // Refutation for the shared location finishes first; the proof second.
    // A file:line-keyed attach would now credit bandit's finding with
    // opengrep's run (or vice versa); object attachment credits neither.
    pending.get('bandit')?.resolve(rec(12, 'not-reproducible', 'run-bandit'));
    pending.get('opengrep')?.resolve(rec(12, 'proven', 'run-opengrep'));
    const [opengrepOutcome, banditOutcome] = await Promise.all([opengrepPass, banditPass]);

    expect(opengrepOutcome).toMatchObject({ proven: 1, notReproducible: 0 });
    expect(banditOutcome).toMatchObject({ proven: 0, notReproducible: 1 });
    expect(fromBandit.proof).toBeUndefined();
    expect(fromOpengrep.proof).toEqual({ kind: 'executable_proof', ref: 'run-opengrep' });
  });

  it('R4: a document snapshot taken while A is still proving gains no proof when A finishes', async () => {
    // Why this cannot go stale in the shipped flow: cli.ts awaits
    // proveScanFindings (cli.ts:1441) before contractFor builds the document
    // (cli.ts:1460), so no reported document exists mid-proof. This test
    // stands in for the general shape anyway: a snapshot is a copy, and
    // attachment mutates only the live finding object (prove.ts:242).
    const findings: ProvableFinding[] = [
      { tool: 'opengrep', file: 'app.py', line: 12, cwe: 'CWE-78', title: 'Command injection' },
    ];
    const pending = deferred<ProofRecord>();
    const started: number[] = [];
    const pass = proveScanFindings(findings, {
      target: '/tmp/app',
      limit: 5,
      timeoutMs: 1000,
      provider: provenProvider(),
      verify: (request) => {
        started.push(request.finding.line);
        return pending.promise;
      },
    });

    await flush();
    expect(started).toEqual([12]);
    const reported = structuredClone(findings);
    pending.resolve(rec(12, 'proven', 'run-12'));
    await pass;

    expect(findings[0]?.proof).toEqual({ kind: 'executable_proof', ref: 'run-12' });
    expect(reported[0]?.proof).toBeUndefined();
  });

  it('R4 (fixed): concurrent re-prove of the same finding — stale finisher is superseded, fresh proof retained', async () => {
    // Fixed counterexample (pinned failing at 9b5cbba, passing now): two
    // concurrent passes over the same finding object, fresh resolves first
    // and stale last. Before the epoch guard the stale finisher overwrote
    // `run-fresh` with `run-stale` at prove.ts:185 and both outcomes
    // reported proven=1. Now the generation minted at fresh-pass invocation
    // supersedes the stale attempt: no attach, and no verdict bucket — it
    // counts only as attempted + superseded.
    const finding: ProvableFinding = {
      tool: 'opengrep',
      file: 'app.py',
      line: 12,
      cwe: 'CWE-78',
      title: 'Command injection',
    };
    const findings = [finding];
    const stale = deferred<ProofRecord>();
    const fresh = deferred<ProofRecord>();
    const started: number[] = [];
    const verify: NonNullable<Parameters<typeof proveScanFindings>[1]['verify']> = (request) => {
      started.push(request.finding.line);
      return started.length === 1 ? stale.promise : fresh.promise;
    };
    const options = { target: '/tmp/app', limit: 5, timeoutMs: 1000, provider: provenProvider(), verify };

    const stalePass = proveScanFindings(findings, options);
    await flush();
    expect(started).toEqual([12]);
    const freshPass = proveScanFindings(findings, options);
    await flush();
    expect(started).toEqual([12, 12]);

    fresh.resolve(rec(12, 'proven', 'run-fresh'));
    await flush();
    expect(finding.proof).toEqual({ kind: 'executable_proof', ref: 'run-fresh' });

    stale.resolve(rec(12, 'proven', 'run-stale'));
    const [staleOutcome, freshOutcome] = await Promise.all([stalePass, freshPass]);
    expect(finding.proof).toEqual({ kind: 'executable_proof', ref: 'run-fresh' });
    expect(staleOutcome).toMatchObject({
      candidates: 1,
      attempted: 1,
      proven: 0,
      notReproducible: 0,
      inconclusive: 0,
      superseded: 1,
    });
    expect(freshOutcome).toMatchObject({ attempted: 1, proven: 1 });
    expect('superseded' in freshOutcome).toBe(false);
    // proveLine: absence is byte-identical to the pre-guard line; presence appends only the superseded part.
    expect(proveLine(freshOutcome)).toBe(
      'Prove: attempted 1 of 1 finding(s) with a proven value path, 1 proven, 0 not reproducible, 0 inconclusive.',
    );
    expect(proveLine(staleOutcome)).toBe(
      'Prove: attempted 1 of 1 finding(s) with a proven value path, 0 proven, 0 not reproducible, 0 inconclusive, 1 superseded by a newer pass.',
    );
  });

  it('R4 (fixed, reverse order): stale resolves first after fresh was invoked — suppressed before fresh lands', async () => {
    // Pass-start minting, not attempt-commit: fresh was invoked before the
    // stale attempt resolves, so the stale attach is suppressed even though
    // nothing fresher has attached yet — `proof` stays undefined until the
    // fresh attempt lands.
    const finding: ProvableFinding = {
      tool: 'opengrep',
      file: 'app.py',
      line: 12,
      cwe: 'CWE-78',
      title: 'Command injection',
    };
    const findings = [finding];
    const stale = deferred<ProofRecord>();
    const fresh = deferred<ProofRecord>();
    const started: number[] = [];
    const verify: NonNullable<Parameters<typeof proveScanFindings>[1]['verify']> = (request) => {
      started.push(request.finding.line);
      return started.length === 1 ? stale.promise : fresh.promise;
    };
    const options = { target: '/tmp/app', limit: 5, timeoutMs: 1000, provider: provenProvider(), verify };

    const stalePass = proveScanFindings(findings, options);
    await flush();
    expect(started).toEqual([12]);
    const freshPass = proveScanFindings(findings, options);
    await flush();
    expect(started).toEqual([12, 12]);

    stale.resolve(rec(12, 'proven', 'run-stale'));
    await flush();
    expect(finding.proof).toBeUndefined();

    fresh.resolve(rec(12, 'proven', 'run-fresh'));
    const [staleOutcome, freshOutcome] = await Promise.all([stalePass, freshPass]);
    expect(staleOutcome).toMatchObject({ attempted: 1, proven: 0, superseded: 1 });
    expect(freshOutcome).toMatchObject({ attempted: 1, proven: 1 });
    expect(finding.proof).toEqual({ kind: 'executable_proof', ref: 'run-fresh' });
  });

  it('R4 (fixed, sequential): a pass invoked after the previous one completed still overwrites normally', async () => {
    // Kills any first-finisher-wins misimplementation: with no concurrency
    // the guard is invisible — pass 2, invoked after pass 1 was awaited,
    // attaches its own result and neither outcome is superseded.
    const finding: ProvableFinding = {
      tool: 'opengrep',
      file: 'app.py',
      line: 12,
      cwe: 'CWE-78',
      title: 'Command injection',
    };
    let call = 0;
    const verify: NonNullable<Parameters<typeof proveScanFindings>[1]['verify']> = async () => {
      call += 1;
      return rec(12, 'proven', call === 1 ? 'run-1' : 'run-2');
    };
    const options = { target: '/tmp/app', limit: 5, timeoutMs: 1000, provider: provenProvider(), verify };

    const firstOutcome = await proveScanFindings([finding], options);
    expect(finding.proof).toEqual({ kind: 'executable_proof', ref: 'run-1' });
    const secondOutcome = await proveScanFindings([finding], options);

    expect(firstOutcome).toMatchObject({ attempted: 1, proven: 1 });
    expect(secondOutcome).toMatchObject({ attempted: 1, proven: 1 });
    expect('superseded' in firstOutcome).toBe(false);
    expect('superseded' in secondOutcome).toBe(false);
    expect(finding.proof).toEqual({ kind: 'executable_proof', ref: 'run-2' });
  });

  it('R4 (fixed): newest refutation wins — a stale proven record cannot resurrect a proof', async () => {
    const finding: ProvableFinding = {
      tool: 'opengrep',
      file: 'app.py',
      line: 12,
      cwe: 'CWE-78',
      title: 'Command injection',
    };
    const findings = [finding];
    const stale = deferred<ProofRecord>();
    const fresh = deferred<ProofRecord>();
    const started: number[] = [];
    const verify: NonNullable<Parameters<typeof proveScanFindings>[1]['verify']> = (request) => {
      started.push(request.finding.line);
      return started.length === 1 ? stale.promise : fresh.promise;
    };
    const options = { target: '/tmp/app', limit: 5, timeoutMs: 1000, provider: provenProvider(), verify };

    const stalePass = proveScanFindings(findings, options);
    await flush();
    const freshPass = proveScanFindings(findings, options);
    await flush();
    expect(started).toEqual([12, 12]);

    fresh.resolve(rec(12, 'not-reproducible', 'run-fresh-refuted'));
    await flush();
    expect(finding.proof).toBeUndefined();

    stale.resolve(rec(12, 'proven', 'run-stale'));
    const [staleOutcome, freshOutcome] = await Promise.all([stalePass, freshPass]);
    expect(freshOutcome).toMatchObject({ attempted: 1, proven: 0, notReproducible: 1 });
    expect(staleOutcome).toMatchObject({
      attempted: 1,
      proven: 0,
      notReproducible: 0,
      inconclusive: 0,
      superseded: 1,
    });
    expect(finding.proof).toBeUndefined();
  });

  it('R4 (fixed, R2×R4): a stale attempt whose verifier throws counts superseded, not inconclusive', async () => {
    const finding: ProvableFinding = {
      tool: 'opengrep',
      file: 'app.py',
      line: 12,
      cwe: 'CWE-78',
      title: 'Command injection',
    };
    const findings = [finding];
    const stale = deferred<ProofRecord>();
    const fresh = deferred<ProofRecord>();
    const started: number[] = [];
    const verify: NonNullable<Parameters<typeof proveScanFindings>[1]['verify']> = (request) => {
      started.push(request.finding.line);
      return started.length === 1 ? stale.promise : fresh.promise;
    };
    const options = { target: '/tmp/app', limit: 5, timeoutMs: 1000, provider: provenProvider(), verify };

    const stalePass = proveScanFindings(findings, options);
    await flush();
    const freshPass = proveScanFindings(findings, options);
    await flush();
    expect(started).toEqual([12, 12]);

    fresh.resolve(rec(12, 'proven', 'run-fresh'));
    await flush();
    expect(finding.proof).toEqual({ kind: 'executable_proof', ref: 'run-fresh' });

    stale.reject(new Error('container crashed: docker daemon unavailable'));
    const [staleOutcome, freshOutcome] = await Promise.all([stalePass, freshPass]);
    expect(freshOutcome).toMatchObject({ attempted: 1, proven: 1 });
    expect(staleOutcome).toMatchObject({
      attempted: 1,
      proven: 0,
      notReproducible: 0,
      inconclusive: 0,
      superseded: 1,
    });
    expect(finding.proof).toEqual({ kind: 'executable_proof', ref: 'run-fresh' });
  });

  it('R4 (fixed, no-leak): the generation never lands on the finding, its outcome shape, or the findings/2 document', async () => {
    const finding: ProvableFinding = {
      tool: 'opengrep',
      file: 'app.py',
      line: 12,
      cwe: 'CWE-78',
      title: 'Command injection',
    };
    const outcome = await proveScanFindings([finding], {
      target: '/tmp/app',
      limit: 5,
      timeoutMs: 1000,
      provider: provenProvider(),
      verify: async () => rec(12, 'proven', 'run-12'),
    });

    expect(finding.proof).toEqual({ kind: 'executable_proof', ref: 'run-12' });
    // The counter lives in the module WeakMap, off the finding entirely.
    expect(Object.keys(finding).sort()).toEqual(['cwe', 'file', 'line', 'proof', 'title', 'tool']);
    expect(JSON.stringify(finding)).not.toContain('generation');
    expect(Object.keys(structuredClone(finding)).sort()).toEqual(['cwe', 'file', 'line', 'proof', 'title', 'tool']);
    // Sequential path: the outcome deep-equals its pre-guard shape (no superseded key).
    expect(outcome).toEqual({
      candidates: 1,
      attempted: 1,
      proven: 1,
      notReproducible: 0,
      inconclusive: 0,
      skippedForCap: 0,
      unsupportedCwe: 0,
    });
    expect('superseded' in outcome).toBe(false);
    expect(proveLine(outcome)).toBe(
      'Prove: attempted 1 of 1 finding(s) with a proven value path, 1 proven, 0 not reproducible, 0 inconclusive.',
    );

    // Serialized document: the proof earns `exploitable`; no generation field leaks anywhere.
    const document = buildContractDocument({
      scanId: 'scan-r4-guard',
      status: 'completed',
      findings: [
        {
          ...finding,
          tool: finding.tool ?? 'opengrep',
          title: finding.title ?? 'Command injection',
          severity: 'high',
          description: 'Command injection',
          message: 'Command injection',
        },
      ],
      scanners: [{ tool: 'opengrep', status: 'completed', durationMs: 1, findings: 1 }],
    });
    expect(document.findings[0]?.state).toBe('exploitable');
    expect(document.findings[0]?.stateSupport).toEqual({ kind: 'executable_proof', ref: 'run-12' });
    expect(Object.keys(document.findings[0] ?? {}).sort()).not.toContain('generation');
    const serialized = JSON.stringify(document);
    expect(serialized).not.toMatch(/"(?:generation|proofGeneration|epoch|superseded)":/);
  });
});
