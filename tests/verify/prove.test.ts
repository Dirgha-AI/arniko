/**
 * `scan --prove` chooses what to attempt, and what it leaves alone.
 *
 * The verifier is stubbed: these cases are about the policy — a proven value
 * path is required, a CWE with no template is not attempted, the cap is honoured
 * and reported, and a run that did not prove anything attaches nothing. Running
 * a container is covered by `verifier.e2e.test.ts`.
 */

import { describe, expect, it } from 'vitest';
import type { ReachabilityProvider } from '../../src/judge/types.js';
import type { ProofRecord } from '../../src/verify/types.js';
import { proveLine, proveScanFindings, type ProvableFinding } from '../../src/verify/prove.js';

/** Answers every probe with a proven value path. */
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

/** Answers every probe with a call path only, which is not enough to prove. */
function callPathProvider(): ReachabilityProvider {
  return {
    id: 'graph',
    version: '1',
    async probe() {
      return {
        status: 'analysed' as const,
        analysisId: 'graph_test',
        reachable: true,
        sinkConfirmed: false,
        path: [],
      };
    },
  };
}

function record(verdict: ProofRecord['verdict'], runId: string): ProofRecord {
  return {
    runId,
    verdict,
    reason: verdict === 'proven' ? 'the effect occurred' : 'no effect',
    // The proof these tests build runs a handler; the request-level mechanism
    // (#33) is the other one and carries a request detail this helper has none of.
    mechanism: 'function_call',
    cwe: 'CWE-78',
    finding: { file: 'app.py', line: 12 },
    startedAt: '2026-11-24T00:00:00.000Z',
    finishedAt: '2026-11-24T00:00:01.000Z',
  };
}

const FINDINGS: ProvableFinding[] = [
  { tool: 'opengrep', file: 'app.py', line: 12, cwe: 'CWE-78', title: 'Command injection' },
  { tool: 'opengrep', file: 'app.py', line: 20, cwe: 'CWE-78', title: 'Command injection' },
  { tool: 'opengrep', file: 'app.py', line: 30, cwe: 'CWE-78', title: 'Command injection' },
];

describe('scan --prove', () => {
  it('attempts only the findings the graph proved, up to the cap, and says what it left out', async () => {
    const findings = structuredClone(FINDINGS);
    const outcome = await proveScanFindings(findings, {
      target: '/tmp/app',
      limit: 2,
      timeoutMs: 1000,
      provider: provenProvider(),
      verify: async (request) => record('proven', `run-${request.finding.line}`),
    });

    expect(outcome.candidates).toBe(3);
    expect(outcome.attempted).toBe(2);
    expect(outcome.proven).toBe(2);
    expect(outcome.skippedForCap).toBe(1);
    expect(findings[0]?.proof).toEqual({ kind: 'executable_proof', ref: 'run-12' });
    expect(findings[2]?.proof).toBeUndefined();
    expect(proveLine(outcome)).toBe(
      'Prove: attempted 2 of 3 finding(s) with a proven value path, 2 proven, 0 not reproducible, 0 inconclusive, 1 skipped for the cap.',
    );
  });

  it('leaves a finding alone when the run did not prove it', async () => {
    const findings = structuredClone(FINDINGS.slice(0, 1));
    const outcome = await proveScanFindings(findings, {
      target: '/tmp/app',
      limit: 5,
      timeoutMs: 1000,
      provider: provenProvider(),
      verify: async () => record('not-reproducible', 'run-x'),
    });

    expect(outcome.notReproducible).toBe(1);
    expect(outcome.proven).toBe(0);
    expect(findings[0]?.proof).toBeUndefined();
  });

  it('does not spend a container on a call path alone', async () => {
    const outcome = await proveScanFindings(structuredClone(FINDINGS), {
      target: '/tmp/app',
      limit: 5,
      timeoutMs: 1000,
      provider: callPathProvider(),
      verify: async () => record('proven', 'run-y'),
    });

    expect(outcome.candidates).toBe(0);
    expect(outcome.attempted).toBe(0);
  });

  it('counts a CWE with no template instead of attempting it', async () => {
    const findings: ProvableFinding[] = [
      { tool: 'opengrep', file: 'launch.py', line: 10, cwe: 'CWE-798', title: 'Hard-coded credential' },
    ];
    const outcome = await proveScanFindings(findings, {
      target: '/tmp/app',
      limit: 5,
      timeoutMs: 1000,
      provider: provenProvider(),
      verify: async () => record('proven', 'run-z'),
    });

    expect(outcome.unsupportedCwe).toBe(1);
    expect(outcome.attempted).toBe(0);
    expect(proveLine(outcome)).toContain('no proof template');
    expect(findings[0]?.proof).toBeUndefined();
  });

  it('says why it attempted nothing when the graph is off', async () => {
    const outcome = await proveScanFindings(structuredClone(FINDINGS), {
      target: '/tmp/app',
      limit: 5,
      timeoutMs: 1000,
      provider: null,
    });

    expect(outcome.attempted).toBe(0);
    expect(proveLine(outcome)).toContain('the graph is off');
  });
});
