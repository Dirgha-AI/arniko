/**
 * Report reading and the state chokepoint.
 *
 * Both are small and both decide whether a finding becomes exploitable, so
 * they get their own tests: a report reader that mistakes a compile error for
 * a proof is the worst failure this harness can have.
 */

import { describe, expect, it } from 'vitest';
import { readJUnitReport, readJsonReport } from '../../src/verify/reports.js';
import { ExploitabilityRequiresProof, stateForRecord, stateForVerdict } from '../../src/verify/state.js';
import type { ProofRecord } from '../../src/verify/types.js';

const vitestReport = (assertions: { status: string; failureMessages?: string[] }[]): string =>
  JSON.stringify({
    testResults: [
      {
        name: '/work/check/arniko-proof.test.ts',
        assertionResults: assertions.map((assertion, index) => ({
          fullName: `CWE test ${index}`,
          title: `test ${index}`,
          status: assertion.status,
          failureMessages: assertion.failureMessages ?? [],
        })),
      },
    ],
  });

describe('readJsonReport', () => {
  it('collects a tagged failure and keeps untagged failures separate', () => {
    const reading = readJsonReport(
      vitestReport([
        { status: 'passed' },
        { status: 'failed', failureMessages: ['AssertionError: ARNIKO_PROOF:cwe-89:sql-leak: expected ...'] },
        { status: 'failed', failureMessages: ['ReferenceError: target is not defined'] },
      ]),
      'vitest',
    );
    expect('reason' in reading).toBe(false);
    if ('reason' in reading) return;
    expect(reading.ran).toBe(3);
    expect(reading.failures).toHaveLength(1);
    expect(reading.failures[0]?.id).toBe('ARNIKO_PROOF:cwe-89:sql-leak');
    expect(reading.untaggedFailures).toHaveLength(1);
    expect(reading.untaggedFailures[0]?.id).toBe('untagged');
  });

  it('reports a report it cannot parse instead of returning zero failures', () => {
    const reading = readJsonReport('not json', 'vitest');
    expect('reason' in reading).toBe(true);
  });

  it('counts skipped assertions as not run', () => {
    const reading = readJsonReport(vitestReport([{ status: 'pending' }, { status: 'passed' }]), 'vitest');
    if ('reason' in reading) throw new Error(reading.reason);
    expect(reading.ran).toBe(1);
  });
});

describe('readJUnitReport', () => {
  it('attributes a failure to the failing case, not to the passing one before it', () => {
    const xml = `<?xml version="1.0"?><testsuites><testsuite tests="2">
<testcase classname="check.arniko_proof_test" name="test_control_ok" time="0.001" />
<testcase classname="check.arniko_proof_test" name="test_proof_leaks" time="0.001"><failure message="AssertionError: ARNIKO_PROOF:cwe-78:command-executed">trace</failure></testcase>
</testsuite></testsuites>`;
    const reading = readJUnitReport(xml);
    expect(reading.ran).toBe(2);
    expect(reading.failures).toHaveLength(1);
    expect(reading.failures[0]?.test).toBe('test_proof_leaks');
    expect(reading.failures[0]?.id).toBe('ARNIKO_PROOF:cwe-78:command-executed');
  });

  it('treats an assertion error with no tag as a broken check', () => {
    const xml = `<testsuite><testcase name="test_x"><failure message="ImportError: no module named app.users" /></testcase></testsuite>`;
    const reading = readJUnitReport(xml);
    expect(reading.untaggedFailures).toHaveLength(1);
    expect(reading.failures).toHaveLength(0);
  });
});

describe('the state chokepoint', () => {
  const record = (verdict: ProofRecord['verdict'], assertion?: ProofRecord['assertion'], execution?: ProofRecord['execution']): ProofRecord => ({
    runId: 'run',
    verdict,
    reason: 'because',
    // These records carry an execution or an assertion and never a request, so
    // they are function-call proofs; an http_request record also requires the
    // request detail this helper does not build.
    mechanism: 'function_call',
    cwe: 'CWE-89',
    finding: { file: 'a.ts', line: 1 },
    startedAt: '2026-01-01T00:00:00.000Z',
    finishedAt: '2026-01-01T00:00:01.000Z',
    ...(assertion ? { assertion } : {}),
    ...(execution ? { execution } : {}),
  });

  const execution = {
    backend: 'docker' as const,
    image: 'node:24-bookworm-slim',
    argv: [],
    network: 'none' as const,
    readOnlySourceMount: true,
    memoryLimitMb: 512,
    wallClockLimitMs: 60000,
    exitCode: 1,
    timedOut: false,
    durationMs: 10,
    stdout: '',
    stderr: '',
  };

  it('maps each verdict to exactly one state', () => {
    expect(stateForVerdict('proven')).toBe('exploitable');
    expect(stateForVerdict('not-reproducible')).toBe('not-reproducible');
    expect(stateForVerdict('inconclusive')).toBe('inconclusive');
  });

  it('refuses to promote a proven record that has no failing assertion or no execution', () => {
    expect(() => stateForRecord(record('proven'))).toThrow(ExploitabilityRequiresProof);
    expect(() => stateForRecord(record('proven', { id: 'ARNIKO_PROOF:cwe-89:sql-leak', message: 'x', test: 'y' }))).toThrow(
      ExploitabilityRequiresProof,
    );
  });

  it('promotes only a complete proof record', () => {
    const complete = record('proven', { id: 'ARNIKO_PROOF:cwe-89:sql-leak', message: 'x', test: 'y' }, execution);
    expect(stateForRecord(complete)).toBe('exploitable');
  });

  it('never promotes on a check that did not produce an effect', () => {
    expect(stateForRecord(record('not-reproducible'))).toBe('not-reproducible');
    expect(stateForRecord(record('inconclusive'))).toBe('inconclusive');
  });
});
