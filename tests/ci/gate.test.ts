/**
 * The gate: what fails a build, and what an exit code promises.
 *
 * The case worth guarding is the improvement. A finding that moved from
 * exploitable to unreachable is better than it was, and a policy that fails on
 * exploitable must not fail it — while still failing an exploitable finding that
 * is new. The rest of the file is about refusing to pass when the run could not
 * be judged.
 */

import { describe, expect, it } from 'vitest';
import { evaluateGate, formatFailOn, parseFailOn } from '../../src/ci/gate.js';
import { diffDocuments } from '../../src/ci/diff.js';
import { CI_EXIT, CiUsageError, type DiffEnvironment, type FailOnRule, type GateScope } from '../../src/ci/types.js';
import { COMPLETED, NOTHING_RAN, SECRETS_SKIPPED, SQLI, documentFor } from './fixtures.js';

const environment: DiffEnvironment = {
  fileExists: () => true,
  fileAnalysed: () => true,
  scannerAtHead: () => ({ status: 'completed', reason: null }),
  fileExistsAtBase: () => true,
  fileUnpackedAtBase: () => true,
  fileAnalysedAtBase: () => true,
  scannerAtBase: () => ({ status: 'completed', reason: null }),
};

const EXPLOITABLE_CRITICAL = parseFailOn('exploitable:critical');

describe('the exit-code contract', () => {
  it('pins the numbering shared with scan: 0 pass, 1 matched, 2 inconclusive, 3 usage', () => {
    expect(CI_EXIT).toEqual({ pass: 0, policyFailed: 1, inconclusive: 2, usage: 3 });
    expect(new CiUsageError('bad policy').exitCode).toBe(3);
  });
});

async function gateFor(
  options: {
    base?: Parameters<typeof documentFor>[0];
    head?: Parameters<typeof documentFor>[0];
    failOn?: FailOnRule[];
    scope?: GateScope;
    env?: DiffEnvironment;
  } = {},
): Promise<{ outcome: string; exitCode: number; matched: number; inconclusive: string[] }> {
  const base = await documentFor(options.base ?? { findings: [], scanners: COMPLETED });
  const head = await documentFor(options.head ?? { findings: [SQLI], scanners: COMPLETED });
  const diff = diffDocuments(base, head, options.env ?? environment);
  const result = evaluateGate({
    base,
    head,
    diff,
    failOn: options.failOn ?? EXPLOITABLE_CRITICAL,
    scope: options.scope ?? 'diff',
  });
  return {
    outcome: result.outcome,
    exitCode: result.exitCode,
    matched: result.matched.length,
    inconclusive: result.inconclusive.map((entry) => entry.code),
  };
}

describe('the fail-on policy', () => {
  it('reads a state with no severity as any severity', () => {
    expect(parseFailOn('exploitable')).toEqual([{ state: 'exploitable', severity: 'info' }]);
  });

  it('reads several rules with severity floors', () => {
    expect(parseFailOn('exploitable:critical,reachable:high')).toEqual([
      { state: 'exploitable', severity: 'critical' },
      { state: 'reachable', severity: 'high' },
    ]);
  });

  it('reads none as no gate', () => {
    expect(parseFailOn('none')).toEqual([]);
  });

  it('round-trips through its printed form', () => {
    const rules = parseFailOn('exploitable:critical,reachable:high');
    expect(parseFailOn(formatFailOn(rules))).toEqual(rules);
  });

  it('refuses a state it does not have', () => {
    expect(() => parseFailOn('exploidable')).toThrow(/not a finding state/);
  });

  it('refuses a severity it does not have', () => {
    expect(() => parseFailOn('exploitable:blocker')).toThrow(/not a severity/);
  });
});

describe('gating a comparison', () => {
  it('fails a build on a new exploitable critical finding', async () => {
    const result = await gateFor({
      head: { findings: [{ ...SQLI, state: 'exploitable' }], scanners: COMPLETED },
    });
    expect(result).toMatchObject({ outcome: 'policy_failed', exitCode: 1, matched: 1 });
  });

  it('does not fail a build on the same finding moving to unreachable', async () => {
    const result = await gateFor({
      base: { findings: [{ ...SQLI, state: 'exploitable' }], scanners: COMPLETED },
      head: { findings: [{ ...SQLI, state: 'unreachable' }], scanners: COMPLETED },
    });
    expect(result).toMatchObject({ outcome: 'pass', exitCode: 0, matched: 0 });
  });

  it('does not fail a build on the same finding moving from exploitable to reachable under a critical-only policy', async () => {
    const result = await gateFor({
      base: { findings: [{ ...SQLI, state: 'exploitable' }], scanners: COMPLETED },
      head: { findings: [{ ...SQLI, state: 'reachable', severity: 'high' }], scanners: COMPLETED },
    });
    expect(result.outcome).toBe('pass');
  });

  it('fails a build on a finding that became reachable when the policy names reachable', async () => {
    const result = await gateFor({
      base: { findings: [{ ...SQLI, state: 'present' }], scanners: COMPLETED },
      head: { findings: [{ ...SQLI, state: 'reachable' }], scanners: COMPLETED },
      failOn: parseFailOn('reachable:critical'),
    });
    expect(result.outcome).toBe('policy_failed');
  });

  it('leaves a finding that did not change out of a diff-scoped gate', async () => {
    const result = await gateFor({
      base: { findings: [{ ...SQLI, state: 'exploitable' }], scanners: COMPLETED },
      head: { findings: [{ ...SQLI, state: 'exploitable' }], scanners: COMPLETED },
      scope: 'diff',
    });
    expect(result.outcome).toBe('pass');
  });

  it('judges the whole head scan when the scope says head', async () => {
    const result = await gateFor({
      base: { findings: [{ ...SQLI, state: 'exploitable' }], scanners: COMPLETED },
      head: { findings: [{ ...SQLI, state: 'exploitable' }], scanners: COMPLETED },
      scope: 'head',
    });
    expect(result).toMatchObject({ outcome: 'policy_failed', matched: 1 });
  });

  it('never fails on present when the policy does not name it', async () => {
    const result = await gateFor({
      head: { findings: [{ ...SQLI, state: 'present' }], scanners: COMPLETED },
    });
    expect(result.outcome).toBe('pass');
  });

  it('fails on present when the policy names it', async () => {
    const result = await gateFor({
      head: { findings: [{ ...SQLI, state: 'present' }], scanners: COMPLETED },
      failOn: parseFailOn('present:critical'),
    });
    expect(result.outcome).toBe('policy_failed');
  });
});

describe('when the gate cannot be judged', () => {
  it('is inconclusive when the head scan failed', async () => {
    const result = await gateFor({
      head: { findings: [], scanners: COMPLETED, status: 'failed', error: 'the graph index was corrupt' },
    });
    expect(result.outcome).toBe('inconclusive');
    expect(result.exitCode).toBe(2);
    expect(result.inconclusive).toContain('scan_incomplete');
  });

  it('is inconclusive when no scanner completed at head', async () => {
    const result = await gateFor({ head: { findings: [], scanners: NOTHING_RAN } });
    expect(result.outcome).toBe('inconclusive');
    expect(result.inconclusive).toContain('no_scanners_completed');
  });

  it('is inconclusive when a scanner that completed against the base stopped at head', async () => {
    const result = await gateFor({
      base: { findings: [SQLI], scanners: COMPLETED },
      head: { findings: [], scanners: SECRETS_SKIPPED },
      env: { ...environment, scannerAtHead: (id) => (id === 'betterleaks' ? { status: 'skipped', reason: 'missing' } : { status: 'completed', reason: null }) },
    });
    expect(result.outcome).toBe('inconclusive');
    expect(result.inconclusive).toContain('coverage_regressed');
  });

  it('is inconclusive when the head run could not repeat the base run’s analysis', async () => {
    const result = await gateFor({
      base: { findings: [{ ...SQLI, state: 'reachable' }], scanners: COMPLETED },
      head: { findings: [{ ...SQLI, state: 'present' }], scanners: COMPLETED },
    });
    expect(result.outcome).toBe('inconclusive');
    expect(result.inconclusive).toContain('analysis_lost');
  });

  it('reports rather than judges when the policy is none', async () => {
    const result = await gateFor({
      base: { findings: [{ ...SQLI, state: 'reachable' }], scanners: COMPLETED },
      head: { findings: [{ ...SQLI, state: 'present' }], scanners: COMPLETED },
      failOn: parseFailOn('none'),
    });
    expect(result).toMatchObject({ outcome: 'not_gated', exitCode: 0, matched: 0 });
    // The reasons a gate would have declined are still reported.
    expect(result.inconclusive).toContain('analysis_lost');
  });

  it('prefers inconclusive over a policy failure, because the failure is not trustworthy either', async () => {
    const result = await gateFor({
      base: { findings: [{ ...SQLI, state: 'reachable' }], scanners: COMPLETED },
      head: { findings: [{ ...SQLI, state: 'exploitable' }], scanners: NOTHING_RAN },
    });
    expect(result.outcome).toBe('inconclusive');
    expect(result.exitCode).toBe(2);
  });
});
