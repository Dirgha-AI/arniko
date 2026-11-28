/**
 * The gate: one decision, the same sentence, every format.
 *
 * These tests exist because the exit code is the only part of the product a
 * pipeline acts on. A gate that fails on a finding somebody accepted makes the
 * baseline useless; a gate that passes over a finding nobody excluded makes the
 * scan decorative.
 */

import { describe, expect, it } from 'vitest';
import { evaluateScanGate, formatFailOnSpec, GateUsageError, GATING_STATES, parseFailOnSpec } from '../src/gates.js';
import { applySuppressions } from '../src/contract/suppress.js';
import { findViolations, renderTable } from '../src/contract/present.js';
import { textFromContract } from '../src/exporters/text.js';
import { parseBaseline, writeBaseline } from '../src/contract/baseline.js';
import type { ContractDocument } from '../src/contract/types.js';
import { BASELINE_TEXT, NOW, rawDocument } from './output/fixtures.js';

async function suppressed(): Promise<ContractDocument> {
  return applySuppressions(await rawDocument(), {
    baseline: { baseline: parseBaseline(BASELINE_TEXT, 'accepted.json'), path: 'accepted.json' },
    now: NOW,
  });
}

describe('--fail-on', () => {
  it('fails on a critical finding by default and passes when the threshold is raised', async () => {
    const document = await rawDocument();
    expect(evaluateScanGate(document, { kind: 'severity', severity: 'critical' }).tripped).toBe(true);
    expect(evaluateScanGate(document, { kind: 'severity', severity: 'critical' }).exitCode).toBe(1);
    expect(evaluateScanGate(document, { kind: 'severity', severity: 'critical' }).tripped).toBe(true);
    expect(evaluateScanGate(document, { kind: 'none' }).tripped).toBe(false);
  });

  it('counts the findings at or above the threshold, and names them', async () => {
    const document = await rawDocument();
    const gate = evaluateScanGate(document, { kind: 'severity', severity: 'medium' });
    // critical, high, two medium — the low and the unreachable finding do not count.
    expect(gate.counted.map((finding) => finding.severity).sort()).toEqual(['critical', 'high', 'medium', 'medium']);
    expect(gate.sentence).toContain('4 findings');
  });

  it('reads a bare severity, none, and the state:severity form the pull-request check writes', () => {
    expect(parseFailOnSpec('critical')).toEqual({ kind: 'severity', severity: 'critical' });
    expect(parseFailOnSpec(' HIGH ')).toEqual({ kind: 'severity', severity: 'high' });
    expect(parseFailOnSpec('none')).toEqual({ kind: 'none' });
    expect(parseFailOnSpec('')).toEqual({ kind: 'none' });
    expect(parseFailOnSpec('reachable:critical,exploitable:high')).toEqual({
      kind: 'states',
      rules: [
        { state: 'reachable', severity: 'critical' },
        { state: 'exploitable', severity: 'high' },
      ],
    });

    // A typo is a refusal, not a gate that silently never trips.
    expect(() => parseFailOnSpec('severe')).toThrow(GateUsageError);
    expect(() => parseFailOnSpec('reachable:severe')).toThrow(/not a severity/);
    expect(() => parseFailOnSpec('bogus:high')).toThrow(/not a finding state/);
  });

  it('counts only the states a state rule names, so a caller can ask for unreachable', async () => {
    const document = await rawDocument();
    const unreachableOnly = evaluateScanGate(document, { kind: 'states', rules: [{ state: 'unreachable', severity: 'low' }] });
    expect(unreachableOnly.counted.map((finding) => finding.state)).toEqual(['unreachable']);

    // The severity form does not count unreachable: that state carries its own
    // completed analysis, and a build must not fail on it.
    expect(GATING_STATES).not.toContain('unreachable');
  });

  it('stays silent about severities, because the presentation contract forbids a bare one', async () => {
    for (const gate of [
      evaluateScanGate(await rawDocument(), { kind: 'severity', severity: 'critical' }),
      evaluateScanGate(await suppressed(), { kind: 'severity', severity: 'critical' }),
      evaluateScanGate(await suppressed(), { kind: 'severity', severity: 'critical' }, { failOnNew: true }),
      evaluateScanGate(await rawDocument(), parseFailOnSpec('reachable:high')),
    ]) {
      expect(findViolations(gate.sentence)).toEqual([]);
    }
    expect(formatFailOnSpec(parseFailOnSpec('reachable:high,present:low'))).toBe('reachable:high,present:low');
  });
});

describe('what the gate refuses to count', () => {
  it('does not count a finding a baseline excluded', async () => {
    const document = await suppressed();
    const gate = evaluateScanGate(document, { kind: 'severity', severity: 'critical' }, { failOnNew: true });
    // The accepted path-traversal finding is still in the document and still
    // medium severity; it does not reach the gate.
    expect(document.findings.some((finding) => finding.suppression?.kind === 'baseline')).toBe(true);
    expect(gate.counted.some((finding) => finding.location?.file === 'src/files.ts')).toBe(false);
  });

  it('does not count a state that carries its own exclusion', async () => {
    const document = await rawDocument();
    const excluded = document.findings.filter((finding) => !GATING_STATES.includes(finding.state));
    expect(excluded.map((finding) => finding.state).sort()).toEqual(['unreachable']);
    expect(evaluateScanGate(document, { kind: 'none' }, { failOnNew: true }).counted.some((finding) => finding.state === 'unreachable')).toBe(
      false,
    );
  });

  it('passes when every finding is excluded, and says how many were', async () => {
    const raw = await rawDocument();
    const everything = writeBaseline(raw, { reason: 'the whole pilot tree is accepted for now', now: NOW });
    const document = applySuppressions(raw, {
      baseline: { baseline: everything, path: 'pilot.json' },
      now: NOW,
    });
    const gate = evaluateScanGate(document, { kind: 'severity', severity: 'info' });
    expect(gate.tripped).toBe(false);
    expect(gate.exitCode).toBe(0);
    expect(gate.sentence).toContain('excluded');
  });
});

describe('--fail-on-new', () => {
  it('counts every severity, including a low finding the threshold would skip', async () => {
    const document = await rawDocument();
    const withBaseline = await suppressed();
    const everySeverity = evaluateScanGate(document, { kind: 'severity', severity: 'info' });
    expect(everySeverity.counted).toHaveLength(5);

    // The threshold drops the low finding; --fail-on-new brings it back. This
    // pair is what fails if the flag stops reaching the filter.
    const thresholded = evaluateScanGate(document, { kind: 'severity', severity: 'high' });
    const withNew = evaluateScanGate(document, { kind: 'severity', severity: 'high' }, { failOnNew: true });
    expect(thresholded.counted.some((finding) => finding.severity === 'low')).toBe(false);
    expect(withNew.counted.some((finding) => finding.severity === 'low')).toBe(true);
    expect(withNew.counted.length).toBeGreaterThan(thresholded.counted.length);

    // Same findings, one accepted: the gate counts what is left, and a low
    // finding that was always there still counts under --fail-on-new because the
    // threshold is not involved.
    const gate = evaluateScanGate(withBaseline, { kind: 'severity', severity: 'info' }, { failOnNew: true });
    expect(gate.counted.some((finding) => finding.suppression !== null)).toBe(false);
    expect(gate.failOnNew).toBe(true);
  });

  it('counts more than a state spec names, because the flag is about new findings', async () => {
    // A repository that gates on proven-exploitable findings and then adds
    // --fail-on-new must not find its new `present` findings passing. The two
    // flags answer different questions and --fail-on-new is the wider one.
    const document = await rawDocument();
    const spec = { kind: 'states' as const, rules: [{ state: 'exploitable' as const, severity: 'critical' as const }] };
    const narrowed = evaluateScanGate(document, spec);
    const widened = evaluateScanGate(document, spec, { failOnNew: true });

    expect(narrowed.counted).toHaveLength(0);
    expect(widened.counted.length).toBeGreaterThan(0);
    expect(widened.counted.every((finding) => GATING_STATES.includes(finding.state))).toBe(true);
    expect(widened.tripped).toBe(true);
  });

  it('still excludes a finding the analysis proved unreachable while the threshold is lifted', async () => {
    const document = await rawDocument();
    const gate = evaluateScanGate(document, { kind: 'severity', severity: 'info' }, { failOnNew: true });
    expect(gate.counted.some((finding) => finding.state === 'unreachable')).toBe(false);
  });
});

describe('a document without the suppression block', () => {
  // The schema made the field optional, so a document written before it existed
  // has to render and gate the same way as one with zeros in it. The failure
  // this guards against is a TypeError on a report path, which would be read as
  // a clean scan by whoever acts on the exit code.
  async function bare(): Promise<ContractDocument> {
    const document = await rawDocument();
    delete document.suppressions;
    return document;
  }

  it('renders the table and the text report', async () => {
    const document = await bare();
    expect(renderTable(document)).toContain('STATE');
    expect(textFromContract(document)).toContain('findings');
  });

  it('gates as if nothing were excluded', async () => {
    const gate = evaluateScanGate(await bare(), { kind: 'severity', severity: 'medium' });
    expect(gate.counted).toHaveLength(4);
    expect(gate.tripped).toBe(true);
    // Nothing was excluded, so the sentence must not claim an exclusion passed
    // the run: that wording is what a reader takes as the reason for exit 0.
    expect(gate.sentence).toBe('Gate: failed. 4 findings at or above the threshold set by --fail-on, and not excluded.');
  });
});
