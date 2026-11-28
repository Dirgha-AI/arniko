/**
 * Rama decides from the graph, and says what it read.
 *
 * The cases that matter: the same finding gets a different class in a different
 * kind of repository, an inferred field caps confidence, an unknown repository
 * gets no class, and a model answer that names a record it was not shown is
 * thrown away.
 */

import { describe, expect, it } from 'vitest';
import { loadCorpus } from '../../src/knowledge/corpus.js';
import {
  deriveConfidence,
  evaluate,
  evaluateWithEscalation,
  familyOf,
  IMPACT_CLASSES,
} from '../../src/knowledge/rama.js';
import type { EnergyRepoRecord, FindingInput, ImpactEscalator } from '../../src/knowledge/types.js';
import { makeRecord, writeGraph } from './helpers.js';

function record(overrides: Record<string, unknown> = {}): EnergyRepoRecord {
  const dir = writeGraph([makeRecord(overrides)]);
  const result = loadCorpus(dir);
  const first = result.corpus?.records.values().next().value;
  if (!first) throw new Error(`fixture did not load: ${result.reason ?? result.issues[0]?.reason}`);
  return first;
}

const finding = (overrides: Partial<FindingInput> = {}): FindingInput => ({
  id: 'fnd_0000000000000001',
  cwe: 'CWE-78',
  category: 'sast',
  severity: 'high',
  state: 'present',
  title: 'OS command injection',
  scanner: 'opengrep',
  ...overrides,
});

describe('familyOf', () => {
  it('groups CWEs and returns null for one it does not classify', () => {
    expect(familyOf('CWE-78')).toBe('code-execution');
    expect(familyOf('cwe-502')).toBe('code-execution');
    expect(familyOf('CWE-400')).toBe('availability');
    expect(familyOf('CWE-99999')).toBeNull();
    expect(familyOf(null)).toBeNull();
  });
});

describe('evaluate', () => {
  it('gives no class to a repository the graph does not hold', () => {
    const verdict = evaluate(finding(), null);
    expect(verdict.impactClass).toBeNull();
    expect(verdict.confidence).toBeNull();
    expect(verdict.undeterminedReason).toContain('not in the energy graph');
    expect(verdict.controls).toEqual([]);
  });

  it('reads the class off the record: the same finding in two layers differs', () => {
    const ot = evaluate(finding(), record());
    const grid = evaluate(
      finding(),
      record({ layer: 'grid-analysis', trust_boundary: { value: 'corporate-to-cloud', basis: 'inferred', source: null, rationale: 'planning tool' } }),
    );
    expect(ot.impactClass).toBe('control-path-compromise');
    expect(grid.impactClass).not.toBe('control-path-compromise');
    expect(IMPACT_CLASSES).toContain(ot.impactClass);
  });

  it('treats a component providing a protection function as safety-affecting', () => {
    const verdict = evaluate(finding(), record({ functions: ['protection-coordination', 'power-flow'] }));
    expect(verdict.impactClass).toBe('safety-function-compromise');
    expect(verdict.rule).toBe('rama/1#R3');
  });

  it('does not claim operational impact for a project operators do not deploy', () => {
    const verdict = evaluate(
      finding(),
      record({ operator_deployed: { value: 'no', basis: 'documented', source: 'README.md:2', rationale: null } }),
    );
    expect(verdict.impactClass).toBe('energy-context-only');
    expect(verdict.rule).toBe('rama/1#R1');
    expect(verdict.controls).toEqual([]);
  });

  it('does not claim operational impact when deployment is unknown', () => {
    const verdict = evaluate(
      finding(),
      record({ operator_deployed: { value: 'unknown', basis: 'unknown', source: null, rationale: 'no claim found' } }),
    );
    expect(verdict.impactClass).toBe('energy-context-only');
    expect(verdict.rule).toBe('rama/1#R2');
  });

  it('routes a settlement tool weakness, a metering one and an OT-to-IT one apart', () => {
    expect(evaluate(finding(), record({ layer: 'markets-operations' })).impactClass).toBe('market-settlement-integrity');
    expect(evaluate(finding(), record({ layer: 'metering-customer' })).impactClass).toBe('metering-integrity');
    expect(
      evaluate(finding(), record({ layer: 'telemetry-integration', trust_boundary: { value: 'ot-to-it', basis: 'documented', source: 'docs/a.md:9', rationale: null } })).impactClass,
    ).toBe('ot-it-boundary-crossing');
  });

  it('routes a dependency weakness to the supply chain regardless of layer', () => {
    const verdict = evaluate(finding({ cwe: 'CWE-1104' }), record({ layer: 'grid-analysis' }));
    expect(verdict.impactClass).toBe('supply-chain-into-operations');
    expect(verdict.evidence.some((e) => e.field === 'dependencies')).toBe(true);
  });

  it('points a disclosure weakness at a regulated-data class only when the record touches a control regime', () => {
    const withRegime = evaluate(
      finding({ cwe: 'CWE-200' }),
      record({ standards: [{ key: 'nerc-cip', occurrences: 4, example: 'docs/cip.md', basis: 'direct' }] }),
    );
    const without = evaluate(finding({ cwe: 'CWE-200' }), record({ standards: [] }));
    expect(withRegime.impactClass).toBe('regulated-data-exposure');
    expect(without.impactClass).toBe('energy-context-only');
  });

  it('refuses to classify a weakness class it does not know, and says so', () => {
    const verdict = evaluate(finding({ cwe: 'CWE-99999' }), record());
    expect(verdict.impactClass).toBeNull();
    expect(verdict.undeterminedReason).toContain('CWE-99999');
  });

  it('refuses to classify a finding with no CWE', () => {
    const verdict = evaluate(finding({ cwe: null }), record());
    expect(verdict.impactClass).toBeNull();
    expect(verdict.undeterminedReason).toContain('no CWE');
  });

  it('carries the record field and its source into the evidence', () => {
    const verdict = evaluate(finding(), record());
    const boundary = verdict.evidence.find((e) => e.field === 'trust_boundary');
    expect(boundary?.value).toBe('field-device-to-control');
    expect(boundary?.source).toBe('docs/a.md:2');
    expect(boundary?.ref).toBe('acme/widget');
  });

  it('points every non-generic class at at least one control, and the generic one at none', () => {
    for (const impact of IMPACT_CLASSES) {
      if (impact === 'energy-context-only') continue;
      const cwes: Record<string, string> = {
        'safety-function-compromise': 'CWE-78',
        'control-path-compromise': 'CWE-78',
        'market-settlement-integrity': 'CWE-78',
        'metering-integrity': 'CWE-78',
        'regulated-data-exposure': 'CWE-200',
        'ot-it-boundary-crossing': 'CWE-287',
        'supply-chain-into-operations': 'CWE-1104',
        'operations-availability': 'CWE-400',
      };
      const layers: Record<string, Record<string, unknown>> = {
        'safety-function-compromise': { functions: ['interlock'] },
        'control-path-compromise': {},
        'market-settlement-integrity': { layer: 'markets-operations' },
        'metering-integrity': { layer: 'metering-customer' },
        'regulated-data-exposure': { standards: [{ key: 'nerc-cip', occurrences: 2, example: 'a', basis: 'direct' }] },
        'ot-it-boundary-crossing': {
          layer: 'telemetry-integration',
          trust_boundary: { value: 'ot-to-it', basis: 'documented', source: 'x:1', rationale: null },
        },
        'supply-chain-into-operations': {},
        'operations-availability': {},
      };
      const verdict = evaluate(finding({ cwe: cwes[impact] }), record(layers[impact]));
      expect(verdict.impactClass, `${impact} with ${cwes[impact]}`).toBe(impact);
      expect(verdict.controls.length, impact).toBeGreaterThan(0);
      expect(verdict.controls.every((c) => c.source.startsWith('http'))).toBe(true);
    }
  });
});

describe('deriveConfidence', () => {
  const repo = record();

  it('is high only for a strong finding state over fields that were read', () => {
    expect(deriveConfidence(finding({ state: 'reachable' }), repo, [])).toBe('high');
    expect(deriveConfidence(finding({ state: 'present' }), repo, [])).toBe('medium');
  });

  it('caps at medium when a field it rests on was inferred', () => {
    const inferred = [{ kind: 'graph-record' as const, ref: 'acme/widget', field: 'trust_boundary', value: 'inside-ot', basis: 'inferred', source: null, note: '' }];
    expect(deriveConfidence(finding({ state: 'exploitable' }), repo, inferred)).toBe('medium');
  });

  it('caps at low when a field it rests on is unknown', () => {
    const unknown = [{ kind: 'graph-record' as const, ref: 'acme/widget', field: 'trust_boundary', value: 'unknown', basis: 'unknown', source: null, note: '' }];
    expect(deriveConfidence(finding({ state: 'exploitable' }), repo, unknown)).toBe('low');
  });

  it('caps at medium when the graph can only call deployment likely', () => {
    const likely = record({
      operator_deployed: {
        value: 'likely',
        basis: 'inferred',
        source: null,
        rationale: 'the code implements modbus, which an operator stack speaks, and the repository names no deployment',
      },
    });
    expect(deriveConfidence(finding({ state: 'exploitable' }), likely, [])).toBe('medium');
  });
});

describe('evaluateWithEscalation', () => {
  const repo = record();

  const escalator = (answer: { impactClass: string | null; usedRecords: string[]; confidence?: 'high' | 'medium' | 'low' }): ImpactEscalator => ({
    id: 'test-model',
    async escalate() {
      return {
        impactClass: answer.impactClass as never,
        confidence: answer.confidence ?? 'high',
        usedRecords: answer.usedRecords,
        rationale: 'read the record',
      };
    },
  });

  it('does not ask a model when the rules decided', async () => {
    let asked = false;
    const spy: ImpactEscalator = {
      id: 'spy',
      async escalate() {
        asked = true;
        return { impactClass: null, confidence: null, usedRecords: [], rationale: '' };
      },
    };
    const verdict = await evaluateWithEscalation(finding(), repo, spy);
    expect(asked).toBe(false);
    expect(verdict.impactClass).toBe('control-path-compromise');
  });

  it('keeps an answer that names the record it was shown, and caps it at medium', async () => {
    const verdict = await evaluateWithEscalation(finding({ cwe: 'CWE-99999' }), repo, escalator({
      impactClass: 'operations-availability',
      usedRecords: ['acme/widget'],
      confidence: 'high',
    }));
    expect(verdict.impactClass).toBe('operations-availability');
    expect(verdict.confidence).toBe('medium');
    expect(verdict.model?.accepted).toBe(true);
    expect(verdict.controls.length).toBeGreaterThan(0);
  });

  it('discards an answer that cites a record it was never shown', async () => {
    const verdict = await evaluateWithEscalation(finding({ cwe: 'CWE-99999' }), repo, escalator({
      impactClass: 'operations-availability',
      usedRecords: ['someone/else'],
    }));
    expect(verdict.impactClass).toBeNull();
    expect(verdict.model?.accepted).toBe(false);
    expect(verdict.model?.rejectedBecause).toContain('someone/else');
    expect(verdict.undeterminedReason).toContain('discarded');
  });

  it('discards an answer that cites nothing', async () => {
    const verdict = await evaluateWithEscalation(finding({ cwe: 'CWE-99999' }), repo, escalator({
      impactClass: 'operations-availability',
      usedRecords: [],
    }));
    expect(verdict.impactClass).toBeNull();
    expect(verdict.model?.rejectedBecause).toContain('cited no record');
  });

  it('discards a class outside the closed set', async () => {
    const verdict = await evaluateWithEscalation(finding({ cwe: 'CWE-99999' }), repo, escalator({
      impactClass: 'catastrophic-grid-failure',
      usedRecords: ['acme/widget'],
    }));
    expect(verdict.impactClass).toBeNull();
    expect(verdict.model?.rejectedBecause).toContain('not a Rama impact class');
  });

  it('keeps the rule verdict when the model throws', async () => {
    const throwing: ImpactEscalator = {
      id: 'broken',
      async escalate() {
        throw new Error('endpoint refused');
      },
    };
    const verdict = await evaluateWithEscalation(finding({ cwe: 'CWE-99999' }), repo, throwing);
    expect(verdict.impactClass).toBeNull();
    expect(verdict.model?.rejectedBecause).toContain('endpoint refused');
  });

  it('never escalates without a record, because there is nothing to cite', async () => {
    let asked = false;
    const spy: ImpactEscalator = {
      id: 'spy',
      async escalate() {
        asked = true;
        return { impactClass: null, confidence: null, usedRecords: [], rationale: '' };
      },
    };
    const verdict = await evaluateWithEscalation(finding(), null, spy);
    expect(asked).toBe(false);
    expect(verdict.impactClass).toBeNull();
  });
});

describe('the corrections the independent review asked for', () => {
  it('classifies a compiled-out check as a decision, not a silence', () => {
    // CWE-703 is what bandit's assert_used carries. It dominated one pilot's
    // decline list, which read like 12,000 unexamined findings.
    const verdict = evaluate(finding({ cwe: 'CWE-703' }), record());
    expect(verdict.impactClass).toBe('energy-context-only');
    expect(verdict.rule).toBe('rama/1#R4');
    expect(verdict.confidence).not.toBe('high');
    expect(verdict.undeterminedReason).toBeNull();
  });

  it('does not call a standard direct when the record says it was inferred', () => {
    // The evidence for a label carries the label's own basis, and an inferred
    // one caps the confidence whatever the finding state is.
    const inferredStandard = record({
      standards: [{ key: 'nerc-cip', occurrences: 4, example: 'docs/a.md', basis: 'inferred' }],
    });
    const verdict = evaluate(finding({ cwe: 'CWE-200', state: 'reachable' }), inferredStandard);
    expect(verdict.impactClass).toBe('regulated-data-exposure');
    expect(verdict.confidence).toBe('medium');
    const standard = verdict.evidence.find((e) => e.field === 'standards');
    expect(standard?.basis).toBe('inferred');
  });

  it('never writes undefined into the evidence of a declined finding', () => {
    const verdict = evaluate(finding({ cwe: 'CWE-99999' }), record());
    for (const item of verdict.evidence) {
      expect(item.value).not.toBe('undefined');
      expect(item.basis).toBeTruthy();
    }
  });

  it('names the rule table in a digest a consumer can compare', async () => {
    const { RULE_TABLE, RAMA_RULES_DIGEST } = await import('../../src/knowledge/rama.js');
    expect(Object.keys(RULE_TABLE).length).toBe(13);
    expect(RAMA_RULES_DIGEST).toMatch(/^sha256:[0-9a-f]{64}$/);
    // Every rule id the table can emit is in RULE_TABLE, so a reader can map a
    // verdict's rule to its class without running the code.
    const reachable = evaluate(finding({ cwe: 'CWE-78', state: 'reachable' }), record());
    expect(RULE_TABLE[reachable.rule as string]).toBe('control-path-compromise');
  });
});
