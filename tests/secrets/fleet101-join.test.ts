/**
 * The 101-repository baseline-to-final join: every baseline finding id has a
 * previous label and a final status, every final finding id is accounted for,
 * and the six baseline true positives that are not reported in the final scan
 * carry a per-id explanation instead of a count change.
 */

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { forbiddenKeyPaths } from '../../scripts/secrets-known19.js';
import {
  findingKey,
  joinFleet,
  validateJoin,
  type BaselineRow,
  type FinalRow,
  type Join,
  type OutcomeRow,
} from '../../scripts/secrets-fleet101-join.js';

const REPO = fileURLToPath(new URL('../..', import.meta.url));
const DIR = join(REPO, 'benchmark', 'secrets-fleet101');
const baseline = (JSON.parse(readFileSync(join(DIR, 'baseline.json'), 'utf8')) as { rows: BaselineRow[] }).rows;
const final = (JSON.parse(readFileSync(join(DIR, 'final.json'), 'utf8')) as { rows: FinalRow[] }).rows;
const outcomes = (JSON.parse(readFileSync(join(DIR, 'outcomes.json'), 'utf8')) as { rows: OutcomeRow[] }).rows;
const joinDoc = JSON.parse(readFileSync(join(DIR, 'join.json'), 'utf8')) as Join;

describe('the 101-repository join accounts for every baseline and final finding', () => {
  it('summarises 102 baseline findings (82 test-path, 20 judged) against 11 final findings', () => {
    expect(joinDoc.summary).toEqual({
      baseline_total: 102,
      baseline_not_applicable: 82,
      baseline_judged: 20,
      baseline_labels: { true_positive: 12, false_positive: 4, new: 4 },
      final_total: 11,
      preserved_exact: 6,
      baseline_true_positive_preserved: 6,
      baseline_true_positive_not_reported: 6,
      baseline_false_positive: 4,
      baseline_new: 4,
      final_new: 5,
      final_preserved: 6,
    });
    expect(joinDoc.baseline).toHaveLength(102);
    expect(joinDoc.final).toHaveLength(11);
  });

  it('preserves six baseline true positives at the exact line', () => {
    const preserved = joinDoc.baseline.filter((row) => row.status === 'preserved_exact_line');
    expect(preserved.map((row) => row.finding_id)).toEqual([
      'FLEET-R0034-F0000',
      'FLEET-R0034-F0001',
      'FLEET-R0034-F0002',
      'FLEET-R0034-F0003',
      'FLEET-R0051-F0000',
      'FLEET-R0094-F0000',
    ]);
    for (const row of preserved) {
      expect(row.baseline_label, row.finding_id).toBe('true_positive');
      expect(row.final_rule, row.finding_id).toBe(row.rule);
      expect(row.final_line, row.finding_id).toBe(row.line);
      expect(row.explanation, row.finding_id).toMatch(/same repository, path, line and rule/);
    }
  });

  it('explains each of the six baseline true positives the final scan does not report', () => {
    const missing = joinDoc.baseline.filter(
      (row) => row.baseline_label === 'true_positive' && row.status !== 'preserved_exact_line'
    );
    expect(missing.map((row) => row.finding_id)).toEqual([
      'FLEET-R0036-F0000',
      'FLEET-R0045-F0000',
      'FLEET-R0045-F0001',
      'FLEET-R0058-F0000',
      'FLEET-R0060-F0000',
      'FLEET-R0081-F0003',
    ]);
    const byId = new Map(missing.map((row) => [row.finding_id, row]));
    expect(byId.get('FLEET-R0036-F0000')?.status).toBe('no_match');
    expect(byId.get('FLEET-R0036-F0000')?.explanation).toMatch(/private-key-block tightening/);
    expect(byId.get('FLEET-R0045-F0000')?.status).toBe('no_match');
    expect(byId.get('FLEET-R0045-F0001')?.status).toBe('no_match');
    expect(byId.get('FLEET-R0058-F0000')?.status).toBe('no_match');
    expect(byId.get('FLEET-R0060-F0000')?.status).toBe('suppressed');
    expect(byId.get('FLEET-R0060-F0000')?.suppression).toBe('placeholder-value');
    expect(byId.get('FLEET-R0081-F0003')?.status).toBe('suppressed');
    expect(byId.get('FLEET-R0081-F0003')?.suppression).toBe('test-fixture-example-doc-path');
    for (const row of missing) {
      expect(row.model_label, row.finding_id).toBe('false_positive');
      expect(row.explanation.trim(), row.finding_id).not.toBe('');
    }
  });

  it('records the outcome of every baseline false positive and new finding', () => {
    const byId = new Map(joinDoc.baseline.map((row) => [row.finding_id, row]));
    expect(byId.get('FLEET-R0017-F0000')?.status).toBe('suppressed');
    expect(byId.get('FLEET-R0017-F0000')?.suppression).toBe('test-fixture-example-doc-path');
    expect(byId.get('FLEET-R0044-F0005')?.status).toBe('no_match');
    expect(byId.get('FLEET-R0045-F0006')?.status).toBe('suppressed');
    expect(byId.get('FLEET-R0045-F0006')?.suppression).toBe('test-fixture-example-doc-path');
    expect(byId.get('FLEET-R0060-F0001')?.status).toBe('suppressed');
    expect(byId.get('FLEET-R0060-F0001')?.suppression).toBe('basic-auth-example-host');
    for (const id of ['FLEET-R0047-F0000', 'FLEET-R0058-F0001', 'FLEET-R0058-F0002', 'FLEET-R0058-F0003']) {
      expect(byId.get(id)?.baseline_label, id).toBe('new');
      expect(byId.get(id)?.status, id).toBe('no_match');
      expect(byId.get(id)?.explanation, id).toMatch(/private-key-block tightening/);
    }
  });

  it('lists all 11 final findings and marks the five that are new', () => {
    const fresh = joinDoc.final.filter((row) => row.status === 'new');
    expect(fresh).toHaveLength(5);
    expect(fresh.map((row) => `${row.repo_id}:${row.path.split('/').pop()}:${row.line}`)).toEqual([
      'FLEET-R0008:V1.16__insert_workflow_data.sql:3',
      'FLEET-R0008:V1.16__insert_workflow_data.sql:3',
      'FLEET-R0031:bioportal_tool.py:22',
      'FLEET-R0034:iflow.js:42',
      'FLEET-R0035:ui.html:397',
    ]);
    for (const row of fresh) expect(row.baseline_finding_id).toBeNull();
    const preserved = joinDoc.final.filter((row) => row.status === 'preserved');
    expect(preserved.map((row) => row.baseline_finding_id)).toEqual([
      'FLEET-R0034-F0000',
      'FLEET-R0034-F0001',
      'FLEET-R0034-F0002',
      'FLEET-R0034-F0003',
      'FLEET-R0051-F0000',
      'FLEET-R0094-F0000',
    ]);
    for (const row of joinDoc.final) {
      expect(row.state, `${row.path}:${row.line}`).not.toBe('');
      expect(row.rule, `${row.path}:${row.line}`).toMatch(/^arniko\.secret\./);
    }
  });

  it('keeps every baseline row explained and the documents free of secret material', () => {
    expect(validateJoin(joinDoc, baseline, final, outcomes)).toEqual([]);
    for (const row of joinDoc.baseline) {
      expect(row.explanation.trim(), row.finding_id).not.toBe('');
      if (row.status === 'not_applicable_test_path') expect(row.baseline_label).toBe('not_applicable');
    }
    for (const doc of [joinDoc, baseline, final, outcomes]) {
      expect(forbiddenKeyPaths(doc)).toEqual([]);
    }
    for (const name of ['baseline.json', 'final.json', 'outcomes.json', 'join.json']) {
      const raw = readFileSync(join(DIR, name), 'utf8');
      for (const key of ['secret', 'match', 'matched', 'excerpt', 'context', 'value', 'raw', 'literal', 'credential', 'token', 'password']) {
        expect(raw, `${name} ${key}`).not.toMatch(new RegExp(`"${key}"\\s*:`));
      }
    }
  });
});

describe('the join helpers reject a tampered or incomplete join', () => {
  it('flags a changed status, a missing suppression and a broken summary', () => {
    const tampered = structuredClone(joinDoc);
    tampered.baseline[0]!.status = 'preserved_exact_line';
    const suppressed = tampered.baseline.find((row) => row.status === 'suppressed');
    expect(suppressed).toBeDefined();
    suppressed!.suppression = null;
    tampered.summary.final_total = 99;
    const problems = validateJoin(tampered, baseline, final, outcomes);
    expect(problems.join('\n')).toMatch(/does not recompute/);
    expect(problems.join('\n')).toMatch(/preserved but names no final rule or line/);
    expect(problems.join('\n')).toMatch(/suppressed but names no suppression/);
  });

  it('refuses a baseline finding with no recorded outcome', () => {
    expect(() => joinFleet(baseline, final, outcomes.slice(1))).toThrow(/no outcome recorded/);
  });

  it('refuses duplicate baseline finding ids', () => {
    expect(() => joinFleet([...baseline, baseline[0]!], final, outcomes)).toThrow(/duplicate baseline finding/);
  });

  it('keys a finding by repository, path, line and rule', () => {
    expect(findingKey({ repo_id: 'FLEET-R0001', path: 'src/a.ts', line: 4, rule: 'arniko.secret.jwt' })).toBe(
      'FLEET-R0001\u0000src/a.ts\u00004\u0000arniko.secret.jwt'
    );
  });
});
