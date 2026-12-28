/**
 * SANC-408: SQLAlchemy claim labels from the SANC-386 post-fix adjudication.
 *
 * The 249-repository corpus sampled 25 shipping findings for each of the two
 * SQLAlchemy rules. Both rules' stated claim held on almost every sampled
 * finding, while the interpolated value was a constant, placeholder or
 * internal identifier on all but one: claim precision and actionable security
 * precision are different numbers and must not be pooled. The labels files
 * record both counts separately; this test pins the counts to the adjudication
 * and checks the rule ids exist in the shipped Python pack.
 */

import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse } from 'yaml';

const REPO = fileURLToPath(new URL('../..', import.meta.url));
const FIXTURES = join(REPO, 'benchmark', 'rules', 'fixtures', 'arniko-core-python');

interface Labels {
  rule: string;
  sample: { n: number; claim_true: number; security_tp: number };
  definitions: { claim_true: string; security_tp: string };
  source: string;
  note: string;
}

function labelsFor(name: string): Labels {
  return JSON.parse(readFileSync(join(FIXTURES, name, 'labels.json'), 'utf8')) as Labels;
}

function packRuleIds(): Set<string> {
  const doc = parse(readFileSync(join(REPO, 'rules', 'first-party', 'python.yml'), 'utf8')) as {
    rules?: Array<{ id?: string }>;
  };
  return new Set((doc.rules ?? []).map((rule) => rule.id).filter((id): id is string => typeof id === 'string'));
}

describe('SQLAlchemy claim labels', () => {
  const cases = [
    { fixture: 'sqlalchemy-raw-sql', rule: 'arniko.sqlalchemy-raw-sql.python', claimTrue: 25, securityTp: 1 },
    { fixture: 'sqlalchemy-text', rule: 'arniko.sqlalchemy-text.python', claimTrue: 24, securityTp: 0 },
  ] as const;

  for (const entry of cases) {
    it(`${entry.fixture}: records the adjudication counts separately`, () => {
      const labels = labelsFor(entry.fixture);
      expect(labels.rule).toBe(entry.rule);
      expect(labels.sample).toEqual({ n: 25, claim_true: entry.claimTrue, security_tp: entry.securityTp });
      expect(labels.sample.security_tp).toBeLessThanOrEqual(labels.sample.claim_true);
      expect(labels.sample.claim_true).toBeLessThanOrEqual(labels.sample.n);
      expect(labels.definitions.claim_true.length).toBeGreaterThan(0);
      expect(labels.definitions.security_tp.length).toBeGreaterThan(0);
      expect(labels.source).toContain('SANC-386');
      expect(labels.note).toMatch(/must not be pooled/i);
    });

    it(`${entry.fixture}: names a rule in the shipped Python pack`, () => {
      expect(packRuleIds().has(entry.rule)).toBe(true);
    });
  }
});
