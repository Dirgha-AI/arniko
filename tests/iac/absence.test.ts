/**
 * Absence, stated once per leaf.
 *
 * A negative operator passes when the attribute is missing. That is right where
 * the provider's default is the secure value and wrong where it is the
 * vulnerability, and the operator alone cannot tell you which — so every leaf
 * that behaves this way states its belief in `when_missing`. A leaf that says
 * nothing is an author who did not decide.
 *
 * Two things this test does not claim. A leaf under a `not` is skipped, because
 * the negation inverts the meaning of absence and the check-level fixture is the
 * only place that reads correctly. And a positive leaf may state `when_missing`
 * too; that is not required here, because a positive operator already fails on a
 * missing attribute and the declaration is then a comment rather than a rule.
 *
 * The floor at the end is not decoration. A walk that found nothing would pass
 * every rule above, which is the same false-clean shape the rules exist to catch.
 */

import { readdirSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { loadChecks } from '../../src/iac/checks.js';
import { iacPackDirectory } from '../../src/iac/index.js';
import { OPERATORS, type CheckDefinition, type Condition, type Definition } from '../../src/iac/policy.js';

/** The operators that answer `passed` when the attribute is not in the resource. */
const PASSES_ON_ABSENCE = new Set([
  'not_equals',
  'not_contains',
  'not_within',
  'not_regex_match',
  'not_intersects',
  'not_subset',
  'not_exists',
  'is_empty',
]);

const FIXTURES = fileURLToPath(new URL('../fixtures/iac/pack/', import.meta.url));
const PACK = loadChecks(iacPackDirectory());

interface Leaf {
  check: CheckDefinition;
  attribute: string;
  operator: string;
  whenMissing?: 'pass' | 'fail';
  negated: boolean;
}

function leaves(definition: Definition, negated = false): Array<{ leaf: Condition; negated: boolean }> {
  if ('and' in definition) return definition.and.flatMap((child) => leaves(child, negated));
  if ('or' in definition) return definition.or.flatMap((child) => leaves(child, negated));
  if ('not' in definition) return leaves(definition.not, !negated);
  return [{ leaf: definition, negated }];
}

function attributeLeaves(check: CheckDefinition): Leaf[] {
  return leaves(check.definition)
    .filter(({ leaf }) => leaf.cond_type === 'attribute')
    .map(({ leaf, negated }) => {
      const attribute = leaf as Extract<Condition, { cond_type: 'attribute' }>;
      return {
        check,
        attribute: attribute.attribute,
        operator: attribute.operator,
        whenMissing: attribute.when_missing,
        negated,
      };
    });
}

/** The absence case a check's fixtures name, which is the answer it asserts. */
function absenceCase(check: CheckDefinition): 'pass' | 'fail' | null {
  const directory = join(FIXTURES, check.framework, check.id);
  let entries: string[];
  try {
    entries = readdirSync(directory);
  } catch {
    return null;
  }
  if (entries.some((entry) => entry.startsWith('absent-safe.'))) return 'pass';
  if (entries.some((entry) => entry.startsWith('absent.'))) return 'fail';
  return null;
}

const ALL = PACK.checks.flatMap((check) => attributeLeaves(check));
const SUBJECT = ALL.filter((leaf) => PASSES_ON_ABSENCE.has(leaf.operator) && !leaf.negated);

describe('every leaf that passes on a missing attribute says what absence means', () => {
  it('names only operators the engine implements', () => {
    const known = new Set<string>(OPERATORS);
    for (const operator of PASSES_ON_ABSENCE) expect(known.has(operator), operator).toBe(true);
    expect(ALL.length).toBeGreaterThan(0);
  });

  it('finds no leaf in this class without a when_missing', () => {
    const silent = SUBJECT.filter((leaf) => leaf.whenMissing === undefined);
    expect(silent.map((leaf) => `${leaf.check.id}: ${leaf.attribute} (${leaf.operator})`)).toEqual([]);
  });

  it('agrees with the absence fixture each check ships', () => {
    // The leaf and the fixture are two statements of one belief about the
    // provider. A check whose absence case fails cannot contain a negative leaf
    // that says the default is safe, and the other way round.
    const contradictions = SUBJECT.filter((leaf) => {
      const stated = absenceCase(leaf.check);
      return stated !== null && leaf.whenMissing !== undefined && leaf.whenMissing !== stated;
    });
    expect(contradictions.map((leaf) => `${leaf.check.id}: ${leaf.attribute} states ${leaf.whenMissing}, its absence case says ${absenceCase(leaf.check)}`)).toEqual([]);
  });

  it('walks enough of the pack for the rules above to mean something', () => {
    // 108 leaves state it today across 449 checks, in five frameworks. A walk
    // that returned nothing would satisfy every assertion above, so the floor is
    // the guard on the guard.
    expect(SUBJECT.length).toBeGreaterThanOrEqual(60);
    expect(new Set(SUBJECT.map((leaf) => leaf.check.framework)).size).toBe(5);
    expect(new Set(SUBJECT.filter((leaf) => leaf.whenMissing === 'fail').map((leaf) => leaf.check.id)).size).toBeGreaterThan(10);
  });
});
