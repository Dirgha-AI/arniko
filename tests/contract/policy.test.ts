/**
 * The policy record: a filtered scan is not a narrow one.
 *
 * A `suppress` rule removes the finding from `findings` entirely, so before this
 * record existed a scan whose rules dropped forty findings produced a document
 * identical to a scan that only ever found the remainder — the narrowing the
 * contract forbids, reached by configuration instead of by a parser. These tests
 * hold the document to the record: present when a rule matched, absent when none
 * did, ordered so two runs serialise the same bytes, and rejected when the
 * totals disagree with the rules that produced them.
 */

import { describe, expect, it } from 'vitest';
import { canonicalJson } from '../../src/contract/canonical.js';
import { normaliseScan } from '../../src/contract/normalise.js';
import { contractIssues } from '../../src/contract/validate.js';
import { JudgementProtocol } from '../../src/judge/protocol.js';
import { baseInput } from './fixtures.js';

const APPLIED = [
  { ruleId: 'fixtures-are-not-secrets', action: 'suppress' as const, matched: 2 },
  { ruleId: 'bump-highs', action: 'escalate' as const, matched: 1 },
];

describe('the policy record', () => {
  it('is null when no rule matched', async () => {
    const document = await normaliseScan(baseInput(), new JudgementProtocol());
    expect(document.policy).toBeNull();
  });

  it('names each rule, its action and how many findings it touched', async () => {
    const document = await normaliseScan(baseInput({ policy: APPLIED }), new JudgementProtocol());
    expect(document.policy).toEqual({
      rules: [
        { ruleId: 'bump-highs', action: 'escalate', matched: 1 },
        { ruleId: 'fixtures-are-not-secrets', action: 'suppress', matched: 2 },
      ],
      suppressed: 2,
      escalated: 1,
    });
  });

  it('orders the rules by id, so two runs serialise to the same bytes', async () => {
    const ordered = await normaliseScan(baseInput({ policy: APPLIED }), new JudgementProtocol());
    const shuffled = await normaliseScan(
      baseInput({ policy: [...APPLIED].reverse() }),
      new JudgementProtocol(),
    );
    expect(canonicalJson(shuffled)).toBe(canonicalJson(ordered));
  });

  it('refuses a rule that matched nothing', async () => {
    const document = await normaliseScan(baseInput(), new JudgementProtocol());
    const issues = contractIssues({
      ...document,
      policy: { rules: [{ ruleId: 'never-matched', action: 'suppress', matched: 0 }], suppressed: 0, escalated: 0 },
    });
    expect(issues.join('\n')).toContain('/policy');
  });

  it('refuses a total that disagrees with the rules that produced it', async () => {
    const document = await normaliseScan(baseInput(), new JudgementProtocol());
    const issues = contractIssues({
      ...document,
      policy: { rules: [{ ruleId: 'a', action: 'suppress', matched: 2 }], suppressed: 1, escalated: 0 },
    });
    expect(issues.join('\n')).toContain('/policy/suppressed');
  });
});
