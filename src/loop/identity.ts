/**
 * Deciding that two documents are talking about the same weakness.
 *
 * A finding's id is derived from its content, including `file` and `line`
 * (`src/contract/normalise.ts`). That is right for a scan — the same bytes give
 * the same id — and wrong for a loop: fixing twenty lines above a sink moves the
 * line, changes the id, and makes one weakness look like one retirement plus one
 * new finding. A loop that reported that as churn would be wrong, and a loop that
 * assumed the opposite would invent remediations.
 *
 * So identity is established in tiers, strongest first, and every pairing records
 * the tier that made it:
 *
 * | tier | key | what it means |
 * |---|---|---|
 * | `id` | the contract id | the same finding, byte for byte |
 * | `content` | scanner, rule, cwe, file, title, message | the same weakness at a new line in the same file |
 * | `sink` | scanner, rule, cwe, file, line, title | the same sink, with the scanner's wording changed |
 * | `file` | scanner, rule, cwe, file | one unmatched weakness of this rule in this file on each side |
 *
 * A tier only pairs a base finding with a head finding when the key is unique on
 * both sides of what is still unmatched. Two identical sinks in one file are
 * ambiguous, and guessing would attribute a remediation to the wrong one. The
 * weak tiers never count towards a KPI: `countsForKpi` is false below `content`,
 * because a number produced by a heuristic is not evidence an auditor can walk.
 *
 * A weakness that moves to a different file is not inferred at all, deliberately.
 * It appears as one retirement and one appearance, which shows the churn honestly
 * instead of hiding it behind a guess.
 */

import type { ContractFinding } from '../contract/types.js';

/** Strongest first. `file` is the weakest tier and never counts toward a KPI. */
export type Identity = 'id' | 'content' | 'sink' | 'file';

const TIERS: Identity[] = ['content', 'sink', 'file'];

/** True when the tier is strong enough to state a transition as evidence. */
export function countsForKpi(identity: Identity | null): boolean {
  return identity === 'id' || identity === 'content';
}

export interface FindingPair {
  base: ContractFinding | null;
  head: ContractFinding | null;
  identity: Identity | null;
}

function keyOf(identity: Identity, finding: ContractFinding): string {
  const file = finding.location?.file ?? '';
  const line = finding.location?.line ?? '';
  const rule = finding.rule ?? '';
  const cwe = finding.cwe ?? '';
  switch (identity) {
    case 'id':
      return finding.id;
    case 'content':
      return [finding.scanner, rule, cwe, file, finding.title, finding.message].join('\u0000');
    case 'sink':
      return [finding.scanner, rule, cwe, file, line, finding.title].join('\u0000');
    case 'file':
      return [finding.scanner, rule, cwe, file].join('\u0000');
  }
}

/** Groups findings by a tier's key, values in document order. */
function groupBy(findings: ContractFinding[], identity: Identity): Map<string, ContractFinding[]> {
  const groups = new Map<string, ContractFinding[]>();
  for (const finding of findings) {
    const key = keyOf(identity, finding);
    const bucket = groups.get(key);
    if (bucket) bucket.push(finding);
    else groups.set(key, [finding]);
  }
  return groups;
}

/**
 * Pairs every finding that can be paired, strongest tier first.
 *
 * Returns one entry per base finding and one per head finding that survived, in
 * the order the head document lists them followed by the retirements, so a
 * caller can render without sorting. Pairing is a pure function of the two
 * documents: the same pair always yields the same result.
 */
export function pairFindings(base: ContractFinding[], head: ContractFinding[]): FindingPair[] {
  const pairs: FindingPair[] = [];
  const remainingBase = [...base];
  const remainingHead = [...head];

  // Tier 1 is by id and needs no uniqueness rule: the id is the finding.
  const byId = new Map(remainingHead.map((finding) => [finding.id, finding]));
  const stillBase: ContractFinding[] = [];
  for (const finding of remainingBase) {
    const match = byId.get(finding.id);
    if (match) {
      pairs.push({ base: finding, head: match, identity: 'id' });
      byId.delete(finding.id);
    } else {
      stillBase.push(finding);
    }
  }
  let stillHead = [...byId.values()];

  for (const identity of TIERS) {
    const baseGroups = groupBy(stillBase, identity);
    const headGroups = groupBy(stillHead, identity);
    const takenBase = new Set<ContractFinding>();
    const takenHead = new Set<ContractFinding>();
    for (const [key, group] of baseGroups) {
      // Ambiguity is not resolved by guessing: the pair stays unmatched and is
      // reported as a retirement plus an appearance.
      if (group.length !== 1) continue;
      const counterpart = headGroups.get(key);
      if (!counterpart || counterpart.length !== 1) continue;
      const from = group[0];
      const to = counterpart[0];
      if (!from || !to) continue;
      pairs.push({ base: from, head: to, identity });
      takenBase.add(from);
      takenHead.add(to);
    }
    if (takenBase.size > 0) {
      stillHead = stillHead.filter((finding) => !takenHead.has(finding));
      const kept = stillBase.filter((finding) => !takenBase.has(finding));
      stillBase.length = 0;
      stillBase.push(...kept);
    }
  }

  for (const finding of stillHead) pairs.push({ base: null, head: finding, identity: null });
  for (const finding of stillBase) pairs.push({ base: finding, head: null, identity: null });
  return pairs;
}
