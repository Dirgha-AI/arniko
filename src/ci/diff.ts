/**
 * Two scans, compared: what is new, what moved, what is gone, and what cannot be
 * said.
 *
 * The hard part is not matching findings across two commits, it is refusing to
 * call a finding fixed or introduced when the run simply stopped looking. Four
 * rules:
 *
 * 1. **Identity ignores the line.** A defect that moved down forty lines is the
 *    same defect. Findings are grouped by scanner, rule, file and title, then
 *    paired within the group by excerpt, then message, then nearest line. The
 *    contract's `id` hashes the line, so it is not an identity across commits.
 * 2. **A disappearance is resolved only on evidence.** The file is gone from the
 *    head tree, or the scanner that reported it completed at head and did not
 *    report it again. A scanner that skipped, failed, or was never requested
 *    leaves the finding `not_verified`, with that scanner's own reason.
 * 3. **An appearance is introduced only on evidence.** The same rule, on the other
 *    side: the file is absent from the base tree, or the scanner that reports it
 *    completed against the base and did not report it there. A base run that
 *    never read the file leaves the finding `not_proven`, which is what stops a
 *    pre-existing finding in an unread file from being reported as new.
 * 4. **A state move is a change only when the head run could see as much as the
 *    base run.** `reachable` → `present` is not an improvement, it is an
 *    analysis that did not run, and it is reported as `notComparable` rather
 *    than as a direction.
 */

import { severityRank } from '../scanners/contract.js';
import { STATE_URGENCY } from '../contract/normalise.js';
import type { ContractDocument, ContractFinding, FindingState } from '../contract/types.js';
import type {
  Appearance,
  DiffCounts,
  DiffEnvironment,
  Direction,
  Disappearance,
  FindingChange,
  FindingDiff,
} from './types.js';

/**
 * What each state rests on, as opposed to how bad it is: whether an analysis
 * answered, whether only a scanner reported the finding, or whether nothing
 * could be established. A move to a lower tier means the head run knew less, and
 * nothing about the defect changed.
 *
 * `exploitable` and the two analysed states share a tier on purpose. A proof that
 * no longer reproduces while the graph still records a path is a real change in
 * evidence — `exploitable` → `reachable` is an improvement — not a run that
 * stopped looking.
 */
const CAPABILITY: Record<FindingState, number> = {
  exploitable: 2,
  reachable: 2,
  unreachable: 2,
  not_applicable: 2,
  present: 1,
  unknown: 0,
};

/** Identity across commits: the same defect in the same place, whatever its line. */
export function matchKey(finding: ContractFinding): string {
  return [finding.scanner, finding.rule ?? '', finding.location?.file ?? '', finding.title].join('\u0000');
}

function lineOf(finding: ContractFinding): number | null {
  return finding.location?.line ?? null;
}

interface Pair {
  base: ContractFinding | null;
  head: ContractFinding | null;
}

/**
 * The order a group is paired in: by line, so that two findings with identical
 * text are matched by where they are rather than by where the document's sort put
 * them. Both documents are sorted by state, so without this a pair whose states
 * swapped would be paired across and read as unchanged.
 */
function byLine(a: ContractFinding, b: ContractFinding): number {
  const left = lineOf(a) ?? -1;
  const right = lineOf(b) ?? -1;
  if (left !== right) return left - right;
  return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
}

/**
 * Pairs two groups that already share an identity. Excerpt first because a
 * redacted excerpt is the finding's own content; then the message; then the
 * nearest line, which is how a finding that moved without changing its text is
 * recognised. Every step runs over groups ordered by line.
 */
function pairGroup(baseFindings: ContractFinding[], headFindings: ContractFinding[]): Pair[] {
  const pairs: Pair[] = [];
  const baseLeft = [...baseFindings].sort(byLine);
  const headLeft = [...headFindings].sort(byLine);

  const consume = (predicate: (base: ContractFinding, head: ContractFinding) => boolean): void => {
    for (let index = 0; index < baseLeft.length; index += 1) {
      const base = baseLeft[index] as ContractFinding;
      const match = headLeft.findIndex((head) => predicate(base, head));
      if (match === -1) continue;
      pairs.push({ base, head: headLeft.splice(match, 1)[0] as ContractFinding });
      baseLeft.splice(index, 1);
      index -= 1;
    }
  };

  consume((base, head) => base.excerpt !== null && base.excerpt === head.excerpt);
  consume((base, head) => base.message === head.message);

  const candidates: Array<{ baseIndex: number; headIndex: number; distance: number }> = [];
  for (let baseIndex = 0; baseIndex < baseLeft.length; baseIndex += 1) {
    for (let headIndex = 0; headIndex < headLeft.length; headIndex += 1) {
      const baseLine = lineOf(baseLeft[baseIndex] as ContractFinding);
      const headLine = lineOf(headLeft[headIndex] as ContractFinding);
      candidates.push({
        baseIndex,
        headIndex,
        distance: baseLine === null || headLine === null ? Number.MAX_SAFE_INTEGER : Math.abs(baseLine - headLine),
      });
    }
  }
  candidates.sort(
    (a, b) => a.distance - b.distance || a.baseIndex - b.baseIndex || a.headIndex - b.headIndex,
  );

  const pairedBase = new Set<number>();
  const pairedHead = new Set<number>();
  for (const candidate of candidates) {
    if (pairedBase.has(candidate.baseIndex) || pairedHead.has(candidate.headIndex)) continue;
    pairedBase.add(candidate.baseIndex);
    pairedHead.add(candidate.headIndex);
    pairs.push({
      base: baseLeft[candidate.baseIndex] as ContractFinding,
      head: headLeft[candidate.headIndex] as ContractFinding,
    });
  }

  for (let index = 0; index < baseLeft.length; index += 1) {
    if (!pairedBase.has(index)) pairs.push({ base: baseLeft[index] as ContractFinding, head: null });
  }
  for (let index = 0; index < headLeft.length; index += 1) {
    if (!pairedHead.has(index)) pairs.push({ base: null, head: headLeft[index] as ContractFinding });
  }

  return pairs;
}

/**
 * A path this comparison cannot place in the tree: an adapter that reported an
 * absolute path outside the scanned root. `fileExists` would answer false for it
 * and the disappearance would read as a deletion, which is a claim about a file
 * nothing here looked at.
 */
function isOutsideTheTree(path: string): boolean {
  if (/^([A-Za-z]:[\\/]|[\\/])/.test(path)) return true;
  return path.split(/[\\/]/).includes('..');
}

/**
 * Why a base finding is absent from head, in the terms a reader needs. The order
 * matters: a file that is gone is verifiable from the tree alone, so it is
 * decided before any scanner's status is consulted; everything after that is a
 * claim about a scanner, and the scanner has to have run.
 */
export function classifyDisappearance(finding: ContractFinding, env: DiffEnvironment): Disappearance {
  const file = finding.location?.file ?? null;
  const scanner = env.scannerAtHead(finding.scanner);

  if (file !== null && isOutsideTheTree(file)) {
    return {
      disposition: 'not_verified',
      evidence: null,
      code: 'file_not_analysed',
      reason: `the finding named ${file}, which is outside the tree this check unpacked, so its absence cannot be read as a deletion`,
    };
  }

  if (file !== null && !env.fileExists(file)) {
    return {
      disposition: 'resolved',
      evidence: 'file_deleted',
      code: null,
      reason: `${file} is gone at head, so the code the finding was about is no longer in the tree`,
    };
  }

  if (scanner.status !== 'completed') {
    const state =
      scanner.status === 'absent'
        ? 'was not requested in this run'
        : scanner.status === 'skipped'
          ? 'was skipped'
          : 'did not finish';
    const because = scanner.reason ? ` (${scanner.reason})` : '';
    return {
      disposition: 'not_verified',
      evidence: null,
      code: 'scanner_not_completed',
      reason: `the scanner ${finding.scanner} ${state} at head${because}, so the finding is neither resolved nor reproduced`,
    };
  }

  if (file !== null && env.fileUnpacked?.(file) === false) {
    return {
      disposition: 'not_verified',
      evidence: null,
      code: 'file_not_analysed',
      reason: `the head commit still holds ${file}, but .gitattributes keeps it out of the tree the scanners were given, so nothing read it`,
    };
  }

  if (file !== null && !env.fileAnalysed(file, finding.scanner)) {
    return {
      disposition: 'not_verified',
      evidence: null,
      code: 'file_not_analysed',
      reason: `the scanner ${finding.scanner} completed, but ${file} was not among the files it was wired to read at head`,
    };
  }

  if (file === null) {
    return {
      disposition: 'resolved',
      evidence: 'scanner_reran',
      code: null,
      reason: `the scanner ${finding.scanner} completed at head and did not report it again`,
    };
  }

  return {
    disposition: 'resolved',
    evidence: 'file_present',
    code: null,
    reason: `the scanner ${finding.scanner} completed at head, ${file} was read, and the finding was not reported again`,
  };
}

/**
 * Why a head finding has no base counterpart, in the terms a reader needs.
 *
 * The order mirrors `classifyDisappearance`: a file the base tree does not hold
 * is decided from the tree alone, before any scanner's status is consulted. Every
 * rule after that is a claim about the base run, and the base run has to have read
 * the file for that claim to hold.
 */
export function classifyAppearance(finding: ContractFinding, env: DiffEnvironment): Appearance {
  const file = finding.location?.file ?? null;
  const scanner = env.scannerAtBase(finding.scanner);

  if (file !== null && isOutsideTheTree(file)) {
    return {
      disposition: 'not_proven',
      evidence: null,
      code: 'outside_the_tree',
      reason: `the finding named ${file}, which is outside the tree this check compared, so this check cannot say whether the base tree held it`,
    };
  }

  // A path the head tree does not hold either is not a file this comparison can
  // place: an adapter named a URI or a path outside the scan. "Not in the base
  // tree" would then be a claim about a file that does not exist here.
  if (file !== null && !env.fileExists(file)) {
    return {
      disposition: 'not_proven',
      evidence: null,
      code: 'path_in_neither_tree',
      reason: `${file} is not in the head tree, so this check cannot say the change added it: the finding names a path neither tree holds`,
    };
  }

  if (file !== null && !env.fileExistsAtBase(file)) {
    return {
      disposition: 'introduced',
      evidence: 'file_added',
      code: null,
      reason: `${file} is not in the base tree, so the code the finding is about arrived with this change`,
    };
  }

  if (scanner.status !== 'completed') {
    const state =
      scanner.status === 'absent'
        ? 'was not requested against the base'
        : scanner.status === 'skipped'
          ? 'was skipped against the base'
          : 'did not finish against the base';
    const because = scanner.reason ? ` (${scanner.reason})` : '';
    return {
      disposition: 'not_proven',
      evidence: null,
      code: 'base_scanner_not_completed',
      reason: `the scanner ${finding.scanner} ${state}${because}, so nothing shows the base scan lacked this finding rather than never looked for it`,
    };
  }

  if (file !== null && !env.fileUnpackedAtBase(file)) {
    return {
      disposition: 'not_proven',
      evidence: null,
      code: 'base_file_not_unpacked',
      reason: `the base commit holds ${file}, but .gitattributes keeps it out of the tree the scanners were given at base, so nothing read it there`,
    };
  }

  if (file !== null && !env.fileAnalysedAtBase(file, finding.scanner)) {
    return {
      disposition: 'not_proven',
      evidence: null,
      code: 'base_file_not_analysed',
      reason: `the scanner ${finding.scanner} completed against the base, but ${file} was not among the files it was wired to read there`,
    };
  }

  return {
    disposition: 'introduced',
    evidence: 'base_scanner_reran',
    code: null,
    reason:
      file === null
        ? `the scanner ${finding.scanner} completed against the base and did not report it there`
        : `the scanner ${finding.scanner} completed against the base, read ${file}, and did not report the finding there`,
  };
}

/** Which way the state moved, or null when the two states are not comparable. */
function classifyMove(
  base: ContractFinding,
  head: ContractFinding,
): { direction: Direction | null; notComparable: FindingChange['notComparable'] } {
  const baseKnowledge = CAPABILITY[base.state];
  const headKnowledge = CAPABILITY[head.state];

  // `not_applicable` is a policy decision rather than an analysis, so a move
  // into or out of it is a change in policy and never a loss of analysis: a rule
  // that stopped matching is worse, not unknown.
  const policyMove = base.state === 'not_applicable' || head.state === 'not_applicable';

  // `analysis_lost` is the case this module exists for: the head run reports a
  // state that rests on less evidence than the base run's, so the difference is
  // about what ran, not about the defect.
  if (!policyMove && headKnowledge < baseKnowledge) {
    return {
      direction: null,
      notComparable: {
        code: 'analysis_lost',
        reason: `the head run reported ${head.state} where the base run had ${base.state}, which is less analysis rather than a change in the finding`,
      },
    };
  }

  // Lower urgency is better: `exploitable` (0) is worse than `present` (2).
  const improved = STATE_URGENCY[head.state] > STATE_URGENCY[base.state];
  return { direction: improved ? 'improved' : 'worsened', notComparable: null };
}

function changeFor(base: ContractFinding | null, head: ContractFinding | null, env: DiffEnvironment): FindingChange {
  if (base === null && head !== null) {
    return {
      kind: 'new',
      direction: null,
      notComparable: null,
      base: null,
      head,
      disposition: null,
      appearance: classifyAppearance(head, env),
    };
  }
  if (base !== null && head === null) {
    const disposition = classifyDisappearance(base, env);
    return {
      kind: 'disappeared',
      direction: null,
      notComparable:
        disposition.disposition === 'not_verified' && disposition.code !== null
          ? { code: disposition.code, reason: disposition.reason }
          : null,
      base,
      head: null,
      disposition,
      appearance: null,
    };
  }
  if (base === null || head === null) {
    throw new Error('diff: a pair with neither side is not a change');
  }
  if (base.state === head.state) {
    return { kind: 'unchanged', direction: null, notComparable: null, base, head, disposition: null, appearance: null };
  }
  const move = classifyMove(base, head);
  return {
    kind: 'state_changed',
    direction: move.direction,
    notComparable: move.notComparable,
    base,
    head,
    disposition: null,
    appearance: null,
  };
}

function ordering(change: FindingChange): [number, number, number, string] {
  const kindOrder = change.kind === 'new' ? 0 : change.kind === 'state_changed' ? 1 : change.kind === 'disappeared' ? 2 : 3;
  const finding = change.head ?? change.base;
  if (finding === null) return [kindOrder, 0, 0, ''];
  // Within a kind: most severe first, then most urgent state, then path.
  const severity = -severityRank(finding.severity);
  const state = STATE_URGENCY[finding.state];
  return [kindOrder, severity, state, `${finding.location?.file ?? ''}:${finding.location?.line ?? 0}`];
}

function sortChanges(changes: FindingChange[]): FindingChange[] {
  return [...changes].sort((a, b) => {
    const left = ordering(a);
    const right = ordering(b);
    for (let index = 0; index < left.length; index += 1) {
      const l = left[index];
      const r = right[index];
      if (l === r) continue;
      return (l as number | string) < (r as number | string) ? -1 : 1;
    }
    return 0;
  });
}

function countChanges(changes: FindingChange[]): DiffCounts {
  const counts: DiffCounts = {
    new: 0,
    state_changed: 0,
    disappeared: 0,
    unchanged: 0,
    introduced: 0,
    not_proven: 0,
    worsened: 0,
    resolved: 0,
    not_verified: 0,
  };
  for (const change of changes) {
    counts[change.kind] += 1;
    if (change.kind === 'new') {
      // Anything that is not proven introduced counts as unproven, so a `new`
      // change that somehow carries no appearance can never inflate the
      // introduced number.
      if (change.appearance?.disposition === 'introduced') counts.introduced += 1;
      else counts.not_proven += 1;
    }
    if (change.kind === 'state_changed' && change.direction === 'worsened') counts.worsened += 1;
    if (change.kind === 'disappeared') {
      if (change.disposition?.disposition === 'resolved') counts.resolved += 1;
      else counts.not_verified += 1;
    }
  }
  return counts;
}

/**
 * Both documents, matched and classified. `env` answers what the head tree and
 * the head run can be asked about a path, which is what decides a disappearance.
 */
export function diffDocuments(
  base: ContractDocument,
  head: ContractDocument,
  env: DiffEnvironment,
): FindingDiff {
  const baseGroups = new Map<string, ContractFinding[]>();
  for (const finding of base.findings) {
    const key = matchKey(finding);
    const bucket = baseGroups.get(key);
    if (bucket) bucket.push(finding);
    else baseGroups.set(key, [finding]);
  }

  const headGroups = new Map<string, ContractFinding[]>();
  for (const finding of head.findings) {
    const key = matchKey(finding);
    const bucket = headGroups.get(key);
    if (bucket) bucket.push(finding);
    else headGroups.set(key, [finding]);
  }

  const keys = [...new Set([...baseGroups.keys(), ...headGroups.keys()])].sort();
  const changes: FindingChange[] = [];
  for (const key of keys) {
    for (const pair of pairGroup(baseGroups.get(key) ?? [], headGroups.get(key) ?? [])) {
      changes.push(changeFor(pair.base, pair.head, env));
    }
  }

  return { changes: sortChanges(changes), counts: countChanges(changes) };
}

/**
 * The changes that are candidates for a gate: new, or moved in a way we can
 * judge.
 *
 * Every `new` finding is a candidate, including one whose introduction is not
 * proven. The gate judges the head state — a critical reachable finding fails
 * whether or not the base run can say when it arrived — and a finding withheld
 * from a report because its provenance is unknown must never also pass a gate.
 */
export function gateCandidates(diff: FindingDiff): FindingChange[] {
  return diff.changes.filter(
    (change) =>
      change.kind === 'new' || (change.kind === 'state_changed' && change.notComparable === null),
  );
}

/**
 * What a differential report shows: the findings the change introduced, and the
 * findings whose state it made worse. Both are the change's doing, and both are
 * absent from the base run's picture of the tree.
 */
export function introducedChanges(diff: FindingDiff): FindingChange[] {
  return diff.changes.filter(
    (change) =>
      (change.kind === 'new' && change.appearance?.disposition === 'introduced') ||
      (change.kind === 'state_changed' && change.direction === 'worsened' && change.notComparable === null),
  );
}

/**
 * New findings the base run never read, so nothing shows whether they predate the
 * change. They are the opposite of introduced: not withheld from a reader, but
 * kept out of the introduced count, because a number that included them would be
 * claiming something the comparison did not establish.
 */
export function unprovenChanges(diff: FindingDiff): FindingChange[] {
  return diff.changes.filter((change) => change.kind === 'new' && change.appearance?.disposition !== 'introduced');
}
