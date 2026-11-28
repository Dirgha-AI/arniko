/**
 * The transition table: what happened to each weakness between two documents.
 *
 * Every row is a claim, and each kind is defined by the two axes in `states.ts`
 * plus the census, so a reader can check it: the `observed` counts come from the
 * documents, `analysed` says whether the answer came from an analysis of the
 * code, and a retirement is only called observed when the census proves the
 * scanner that reported it was still looking.
 *
 * The kinds a loop may call progress are `narrowed_proven` and
 * `narrowed_excluded`, and neither is inferred: the first needs an analysis on
 * the head side, the second needs the excluding rule named. A finding that stops
 * being claimed because the analysis did not run is `evidence_regressed`, not a
 * fix, which is the whole reason this table exists rather than a diff of two
 * counts.
 */

import type { ContractFinding, FindingState, ScannerStatus } from '../contract/types.js';
import { countsForKpi, type FindingPair, type Identity } from './identity.js';
import { stateFacts } from './states.js';

export type TransitionKind =
  /** Reach fell, and the head state came from an analysis: the finding a route proved is now proven out of reach. */
  | 'narrowed_proven'
  /** Excluded by a policy rule, which is a decision recorded with its rule id, not a code change. */
  | 'narrowed_excluded'
  /** Reach held while determination rose: a rule or a scanner was replaced by an analysis. */
  | 'evidence_strengthened'
  /** Determination fell: the second document settles less than the first. Never progress. */
  | 'evidence_regressed'
  /** Reach rose: a path appeared, was claimed, or an exclusion stopped applying. */
  | 'escalated'
  | 'held'
  | 'widened_new'
  /** Absent from head while its scanner completed and the file is still at the head commit. */
  | 'retired_observed'
  /** Absent from head because the file no longer exists at the head commit. */
  | 'retired_deleted_file'
  /** Absent from head, and nothing here can tell a fix from a blind spot. */
  | 'retired_unverified'
  /** Absent from head while the scanner that reported it did not complete. */
  | 'retired_unobserved';

/** Which of the four movements a row records. */
export type TransitionMovement = 'state' | 'location' | 'state_and_location' | 'appeared' | 'retired';

export interface LoopTransition {
  kind: TransitionKind;
  movement: TransitionMovement;
  identity: Identity | null;
  /** False when the pairing is a heuristic; such a row is shown and never counted. */
  countsForKpi: boolean;
  id: { base: string | null; head: string | null };
  state: { base: FindingState | null; head: FindingState | null };
  location: {
    /** `file:line` as each document names it, for display. */
    base: string | null;
    head: string | null;
    moved: boolean;
    /** The file and line a task would target: the head side, or the base one when it left. */
    file: string | null;
    line: number | null;
  };
  finding: {
    scanner: string;
    rule: string | null;
    cwe: string | null;
    title: string;
    severity: ContractFinding['severity'];
  };
  /** `stateSupport.ref` on each side: the analysis id, proof id, rule id, or reason code. */
  evidence: { base: string | null; head: string | null };
  /** One sentence a reader can check against the documents. */
  reason: string;
}

/**
 * What a transition needs to know about a scanner: whether it ran, and its own
 * explanation when it did not. Narrower than a contract `ScannerEntry`, so a
 * caller can answer from a scan report before a document exists.
 */
export interface MonitoredScanner {
  status: ScannerStatus;
  reason?: string | null;
}

export interface TransitionContext {
  /** Head scanners by id, to tell "not reported" from "not looked for". */
  headScanners: Map<string, MonitoredScanner>;
  /** Whether a path exists at the head commit. Absent when no repository was named. */
  fileAtHead?: (path: string) => boolean;
}

function where(finding: ContractFinding): string | null {
  if (!finding.location) return null;
  return finding.location.line === null
    ? finding.location.file
    : `${finding.location.file}:${finding.location.line}`;
}

function baseTransition(pair: FindingPair): Omit<LoopTransition, 'kind' | 'movement' | 'reason'> {
  const shown = pair.head ?? pair.base;
  if (!shown) throw new Error('a transition needs at least one finding');
  const from = where(pair.base ?? shown);
  const to = where(pair.head ?? shown);
  const at = pair.head?.location ?? pair.base?.location ?? null;
  return {
    identity: pair.identity,
    countsForKpi: countsForKpi(pair.identity),
    id: { base: pair.base?.id ?? null, head: pair.head?.id ?? null },
    state: { base: pair.base?.state ?? null, head: pair.head?.state ?? null },
    location: { base: from, head: to, moved: from !== to, file: at?.file ?? null, line: at?.line ?? null },
    finding: {
      scanner: shown.scanner,
      rule: shown.rule,
      cwe: shown.cwe,
      title: shown.title,
      severity: shown.severity,
    },
    evidence: {
      base: pair.base?.stateSupport.ref ?? null,
      head: pair.head?.stateSupport.ref ?? null,
    },
  };
}

/** Why a finding in the base document is not in the head one. */
function retirement(
  finding: ContractFinding,
  context: TransitionContext,
): { kind: TransitionKind; reason: string } {
  const scanner = context.headScanners.get(finding.scanner);
  if (!scanner || scanner.status !== 'completed') {
    const why = scanner
      ? `${finding.scanner} reported ${scanner.status} in the head document`
      : `${finding.scanner} is not in the head document's scanner list`;
    return { kind: 'retired_unobserved', reason: `not reported, and ${why}, so the absence is not evidence` };
  }
  const path = finding.location?.file;
  if (!path) {
    return { kind: 'retired_unverified', reason: 'not reported in a document that completed the scanner; the finding has no file to check' };
  }
  if (!context.fileAtHead) {
    return {
      kind: 'retired_unverified',
      reason: `${finding.scanner} completed and reported nothing here, and no repository was named to tell a deleted file from a file the scanner no longer matches`,
    };
  }
  if (!context.fileAtHead(path)) {
    return { kind: 'retired_deleted_file', reason: `${path} does not exist at the head commit, so the code the finding named is gone` };
  }
  return {
    kind: 'retired_observed',
    reason: `${finding.scanner} completed in both documents, ${path} still exists at the head commit, and nothing was reported at this location`,
  };
}

export function classifyPair(pair: FindingPair, context: TransitionContext): LoopTransition {
  const common = baseTransition(pair);

  if (!pair.base && pair.head) {
    return { ...common, kind: 'widened_new', movement: 'appeared', reason: 'not in the base document and in the head document' };
  }
  if (pair.base && !pair.head) {
    const { kind, reason } = retirement(pair.base, context);
    return { ...common, kind, movement: 'retired', reason };
  }
  const base = pair.base;
  const head = pair.head;
  if (!base || !head) throw new Error('a held transition needs both findings');

  const from = stateFacts(base);
  const to = stateFacts(head);
  const moved = common.location.moved;
  const movement: TransitionMovement =
    from.determination === to.determination && from.reach === to.reach
      ? moved
        ? 'location'
        : 'state'
      : moved
        ? 'state_and_location'
        : 'state';

  const row = (kind: TransitionKind, reason: string): LoopTransition => ({ ...common, kind, movement, reason });

  const claimed = (facts: typeof from) => facts.reach >= 2;
  const noClaim = (state: FindingState) => state === 'unreachable' || state === 'not_applicable';

  // Reach first, and reach means a claim of arrival. `unknown` and `present`
  // claim nothing either way, so moving from "proven out of reach" to "we do
  // not know" is not an escalation; it is the loss of the analysis that made the
  // claim, and it is counted as one.
  if (claimed(to) && !claimed(from)) {
    return row('escalated', `reach rose from ${base.state} to ${head.state}`);
  }
  if (!noClaim(base.state) && head.state === 'unreachable') {
    return row(
      'narrowed_proven',
      `reach fell from ${base.state} to unreachable, and the head state is an analysis (${head.stateSupport.ref})`,
    );
  }
  if (!noClaim(base.state) && head.state === 'not_applicable') {
    return row('narrowed_excluded', `excluded by the rule ${head.stateSupport.ref} rather than by an analysis of the code`);
  }
  if (to.determination < from.determination) {
    return row('evidence_regressed', `determination fell from ${base.state} to ${head.state}`);
  }
  if (to.determination > from.determination) {
    return row('evidence_strengthened', `determination rose from ${base.state} to ${head.state} without a claim of reach`);
  }
  return row('held', moved ? `state held at ${head.state}, location moved` : `state held at ${head.state}`);
}

/** Classifies every pair. Head-document order, then retirements. */
export function transitionsOf(pairs: FindingPair[], context: TransitionContext): LoopTransition[] {
  const held = pairs.filter((pair) => pair.head).map((pair) => classifyPair(pair, context));
  const retired = pairs.filter((pair) => !pair.head).map((pair) => classifyPair(pair, context));
  return [...held, ...retired];
}

/** Kinds that may be reported as progress, in the order a report lists them. */
export const PROGRESS_KINDS: TransitionKind[] = ['narrowed_proven', 'narrowed_excluded'];

/** Every kind, in the order a table reads them: progress, regression, new work, retirement, no change. */
export const KIND_ORDER: TransitionKind[] = [
  'narrowed_proven',
  'narrowed_excluded',
  'evidence_strengthened',
  'evidence_regressed',
  'escalated',
  'widened_new',
  'retired_observed',
  'retired_deleted_file',
  'retired_unverified',
  'retired_unobserved',
  'held',
];
