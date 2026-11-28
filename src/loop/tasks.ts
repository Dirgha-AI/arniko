/**
 * Tasks, derived from the transition table rather than written by anyone.
 *
 * A task here is not "fix the vulnerability". It is a state change with the
 * evidence that state requires, taken from the contract's own vocabulary: a
 * finding that is `reachable` today has to become `unreachable` with a
 * `graph_analysis` behind it, or `not_applicable` with the rule named. That makes
 * the success condition checkable by the next scan, and it keeps the task list
 * out of the business of guessing what a fix looks like.
 *
 * Three properties follow from deriving them:
 *
 * - **Idempotent.** The id is a digest of the kind, the target and the wanted
 *   state, so running the report twice proposes the same task ids and a tracker
 *   can tell a new task from a re-derived one.
 * - **Bounded.** Only findings the documents disagree about get a task; a finding
 *   that held `unreachable` proposes nothing, which is the reward for settling it.
 * - **Traceable.** Each task names the finding, the location, the two document
 *   digests, and the gap it closes, so a reader can go from a task to the two
 *   documents that produced it without asking anyone.
 */

import { createHash } from 'node:crypto';
import type { CitationKind, FindingState } from '../contract/types.js';
import { scannersLost, type DocumentCensus } from './census.js';
import type { LoopTransition } from './transitions.js';

export type TaskKind =
  /** The second document settles less than the first: restore the analysis, not the code. */
  | 'restore-analysis'
  /** Reach rose. A route appeared, or an exclusion stopped applying. */
  | 'contain-escalation'
  /** A scanner reported it and nothing settled the route question. */
  | 'determine'
  /** The finding could not be analysed at all, so nothing about it is known. */
  | 'make-analysable'
  /** A scanner that ran on the base document did not complete on the head one. */
  | 'restore-scanner'
  /** An excluding rule appeared between the two documents and has no review on record. */
  | 'review-exclusion'
  /** The finding is gone and nothing in the pair can tell a fix from a blind spot. */
  | 'settle-retirement';

export interface LoopTask {
  id: string;
  kind: TaskKind;
  /** 1 restoration and containment, 2 blindness, 3 determination, 4 bookkeeping. */
  priority: 1 | 2 | 3 | 4;
  target: {
    findingId: string | null;
    file: string | null;
    line: number | null;
    state: FindingState | null;
    scanner: string | null;
  };
  /** The state change that closes the task, and the evidence kind it must carry. */
  success: { states: FindingState[]; evidence: CitationKind[]; note: string };
  reason: string;
  /** The two documents the task was derived from. */
  refs: { base: string; head: string };
}

export interface TaskInput {
  transitions: LoopTransition[];
  base: DocumentCensus;
  head: DocumentCensus;
}

const ANALYSED: FindingState[] = ['reachable', 'unreachable'];
const ANALYSED_EVIDENCE: CitationKind[] = ['graph_path', 'graph_analysis'];

function taskId(kind: TaskKind, key: string): string {
  return `task_${createHash('sha256').update(`${kind}\u0000${key}`, 'utf8').digest('hex').slice(0, 16)}`;
}

function where(transition: LoopTransition): string {
  return transition.location.head ?? transition.location.base ?? transition.finding.title;
}

export function deriveTasks({ transitions, base, head }: TaskInput): LoopTask[] {
  const refs = { base: base.digest, head: head.digest };
  const tasks: LoopTask[] = [];

  for (const transition of transitions) {
    const id = transition.id.head ?? transition.id.base ?? where(transition);
    const target = {
      findingId: id,
      file: transition.location.file,
      line: transition.location.line,
      state: transition.state.head,
      scanner: transition.finding.scanner,
    };
    const at = where(transition);

    if (transition.kind === 'evidence_regressed') {
      const wanted = transition.state.base;
      tasks.push({
        id: taskId('restore-analysis', id),
        kind: 'restore-analysis',
        priority: 1,
        target: { ...target, state: wanted },
        success: {
          states: wanted ? [wanted] : ANALYSED,
          evidence: [requiresEvidenceFor(wanted)],
          note: `restore the evidence ${at} had in the base document: ${transition.evidence.base ?? 'no analysis id recorded'}`,
        },
        reason: transition.reason,
        refs,
      });
      continue;
    }

    if (transition.kind === 'escalated') {
      tasks.push({
        id: taskId('contain-escalation', id),
        kind: 'contain-escalation',
        priority: 1,
        target,
        success: {
          states: ['unreachable'],
          evidence: ['graph_analysis'],
          note: `bring ${at} back to unreachable with the analysis that excludes it, or record the rule that excludes it`,
        },
        reason: transition.reason,
        refs,
      });
      continue;
    }

    // A route that appeared is work whether or not the pairing is certain: the
    // head document says an attacker can reach it, so it is scheduled like any
    // other claimed route.
    if (transition.kind === 'widened_new' && (transition.state.head === 'reachable' || transition.state.head === 'exploitable')) {
      tasks.push({
        id: taskId('contain-escalation', id),
        kind: 'contain-escalation',
        priority: 1,
        target,
        success: {
          states: ['unreachable'],
          evidence: ['graph_analysis'],
          note: `bring ${at} to unreachable with the analysis that excludes it, or record the rule that excludes it`,
        },
        reason: transition.reason,
        refs,
      });
      continue;
    }

    // Whatever kind of movement brought it here, a finding whose state settles
    // nothing is a task against the analysis rather than against the code.
    const head = transition.state.head;
    if (head === 'unknown') {
      const file = transition.location.head;
      tasks.push({
        id: taskId('make-analysable', file ?? id),
        kind: 'make-analysable',
        priority: 2,
        target,
        success: {
          states: ANALYSED,
          evidence: ANALYSED_EVIDENCE,
          note: `make ${file ?? 'the finding'} analysable so the code graph settles it instead of refusing it`,
        },
        reason: transition.reason,
        refs,
      });
      continue;
    }
    if (head === 'present') {
      tasks.push({
        id: taskId('determine', id),
        kind: 'determine',
        priority: 3,
        target,
        success: {
          states: ANALYSED,
          evidence: ANALYSED_EVIDENCE,
          note: `settle whether ${at} is reachable: a graph_path or a graph_analysis, not a scanner report`,
        },
        reason: transition.reason,
        refs,
      });
      continue;
    }

    if (transition.kind === 'retired_unverified' || transition.kind === 'retired_unobserved') {
      tasks.push({
        id: taskId('settle-retirement', id),
        kind: 'settle-retirement',
        priority: transition.kind === 'retired_unobserved' ? 2 : 3,
        target,
        success: {
          states: [],
          evidence: [],
          note: `re-report ${at} with ${transition.finding.scanner} and name the commit, so the retirement is either observed or a deleted file`,
        },
        reason: transition.reason,
        refs,
      });
    }
  }

  for (const scanner of scannersLost(base, head)) {
    const entry = head.scanners.notCompleted.find((candidate) => candidate.id === scanner);
    tasks.push({
      id: taskId('restore-scanner', scanner),
      kind: 'restore-scanner',
      priority: 2,
      target: { findingId: null, file: null, line: null, state: null, scanner },
      success: {
        states: [],
        evidence: [],
        note: `${scanner} reports completed on the head document with a version and a duration`,
      },
      reason: `${scanner} completed on the base document and ${entry ? `${entry.status}${entry.reason ? `: ${entry.reason}` : ''}` : 'is absent'} on the head one, so anything it would have reported is unmeasured`,
      refs,
    });
  }

  const known = new Set(base.exclusionRules);
  for (const rule of head.exclusionRules) {
    if (known.has(rule)) continue;
    tasks.push({
      id: taskId('review-exclusion', rule),
      kind: 'review-exclusion',
      priority: 4,
      target: { findingId: null, file: null, line: null, state: 'not_applicable', scanner: null },
      success: {
        states: ['not_applicable'],
        evidence: ['exclusion_rule'],
        note: `the rule ${rule} stays in force with a recorded rationale, or is removed and the finding returns to the analysed set`,
      },
      reason: `the rule ${rule} excluded findings on the head document and did not appear on the base one`,
      refs,
    });
  }

  return tasks.sort((a, b) => (a.priority !== b.priority ? a.priority - b.priority : a.id < b.id ? -1 : 1));
}

/** The support kind a state requires, from the contract. */
function requiresEvidenceFor(state: FindingState | null): CitationKind {
  switch (state) {
    case 'exploitable':
      return 'executable_proof';
    case 'reachable':
      return 'graph_path';
    case 'unreachable':
      return 'graph_analysis';
    case 'not_applicable':
      return 'exclusion_rule';
    case 'present':
      return 'scanner_output';
    default:
      return 'unanalysed';
  }
}
