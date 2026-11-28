/**
 * `arniko pre-commit`: the gate a commit runs before it becomes one.
 *
 * The hook judges the staged index against HEAD, using the same diff, gate and
 * exit codes as the pull request check. Two things make it different from `ci`:
 *
 * - The head side is the index, wrapped in a dangling commit by
 *   `stagedCommit()`. Scanning the worktree instead would judge edits the user
 *   has not staged and miss the ones they have.
 * - The default policy is a severity, not a state. A credential in a commit is a
 *   `present` or `unknown` finding: no path from an entry point leads to it, and
 *   the `ci` default of `reachable:critical` would let it through. A bare
 *   severity here means every state at that floor except `not_applicable`, which
 *   is the one state that says a decision was already made about the finding.
 */

import { FINDING_STATES, type FindingState, type Severity } from '../contract/types.js';
import { parseFailOn } from './gate.js';
import { CiUsageError, type FailOnRule } from './types.js';

/** The severities, ordered worst first, as a user would write them. */
const SEVERITY_WORDS: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

/**
 * States a pre-commit gate judges. `not_applicable` is excluded: a finding the
 * operator's own policy rule suppressed carries that state, and a rule written to
 * keep a build green must not turn a commit red.
 */
export const PRE_COMMIT_STATES: FindingState[] = FINDING_STATES.filter((state) => state !== 'not_applicable');

/** Every judgement state at one severity floor. */
export function policyAtSeverity(severity: Severity): FailOnRule[] {
  return PRE_COMMIT_STATES.map((state) => ({ state, severity }));
}

/**
 * Read `--fail-on` for the hook.
 *
 * A single bare severity word (`critical`, `high`) means "block a new finding of
 * this severity in any state". Anything else is the `ci` policy syntax, read by
 * the same parser the pull request check uses, so a state and a severity floor
 * mean exactly what they mean there.
 */
export function preCommitPolicy(spec: string | null): FailOnRule[] {
  if (spec === null || spec.trim() === '') return policyAtSeverity('high');

  const text = spec.trim();
  if (text.toLowerCase() === 'none') return [];

  const bare = text.toLowerCase();
  if (SEVERITY_WORDS.includes(bare as Severity)) return policyAtSeverity(bare as Severity);

  if (/^[a-z]+\s*$/.test(bare) && !FINDING_STATES.includes(bare as FindingState)) {
    throw new CiUsageError(
      `--fail-on ${text}: "${text}" is neither a severity (${SEVERITY_WORDS.join(', ')}) nor a finding state. ` +
        `For the pull request gate's <state>:<severity> syntax, write it that way, e.g. reachable:critical`,
    );
  }

  return parseFailOn(text);
}

/** The policy rendered the way the comment prints it. */
export function describePolicy(rules: FailOnRule[]): string {
  if (rules.length === 0) return 'none';
  return rules.map((rule) => `${rule.state}:${rule.severity}`).join(',');
}
