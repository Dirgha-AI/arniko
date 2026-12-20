/**
 * The scan gate: the one decision that turns a report into a build outcome.
 *
 * `arniko ci` judges a pull request by comparing two documents; this judges one
 * scan as it finishes, and every output format reports through it. That split is
 * why `--fail-on` is parsed here as a spec rather than as a bare severity: `scan`
 * accepts what a pipeline already writes (`--fail-on high`) and what the
 * pull-request check writes (`--fail-on exploitable:critical`). It is a superset
 * in one direction only: `arniko ci` still refuses a bare severity, because it
 * compares two documents and needs to know which state moved. Unifying the two
 * grammars is worth doing; it is not done here.
 *
 * Two rules are deliberate:
 *
 * 1. An excluded finding never trips the gate. A baseline entry a person
 *    accepted, or a VEX statement that refutes the finding, is a decision
 *    already taken; reading it again on every pipeline run would make the
 *    baseline useless.
 * 2. In the severity form, a state that carries its own excluding analysis does
 *    not count. `not_applicable` and `unreachable` arrive with the rule or the
 *    completed analysis that put them out of reach, and failing a build on them
 *    would say the analysis did not happen. The state form names its states
 *    explicitly, so it can ask for `unreachable` if it really wants to.
 *
 * The sentence avoids a bare severity word on purpose: the presentation contract
 * forbids naming a severity without the state and confidence of a finding, and
 * this line is about a threshold rather than about a finding.
 */

import { isSuppressed } from './contract/present.js';
import { suppressionsOf } from './contract/types.js';
import {
  FINDING_STATES,
  SEVERITIES,
  type ContractDocument,
  type ContractFinding,
  type FindingState,
  type Severity,
} from './contract/types.js';
import { severityRank } from './scanners/contract.js';

/** One `--fail-on` rule: a state, and the severity at or above which it fails. */
export interface FailOnRule {
  state: FindingState;
  severity: Severity;
}

/**
 * What `--fail-on` was asked for. A bare severity counts every actionable
 * finding at or above it; `state:severity` pairs count only the states named.
 */
export type FailOnSpec =
  | { kind: 'none' }
  | { kind: 'severity'; severity: Severity }
  | { kind: 'states'; rules: FailOnRule[] };

/** A `--fail-on` value that cannot be read. The CLI turns this into exit 3 (usage). */
export class GateUsageError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'GateUsageError';
  }
}

/** The states a bare-severity threshold counts. */
export const GATING_STATES: readonly FindingState[] = ['exploitable', 'reachable', 'present', 'unknown'];

const STATE_SET = new Set<string>(FINDING_STATES);
const SEVERITY_SET = new Set<string>(SEVERITIES);

/**
 * `critical`, `high`, `medium`, `low`, `info`, `none`, or `<state>:<severity>`
 * pairs separated by commas.
 */
export function parseFailOnSpec(spec: string): FailOnSpec {
  const text = spec.trim();
  if (text === '' || text.toLowerCase() === 'none') return { kind: 'none' };

  if (!text.includes(':')) {
    const severity = text.toLowerCase();
    if (!SEVERITY_SET.has(severity)) {
      throw new GateUsageError(
        `--fail-on ${text}: "${text}" is not a severity. Use one of ${SEVERITIES.join(', ')}, none, or <state>:<severity> such as reachable:high.`,
      );
    }
    return { kind: 'severity', severity: severity as Severity };
  }

  const rules: FailOnRule[] = [];
  for (const entry of text.split(',')) {
    const part = entry.trim();
    if (part === '') continue;
    const [rawState, rawSeverity, ...rest] = part.split(':');
    if (rest.length > 0) {
      throw new GateUsageError(`--fail-on ${part}: expected <state> or <state>:<severity>`);
    }
    const state = (rawState ?? '').trim();
    if (!STATE_SET.has(state)) {
      throw new GateUsageError(
        `--fail-on ${part}: "${state}" is not a finding state. Use one of ${FINDING_STATES.join(', ')}.`,
      );
    }
    const severity = (rawSeverity ?? 'info').trim();
    if (!SEVERITY_SET.has(severity)) {
      throw new GateUsageError(
        `--fail-on ${part}: "${severity}" is not a severity. Use one of ${SEVERITIES.join(', ')}.`,
      );
    }
    rules.push({ state: state as FindingState, severity: severity as Severity });
  }
  if (rules.length === 0) throw new GateUsageError(`--fail-on ${text}: no rule could be read from it`);
  return { kind: 'states', rules };
}

/** The spec back in the form it is written in, for a message or a report. */
export function formatFailOnSpec(spec: FailOnSpec): string {
  if (spec.kind === 'none') return 'none';
  if (spec.kind === 'severity') return spec.severity;
  return spec.rules.map((rule) => `${rule.state}:${rule.severity}`).join(',');
}

export interface GateOptions {
  /** From `--fail-on-new`: any finding no exclusion covers counts, whatever its severity. */
  failOnNew?: boolean;
}

export interface GateResult {
  tripped: boolean;
  exitCode: number;
  /** The findings that counted, in document order. */
  counted: ContractFinding[];
  spec: FailOnSpec;
  failOnNew: boolean;
  /** One sentence about the decision, safe to print in any format. */
  sentence: string;
}

/**
 * Whether a finding's state is one the gate can count at all.
 *
 * `--fail-on-new` uses this set rather than the spec's: the flag says "any
 * finding no exclusion covers, whatever its severity", so a repository that also
 * writes `--fail-on exploitable:critical` must not find its new `present`
 * findings passing. What `--fail-on-new` still refuses is a state that arrives
 * with its own excluding analysis.
 */
function stateGoverned(state: FindingState, spec: FailOnSpec): boolean {
  if (spec.kind === 'states') return spec.rules.some((rule) => rule.state === state);
  return GATING_STATES.includes(state);
}

function counts(finding: ContractFinding, spec: FailOnSpec): boolean {
  if (spec.kind === 'none') return false;
  if (spec.kind === 'severity') {
    return GATING_STATES.includes(finding.state) && severityRank(finding.severity) >= severityRank(spec.severity);
  }
  return spec.rules.some(
    (rule) => rule.state === finding.state && severityRank(finding.severity) >= severityRank(rule.severity),
  );
}

/**
 * Evaluates the gate over a document that has already had its exclusions
 * applied, so a suppressed finding cannot be counted twice or counted at all.
 */
export function evaluateScanGate(
  document: ContractDocument,
  spec: FailOnSpec,
  options: GateOptions = {},
): GateResult {
  const failOnNew = options.failOnNew ?? false;
  const counted = document.findings.filter(
    (finding) =>
      !isSuppressed(finding) &&
      (failOnNew ? GATING_STATES.includes(finding.state) : stateGoverned(finding.state, spec) && counts(finding, spec)),
  );

  const tripped = counted.length > 0;
  const excluded = suppressionsOf(document).total;
  // The threshold value is deliberately not repeated here: a bare severity word
  // beside no state and no confidence is the claim the presentation contract
  // forbids, and a reader who needs the threshold has asked for it with the flag.
  const sentence = tripped
    ? `Gate: failed. ${counted.length} ${counted.length === 1 ? 'finding' : 'findings'} ${
        failOnNew
          ? 'not excluded by a baseline or a VEX document'
          : 'at or above the threshold set by --fail-on, and not excluded'
      }.`
    : excluded > 0
      ? `Gate: passed. ${excluded} ${excluded === 1 ? 'finding was' : 'findings were'} excluded, and nothing above the threshold was left.`
      : 'Gate: passed. No finding reached the threshold.';

  return { tripped, exitCode: tripped ? 1 : 0, counted, spec, failOnNew, sentence };
}
