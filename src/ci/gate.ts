/**
 * The gate: which findings fail a build, and what an exit code means.
 *
 * The policy is a list of `(state, severity floor)` pairs. A finding fails when
 * its head state is one the policy names and its severity is at or above the
 * floor. Nothing about direction enters here: a finding that improved from
 * `exploitable` to `unreachable` is judged on `unreachable`, which no sensible
 * policy names, so the improvement passes — and a finding that went from
 * `exploitable` to `reachable` under `fail-on reachable:critical` still fails,
 * because a reachable critical finding is unacceptable whether or not it used to
 * be worse.
 *
 * A run that could not be judged exits `inconclusive` rather than passing. The
 * cases are the ones where a green build would be a false clean: the head scan
 * did not finish, no scanner completed, a scanner that completed against the
 * base stopped running at head, or the head run could not repeat an analysis the
 * base run performed.
 */

import { severityRank } from '../scanners/contract.js';
import { FINDING_STATES, SEVERITIES, type ContractDocument, type FindingState, type Severity } from '../contract/types.js';
import { gateCandidates } from './diff.js';
import type { CiExecutionOutcome } from './execution.js';
import {
  CI_EXIT,
  CiUsageError,
  type FailOnRule,
  type FindingDiff,
  type GateInconclusive,
  type GateMatch,
  type GateResult,
  type GateScope,
} from './types.js';

const STATE_SET = new Set<string>(FINDING_STATES);
const SEVERITY_SET = new Set<string>(SEVERITIES);

/**
 * `--fail-on exploitable:critical,reachable:critical`. The severity is a floor:
 * `exploitable:high` fails on critical and high. A bare state means any
 * severity. `none` is how a caller says the gate is off.
 */
export function parseFailOn(spec: string): FailOnRule[] {
  const text = spec.trim();
  if (text === '' || text.toLowerCase() === 'none') return [];

  const rules: FailOnRule[] = [];
  for (const entry of text.split(',')) {
    const part = entry.trim();
    if (part === '') continue;
    const [rawState, rawSeverity, ...rest] = part.split(':');
    if (rest.length > 0) {
      throw new CiUsageError(`--fail-on ${part}: expected <state> or <state>:<severity>`);
    }
    const state = (rawState ?? '').trim();
    if (!STATE_SET.has(state)) {
      throw new CiUsageError(
        `--fail-on ${part}: "${state}" is not a finding state. Use one of ${FINDING_STATES.join(', ')}.`,
      );
    }
    const severity = (rawSeverity ?? 'info').trim();
    if (!SEVERITY_SET.has(severity)) {
      throw new CiUsageError(
        `--fail-on ${part}: "${severity}" is not a severity. Use one of ${SEVERITIES.join(', ')}.`,
      );
    }
    rules.push({ state: state as FindingState, severity: severity as Severity });
  }

  if (rules.length === 0) {
    throw new CiUsageError(`--fail-on ${spec}: no rule could be read from it`);
  }
  return rules;
}

/** Renders a policy back to the form it is written in, for the comment and the summary. */
export function formatFailOn(rules: FailOnRule[]): string {
  if (rules.length === 0) return 'none';
  return rules.map((rule) => `${rule.state}:${rule.severity}`).join(',');
}

export interface GateInput {
  base: ContractDocument;
  head: ContractDocument;
  diff: FindingDiff;
  failOn: FailOnRule[];
  scope: GateScope;
  /** What the change touched, and what nothing read. */
  changed?: { total: number; unread: string[] };
  /**
   * The comparison's own coverage: how many files both sides could be read for,
   * and whether the two trees differ. Required for the case this gate exists to
   * refuse — two different trees, nothing readable on either side, and no finding
   * for the wrong reason.
   */
  coverage?: { comparable: number; treesDiffer: boolean };
  /** Native per-source failures, not a generic warning or file-coverage claim. */
  execution?: CiExecutionOutcome;
}

function sideFailures(
  execution: CiExecutionOutcome | undefined,
  side: 'base' | 'head',
): CiExecutionOutcome['errors'] {
  return (execution?.errors ?? []).filter((error) => error.side === side);
}

function failureFor(
  errors: CiExecutionOutcome['errors'],
  scanner: ContractDocument['scanners'][number],
): boolean {
  return scanner.status === 'failed' && errors.some((error) => error.tool === scanner.id);
}

/** No unavailable/scanner-input condition is silently included as an execution failure. */
function executionAccountsForSide(
  document: ContractDocument,
  errors: CiExecutionOutcome['errors'],
): boolean {
  if (document.scanners.length === 0) {
    return errors.some((error) => error.code === 'canceled' && error.tool === undefined);
  }
  return errors.length > 0 && document.scanners.every(
    (scanner) => scanner.status === 'completed' || failureFor(errors, scanner),
  );
}

function executionDerivation(
  derived: boolean,
): Pick<GateInconclusive, 'executionDerived'> {
  return derived ? { executionDerived: true } : {};
}

/** A scanner that produced a result against the base and nothing at head. */
function coverageRegressions(
  base: ContractDocument,
  head: ContractDocument,
  execution?: CiExecutionOutcome,
): GateInconclusive[] {
  const headStatus = new Map(head.scanners.map((scanner) => [scanner.id, scanner]));
  const headErrors = sideFailures(execution, 'head');
  const regressions: GateInconclusive[] = [];

  for (const scanner of base.scanners) {
    if (scanner.status !== 'completed') continue;
    const atHead = headStatus.get(scanner.id);
    if (atHead && atHead.status === 'completed') continue;
    const detail = atHead
      ? `${scanner.id} completed against the base and was ${atHead.status} (${atHead.skipReason ?? atHead.failureKind ?? 'no reason given'}) at head`
      : `${scanner.id} completed against the base and was not requested at head`;
    regressions.push({
      code: 'coverage_regressed',
      detail,
      ...(atHead && failureFor(headErrors, atHead) ? { executionDerived: true as const } : {}),
    });
  }

  return regressions;
}

/**
 * Findings that left the head scan with nothing showing they were fixed. A build
 * that passes here would be saying a defect is gone on the strength of not having
 * looked, which is the whole class this command exists to remove.
 */
function unverifiedDisappearances(diff: FindingDiff): GateInconclusive[] {
  const unverified = diff.changes.filter(
    (change) => change.kind === 'disappeared' && change.disposition?.disposition === 'not_verified',
  );
  if (unverified.length === 0) return [];
  const first = unverified[0]?.base;
  const where = first?.location ? `${first.location.file}:${first.location.line ?? 0}` : '(no location)';
  return [
    {
      code: 'disappearance_not_verified',
      detail: `${unverified.length === 1 ? 'one finding' : `${unverified.length} findings`} left the head scan with nothing showing it was fixed, starting at ${where}`,
    },
  ];
}

/** Findings the head run could not re-derive from an analysis the base run had. */
function analysisLosses(diff: FindingDiff): GateInconclusive[] {
  return diff.changes
    .filter((change) => change.notComparable?.code === 'analysis_lost')
    .map((change) => ({
      code: 'analysis_lost' as const,
      detail: `${change.base?.title ?? 'a finding'} at ${change.base?.location?.file ?? '(no file)'}:${
        change.base?.location?.line ?? 0
      } — ${change.notComparable?.reason ?? 'the head run knew less'}`,
    }));
}

function matchesRule(rule: FailOnRule, state: FindingState, severity: Severity): boolean {
  return rule.state === state && severityRank(severity) >= severityRank(rule.severity);
}

export function evaluateGate(input: GateInput): GateResult {
  const headErrors = sideFailures(input.execution, 'head');
  const headExecutionFailure = executionAccountsForSide(input.head, headErrors);
  const noCompletedScannerFromExecution = input.head.coverage.completed === 0 && headExecutionFailure;
  const inconclusive: GateInconclusive[] = (input.execution?.errors ?? []).map(
    (error) => ({ code: error.code, detail: error.detail, executionDerived: true }),
  );

  if (input.head.scan.status !== 'completed') {
    inconclusive.push({
      code: 'scan_incomplete',
      detail: `the head scan did not complete: ${input.head.scan.error ?? 'no reason recorded'}`,
      ...executionDerivation(headExecutionFailure),
    });
  }
  if (input.head.coverage.completed === 0) {
    inconclusive.push({
      code: 'no_scanners_completed',
      detail: `no scanner completed at head, so the head findings are not a result`,
      ...executionDerivation(headExecutionFailure),
    });
  }
  // A change nothing looked at has an empty result for a reason that is not a
  // clean bill of health. Only the whole of the change being unread triggers
  // this: a repository with one permanent unsupported file kind would otherwise
  // fail every build that touches it.
  const changed = input.changed;
  if (changed && changed.total > 0 && changed.unread.length === changed.total) {
    const kinds = [...new Set(changed.unread.map((path) => path.split('.').pop() ?? path))].sort();
    inconclusive.push({
      code: 'changed_files_not_analysed',
      detail: `nothing this change touched was read by a completed scanner (${kinds.join(', ')})`,
      ...executionDerivation(noCompletedScannerFromExecution),
    });
  }
  // Nothing readable on either side of two different trees. The report says the
  // comparison established nothing; a pass here would be the same claim with an
  // exit code a pipeline reads as green.
  if (input.coverage && input.coverage.treesDiffer && input.coverage.comparable === 0) {
    inconclusive.push({
      code: 'nothing_comparable',
      detail: 'the two trees differ and no completed scanner read a file on both sides, so the comparison established nothing',
      ...executionDerivation(noCompletedScannerFromExecution),
    });
  }
  inconclusive.push(...coverageRegressions(input.base, input.head, input.execution));
  inconclusive.push(...analysisLosses(input.diff));
  inconclusive.push(...unverifiedDisappearances(input.diff));

  const candidates =
    input.scope === 'head'
      ? input.head.findings.map((finding) => ({ finding, change: 'unchanged' as const }))
      : gateCandidates(input.diff).map((change) => ({
          finding: change.head as NonNullable<typeof change.head>,
          change: change.kind,
        }));

  const matched: GateMatch[] = [];
  const seen = new Set<string>();
  for (const candidate of candidates) {
    if (seen.has(candidate.finding.id)) continue;
    const rule = input.failOn.find((entry) => matchesRule(entry, candidate.finding.state, candidate.finding.severity));
    if (!rule) continue;
    seen.add(candidate.finding.id);
    matched.push({ rule, finding: candidate.finding, change: candidate.change });
  }

  // A caller that asked for no policy asked for a report. It still gets the
  // reasons a gate would have declined to answer, in the comment and in the
  // summary, and it still exits 0 because nothing here was asked to decide.
  if (input.failOn.length === 0) {
    return { outcome: 'not_gated', exitCode: CI_EXIT.pass, matched: [], inconclusive };
  }
  if (inconclusive.length > 0) {
    return { outcome: 'inconclusive', exitCode: CI_EXIT.inconclusive, matched, inconclusive };
  }
  if (matched.length > 0) {
    return { outcome: 'policy_failed', exitCode: CI_EXIT.policyFailed, matched, inconclusive };
  }
  return { outcome: 'pass', exitCode: CI_EXIT.pass, matched, inconclusive };
}
