/**
 * The machine-readable summary: `arniko.ci/2`.
 *
 * Everything the comment says, in a shape a pipeline can branch on: the exit
 * outcome, every change with its disposition or its appearance, the coverage both
 * sides were measured against, what the comparison could not cover, and the rules
 * that produced the states. Handed to a CI job as a file so a later step can
 * annotate a pull request, open tickets, or compare this run with the last one
 * without re-reading prose.
 *
 * Written through the contract's canonical serialiser, so two runs of the same
 * comparison serialise to the same bytes.
 *
 * Version 2 changed two things a reader can see, which is why the field moved.
 * `base` and `head` describe a source rather than a ref and a commit, because a
 * side can now be a directory and a directory has no commit sha. And a new finding
 * carries `appearance` next to a disappearance's `disposition`: the same evidence
 * rule, applied to the other end of the comparison. A reader that keys on
 * `arniko.ci/1` fails loudly instead of reading new fields as absent data.
 */

import { canonicalJsonPretty } from '../contract/canonical.js';
import type { ContractDocument, ContractFinding, FindingState, Severity } from '../contract/types.js';
import { executionGatePolicy } from './execution.js';
import { formatFailOn } from './gate.js';
import type { CiResult, FindingChange } from './types.js';

export const CI_SUMMARY_SCHEMA = 'arniko.ci/2';

export interface CiFindingRecord {
  id: string;
  change: FindingChange['kind'];
  /** `improved` or `worsened` when the move is evidence of a change. */
  direction: string | null;
  /** `resolved` or `not_verified` for a disappearance. */
  disposition: string | null;
  /** `introduced` or `not_proven` for an appearance. */
  appearance: string | null;
  /** The evidence the judgement rests on: a file added, a file deleted, a scanner rerun. */
  evidence: string | null;
  /** One sentence naming the evidence or the missing coverage. */
  reason: string | null;
  scanner: string;
  rule: string | null;
  title: string;
  file: string | null;
  line: number | null;
  severity: Severity;
  /** The head state when there is one, else the state the finding last had. */
  state: FindingState;
  confidence: string;
  previousState: FindingState | null;
}

export interface CiSideSummary {
  source: {
    kind: 'commit' | 'directory';
    /** The ref as it was given, or the directory path. */
    label: string;
    /** The commit sha, or `tree:<digest>`. */
    id: string;
  };
  scanId: string;
  status: ContractDocument['scan']['status'];
  summary: ContractDocument['summary'];
  states: ContractDocument['states'];
  coverage: {
    requested: number;
    completed: number;
    scanners: Array<{
      id: string;
      status: string;
      skipReason: string | null;
      failureKind: string | null;
      reason: string | null;
      findings: number;
    }>;
  };
  files: {
    total: number;
    analysed: number;
    notAnalysed: number;
    gaps: CiResult['census']['gaps'];
  };
}

export interface CiSummary {
  schema: typeof CI_SUMMARY_SCHEMA;
  /** Native execution errors, never erased by process-exit suppression. This
   * does not assert complete file or rule coverage. */
  execution: NonNullable<CiResult['execution']>;
  base: CiSideSummary;
  head: CiSideSummary;
  /** Which report was written: the comment filters, the summary never does. */
  report: CiResult['report'];
  changes: {
    counts: CiResult['diff']['counts'];
    new: CiFindingRecord[];
    stateChanged: CiFindingRecord[];
    disappeared: CiFindingRecord[];
    unchanged: number;
  };
  files: {
    /**
     * Files the comparison could read: a completed scanner was wired for the path
     * at head, and either the change added it or the base run was wired for it
     * too. The denominator a claim about the change rests on.
     */
    comparable: number;
    changed: CiResult['changed'];
  };
  notCompared: CiResult['notCompared'];
  policy: {
    failOn: string;
    rules: CiResult['failOn'];
    scope: string;
    matched: Array<{ rule: string; id: string; state: FindingState; severity: Severity; title: string }>;
    inconclusive: CiResult['gate']['inconclusive'];
  };
  rules: {
    source: string | null;
    applied: CiResult['rules'];
  };
  verdict: {
    outcome: CiResult['gate']['outcome'];
    /** Whether the execution reasons were suppressed. Retained errors still describe an inconclusive execution. */
    exitCode: number;
    /** The actual process exit, additive here so an older pass cannot hide it. */
    processExitCode?: number;
    errorsSuppressed?: true;
  };
}

function record(finding: ContractFinding): CiFindingRecord {
  return {
    id: finding.id,
    change: 'unchanged',
    direction: null,
    disposition: null,
    appearance: null,
    evidence: null,
    reason: null,
    scanner: finding.scanner,
    rule: finding.rule,
    title: finding.title,
    file: finding.location?.file ?? null,
    line: finding.location?.line ?? null,
    severity: finding.severity,
    state: finding.state,
    confidence: finding.judgement.confidence,
    previousState: null,
  };
}

export function summariseChange(change: FindingChange): CiFindingRecord {
  const shown = (change.head ?? change.base) as ContractFinding;
  const summary = record(shown);
  return {
    ...summary,
    change: change.kind,
    direction: change.direction,
    disposition: change.disposition?.disposition ?? null,
    appearance: change.appearance?.disposition ?? null,
    evidence: change.disposition?.evidence ?? change.appearance?.evidence ?? null,
    reason: change.disposition?.reason ?? change.appearance?.reason ?? change.notComparable?.reason ?? null,
    // A disappeared finding's state is the last one that was observed.
    state: change.head?.state ?? summary.state,
    previousState: change.base?.state ?? null,
  };
}

function sideSummary(side: CiResult['base'], census: CiResult['census']): CiSideSummary {
  const document = side.document;
  return {
    source: { kind: side.kind, label: side.label, id: side.id },
    scanId: document.scan.id,
    status: document.scan.status,
    summary: document.summary,
    states: document.states,
    coverage: {
      requested: document.coverage.requested,
      completed: document.coverage.completed,
      scanners: document.scanners.map((scanner) => ({
        id: scanner.id,
        status: scanner.status,
        skipReason: scanner.skipReason,
        failureKind: scanner.failureKind,
        reason: scanner.reason,
        findings: scanner.findings,
      })),
    },
    files: {
      total: census.total,
      analysed: census.analysed,
      notAnalysed: census.total - census.analysed,
      gaps: census.gaps,
    },
  };
}

export function ciSummary(result: CiResult, options: { errorsSuppressed?: boolean } = {}): CiSummary {
  const gatePolicy = executionGatePolicy(result.gate, result.execution, options.errorsSuppressed === true);
  const gate = result.gate;
  const changes = result.diff.changes;
  const pick = (kind: FindingChange['kind']): FindingChange[] => changes.filter((change) => change.kind === kind);

  return {
    schema: CI_SUMMARY_SCHEMA,
    execution: result.execution ?? { errors: [] },
    base: sideSummary(result.base, result.baseCensus),
    head: sideSummary(result.head, result.census),
    report: result.report,
    changes: {
      counts: result.diff.counts,
      new: pick('new').map(summariseChange),
      stateChanged: pick('state_changed').map(summariseChange),
      disappeared: pick('disappeared').map(summariseChange),
      unchanged: result.diff.counts.unchanged,
    },
    files: {
      comparable: result.comparable,
      changed: result.changed,
    },
    notCompared: result.notCompared,
    policy: {
      failOn: formatFailOn(result.failOn),
      rules: result.failOn,
      scope: result.scope,
      matched: gate.matched.map((match) => ({
        rule: `${match.rule.state}:${match.rule.severity}`,
        id: match.finding.id,
        state: match.finding.state,
        severity: match.finding.severity,
        title: match.finding.title,
      })),
      inconclusive: gate.inconclusive,
    },
    rules: { source: result.rulesSource, applied: result.rules },
    verdict: {
      outcome: gate.outcome,
      /** The unsuppressed policy gate. */
      exitCode: gate.exitCode,
      /** Present only when suppression changed the actual process exit. */
      ...(gatePolicy.errorsSuppressed ? { processExitCode: gatePolicy.processExitCode, errorsSuppressed: true as const } : {}),
    },
  };
}

export function renderCiSummary(result: CiResult, options: { errorsSuppressed?: boolean } = {}): string {
  return `${canonicalJsonPretty(ciSummary(result, options))}\n`;
}
