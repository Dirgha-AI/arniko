/**
 * The aggregation vocabulary: one finding shape for every producer, one run
 * record for the history, and the diff between two runs.
 *
 * An imported SARIF file is not a contract document. It comes from another
 * tool, it carries that tool's rule ids, levels and fingerprints, and it may
 * carry no state at all. So this module does not pretend a peer result is an
 * Arniko finding: it keeps what the producer said (`level`, its own
 * `fingerprints`, its suppressions) beside a severity this module maps, and it
 * records which producer said it. A field this module filled in rather than
 * read is never presented as the producer's.
 *
 * The one number that must not lie: `RunSummary.total` is every finding kept,
 * and `suppressed` is a part of that total, not a subtraction from it. A VEX
 * statement that refutes a finding marks it and keeps it, so a reader who adds
 * up the findings gets the number that were found.
 */

import { SEVERITIES, type Severity } from '../contract/types.js';

/** The SARIF level vocabulary, which is also the only level an import keeps. */
export type AggregateLevel = 'error' | 'warning' | 'note' | 'none';

/** Where a finding was reported. `null` when the producer named no place. */
export interface AggregateLocation {
  file: string;
  line: number | null;
  column: number | null;
}

/** The tool that produced a run, as its SARIF driver described it. */
export interface AggregateProducer {
  name: string;
  version: string | null;
  informationUri: string | null;
}

/**
 * Why a finding is excluded, kept on the finding.
 *
 * `sarif` is a suppression the source document already carried (an inline
 * comment, a baseline entry, a code-scanning dismissal). `vex` is a statement
 * this module applied: it names the vulnerability and the product the statement
 * is about, and the justification the document gave for it.
 */
export interface AggregateSuppression {
  kind: 'sarif' | 'vex';
  /** The exact source: `<producer>` for an imported suppression, `vex:<doc>/<n>` for a statement. */
  source: string;
  /** The SARIF status, or the VEX status (`not_affected`, …). */
  status: string | null;
  justification: string | null;
  /** The vulnerability a VEX statement names. Null for an imported suppression. */
  vulnerabilityId: string | null;
  /** The product PURL a VEX statement names. Null when it restricts nothing. */
  product: string | null;
  recordedAt: string | null;
}

/** One finding, in the shape every producer is normalised to. */
export interface AggregateFinding {
  /**
   * Stable within a run and across runs of the same producer: `fnd_…` when
   * the source carried Arniko's own fingerprint, `agg_` + 16 hex otherwise.
   */
  id: string;
  ruleId: string;
  title: string;
  message: string;
  /** Mapped by this module from the producer's level or its severity hints. */
  severity: Severity;
  /** The producer's own level, kept verbatim. */
  level: AggregateLevel;
  location: AggregateLocation | null;
  /** The package or product the finding is about, when the producer says. */
  package: string | null;
  /** The producer's fix text, when it offered one. */
  fix: string | null;
  /** The producer's fingerprints, merged, kept so an identity can be re-derived. */
  fingerprints: Record<string, string>;
  suppressions: AggregateSuppression[];
  /** True when at least one suppression is accepted. */
  suppressed: boolean;
}

/** Per-severity totals, every class named whether or not it is zero. */
export type SeverityTally = Record<Severity, number>;

/**
 * What a run holds. `total = actionable + suppressed`, and the severity tallies
 * count all findings, with the suppressed ones repeated in their own tally.
 */
export interface RunSummary {
  total: number;
  actionable: number;
  suppressed: number;
  bySeverity: SeverityTally;
  suppressedBySeverity: SeverityTally;
}

/** One run of one or more producers, as the history stores it. */
export interface AggregateRun {
  /** `run_` + 16 hex, derived from the content and the time it was recorded. */
  id: string;
  /** ISO 8601 instant the run was recorded. */
  createdAt: string;
  format: 'sarif' | 'native';
  /** Where the run came from: a file path, or null for a run built in memory. */
  source: string | null;
  producers: AggregateProducer[];
  /**
   * False when a producer said its execution was not successful. An incomplete
   * run's absent finding may not have been re-checked, and the diff says so.
   */
  complete: boolean;
  /** What the producers reported about their own incompleteness, in their words. */
  incompleteness: string[];
  findings: AggregateFinding[];
  summary: RunSummary;
}

/** A run without its findings, for lists and diffs. */
export interface RunRef {
  id: string;
  createdAt: string;
  producers: string[];
  summary: RunSummary;
}

/** What changed between two runs, by finding identity. */
export interface RunDiff {
  from: RunRef;
  to: RunRef;
  /**
   * False when the newer run ran fewer producers than the older one, or was
   * incomplete: a finding that is absent may not have been re-checked.
   */
  comparable: boolean;
  reason: string | null;
  /** In the newer run and not the older. */
  added: AggregateFinding[];
  /** In the older run and not the newer. Not called fixed when not comparable. */
  removed: AggregateFinding[];
  /** In both, by id. */
  unchanged: AggregateFinding[];
  /** In both, not suppressed before and suppressed now. */
  newlySuppressed: AggregateFinding[];
  /** In both, suppressed before and not suppressed now. */
  noLongerSuppressed: AggregateFinding[];
  counts: {
    added: number;
    removed: number;
    unchanged: number;
    newlySuppressed: number;
    noLongerSuppressed: number;
  };
}

/** One run's place in a trend series. */
export interface TrendPoint {
  runId: string;
  createdAt: string;
  total: number;
  suppressed: number;
  actionable: number;
}

/** One key's counts over every run, in the order the runs were recorded. */
export interface TrendSeries {
  key: string;
  points: TrendPoint[];
}

/** What a trend groups by: the rule, or the package the finding is about. */
export type TrendDimension = 'rule' | 'package';

/** The empty tally, so a caller never reads an undefined class as zero. */
export function emptySeverityTally(): SeverityTally {
  return Object.fromEntries(SEVERITIES.map((severity) => [severity, 0])) as SeverityTally;
}

/**
 * Whether one suppression excludes the finding.
 *
 * A SARIF suppression with no status is accepted (the schema says so), and a
 * VEX statement this module applied is a `not_affected` one. `underReview` and
 * `rejected` are kept on the finding but exclude nothing.
 */
export function isAccepted(suppression: AggregateSuppression): boolean {
  return (
    suppression.status === null ||
    suppression.status === 'accepted' ||
    suppression.status === 'not_affected'
  );
}

/** Whether any of these suppressions is accepted. */
export function anyAccepted(suppressions: readonly AggregateSuppression[]): boolean {
  return suppressions.some(isAccepted);
}

/** The summary of a finding list. The invariant `total = actionable + suppressed` holds here. */
export function summarise(findings: readonly AggregateFinding[]): RunSummary {
  const bySeverity = emptySeverityTally();
  const suppressedBySeverity = emptySeverityTally();
  let suppressed = 0;
  for (const finding of findings) {
    bySeverity[finding.severity] += 1;
    if (finding.suppressed) {
      suppressed += 1;
      suppressedBySeverity[finding.severity] += 1;
    }
  }
  return {
    total: findings.length,
    actionable: findings.length - suppressed,
    suppressed,
    bySeverity,
    suppressedBySeverity,
  };
}

/** The run without its findings. */
export function runRef(run: AggregateRun): RunRef {
  return {
    id: run.id,
    createdAt: run.createdAt,
    producers: run.producers.map((producer) => producer.name),
    summary: run.summary,
  };
}
