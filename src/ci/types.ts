/**
 * The vocabulary a pull-request check shares: what changed, and how sure we are
 * that it changed.
 *
 * Three kinds of change exist, and each one can be stated without evidence —
 * which is the failure this vocabulary exists to prevent:
 *
 * - `new`: the head scan has it and the base scan did not. That is a fix only
 *   when something at the base shows the defect arrived with this change — the
 *   file is absent from the base tree, or the scanner that reports it ran against
 *   the base and did not report it. A finding whose base scanner skipped, failed,
 *   or was never asked is **not** proven introduced, and `appearance` says so.
 * - `state_changed`: both scans have it and the state moved. A move is only
 *   called a change when the head run had at least as much analytical ability
 *   as the base run; otherwise it is a `notComparable` capability loss.
 * - `disappeared`: the base scan had it and the head scan did not. That is a
 *   fix only when something at head shows the defect is gone — the file was
 *   deleted, or the scanner that reported it ran again and found nothing.
 *   A finding whose scanner skipped, failed, or was never asked is **not**
 *   resolved, and `disposition` says so.
 */

import type { Confidence, ContractDocument, ContractFinding, FindingState, Severity } from '../contract/types.js';
import type { ResolvedCiBaseline } from './baseline.js';
import type { CiExecutionOutcome } from './execution.js';

export type ChangeKind = 'new' | 'state_changed' | 'disappeared' | 'unchanged';

/** Which way a state moved, when the move is evidence of a change. */
export type Direction = 'improved' | 'worsened';

/** Why a finding left the head scan, when the reason is not a fix. */
export type NotVerifiedReason =
  | 'scanner_not_completed'
  | 'file_not_analysed'
  | 'no_location'
  | 'analysis_lost';

/** What a disappearance rests on. */
export type DisappearanceEvidence = 'file_deleted' | 'file_present' | 'scanner_reran';

export interface Disappearance {
  disposition: 'resolved' | 'not_verified';
  evidence: DisappearanceEvidence | null;
  /** A clause a reader can act on: what at head shows the finding is gone, or why we cannot say. */
  reason: string;
  code: NotVerifiedReason | null;
}

/** Something the comparison could not establish, with the cause named. */
export interface NotComparable {
  code: NotVerifiedReason | 'scanner_not_requested';
  reason: string;
}

/** Why a new finding is not proven to have arrived with the change. */
export type AppearanceCode =
  | 'base_scanner_not_completed'
  | 'base_file_not_analysed'
  | 'base_file_not_unpacked'
  | 'outside_the_tree'
  | 'path_in_neither_tree';

/** What an appearance rests on, and the same evidence rule as a disappearance. */
export interface Appearance {
  disposition: 'introduced' | 'not_proven';
  evidence: 'file_added' | 'base_scanner_reran' | null;
  reason: string;
  code: AppearanceCode | null;
}

export interface FindingChange {
  kind: ChangeKind;
  /** Set only when the move is evidence of a change in the defect's urgency. */
  direction: Direction | null;
  /** Set when the two states are not comparable, so nothing is claimed about direction. */
  notComparable: NotComparable | null;
  base: ContractFinding | null;
  head: ContractFinding | null;
  /** Set only for `disappeared`. */
  disposition: Disappearance | null;
  /** Set only for `new`: whether the change introduced it, on evidence. */
  appearance: Appearance | null;
}

export interface DiffCounts {
  new: number;
  state_changed: number;
  disappeared: number;
  unchanged: number;
  /** The subset of `new` that something at the base shows arrived with the change. */
  introduced: number;
  /** The subset of `new` whose base run never read it, so it may already have been there. */
  not_proven: number;
  /** Moves in a comparable direction, which the introduced report treats as introduced. */
  worsened: number;
  /** The subset of `disappeared` that something at head shows is fixed. */
  resolved: number;
  /** The subset of `disappeared` that is neither fixed nor reproduced. */
  not_verified: number;
}

export interface FindingDiff {
  changes: FindingChange[];
  counts: DiffCounts;
}

/** What the head tree can say about a path, for judging a disappearance. */
export interface DiffEnvironment {
  /** The commit holds the path. */
  fileExists(path: string): boolean;
  /**
   * The path reached the unpacked tree the scanners read. A file `export-ignore`
   * keeps out of the archive exists in the commit and was read by nothing, which
   * is not the same as deleted. Defaults to true.
   */
  fileUnpacked?(path: string): boolean;
  /** A completed scanner that covers this file's kind was wired to read it. */
  fileAnalysed(path: string, scanner: string): boolean;
  /** How the reporting scanner fared at head. */
  scannerAtHead(id: string): { status: 'completed' | 'skipped' | 'failed' | 'absent'; reason: string | null };

  /**
   * The base tree holds the path. Required, not optional: a caller that leaves it
   * out would have every new finding called introduced on no evidence, which is
   * the claim this side of the comparison exists to stop.
   */
  fileExistsAtBase(path: string): boolean;
  /** The path reached the base tree the scanners read. */
  fileUnpackedAtBase(path: string): boolean;
  /** A completed scanner that covers this file's kind was wired to read it at base. */
  fileAnalysedAtBase(path: string, scanner: string): boolean;
  /** How the reporting scanner fared at base. */
  scannerAtBase(id: string): { status: 'completed' | 'skipped' | 'failed' | 'absent'; reason: string | null };
}

/**
 * One file kind, as far as which scanners read it.
 *
 * `manifest` is separate from `config` because dependency scanners read
 * `requirements.txt` and `Pipfile` while reading no other text, and `text` is
 * where a README lives. Collapsing the two either credits a secret scanner with
 * reading a lockfile's dependencies or denies that a dependency scanner read it.
 */
export type FileFamily = 'code' | 'config' | 'manifest' | 'text';

export interface AnalysedGap {
  reason:
    | 'no_completed_scanner'
    | 'not_text'
    | 'unsupported_type'
    | 'excluded_path'
    | 'not_unpacked'
    | 'submodule';
  count: number;
  /** Distinct extensions behind the count, sorted. */
  extensions: string[];
  /** Up to three paths, so a reader can see what is being talked about. */
  examples: string[];
}

export interface FileCensus {
  total: number;
  analysed: number;
  gaps: AnalysedGap[];
  /** Which scanner read which path, for the disappearance check. */
  readers: (path: string) => ReadonlySet<string>;
}

// ─── The gate ───────────────────────────────────────────────────────────────

export type GateScope = 'diff' | 'head';

/** One thing that fails a build: a state, at or above a severity. */
export interface FailOnRule {
  state: FindingState;
  severity: Severity;
}

export interface GateMatch {
  rule: FailOnRule;
  finding: ContractFinding;
  change: ChangeKind;
}

export interface GateInconclusive {
  code:
    | 'scan_incomplete'
    | 'no_scanners_completed'
    | 'coverage_regressed'
    | 'analysis_lost'
    | 'changed_files_not_analysed'
    | 'disappearance_not_verified'
    | 'nothing_comparable'
    | 'scanner_failed'
    | 'parser_error'
    | 'source_error'
    | 'canceled';
  detail: string;
  /** Internal process-policy provenance, not a finding or coverage claim. */
  executionDerived?: true;
}

export interface GateResult {
  /**
   * `not_gated` is a run whose policy is `none`: it reports and does not judge,
   * so it exits 0 even where a gate would have declined to answer.
   */
  outcome: 'pass' | 'policy_failed' | 'inconclusive' | 'not_gated';
  exitCode: number;
  matched: GateMatch[];
  inconclusive: GateInconclusive[];
}

/**
 * Exit codes, documented in `docs/ci.md` and in `arniko ci --help`.
 *
 * Same numbering as `arniko scan` (`SCAN_EXIT` in `src/cliOutcome.ts`):
 * `2` is inconclusive and `3` is usage/infra. (These two were the other
 * way round until the exit-code contract was unified; `inconclusive` is a
 * fourth outcome because a gate that could not be evaluated is not a pass
 * and not a failure: a scanner that stopped running must not be able to
 * make a build green.)
 */
export const CI_EXIT = {
  pass: 0,
  policyFailed: 1,
  inconclusive: 2,
  usage: 3,
} as const;

export type CiExitCode = (typeof CI_EXIT)[keyof typeof CI_EXIT];

/** Reported when a caller passes something the command cannot act on. */
export class CiUsageError extends Error {
  readonly exitCode = CI_EXIT.usage;
  constructor(message: string) {
    super(message);
    this.name = 'CiUsageError';
  }
}

/**
 * The files this change touched, and which of them no completed scanner was
 * wired to read. A gate cannot judge a change no scanner looked at, whatever the
 * findings say, so this is what stops a build passing on an empty result.
 *
 * The three lists answer different questions and are never merged:
 *
 * - `unread` — nothing read the path in the head run.
 * - `unreadAtBase` — the path existed at base and nothing read it there. A path
 *   the change added cannot be on this list: there was nothing at base to read.
 * - `unreadEverywhere` — nothing read the path on either side, so the comparison
 *   has no opinion about it at all. This is the set a differential report must
 *   name rather than let an empty result speak for.
 */
export interface ChangedFiles {
  total: number;
  unread: string[];
  unreadAtBase: string[];
  unreadEverywhere: string[];
}

/** A scanner that completed on one side of the comparison and not on the other. */
export interface ScannerDelta {
  id: string;
  /** Why it did not complete on the other side, in that side's words. */
  reason: string | null;
}

/**
 * What the comparison did not cover, stated instead of left to be inferred from
 * an empty section.
 *
 * Both tools this command is measured against decide "introduced" from what their
 * two runs saw and say nothing about what neither run read. These lists are the
 * answer to that: every one names a place the change reached and the comparison
 * could not follow it.
 */
export interface NotCompared {
  /** Changed paths a completed scanner read at head that the base run did not read. */
  baseUnread: string[];
  /** Changed paths the base run read that nothing read at head. */
  headUnread: string[];
  /** Changed paths nothing read on either side. */
  unreadBoth: string[];
  /**
   * Changed paths of kinds no scanner in this run is wired for, or inside a
   * directory Arniko skips. Nothing here was compared in them either, and they
   * are named rather than left out of every list.
   */
  notScannable: string[];
  /** Paths the change removed, and paths it added: a rename is one of each. */
  removed: number;
  added: number;
  /** Scanners that completed against the base and did not complete at head. */
  scannersOnlyAtBase: ScannerDelta[];
  /** Scanners that completed at head only, so findings they report have no base. */
  scannersOnlyAtHead: ScannerDelta[];
}

/**
 * What the report shows. `full` prints every change; `introduced` prints only
 * what the change introduced, plus the buckets where introduction could not be
 * established. Neither mode changes the summary, the SARIF projection, or the
 * gate: a report is a view, and a view that narrowed the evidence would be able
 * to hide a finding.
 */
export type ReportMode = 'full' | 'introduced';

export interface CiResult {
  /** Non-null for a native Git-ref/commit trigger, including discovery fallback. */
  ciInvocation: ResolvedCiBaseline | null;
  base: CiSide;
  head: CiSide;
  diff: FindingDiff;
  /** The head tree's file census. */
  census: FileCensus;
  /** The base tree's file census, so the other leg of the comparison is countable too. */
  baseCensus: FileCensus;
  /**
   * Files the comparison could read: the head run was wired for the path, and
   * either the change added it or the base run was wired for it too. This is the
   * denominator a "nothing was introduced" sentence has to carry.
   */
  comparable: number;
  changed: ChangedFiles;
  notCompared: NotCompared;
  /** Native per-source errors on either side, retained even when suppression
   * changes the process exit. This is not a file-coverage claim. */
  execution?: CiExecutionOutcome;
  gate: GateResult;
  rules: Array<{ ruleId: string; action: 'suppress' | 'escalate'; matched: number }>;
  rulesSource: string | null;
  scope: GateScope;
  report: ReportMode;
  failOn: FailOnRule[];
}

/**
 * One side of the comparison.
 *
 * `kind` is not decoration: a directory has no commit, and a report that called
 * a content digest a commit sha would be stating a fact it does not have.
 */
export interface CiSide {
  kind: 'commit' | 'directory';
  /** The ref as it was given, or the directory path. */
  label: string;
  /** The commit sha, or `tree:<digest>` for a directory. */
  id: string;
  document: ContractDocument;
}

/** The compact slice every surface prints. */
export interface FindingSummary {
  id: string;
  scanner: string;
  rule: string | null;
  title: string;
  file: string | null;
  line: number | null;
  severity: Severity;
  state: FindingState;
  confidence: Confidence;
}
