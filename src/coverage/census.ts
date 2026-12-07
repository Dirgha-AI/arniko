/**
 * What one scan can speak for, and what it cannot.
 *
 * The v0.3.0 release notes record that the web interface was dropped because
 * this module did not exist, and that writing it "decides what the census counts
 * and how it agrees with what a scan analysed". This is that decision:
 *
 * 1. **It counts per scan, from the scan's own record.** The file half is the
 *    same `analysisCoverage` record the CLI prints, written once when the scan
 *    finishes. The scanner half is the reports the scan stored. Nothing here
 *    walks a tree at read time, so two readers of one scan cannot disagree, and
 *    a scan does not answer differently because the target changed since.
 * 2. **A census that was never taken is `not_measured`, and says why.** Absent
 *    is a third answer beside "everything was analysed" and "nothing was". A
 *    reader that rendered an absent census as a complete one would be reading a
 *    gap as cover, which is the defect this project keeps finding.
 * 3. **A finding without a recorded state is counted as `unstated`, not folded
 *    into a state.** `present` would say the analysis found nothing to claim,
 *    which is a fact about a scan that looked; `unstated` says the record does
 *    not answer, which is a fact about the record.
 * 4. **The record carries its version.** A record written by another version of
 *    this module is read as `not_measured` with that reason, rather than
 *    interpreted with rules it was not written under.
 *
 * The line the census produces is built from the contract's own wording
 * (`analysisLine`, `scannerCoverageSentence`), so the dashboard and the CLI print
 * the same sentence about the same facts.
 */

import type { AnalysisCoverage, FindingState } from '../contract/types.js';
import { FINDING_STATES } from '../contract/types.js';
import { analysisLine, scannerCoverageSentence, type MissingScanner } from '../contract/present.js';
import { checkedNothing, type RunReport } from '../cliOutcome.js';
import type { ScannerReport } from '../types/index.js';
import type { GraphDescription } from '../graph/provider.js';
import { analysisCoverage } from '../graph/coverage.js';

/**
 * The version of the record this module writes and reads.
 *
 * Bumped when a stored record's meaning changes. A reader that finds another
 * number answers `not_measured`: an older record read with newer rules is a
 * derivation nobody verified, and a newer one read with older rules may be
 * missing the field that makes it honest.
 */
export const CENSUS_RECORD_VERSION = 1;

/** What a scan recorded about the files it read, as it travels in the scan row. */
export type ScanAnalysisRecord =
  | { version: number; kind: 'measured'; coverage: AnalysisCoverage }
  | {
      version: number;
      kind: 'not_measured';
      targetType: string | null;
      /**
       * `not_applicable`: there was no source tree to census. `not_recorded`:
       * there should have been a census and this record does not hold one. They
       * read as different sentences, because one is a fact about the target and
       * the other is a gap a reader can act on.
       */
      applies: 'not_applicable' | 'not_recorded';
      reason: string;
    };

/** One scanner that did not run to completion, with the wording its report gives. */
interface IncompleteScanner extends MissingScanner {
  tool: string;
  status: 'skipped' | 'failed';
  failureKind: string | null;
}

/** A finding as the census needs it: what it is, and what the scan answered about it. */
export interface CensusFinding {
  severity: string;
  state?: FindingState;
  file?: string | null;
  line?: number | null;
}

/** Everything the census reads. One object, so a caller cannot pass half a scan. */
export interface CensusInput {
  scanId: string;
  status: 'pending' | 'running' | 'completed' | 'failed';
  targetType: string | null;
  targetId: string | null;
  /**
   * The scanners the scan's request named, when the record carries them.
   * Coverage counts from this list, not from the reports present: a
   * requested scanner with no report is an incomplete scanner here, never
   * an invisible one. Absent means the record does not carry the request,
   * and the reports present are the only count available.
   */
  requestedScanners?: readonly string[];
  scanners: readonly ScannerReport[];
  findings: readonly CensusFinding[];
  /** `metadata.analysis` as stored, or null when the record does not carry one. */
  analysis: unknown;
  /** `metadata.policy`: what the rules file did, so a suppressed finding is not read as absent. */
  policy?: readonly { ruleId: string; action: 'suppress' | 'escalate'; matched: number }[] | null;
}

/** What one scan can speak for. */
export interface ScanCensus {
  scanId: string;
  status: CensusInput['status'];
  target: { type: string | null; id: string | null };
  scanners: {
    requested: number;
    completed: number;
    skipped: number;
    failed: number;
    incomplete: IncompleteScanner[];
  };
  files: {
    /** False when the record cannot say what the analysis read. `reason` then says why. */
    measured: boolean;
    /** False only when the target had no source tree: there is nothing to record. */
    applies: boolean;
    seen: number;
    indexed: number;
    coverage: AnalysisCoverage | null;
    reason: string | null;
  };
  findings: {
    total: number;
    byState: Record<FindingState | 'unstated', number>;
    /** Findings with no file and line: reachability is not applicable, which is not "not analysed". */
    unlocated: number;
    /**
     * Findings a policy rule removed from the list. They are not in `total`,
     * because the stored rows are the post-policy set, so a scan that found five
     * and suppressed all five would otherwise read as a scan that found nothing.
     */
    suppressed: number;
  };
  /**
   * `running` is a scan with no verdict yet: it has not finished, so no sentence
   * about its coverage is true. `nothing_analysed` outranks the rest of the
   * finished ones: no scanner completed, so the scan has no answer about the
   * target at all. `not_measured` means at least one scanner completed and the
   * record cannot say how much of the target it covered.
   */
  verdict: 'analysed' | 'partial' | 'nothing_analysed' | 'not_measured' | 'running';
  /** The coverage sentence: the contract's wording, plus the gap when there is one. */
  line: string;
}

/**
 * Whether a census record's parts add up.
 *
 * The contract's validator rejects a census whose groups and indexed count do not
 * sum to `seen`, for the same reason: a record whose arithmetic is short is a
 * record that lost files, and printing its `indexed` as coverage would print the
 * loss as cover.
 */
export function censusAddsUp(coverage: AnalysisCoverage): boolean {
  if (!Array.isArray(coverage.notAnalysed)) return false;
  if (typeof coverage.graph !== 'object' || coverage.graph === null) return false;
  if (!Number.isInteger(coverage.seen) || !Number.isInteger(coverage.indexed)) return false;
  if (coverage.seen < 0 || coverage.indexed < 0 || coverage.indexed > coverage.seen) return false;
  const grouped = coverage.notAnalysed.reduce((total, group) => {
    const count = Number.isInteger(group.count) ? group.count : group.files.length;
    return total + count;
  }, 0);
  return coverage.indexed + grouped === coverage.seen;
}

/**
 * A stored census that can be read as coverage, or null.
 *
 * Every reader of the stored record goes through this, because the record is
 * whatever a previous version of this program wrote: one row with a `coverage`
 * that lacks its groups would otherwise throw inside the history route and take
 * the whole page down with it. A caller that gets null answers "not measured",
 * which is what the record actually supports.
 */
export function readableCensus(record: unknown): AnalysisCoverage | null {
  const read = readAnalysisRecord({ analysis: record });
  if (read?.kind !== 'measured') return null;
  return censusAddsUp(read.coverage) ? read.coverage : null;
}

/** The record a repository scan writes when it finishes. */
export function analysisRecordFor(
  targetType: string | null,
  target: string | null,
  description: GraphDescription | null
): ScanAnalysisRecord {
  if (targetType !== 'repository' || !target) {
    return {
      version: CENSUS_RECORD_VERSION,
      kind: 'not_measured',
      targetType,
      applies: 'not_applicable',
      reason: `a ${targetType ?? 'non-repository'} target has no source tree, so no file census applies to it`,
    };
  }
  return { version: CENSUS_RECORD_VERSION, kind: 'measured', coverage: analysisCoverage(target, description) };
}

/**
 * The description of a graph provider, when the provider has one.
 *
 * The orchestrator holds a `ReachabilityProvider`, which answers questions and
 * does not describe itself. The graph implementation does, and only that answer
 * turns a walk into a census of what was indexed, so it is read structurally
 * rather than added to the interface every provider must implement.
 */
export function describeGraph(provider: unknown): GraphDescription | null {
  if (!provider || typeof provider !== 'object') return null;
  const describe = (provider as { describe?: unknown }).describe;
  if (typeof describe !== 'function') return null;
  try {
    const described = (describe as () => GraphDescription).call(provider);
    return described && typeof described === 'object' ? described : null;
  } catch {
    return null;
  }
}

/**
 * `metadata.analysis` read back, or null when the row predates it.
 *
 * A record from another version is `not_measured` rather than null: the scan did
 * take a census and this build cannot read it, which is a different sentence and
 * a more useful one than "there was none".
 */
export function readAnalysisRecord(metadata: Record<string, unknown> | null | undefined): ScanAnalysisRecord | null {
  const stored = metadata?.['analysis'];
  if (!stored || typeof stored !== 'object') return null;
  const record = stored as Record<string, unknown>;
  if (record['version'] !== CENSUS_RECORD_VERSION) {
    return {
      version: CENSUS_RECORD_VERSION,
      kind: 'not_measured',
      targetType: typeof record['targetType'] === 'string' ? record['targetType'] : null,
      applies: 'not_recorded',
      reason: `the census was written by another version of this record (${String(record['version'])}), so this build does not read it as coverage`,
    };
  }
  if (record['kind'] === 'not_measured') {
    return {
      version: CENSUS_RECORD_VERSION,
      kind: 'not_measured',
      targetType: typeof record['targetType'] === 'string' ? record['targetType'] : null,
      applies: record['applies'] === 'not_applicable' ? 'not_applicable' : 'not_recorded',
      reason: typeof record['reason'] === 'string' ? record['reason'] : 'the scan recorded no reason',
    };
  }
  const coverage = record['coverage'] as AnalysisCoverage | undefined;
  if (record['kind'] !== 'measured' || !coverage || typeof coverage !== 'object') {
    return {
      version: CENSUS_RECORD_VERSION,
      kind: 'not_measured',
      targetType: null,
      applies: 'not_recorded',
      reason: 'the stored census record has no coverage in it',
    };
  }
  return { version: CENSUS_RECORD_VERSION, kind: 'measured', coverage };
}

/**
 * How a scanner that did not complete is worded, in the contract's shape.
 *
 * A skip or a failure kind is a finite word and goes in the sentence; the
 * adapter's own sentence about it belongs on the scan's page, where there is room
 * for it. This is the same distinction the contract draws between `failureKind`
 * and a reason.
 */
function incompleteDetail(report: ScannerReport): string {
  if (report.status === 'skipped') {
    return `skipped, ${(report.reason ?? 'reason not recorded').trim().replace(/\.$/, '')}`;
  }
  const kind = report.failureKind ?? report.reason ?? 'reason not recorded';
  return `failed, ${kind.replace(/_/g, ' ').trim().replace(/\.$/, '')}`;
}

/** How many findings sit in each state, with a finding of no recorded state counted apart. */
export function statesOf(findings: readonly CensusFinding[]): {
  byState: Record<FindingState | 'unstated', number>;
  unlocated: number;
} {
  const byState = Object.fromEntries([
    ...FINDING_STATES.map((state) => [state, 0] as const),
    ['unstated', 0] as const,
  ]) as Record<FindingState | 'unstated', number>;
  let unlocated = 0;
  for (const finding of findings) {
    const state = finding.state && FINDING_STATES.includes(finding.state) ? finding.state : 'unstated';
    byState[state] += 1;
    const located = typeof finding.file === 'string' && finding.file.length > 0 && typeof finding.line === 'number';
    if (!located) unlocated += 1;
  }
  return { byState, unlocated };
}

/**
 * The census of one scan.
 *
 * Every branch that cannot measure says so in `files.reason` and in `line`; none
 * of them returns an empty census that a page could render as a full one.
 */
export function scanCensus(input: CensusInput): ScanCensus {
  const scanners = input.scanners ?? [];
  const completed = scanners.filter((report) => report.status === 'completed').length;
  const skipped = scanners.filter((report) => report.status === 'skipped').length;
  const failed = scanners.filter((report) => report.status === 'failed').length;
  const incomplete: IncompleteScanner[] = scanners
    .filter((report) => report.status !== 'completed')
    .map((report) => ({
      id: report.tool,
      tool: report.tool,
      status: report.status === 'skipped' ? 'skipped' : 'failed',
      failureKind: report.failureKind ?? null,
      detail: incompleteDetail(report),
    }));

  // Requested is counted from the request when the record carries it, not
  // from the reports present: a scanner the request named but no report
  // records did not run to completion in this record, and saying so is the
  // difference between a gap and a clean-looking denominator.
  // The request list leads; a reported scanner the list does not name (a
  // legacy record whose request was never stored) still counts, so the
  // denominator never falls below the scanners the record shows ran.
  const requestedList = [
    ...new Set([
      ...(input.requestedScanners ?? []).filter((tool) => typeof tool === 'string' && tool.length > 0),
      ...scanners.map((report) => report.tool),
    ]),
  ];
  const reportedTools = new Set(scanners.map((report) => report.tool));
  const absentIncomplete: IncompleteScanner[] = requestedList
    .filter((tool) => !reportedTools.has(tool))
    .map((tool) => ({
      id: tool,
      tool,
      status: 'failed' as const,
      failureKind: null,
      detail: 'requested, no scanner report recorded',
    }));
  const allIncomplete: IncompleteScanner[] = [...incomplete, ...absentIncomplete];
  const requested = requestedList.length;

  const record = readAnalysisRecord(input.analysis === undefined ? null : { analysis: input.analysis });
  const readable = readableCensus(input.analysis);
  const measured = readable !== null;
  const files: ScanCensus['files'] = readable
    ? {
        measured: true,
        applies: true,
        seen: readable.seen,
        indexed: readable.indexed,
        coverage: readable,
        reason: null,
      }
    : {
        measured: false,
        applies: record?.kind === 'not_measured' && record.applies === 'not_applicable' ? false : true,
        seen: 0,
        indexed: 0,
        coverage: null,
        reason:
          record?.kind === 'measured'
            ? 'the stored file census does not add up (its groups and its indexed count do not reach the files it saw), so it is not read as coverage'
            : record?.kind === 'not_measured'
              ? record.reason
              : 'this scan record does not carry a file census',
      };

  const report: RunReport = {
    // `checkedNothing` answers from the scanners and the findings, not from the
    // status; a scan still waiting has the same answer as one that is idle.
    status: input.status === 'pending' ? 'idle' : input.status,
    findings: input.findings as unknown[],
    scanners: scanners.map((scanner) => ({ status: scanner.status, findings: scanner.findings })),
  };
  // `checkedNothing` is the CLI's rule, imported rather than restated: a scan it
  // calls empty is the same scan here, so the two surfaces cannot disagree about
  // whether a run examined anything.
  const nothingAnalysed = scanners.length === 0 ? true : checkedNothing(report);
  const verdict: ScanCensus['verdict'] =
    input.status === 'pending' || input.status === 'running'
      ? 'running'
      : nothingAnalysed
    ? 'nothing_analysed'
    : !files.measured
      ? 'not_measured'
      : completed < requested ||
          skipped > 0 ||
          failed > 0 ||
          files.indexed < files.seen ||
          files.coverage?.graph.status !== 'ready'
        ? 'partial'
        : 'analysed';

  if (verdict === 'running') {
    // A scan in flight has partial scanner reports and no verdict. Rendering the
    // partial list as coverage would be an answer about a scan that has not given
    // one, and "no scanner was requested" would be worse: it was.
    return {
      scanId: input.scanId,
      status: input.status,
      target: { type: input.targetType, id: input.targetId },
      scanners: { requested, completed, skipped, failed, incomplete: allIncomplete },
      files,
      findings: {
        total: input.findings.length,
        byState: statesOf(input.findings).byState,
        unlocated: statesOf(input.findings).unlocated,
        suppressed: (input.policy ?? [])
          .filter((rule) => rule.action === 'suppress')
          .reduce((total, rule) => total + rule.matched, 0),
      },
      verdict,
      line: `This scan has not finished, so it has no coverage verdict yet. ${completed} of ${requested} scanner(s) have reported so far.`,
    };
  }

  // A record with no scanner reports does not say the scan asked for none: it says
  // nothing about scanners at all, which is a gap in the record and reads as one.
  const scannersHalf =
    requested === 0
      ? 'Coverage: this scan record carries no scanner reports, so nothing in it establishes that a scanner ran.'
      : scannerCoverageSentence(requested, completed, allIncomplete);
  const filesHalf = files.measured
    ? analysisLine(files.coverage)
    : files.applies
      ? `The files this scan analysed are not recorded (${files.reason}), so this line cannot say how much of the target the analysis read.`
      : `There is no file census for this scan (${files.reason}).`;

  const states = statesOf(input.findings);
  const suppressed = (input.policy ?? [])
    .filter((rule) => rule.action === 'suppress')
    .reduce((total, rule) => total + rule.matched, 0);
  const exclusionHalf =
    suppressed === 0
      ? ''
      : `Excluded from the actionable set: ${suppressed} removed by a policy rule (${(input.policy ?? [])
          .filter((rule) => rule.action === 'suppress')
          .map((rule) => rule.ruleId)
          .join(', ')}).`;

  return {
    scanId: input.scanId,
    status: input.status,
    target: { type: input.targetType, id: input.targetId },
    scanners: { requested, completed, skipped, failed, incomplete: allIncomplete },
    files,
    findings: {
      total: input.findings.length,
      byState: states.byState,
      unlocated: states.unlocated,
      suppressed,
    },
    verdict,
    line: [scannersHalf, filesHalf, exclusionHalf].filter(Boolean).join(' '),
  };
}
