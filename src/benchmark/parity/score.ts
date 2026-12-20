/**
 * Turning a run into a scorecard, and the gate that makes it a parity claim.
 *
 * Per category the scorecard answers three questions with counts and
 * percentages: how many planted issues were detected, how many were missed, and
 * how many findings the clean controls produced. A finding matches a planted
 * issue only when its file (when the issue names one), its line (within the
 * documented window) and its rule id (a case-insensitive substring) all agree.
 *
 * The gate is one sentence: every planted issue is detected by at least one
 * configured scanner. A case whose scanners were all missing or failed therefore
 * fails it, which is the point: an unrun scanner is not a clean tree.
 */

import { PARITY_CATEGORIES, PARITY_LINE_WINDOW, type CategoryScore, type CoverageCell, type GateFailure, type IssueOutcome, type NonCoverageItem, type ParityCategory, type ParityDetection, type ParityFinding, type ParityRun, type ParityScorecard, type PlantedIssue, type ScannerRun } from './types.js';
import { PARITY_SCANNERS } from './scanners.js';

export interface ScoreOptions {
  engineVersion: string;
  nonCoverage: NonCoverageItem[];
  /** The pinned corpus the run read: its id, version, digest and file count. */
  corpus: { id: string; version: string; digest: string; files: number };
}

/** Whether a finding is the one a planted issue describes. */
export function matchesIssue(issue: PlantedIssue, finding: ParityFinding): boolean {
  if (issue.rule !== undefined) {
    const rule = finding.rule ?? '';
    if (!rule.toLowerCase().includes(issue.rule.toLowerCase())) return false;
  }
  if (issue.file !== undefined && finding.file !== issue.file) return false;
  if (issue.line !== undefined) {
    if (finding.line === null) return false;
    if (Math.abs(finding.line - issue.line) > PARITY_LINE_WINDOW) return false;
  }
  return true;
}

function detection(entries: {
  cases: number;
  plantedCases: number;
  cleanCases: number;
  planted: number;
  detected: number;
  falsePositives: number;
  findings: number;
  unmatched: number;
}): ParityDetection {
  const missed = entries.planted - entries.detected;
  const denominator = entries.detected + entries.falsePositives;
  return {
    cases: entries.cases,
    planted_cases: entries.plantedCases,
    clean_cases: entries.cleanCases,
    planted: entries.planted,
    detected: entries.detected,
    missed,
    recall: entries.planted === 0 ? null : entries.detected / entries.planted,
    false_positives: entries.falsePositives,
    precision: denominator === 0 ? null : entries.detected / denominator,
    findings: entries.findings,
    unmatched: entries.unmatched,
  };
}

function failureReason(run: ParityRun['runs'], caseId: string): string {
  const byScanner = run.get(caseId);
  if (!byScanner || byScanner.size === 0) return 'no scanner ran on this case';
  const incomplete = [...byScanner.values()].filter((entry) => entry.status !== 'completed');
  const reasonOf = (entry: (typeof incomplete)[number]): string => `${entry.scanner} ${entry.status === 'skipped' ? 'did not run' : 'failed'}${entry.reason ? `: ${entry.reason}` : ''}`;
  if (incomplete.length === byScanner.size) return `no scanner completed: ${incomplete.map(reasonOf).join('; ')}`;
  if (incomplete.length > 0) return `no matching finding; ${incomplete.map(reasonOf).join('; ')}`;
  return 'no configured scanner reported a matching finding';
}

export function scoreRun(run: ParityRun, options: ScoreOptions): ParityScorecard {
  const outcomes: IssueOutcome[] = [];
  const cleanFindings = new Map<ParityCategory, ParityFinding[]>();
  const unmatchedByCategory = new Map<ParityCategory, number>();
  const findingsByCategory = new Map<ParityCategory, number>();

  for (const entry of run.cases) {
    const category = entry.label.category;
    const byScanner: Map<string, ScannerRun> = run.runs.get(entry.label.id) ?? new Map();
    const findings = [...byScanner.values()].flatMap((result) => result.findings);
    findingsByCategory.set(category, (findingsByCategory.get(category) ?? 0) + findings.length);

    if (entry.label.kind === 'clean') {
      cleanFindings.set(category, [...(cleanFindings.get(category) ?? []), ...findings]);
      continue;
    }

    let unmatched = 0;
    for (const finding of findings) {
      if (!entry.label.planted.some((issue) => matchesIssue(issue, finding))) unmatched += 1;
    }
    unmatchedByCategory.set(category, (unmatchedByCategory.get(category) ?? 0) + unmatched);

    for (const issue of entry.label.planted) {
      const matchedBy = [...byScanner.entries()]
        .filter(([, result]) => result.findings.some((finding) => matchesIssue(issue, finding)))
        .map(([id]) => id)
        .sort();
      outcomes.push({
        case: entry.label.id,
        category,
        issue,
        detected: matchedBy.length > 0,
        matched_by: matchedBy,
      });
    }
  }

  const categories: CategoryScore[] = PARITY_CATEGORIES.map((category) => {
    const cases = run.cases.filter((entry) => entry.label.category === category);
    const issues = outcomes.filter((outcome) => outcome.category === category);
    return {
      category,
      ...detection({
        cases: cases.length,
        plantedCases: cases.filter((entry) => entry.label.kind === 'planted').length,
        cleanCases: cases.filter((entry) => entry.label.kind === 'clean').length,
        planted: issues.length,
        detected: issues.filter((issue) => issue.detected).length,
        falsePositives: (cleanFindings.get(category) ?? []).length,
        findings: findingsByCategory.get(category) ?? 0,
        unmatched: unmatchedByCategory.get(category) ?? 0,
      }),
    };
  });

  const overall = detection({
    cases: categories.reduce((sum, entry) => sum + entry.cases, 0),
    plantedCases: categories.reduce((sum, entry) => sum + entry.planted_cases, 0),
    cleanCases: categories.reduce((sum, entry) => sum + entry.clean_cases, 0),
    planted: categories.reduce((sum, entry) => sum + entry.planted, 0),
    detected: categories.reduce((sum, entry) => sum + entry.detected, 0),
    falsePositives: categories.reduce((sum, entry) => sum + entry.false_positives, 0),
    findings: categories.reduce((sum, entry) => sum + entry.findings, 0),
    unmatched: categories.reduce((sum, entry) => sum + entry.unmatched, 0),
  });

  const coverage: CoverageCell[] = [];
  for (const category of PARITY_CATEGORIES) {
    const cases = run.cases.filter((entry) => entry.label.category === category);
    for (const meta of [...PARITY_SCANNERS].sort((a, b) => a.id.localeCompare(b.id))) {
      const configured = cases.filter((entry) => entry.label.scanners.includes(meta.id));
      const runs = configured.flatMap((entry) => {
        const result = run.runs.get(entry.label.id)?.get(meta.id);
        return result ? [result] : [];
      });
      const status: CoverageCell['status'] =
        runs.length === 0
          ? 'not-configured'
          : runs.some((result) => result.status === 'failed')
            ? 'failed'
            : runs.some((result) => result.status === 'skipped')
              ? 'missing'
              : 'ran';
      const detected = outcomes.filter((outcome) => outcome.category === category && outcome.matched_by.includes(meta.id)).length;
      coverage.push({
        category,
        scanner: meta.id,
        configured: configured.length > 0,
        status,
        reason: runs.find((result) => result.reason !== null)?.reason ?? null,
        detected,
        planted: outcomes.filter((outcome) => outcome.category === category).length,
      });
    }
  }

  const failures: GateFailure[] = outcomes
    .filter((outcome) => !outcome.detected)
    .map((outcome) => ({
      case: outcome.case,
      issue: outcome.issue.id,
      category: outcome.category,
      reason: failureReason(run.runs, outcome.case),
    }));

  const scanners = PARITY_SCANNERS.map((meta) => {
    const status = run.scannerStatus.get(meta.id);
    return {
      id: meta.id,
      label: meta.label,
      transport: meta.transport,
      status: status?.status ?? ('skipped' as const),
      reason: status ? status.reason : 'no case in this corpus asks for it',
    };
  }).sort((a, b) => a.id.localeCompare(b.id));

  return {
    schema: 'arniko.parity-scorecard/1',
    corpus: {
      id: options.corpus.id,
      version: options.corpus.version,
      digest: options.corpus.digest,
      cases: run.cases.length,
      planted_cases: run.cases.filter((entry) => entry.label.kind === 'planted').length,
      clean_cases: run.cases.filter((entry) => entry.label.kind === 'clean').length,
      files: options.corpus.files,
      categories: [...PARITY_CATEGORIES],
    },
    engine: { name: 'arniko', version: options.engineVersion },
    scanners,
    database: run.database,
    categories,
    overall,
    coverage,
    issues: outcomes,
    false_clean: failures,
    gate: {
      pass: failures.length === 0,
      requirement: 'every planted issue is detected by at least one configured scanner',
      failures,
    },
    non_coverage: options.nonCoverage,
  };
}
