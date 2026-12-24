/**
 * The presentation contract: how a verdict reads.
 *
 * Same verdict, same words, on every surface. This is a specification, not
 * taste, so it is enforced: every presenter builds its text and then runs it
 * through `findViolations`, which rejects a bare severity (a severity without
 * its state and confidence), the word "clean" without a named subset, alarm
 * adjectives, urgency language, emoji and exclamation marks. If a presenter
 * regresses, its own output fails its own check before a reader sees it.
 *
 * Sentence order is fixed: verdict first, then the path, then the fix. A reader
 * who stops after one sentence knows whether to act. Denominators are fixed too:
 * "3 of 8 scanners completed", never "scan complete".
 */

import { suppressionsOf } from './types.js';
import type {
  Confidence,
  ContractDocument,
  ContractFinding,
  Coverage,
  Suppressions,
  FindingPath,
  FindingState,
  Severity,
  UnanalysedReason,
} from './types.js';

/**
 * The values a surface echoes from the scan rather than writing: paths, finding
 * text, remediation, rule and scanner identifiers. Everything else a presenter
 * writes is its own claim and is checked.
 */
export function opaqueValues(document: ContractDocument): string[] {
  const values: string[] = [];
  if (document.scan.target.value) values.push(document.scan.target.value);
  for (const finding of document.findings) {
    values.push(finding.title, finding.message);
    if (finding.remediation) values.push(finding.remediation);
    if (finding.location) values.push(finding.location.file);
    if (finding.rule) values.push(finding.rule);
    if (finding.cwe) values.push(finding.cwe);
    if (finding.owasp) values.push(finding.owasp);
    for (const hop of finding.path?.hops ?? []) values.push(hop.qualifiedName, hop.file);
  }
  for (const scanner of document.scanners) {
    values.push(scanner.id);
    if (scanner.reason) values.push(scanner.reason);
  }
  for (const finding of document.findings) {
    if (!finding.suppression) continue;
    values.push(finding.suppression.source, finding.suppression.reason);
  }
  const suppressions = suppressionsOf(document);
  for (const ignored of suppressions.ignored) values.push(ignored.source, ignored.reason);
  for (const source of suppressions.sources) values.push(source.path);
  return values;
}

export const STATE_WORDS: Record<FindingState, string> = {
  exploitable: 'Exploitable',
  reachable: 'Reachable',
  present: 'Present',
  unreachable: 'Unreachable',
  not_applicable: 'Not applicable',
  unknown: 'Unknown',
};

const STATE_PLURALS: Record<FindingState, string> = {
  exploitable: 'exploitable',
  reachable: 'reachable',
  present: 'present',
  unreachable: 'unreachable',
  not_applicable: 'not applicable',
  unknown: 'unknown',
};

const SEVERITY_WORDS: Record<Severity, string> = {
  critical: 'critical',
  high: 'high',
  medium: 'medium',
  low: 'low',
  info: 'info',
};

const CONFIDENCE_WORDS: Record<Confidence, string> = { low: 'low', medium: 'medium', high: 'high' };

const SEVERITY_PATTERN = /\b(critical|high|medium|low)\b/i;
const STATE_PATTERN = /\b(exploitable|reachable|present|unreachable|not applicable|unknown)\b/i;
const CONFIDENCE_PATTERN = /\bconfidence\b/i;
const CLEAN_PATTERN = /\bclean\b/i;
const SUBSET_PATTERN = /\banalysed subset\b/i;
const URGENCY_PATTERN = /\b(urgent|urgently|immediately|asap|emergency|action required|you must)\b/i;
const ALARM_PATTERN = /\b(critical vulnerability|vulnerability found|severe risk|catastrophic|devastating)\b/i;
const EMOJI_PATTERN = /\p{Extended_Pictographic}/u;

export class PresentationViolation extends Error {
  readonly issues: string[];

  constructor(issues: string[]) {
    super(`the text breaks the presentation contract:\n- ${issues.join('\n- ')}`);
    this.name = 'PresentationViolation';
    this.issues = issues;
  }
}

export interface ViolationOptions {
  /**
   * Values Arniko did not write: file paths, finding titles, the scanner's own
   * remediation. They are echoed, not authored, so the tone rules do not judge
   * them. Masking them keeps the checks on the presenter's own prose and keeps a
   * repository with a `src/clean.ts`, or a scanner that says "Immediately rotate
   * it", renderable.
   */
  opaque?: readonly string[];
}

function mask(line: string, opaque: readonly string[]): string {
  let masked = line;
  for (const value of opaque) {
    if (value.length < 2) continue;
    masked = masked.split(value).join('«value»');
  }
  return masked;
}

/**
 * Every way a piece of presented text breaks the rules. Empty means it reads.
 *
 * The severity rule is the important one: a line that names a severity must
 * also name the state and the confidence, because a bare `critical` is a claim
 * with no evidence attached.
 */
export function findViolations(text: string, options: ViolationOptions = {}): string[] {
  const issues: string[] = [];
  const opaque = options.opaque ?? [];
  for (const line of text.split('\n')) {
    if (line.trim() === '') continue;
    const checked = mask(line, opaque);
    if (SEVERITY_PATTERN.test(checked) && !(STATE_PATTERN.test(checked) && CONFIDENCE_PATTERN.test(checked))) {
      issues.push(`bare severity: "${line.trim()}"`);
    }
    if (CLEAN_PATTERN.test(checked) && !SUBSET_PATTERN.test(checked)) {
      issues.push(`the word "clean" without a named subset: "${line.trim()}"`);
    }
    if (URGENCY_PATTERN.test(checked)) issues.push(`urgency language: "${line.trim()}"`);
    if (ALARM_PATTERN.test(checked)) issues.push(`alarm wording: "${line.trim()}"`);
    if (EMOJI_PATTERN.test(checked)) issues.push(`emoji: "${line.trim()}"`);
    if (checked.includes('!')) issues.push(`exclamation: "${line.trim()}"`);
  }
  return issues;
}

/** Throws `PresentationViolation` when the text does not read per the contract. */
export function assertPresentable(text: string, options: ViolationOptions = {}): string {
  const issues = findViolations(text, options);
  if (issues.length > 0) throw new PresentationViolation(issues);
  return text;
}

function where(location: ContractFinding['location']): string {
  if (!location) return ' at a location the scanner did not record';
  return location.line === null ? ` in ${location.file}` : ` at ${location.file}:${location.line}`;
}

/**
 * `handler (src/app.py:12) → validator (src/x.py:4) → sink (src/db.py:88)`.
 * Narrow surfaces get the ends and the count of what is between.
 */
export function renderPath(path: FindingPath | null, options: { collapse?: boolean } = {}): string {
  if (!path || path.hops.length === 0) return 'no path recorded';
  const hop = (index: number): string => {
    const entry = path.hops[index] as FindingPath['hops'][number];
    const mark = entry.inference === 'inferred' ? ' (inferred edge)' : '';
    return `${entry.qualifiedName} (${entry.file}:${entry.line})${mark}`;
  };
  if (path.hops.length === 1) return hop(0);
  if (!options.collapse || path.hops.length <= 2) {
    return path.hops.map((_entry, index) => hop(index)).join(' → ');
  }
  const between = path.hops.length - 2;
  return `${hop(0)} → … (${between} ${between === 1 ? 'hop' : 'hops'}) → ${hop(path.hops.length - 1)}`;
}

/** Verdict first, with severity and confidence in the same breath. */
export function verdictSentence(finding: ContractFinding): string {
  const subject = finding.title.replace(/[.\s]+$/, '');
  return `${STATE_WORDS[finding.state]}, ${SEVERITY_WORDS[finding.severity]} severity, ${
    CONFIDENCE_WORDS[finding.judgement.confidence]
  } confidence: ${subject}${where(finding.location)}.`;
}

function fixLine(finding: ContractFinding, options: { fixUrl?: string }): string {
  switch (finding.state) {
    case 'not_applicable':
      return `Fix: nothing to do. Excluded by ${finding.stateSupport.ref}.`;
    case 'unreachable':
      return `Fix: nothing to do. No path from an entry point in analysis ${finding.stateSupport.ref}.`;
    case 'unknown':
      return `Fix: not determined. Not analysed: ${finding.stateSupport.ref}.`;
    default:
      break;
  }
  if (finding.remediation) {
    return options.fixUrl ? `Fix: ${finding.remediation} (${options.fixUrl})` : `Fix: ${finding.remediation}`;
  }
  return options.fixUrl ? `Fix: see ${options.fixUrl}` : 'Fix: not recorded.';
}

/** Whether a baseline, a comment or a VEX document excluded this finding. */
export function isSuppressed(finding: ContractFinding): boolean {
  return finding.suppression !== null;
}

/** The three sentences of one finding, in the contract's order. */
export function findingLines(
  finding: ContractFinding,
  options: { collapsePath?: boolean; fixUrl?: string } = {},
): string[] {
  const lines = [verdictSentence(finding)];
  if (finding.state === 'reachable' || finding.path) {
    lines.push(`Path: ${renderPath(finding.path, { collapse: options.collapsePath })}.`);
  }
  lines.push(fixLine(finding, options));
  return lines;
}

/** What the run found, with the denominator that makes it meaningful. */
export function headline(document: ContractDocument): string {
  const coverage = document.coverage;
  const denominator = `${coverage.completed} of ${coverage.requested} scanners completed`;
  if (document.summary.total === 0) {
    return `No findings in the analysed subset: ${denominator}.`;
  }
  const states = (Object.keys(STATE_PLURALS) as FindingState[])
    .filter((state) => document.states[state] > 0)
    .map((state) => `${document.states[state]} ${STATE_PLURALS[state]}`);
  return `${document.summary.total} findings in the analysed subset: ${states.join(', ')}. ${denominator}.`;
}

function scannerStatus(entry: ContractDocument['scanners'][number]): string {
  if (entry.status === 'skipped') return `skipped, ${(entry.skipReason ?? 'unsupported_target').replace(/_/g, ' ')}`;
  if (entry.status === 'failed') return `failed, ${(entry.failureKind ?? 'internal').replace(/_/g, ' ')}`;
  return 'completed';
}

/**
 * What the exclusions took out, in the same breath as the coverage.
 *
 * A count that shrank because a baseline covered something has to say so where
 * the count is read. The scanners that did not run and the findings that were
 * excluded are the two ways a report can look better than the run was, and one
 * line carries both.
 */
/**
 * Every finding this run dropped, attributed to the mechanism that dropped it.
 *
 * The counts are never pooled into one number. A policy rule is what the engine
 * decided, a baseline or a comment is what a person decided, and a VEX document
 * is what a supplier asserted; a reader who cannot tell those apart cannot say
 * whether the run was narrowed by configuration, by a risk acceptance, or by
 * somebody else's claim. The three have different lifetimes for the same reason:
 * a policy travels with the rule pack, a baseline travels with the customer's
 * risk acceptance, and a VEX statement travels with the supplier's advisory.
 */
export function exclusionLine(document: ContractDocument): string | null {
  const suppressions = suppressionsOf(document);
  const policy = document.policy ?? null;
  const parts: string[] = [];

  const named: string[] = [];
  if (policy && policy.suppressed > 0) {
    const rules = policy.rules.filter((rule) => rule.action === 'suppress').map((rule) => rule.ruleId);
    named.push(
      `${policy.suppressed} removed by a policy rule${rules.length > 0 ? ` (${rules.join(', ')})` : ''}`,
    );
  }
  if (suppressions.baseline > 0) {
    named.push(`${suppressions.baseline} accepted by a baseline (${sourcesFor(suppressions, 'baseline')})`);
  }
  if (suppressions.inline > 0) {
    named.push(`${suppressions.inline} accepted by a comment in the source`);
  }
  if (suppressions.vex > 0) {
    named.push(`${suppressions.vex} refuted by a VEX document (${sourcesFor(suppressions, 'vex')})`);
  }
  if (named.length > 0) parts.push(`Excluded from the actionable set: ${named.join('; ')}`);

  if (suppressions.ignored.length > 0) {
    parts.push(
      `${suppressions.ignored.length} exclusion ${
        suppressions.ignored.length === 1 ? 'rule was' : 'rules were'
      } not applied, each with its reason in the report`,
    );
  }
  return parts.length === 0 ? null : parts.join('. ') + '.';
}

/** The files a baseline or a VEX document came from, named as they were given. */
function sourcesFor(suppressions: Suppressions, kind: 'baseline' | 'vex'): string {
  const paths = suppressions.sources.filter((source) => source.kind === kind).map((source) => source.path);
  return paths.length === 0 ? (kind === 'vex' ? 'a VEX document' : 'a baseline') : paths.join(', ');
}

/** A scanner that did not run to completion, in the words the coverage sentence uses for it. */
export interface MissingScanner {
  id: string;
  /** What it did instead of completing, such as `skipped, binary missing`. */
  detail: string;
}

/**
 * The scanner half of the coverage sentence.
 *
 * Exported because the dashboard prints this sentence about a stored scan, and a
 * second copy of the wording would be a second definition of coverage: the CLI
 * and the page would drift, and a reader comparing them would not know which one
 * the scan agreed with.
 */
export function scannerCoverageSentence(
  requested: number,
  completed: number,
  missing: readonly MissingScanner[]
): string {
  if (requested === 0) return 'Coverage: no scanner was requested.';
  if (missing.length === 0) return `Coverage: ${completed} of ${requested} scanners completed.`;
  return `Coverage: ${completed} of ${requested} scanners completed; ${missing.length} did not run to completion: ${missing
    .map((entry) => `${entry.id} (${entry.detail})`)
    .join(', ')}.`;
}

/** Which scanners did not look, named where their findings would have been. */
/**
 * Names the capabilities that did not verify, so a reader is never told "all
 * scanners completed" without being told which capability was left unproven.
 * A document without the capability block says nothing here (legacy docs);
 * the verdict path already treats it as inconclusive.
 */
function capabilityCoverageSentence(coverage: ContractDocument['coverage']): string {
  if (!coverage.capabilities || coverage.complete === true) return '';
  const unverified = coverage.unverified ?? [];
  if (unverified.length === 0) return '';
  const details = coverage.capabilities
    .filter((capability) => unverified.includes(capability.id))
    .map((capability) => `${capability.id} (${capability.status})`);
  if (details.length === 0) return '';
  return `Capabilities not verified: ${details.join(', ')}.`;
}

export function coverageLine(document: ContractDocument): string {
  const coverage = document.coverage;
  const scanners = scannerCoverageSentence(
    coverage.requested,
    coverage.completed,
    document.scanners
      .filter((entry) => entry.status !== 'completed')
      .map((entry) => ({ id: entry.id, detail: scannerStatus(entry) }))
  );
  const files = analysisLine(coverage.analysis);
  // `exclusionLine` ends in its own full stop, so it is joined rather than punctuated here.
  // A scanner that finished can still have left work undone: a file it could not
  // read, a resource it could not decide. It says so in its reason, and a reader
  // who is told "1 of 1 scanners completed" needs that sentence beside it.
  const partial = document.scanners.filter((entry) => entry.status === 'completed' && entry.reason);
  const gaps =
    partial.length === 0
      ? ''
      : `Completed with a gap: ${partial.map((entry) => `${entry.id} (${firstSentence(entry.reason ?? '')})`).join(', ')}.`;
  const exclusions = exclusionLine(document);
  const capabilities = capabilityCoverageSentence(coverage);
  return [scanners, files, gaps, capabilities, exclusions].filter(Boolean).join(' ');
}

/**
 * The rule packs the detection rested on, named with versions.
 *
 * A detection rate is a claim about a rule set, so the rule set is printed on
 * every scan rather than documented once and left to drift: two runs of the same
 * command differ only when the packs behind them differ, and a reader who cannot
 * see the pack cannot tell which number they are holding. A source that was
 * asked for and did not run is named here too, because a narrower scan that
 * looks complete is the failure this line exists to prevent.
 */
export function ruleSetsLine(document: ContractDocument): string {
  if (!document.ruleSets) return '';
  const { packs, excluded } = document.ruleSets;
  if (packs.length === 0 && excluded.length === 0) return '';
  const used =
    packs.length === 0
      ? 'Rules: no rule pack ran.'
      : `Rules: ${packs.map((pack) => `${pack.id} ${pack.version ?? 'unversioned'} (${countLabel(pack.rules)})`).join(', ')} loaded, each applying to its own language.`;
  const skipped =
    excluded.length === 0 ? '' : ` Not run: ${excluded.map((entry) => `${entry.id} (${firstSentence(entry.reason)})`).join(', ')}.`;
  return `${used}${skipped}`;
}

/** `6 rules`, or a plain statement that the count could not be read. */
function countLabel(rules: number | null): string {
  if (rules === null) return 'rule count unknown';
  return `${rules} ${rules === 1 ? 'rule' : 'rules'}`;
}

/** The reason's first sentence: the rest is the licence essay, for the docs. */
function firstSentence(text: string): string {
  const end = text.indexOf('. ');
  return end === -1 ? text : text.slice(0, end + 1);
}

const REASON_LABELS: Record<UnanalysedReason, string> = {
  analysis_not_run: 'no code analysis ran',
  language_not_modelled: 'not in a modelled language',
  parse_failure: 'not parsed cleanly',
  excluded: 'excluded',
};

/**
 * The file half of coverage: how much of the code was read, and which files were
 * not. A report that names only scanners answers a question nobody asked about a
 * C file, so the files that were skipped are named here in the place a reader
 * looks for the denominator.
 */
export function analysisLine(analysis: Coverage['analysis']): string {
  if (!analysis) return '';
  const failure =
    analysis.graph.status === 'failed'
      ? `Code analysis did not run (${analysis.graph.reason ?? 'no reason recorded'}); no finding carries a reachability state.`
      : '';
  if (failure) return failure;
  if (analysis.seen === 0) return 'No source file was seen to analyse.';
  const head = `Code: ${analysis.indexed} of ${analysis.seen} source file${analysis.seen === 1 ? '' : 's'} analysed.`;
  if (analysis.notAnalysed.length === 0) return head;
  const groups = analysis.notAnalysed.map((group) => {
    const names = group.files
      .slice(0, 3)
      .map((file) => file.replace(/\/$/, `${group.count > 1 ? ` (${group.count} files)` : ''}/`))
      .join(', ');
    const more = group.files.length - Math.min(3, group.files.length);
    const listed = more > 0 ? `${names} and ${more} more` : names;
    return `${group.count} ${REASON_LABELS[group.reason]}${listed ? ` (${listed})` : ''}`;
  });
  return `${head} Not analysed: ${groups.join('; ')}.`;
}

/**
 * The weighted score, phrased without a severity word: it is a triage aid, and a
 * bare "worst high" beside no state and no confidence is exactly the claim the
 * presentation contract forbids.
 */
export function riskLine(document: ContractDocument): string | null {
  if (!document.risk || document.risk.level === 'none') return null;
  return `Weighted risk: ${document.risk.score} of 100 across ${document.summary.total} findings.`;
}

/**
 * The CLI table. Every row is a complete claim — state, severity and confidence
 * together — so a row read alone is still honest.
 */
export function renderTable(document: ContractDocument): string {
  // The last column is why a row is not actionable. Without it a table of nine
  // rows reads as nine findings to fix, three of which a person already accepted.
  const header = ['STATE', 'SEVERITY', 'CONFIDENCE', 'FILE:LINE', 'FIRST HOP', 'LAST HOP', 'SCANNER', 'EXCLUDED'];
  const rows = document.findings.map((finding) => [
    STATE_WORDS[finding.state],
    `${SEVERITY_WORDS[finding.severity]} severity`,
    `${CONFIDENCE_WORDS[finding.judgement.confidence]} confidence`,
    // A finding with no location is a scan-wide result — a dependency, a model
    // artifact, an in-process detector — and saying so beats a bare dash that
    // reads like a rendering failure.
    finding.location
      ? finding.location.line === null
        ? finding.location.file
        : `${finding.location.file}:${finding.location.line}`
      : '(scan-wide)',
    finding.path?.hops[0]?.qualifiedName ?? '-',
    (finding.path?.hops.length ?? 0) > 1 ? (finding.path?.hops.at(-1)?.qualifiedName ?? '-') : '-',
    finding.scanner,
    finding.suppression?.kind ?? '-',
  ]);

  const widths = header.map((cell, column) =>
    Math.max(cell.length, ...rows.map((row) => (row[column] ?? '').length)),
  );
  const format = (row: string[]): string =>
    row.map((cell, column) => cell.padEnd(widths[column] ?? 0)).join(' | ').trimEnd();

  const lines = [format(header), widths.map((width) => '-'.repeat(width)).join('-+-')];
  for (const row of rows) lines.push(format(row));
  lines.push('');
  lines.push(headline(document));
  lines.push(coverageLine(document));
  const rules = ruleSetsLine(document);
  if (rules) lines.push(rules);
  const risk = riskLine(document);
  if (risk) lines.push(risk);
  return assertPresentable(lines.join('\n'), { opaque: opaqueValues(document) });
}

export interface PullRequestCommentOptions {
  /** Shown after a fix, or on its own when the finding records none. */
  fixUrl?: string;
  /** The most findings a comment carries. */
  maxFindings?: number;
  /** Where the full report is, when the comment is truncated. */
  reportUrl?: string;
}

/**
 * The pull request comment: verdict sentence, path, fix, five findings at most,
 * and an explicit count for the ones it does not show. A summary is never used
 * to stand in for findings.
 */
export function renderPullRequestComment(
  document: ContractDocument,
  options: PullRequestCommentOptions = {},
): string {
  const max = options.maxFindings ?? 5;
  const shown = document.findings.slice(0, max);
  const omitted = document.findings.length - shown.length;

  const lines = [`**${headline(document)}**`, coverageLine(document), ''];
  shown.forEach((finding, index) => {
    lines.push(`${index + 1}. ${verdictSentence(finding)}`);
    if (finding.path) lines.push(`   Path: ${renderPath(finding.path, { collapse: true })}.`);
    lines.push(`   ${fixLine(finding, { fixUrl: options.fixUrl })}`);
  });
  if (omitted > 0) {
    lines.push('');
    lines.push(
      `${omitted} more ${omitted === 1 ? 'finding is' : 'findings are'} not shown here${
        options.reportUrl ? `; the full report is at ${options.reportUrl}` : '; the full report is the scan artifact'
      }.`,
    );
  }
  return assertPresentable(lines.join('\n'), { opaque: opaqueValues(document) });
}
