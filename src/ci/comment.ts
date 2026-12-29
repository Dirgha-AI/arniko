/**
 * The pull-request comment.
 *
 * It leads with what changed, and it always carries the coverage it was measured
 * against: how many files a completed scanner was wired to read on each side, how
 * many were not, which scanners did not run to completion and why, and — the line
 * this command exists for — which parts of the change the comparison could not
 * follow. A comment that reports counts without that denominator is the sentence
 * this command exists to stop being written.
 *
 * Every group is kept whole, because merging them is how a build goes green on a
 * scanner that stopped running:
 *
 * - **Introduced**: the base scan did not have it, and something at base shows the
 *   code arrived with this change.
 * - **Not proven introduced**: the base scan did not have it and nothing at base
 *   shows whether the base run looked. Never counted as introduced.
 * - **Resolved**: the finding is gone and something at head shows why — the file
 *   was deleted, or the scanner that reported it ran again and found nothing.
 * - **Not verified**: the finding is gone and nothing at head shows it was fixed.
 * - **Not comparable**: the state moved because the head run knew less.
 *
 * The text is built and then checked against the presentation contract
 * (`assertPresentable`), so a bare severity, alarm wording or the word "clean"
 * fails here instead of reaching a reviewer.
 */

import {
  STATE_WORDS,
  assertPresentable,
  findingLines,
  opaqueValues,
  verdictSentence,
} from '../contract/present.js';
import type { ContractDocument, ContractFinding } from '../contract/types.js';
import { introducedChanges, unprovenChanges } from './diff.js';
import { formatFailOn } from './gate.js';
import { executionGatePolicy } from './execution.js';
import type { AnalysedGap, CiResult, FindingChange, NotCompared, ReportMode } from './types.js';

export interface CommentOptions {
  /** Rows shown per section; the counts and the artifact always carry the rest. */
  maxFindings?: number;
  /** Where the machine-readable summary is, when the comment is truncated. */
  summaryPath?: string | null;
  /** Overrides the result's own report mode, for a caller that renders both. */
  report?: ReportMode;
  /** Suppression changes only the process exit, never the execution verdict. */
  errorsSuppressed?: boolean;
}

const DEFAULT_MAX = 10;

function plural(count: number, singular: string, pluralForm = `${singular}s`): string {
  return `${count} ${count === 1 ? singular : pluralForm}`;
}

function where(finding: ContractFinding): string {
  if (!finding.location) return 'at a location the scanner did not record';
  return finding.location.line === null
    ? `in ${finding.location.file}`
    : `at ${finding.location.file}:${finding.location.line}`;
}

function label(finding: ContractFinding): string {
  const subject = finding.title.replace(/[.\s]+$/, '');
  return `${subject} ${where(finding)}`;
}

/** State, severity and confidence together: a row read alone is still honest. */
function seen(finding: ContractFinding): string {
  return `${STATE_WORDS[finding.state]}, ${finding.severity} severity, ${finding.judgement.confidence} confidence`;
}

/**
 * The identity and the time of the evidence, for the first line of the comment.
 *
 * ADR-0018 is about this: a comment is posted once and read for days by people
 * who cannot see the tree it was about. A ref is not an identity — `HEAD` and
 * `origin/main` move — so both sides are named by the id the comparison used, and
 * the head scan's own finish time says when what they describe was gathered.
 */
function evidenceStamp(result: CiResult): string {
  const short = (side: CiResult['head']): string =>
    side.kind === 'commit' ? side.id.slice(0, 12) : `tree:${side.id.slice(5, 15)}…`;
  const finished = result.head.document.scan.completedAt;
  const when = finished
    ? `head analysed ${finished.replace(/\.\d{3}Z$/, 'Z')}`
    : 'the head scan recorded no completion time';
  return `Base \`${short(result.base)}\`, head \`${short(result.head)}\`, ${when}.`;
}

function headline(result: CiResult): string {
  const counts = result.diff.counts;
  const mode = result.report;
  const parts: string[] = [];

  if (counts.introduced > 0) parts.push(plural(counts.introduced, 'finding introduced', 'findings introduced'));
  if (counts.worsened > 0) parts.push(`${counts.worsened} made worse`);
  if (counts.not_proven > 0) parts.push(`${counts.not_proven} not proven introduced`);
  if (mode === 'full' && counts.resolved > 0) parts.push(`${counts.resolved} resolved`);
  if (counts.not_verified > 0) parts.push(`${counts.not_verified} not verified`);

  if (parts.length === 0) {
    // An empty result is only an answer when something was read. A run where no
    // file was read on both sides has no verdict to give, and leading with "no
    // finding changed" would be the false clean in the first line a reviewer sees.
    if (result.comparable === 0) {
      return `**The comparison established nothing: no completed scanner read a file this comparison could use on both sides of ${result.base.label} → ${result.head.label}.**`;
    }
    return mode === 'introduced'
      ? `**No finding this change introduced, across the ${plural(result.comparable, 'file')} the comparison could read (${result.base.label} → ${result.head.label}).**`
      : `**No finding changed between \`${result.base.label}\` and \`${result.head.label}\`, across the ${plural(result.comparable, 'file')} the comparison could read.**`;
  }
  return `**Arniko: ${parts.join(', ')}.**`;
}

function gapSentence(gap: AnalysedGap): string {
  // `(none)` is how the census records an extensionless path, and a parenthetical
  // reading "((none))" is noise rather than an extension.
  const named = gap.extensions.filter((extension) => extension !== '(none)');
  const extensions = named.length > 0 ? ` (${named.slice(0, 6).join(', ')})` : '';
  switch (gap.reason) {
    case 'no_completed_scanner':
      return `${gap.count} in kinds only a scanner that did not complete reads${extensions}`;
    case 'not_text':
      return `${gap.count} that are not text${extensions}`;
    case 'unsupported_type':
      return `${gap.count} in kinds no registered scanner is wired for${extensions}`;
    case 'excluded_path':
      return `${gap.count} in directories Arniko skips, as vendored or generated${extensions}`;
    case 'not_unpacked':
      return `${gap.count} that .gitattributes keeps out of the unpacked tree (export-ignore)${extensions}`;
    case 'submodule':
      return `${gap.count} that ${gap.count === 1 ? 'is a submodule' : 'are submodules'}, which is a pinned commit rather than a tree here${extensions}`;
  }
}

/**
 * The files this change touched that nothing read, on the head side. Null when
 * everything it touched was read, because the file census already carries the
 * whole-tree view.
 */
export function changedCoverage(result: CiResult): string | null {
  const changed = result.changed;
  if (!changed || changed.unread.length === 0) return null;
  const kinds = [...new Set(changed.unread.map((path) => path.split('.').pop() ?? path))].sort();
  if (changed.unread.length === changed.total) {
    return changed.total === 1
      ? `Changed: the one file this change touched was not read by a completed scanner (${kinds.join(', ')}).`
      : `Changed: none of the ${changed.total} files this change touched was read by a completed scanner (${kinds.join(', ')}).`;
  }
  return `Changed: ${changed.unread.length} of the ${changed.total} files this change touched was not read by a completed scanner (${kinds.join(', ')}).`;
}

/** The scanners that did not finish, with the finite cause and their own words. */
export function scannerCoverage(document: ContractDocument): string {
  const coverage = document.coverage;
  if (coverage.requested === 0) return 'Scanners: none was requested, so no finding can come from this run.';
  const incomplete = document.scanners.filter((scanner) => scanner.status !== 'completed');
  if (incomplete.length === 0) {
    return `Scanners: ${coverage.completed} of ${coverage.requested} completed at head.`;
  }
  const named = incomplete
    .map((scanner) => {
      const cause =
        scanner.status === 'skipped'
          ? `skipped, ${(scanner.skipReason ?? 'unsupported_target').replace(/_/g, ' ')}`
          : `failed, ${(scanner.failureKind ?? 'internal').replace(/_/g, ' ')}`;
      return scanner.reason ? `${scanner.id} (${cause}: "${scanner.reason}")` : `${scanner.id} (${cause})`;
    })
    .join(', ');
  return `Scanners: ${coverage.completed} of ${coverage.requested} completed at head; ${plural(incomplete.length, 'scanner')} did not finish: ${named}.`;
}

/** How much of one tree the run actually looked at. */
function censusSentence(
  side: 'base' | 'head',
  census: CiResult['census'],
): string {
  const subject = side === 'head' ? 'Files at head' : 'Files at base';
  if (census.total === 0) {
    return `${subject}: the tree holds no file to count.`;
  }
  const notAnalysed = census.total - census.analysed;
  const denominator = `${census.analysed} of ${census.total} files in the ${side} tree were read by a completed scanner`;
  if (notAnalysed === 0) return `${subject}: ${denominator}.`;
  const reasons = census.gaps.map(gapSentence).join('; ');
  return `${subject}: ${denominator}; ${notAnalysed} ${notAnalysed === 1 ? 'was' : 'were'} not: ${reasons}.`;
}

export function fileCoverage(result: CiResult): string {
  return censusSentence('head', result.census);
}

export function baseFileCoverage(result: CiResult): string {
  return censusSentence('base', result.baseCensus);
}

function names(paths: string[], max = 5): string {
  const shown = paths.slice(0, max).join(', ');
  const omitted = paths.length - Math.min(paths.length, max);
  return omitted > 0 ? `${shown} and ${plural(omitted, 'other')}` : shown;
}

/**
 * What the comparison did not cover, written out rather than left to be inferred
 * from a section that happens to be empty.
 *
 * This is the part both tools this command is measured against leave out: Semgrep
 * calls a finding new when the baseline scan did not report it, and CodeQL reports
 * alerts whose lines are inside the diff. Neither says which files neither run
 * read. Here every such path is named, and the tidy case gets a sentence too, so
 * a reader never has to decide whether a missing line means nothing was skipped.
 */
export function notComparedLines(notCompared: NotCompared, result: CiResult): string[] {
  const lines: string[] = [];
  const push = (text: string): void => {
    lines.push(`- ${text}`);
  };

  const both = new Set(notCompared.unreadBoth);
  const headOnly = notCompared.headUnread.filter((path) => !both.has(path));

  if (notCompared.baseUnread.length > 0) {
    const one = notCompared.baseUnread.length === 1;
    push(
      `${one ? '1 file' : `${notCompared.baseUnread.length} files`} this change touched ${one ? 'was' : 'were'} read at head and not at base, so a finding in ${one ? 'it' : 'them'} cannot be called introduced: ${names(notCompared.baseUnread)}.`,
    );
  }

  if (notCompared.unreadBoth.length > 0) {
    const one = notCompared.unreadBoth.length === 1;
    push(
      `${one ? '1 file' : `${notCompared.unreadBoth.length} files`} this change touched ${one ? 'was' : 'were'} read by no scanner on either side, so nothing here says what changed in ${one ? 'it' : 'them'}: ${names(notCompared.unreadBoth)}.`,
    );
  }

  if (headOnly.length > 0) {
    const one = headOnly.length === 1;
    push(
      `${one ? '1 file' : `${headOnly.length} files`} this change touched ${one ? 'was' : 'were'} read at base and not at head, so the head run has nothing to say about ${one ? 'it' : 'them'}: ${names(headOnly)}.`,
    );
  }

  if (notCompared.notScannable.length > 0) {
    const one = notCompared.notScannable.length === 1;
    push(
      `${one ? '1 file' : `${notCompared.notScannable.length} files`} this change touched ${one ? 'is' : 'are'} of a kind no scanner in this run reads, or inside a directory Arniko skips, so nothing here was compared in ${one ? 'it' : 'them'}: ${names(notCompared.notScannable)}.`,
    );
  }

  for (const scanner of notCompared.scannersOnlyAtBase) {
    push(
      `The scanner ${scanner.id} completed against the base and not at head (${scanner.reason ?? 'no reason given'}), so a finding it reported at base is not verified and one it would report at head was not looked for.`,
    );
  }

  for (const scanner of notCompared.scannersOnlyAtHead) {
    push(
      `The scanner ${scanner.id} completed at head and not against the base (${scanner.reason ?? 'no reason given'}), so nothing it reports can be shown to predate this change.`,
    );
  }

  if (notCompared.removed > 0 && notCompared.added > 0) {
    push(
      `Renames are not followed: this change removed ${plural(notCompared.removed, 'path')} and added ${plural(notCompared.added, 'path')}, and a moved file reads as one resolution and one introduced finding.`,
    );
  }

  if (lines.length === 0) {
    // The tidy case needs its own sentence, because an absent section reads as
    // "everything was compared" whether or not that was checked.
    push(
      result.changed.total === 0
        ? 'Nothing: this change touched no file a scanner is wired to read.'
        : `Nothing: a completed scanner read every one of the ${plural(result.changed.total, 'file')} this change touched, and the same scanners completed on both sides.`,
    );
  }

  return lines;
}

function section(title: string, entries: string[], max: number, summaryPath?: string | null): string[] {
  if (entries.length === 0) return [];
  const shown = entries.slice(0, max);
  const lines = ['', `### ${title} (${entries.length})`];
  shown.forEach((entry, index) => lines.push(`${index + 1}. ${entry}`));
  const omitted = entries.length - shown.length;
  if (omitted > 0) {
    lines.push(
      '',
      `${omitted} more ${omitted === 1 ? 'finding is' : 'findings are'} not listed here${
        summaryPath ? `; the full set is in ${summaryPath}` : '; the machine-readable summary holds every one'
      }.`,
    );
  }
  return lines;
}

function newEntry(finding: ContractFinding): string {
  return findingLines(finding, { collapsePath: true }).join('\n   ');
}

function unprovenEntry(change: FindingChange): string {
  return `${newEntry(change.head as ContractFinding)}\n   Not proven introduced: ${
    change.appearance?.reason ?? 'the comparison recorded no reason'
  }.`;
}

function stateChangeEntry(change: FindingChange): string {
  const base = change.base as ContractFinding;
  const head = change.head as ContractFinding;
  const movement = `${STATE_WORDS[base.state]} → ${STATE_WORDS[head.state]}`;
  const verdict = change.notComparable
    ? `${movement}, not comparable: ${label(base)}. ${change.notComparable.reason}. Head state ${seen(head)}.`
    : `${movement} (${change.direction ?? 'changed'}): ${label(base)}. Head state ${seen(head)}.`;
  if (head.path) {
    return `${verdict}\n   Path: ${head.path.hops.map((hop) => `${hop.qualifiedName} (${hop.file}:${hop.line})`).join(' → ')}.`;
  }
  return verdict;
}

function disappearedEntry(change: FindingChange): string {
  const base = change.base as ContractFinding;
  const disposition = change.disposition?.disposition === 'resolved' ? 'resolved' : 'not verified';
  return `${seen(base)}: ${label(base)} — ${disposition}. ${
    change.disposition?.reason ?? 'no reason was recorded'
  }.`;
}

function gateLines(result: CiResult, options: Pick<CommentOptions, 'errorsSuppressed'>): string[] {
  const gate = result.gate;
  const scope = result.scope === 'head' ? 'the head scan' : 'the diff';
  const policy = formatFailOn(result.failOn);
  const lines: string[] = [''];

  if (gate.outcome === 'not_gated') {
    lines.push('Gate: not applied. The policy is `none`, so nothing here decides whether the build passes.');
    for (const reason of gate.inconclusive) lines.push(`- Not judged: ${reason.detail}.`);
    lines.push('', `Exit code ${gate.exitCode}.`);
    return lines;
  }

  if ((result.execution?.errors ?? []).length > 0) {
    lines.push('Execution errors (not a proof of missing or complete file coverage):');
    for (const error of (result.execution?.errors ?? [])) lines.push(`- ${error.side}: ${error.id} (${error.code}): ${error.detail}`);
  }

  if (gate.outcome === 'inconclusive') {
    lines.push('Gate: inconclusive. The result could not be judged:');
    for (const reason of gate.inconclusive) lines.push(`- ${reason.detail}.`);
    lines.push('', `${options.errorsSuppressed ? 'Recorded gate exit' : 'Exit code'} ${gate.exitCode}.`);
    if (options.errorsSuppressed) {
      lines.push(
        '',
        'Error suppression is enabled: execution errors, coverage evidence and the inconclusive gate are retained; the process exit is 0.',
      );
    }
    return lines;
  }

  if (gate.outcome === 'policy_failed') {
    lines.push(`Gate: failed. ${plural(gate.matched.length, 'finding')} in ${scope} matched the fail policy:`);
    for (const match of gate.matched) lines.push(`- ${verdictSentence(match.finding)}`);
    lines.push('', `Policy: \`${policy}\` (scope: ${result.scope}). Exit code ${gate.exitCode}.`);
    return lines;
  }

  lines.push(`Gate: passed. No finding in ${scope} matched the fail policy.`);
  lines.push(`Policy: \`${policy}\` (scope: ${result.scope}). Exit code ${gate.exitCode}.`);
  return lines;
}

/** One line saying what the report left out, so a narrowed view is never silent. */
function withheldLine(result: CiResult, mode: ReportMode): string | null {
  if (mode !== 'introduced') return null;
  const counts = result.diff.counts;
  const withheld: string[] = [];
  if (counts.unchanged > 0) withheld.push(`${plural(counts.unchanged, 'finding')} the change did not touch`);
  if (counts.resolved > 0) withheld.push(`${counts.resolved} it resolved`);
  if (withheld.length === 0) return null;
  return `Not shown: ${withheld.join(' and ')}. The summary file holds every finding either scan reported.`;
}

export function renderCiComment(result: CiResult, options: CommentOptions = {}): string {
  const max = options.maxFindings ?? DEFAULT_MAX;
  const summaryPath = options.summaryPath ?? null;
  const mode = options.report ?? result.report;

  // The first line carries the headline and the evidence it rests on, together,
  // because that is the line a reader keeps when they quote the comment.
  const lines: string[] = [`${headline(result)} ${evidenceStamp(result)}`, ''];
  lines.push(scannerCoverage(result.head.document));
  lines.push(fileCoverage(result));
  lines.push(baseFileCoverage(result));
  const changedLine = changedCoverage(result);
  if (changedLine) lines.push(changedLine);

  if (result.base.kind === 'commit' && result.head.kind === 'commit' && result.base.id === result.head.id) {
    lines.push(
      '',
      `Base and head are the same commit (${result.head.id.slice(0, 12)}), so nothing here compares two different trees.`,
    );
  } else if (result.base.id === result.head.id) {
    lines.push('', 'Base and head hold the same content, so nothing here compares two different trees.');
  }

  if (result.base.kind !== result.head.kind) {
    lines.push(
      '',
      `The two sides are different kinds: \`${result.base.label}\` is a ${result.base.kind} and \`${result.head.label}\` is a ${result.head.kind}. Each side was read in full; the shapes differ, so the counts are not a subtraction.`,
    );
  }

  lines.push('', '### Not compared', ...notComparedLines(result.notCompared, result));

  const byKind = (kind: FindingChange['kind']): FindingChange[] =>
    result.diff.changes.filter((change) => change.kind === kind);

  const introduced = introducedChanges(result.diff)
    .filter((change) => change.kind === 'new')
    .map((change) => newEntry(change.head as ContractFinding));
  const unproven = unprovenChanges(result.diff);

  // A comparable move is shown in both modes: an improvement is a change to what
  // the tree holds, and a report that hid one would answer less than the
  // comparison found.
  const stateChanged = byKind('state_changed');
  const comparable = stateChanged.filter((change) => change.notComparable === null);
  const worse = comparable.filter((change) => change.direction === 'worsened');
  const notComparable = stateChanged.filter((change) => change.notComparable !== null);

  lines.push(...section('Introduced findings', introduced, max, summaryPath));

  if (unproven.length > 0) {
    lines.push(
      '',
      'The findings below are in the head scan and not in the base scan, and nothing at base shows whether the base run looked. They are not counted as introduced.',
    );
    lines.push(...section('Not proven introduced', unproven.map(unprovenEntry), max, summaryPath));
  }

  if (mode === 'introduced') {
    lines.push(...section('Worse', worse.map(stateChangeEntry), max, summaryPath));
  } else {
    lines.push(...section('State changed', comparable.map(stateChangeEntry), max, summaryPath));
  }

  const disappeared = byKind('disappeared');
  const resolved = disappeared.filter((change) => change.disposition?.disposition === 'resolved');
  const unverified = disappeared.filter((change) => change.disposition?.disposition === 'not_verified');

  if (mode === 'full') {
    lines.push(...section('Resolved', resolved.map(disappearedEntry), max, summaryPath));
  }

  if (unverified.length > 0) {
    lines.push(
      '',
      'The findings below left the head scan and nothing at head shows they were fixed. They are not counted as resolved.',
    );
    lines.push(...section('Not verified', unverified.map(disappearedEntry), max, summaryPath));
  }

  if (notComparable.length > 0) {
    lines.push(
      '',
      'The findings below changed state because the head run knew less, not because the defect changed.',
    );
    lines.push(...section('Not comparable', notComparable.map(stateChangeEntry), max, summaryPath));
  }

  const withheld = withheldLine(result, mode);
  if (withheld) lines.push('', withheld);

  lines.push(...gateLines(result, {
    errorsSuppressed: options.errorsSuppressed && executionGatePolicy(result.gate, result.execution, true).errorsSuppressed,
  }));
  if (result.rulesSource) {
    lines.push(`Rules: \`${result.rulesSource}\` applied to both sides.`);
  }

  return assertPresentable(lines.join('\n'), {
    opaque: [...opaqueValues(result.head.document), ...opaqueValues(result.base.document), formatFailOn(result.failOn)],
  });
}
