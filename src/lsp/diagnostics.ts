/**
 * The contract document, as editor diagnostics.
 *
 * Every rule here exists because an editor cannot print a coverage line. A
 * gutter icon and a panel row are the whole medium, so a message that carries a
 * severity and not a state has told a person "this is bad" without telling them
 * whether anything ran. Every message this module builds therefore begins with
 * the finding's state, and the sentence about what was not analysed is published
 * beside the findings rather than in a log nobody opens.
 *
 * The rules, in the order they matter:
 *
 * 1. A run that checked nothing is an error on every open document. The rule is
 *    `checkedNothing` from `src/cliOutcome.ts`, imported rather than copied, so
 *    the editor and the CLI cannot disagree about whether a run may speak.
 * 2. A narrowed surface is stated. A scanner that was skipped, a policy rule
 *    that removed a finding, a finding with no location, a directory the
 *    analysis excluded: each is a sentence in the banner or a diagnostic on the
 *    file it applies to.
 * 3. Nothing is hidden by its state. `unreachable`, `unknown`, `not_applicable`
 *    and a suppressed finding all reach the editor, quiet but present. A filter
 *    that dropped them would be the same defect as an adapter that dropped a
 *    finding the tool reported.
 * 4. A claim about a line is a claim about the file on disk. An open buffer with
 *    unsaved edits gets a warning that says so, and the server never edits a
 *    diagnostic's range to follow text it has not analysed.
 */

import { checkedNothing } from '../cliOutcome.js';
import { STATE_WORDS, coverageLine, headline, opaqueValues } from '../contract/present.js';
import {
  suppressionsOf,
  type ContractDocument,
  type ContractFinding,
  type FindingState,
  type Severity,
  type UnanalysedReason,
} from '../contract/types.js';

/** Every diagnostic this server publishes carries this source. */
export const DIAGNOSTIC_SOURCE = 'arniko';

/**
 * The codes a client may key on. Stable strings: a client that special-cases
 * one is special-casing the rule, not the text.
 */
export const DIAGNOSTIC_CODES = {
  /** One finding, with its state in the message. */
  finding: 'arniko/finding',
  /** A finding a baseline, a comment or a VEX statement excluded. Still shown. */
  suppressed: 'arniko/suppressed',
  /** What the run did not analyse. Repeated on every open document. */
  coverage: 'arniko/coverage',
  /** One file the code analysis did not read, with the reason. */
  notAnalysed: 'arniko/not-analysed',
  /** The buffer has edits the analysis has not seen. */
  stale: 'arniko/stale-positions',
  /** No analysis has finished yet. */
  pending: 'arniko/not-analysed-yet',
  /** The analysis ran and its result could not be read. */
  analysisFailed: 'arniko/analysis-failed',
} as const;

export const DIAGNOSTIC_SEVERITY = {
  error: 1,
  warning: 2,
  information: 3,
  hint: 4,
} as const;
export type DiagnosticSeverity = (typeof DIAGNOSTIC_SEVERITY)[keyof typeof DIAGNOSTIC_SEVERITY];

export interface LspPosition {
  line: number;
  character: number;
}

export interface LspRange {
  start: LspPosition;
  end: LspPosition;
}

export interface LspDiagnostic {
  range: LspRange;
  severity: DiagnosticSeverity;
  source: typeof DIAGNOSTIC_SOURCE;
  code: string;
  message: string;
  /** The finding this diagnostic is about, for a code action to read. */
  data?: { findingId: string } | { coverage: true };
}

/** What a proof attempt said, once one has been run from the editor. */
export interface ProofNote {
  verdict: 'proven' | 'not-reproducible' | 'inconclusive';
  reason: string;
  /** ISO 8601. */
  at: string;
  /** The image the check ran in, when the record named one. */
  image?: string;
  /** The assertion that fired, when the record named one. */
  assertion?: string;
}

export type CoverageState = 'failed' | 'partial' | 'complete';

export interface CoverageNotice {
  state: CoverageState;
  /** The sentence to show when the surface is not complete. */
  sentence: string;
  /** Findings with no file, or no line in it: nothing an editor can point at. */
  unplaceable: number;
  /** Findings a policy rule removed before the document was written. */
  policySuppressed: number;
  /** The code analysis's own status, so a client can tell "not asked" from "failed". */
  graphStatus: 'ready' | 'failed' | 'off' | 'idle' | null;
}

const STATE_SEVERITY: Record<FindingState, Record<Severity, DiagnosticSeverity>> = {
  exploitable: { critical: 1, high: 1, medium: 1, low: 1, info: 2 },
  reachable: { critical: 1, high: 1, medium: 2, low: 2, info: 2 },
  present: { critical: 1, high: 2, medium: 2, low: 3, info: 3 },
  unknown: { critical: 1, high: 2, medium: 3, low: 3, info: 4 },
  unreachable: { critical: 2, high: 3, medium: 3, low: 4, info: 4 },
  not_applicable: { critical: 4, high: 4, medium: 4, low: 4, info: 4 },
};

const UNANALYSED_PHRASE: Record<UnanalysedReason, string> = {
  analysis_not_run: 'no code analysis ran over it',
  language_not_modelled: 'the code analysis does not model its language',
  parse_failure: 'the code analysis could not parse it',
  excluded: 'the analysis excluded the directory it is in',
};

/** Every value this module echoes from the scan, so the tone rules skip it. */
export function echoedValues(document: ContractDocument): string[] {
  const values = opaqueValues(document);
  if (document.scan.error) values.push(document.scan.error);
  return values;
}

/** A finding has a place in an editor only when it names a file and a line in it. */
export function hasPlace(finding: ContractFinding): boolean {
  const location = finding.location;
  return location !== null && typeof location.file === 'string' && Number.isInteger(location.line) && (location.line as number) >= 1;
}

/**
 * What the run did and did not analyse, in one sentence.
 *
 * `failed` means the run may not speak about findings at all. `partial` means it
 * may, over a smaller surface than was asked for. The editor shows the sentence
 * for both, because the state a person must not misread is the first one.
 */
export function summariseCoverage(
  document: ContractDocument,
  root?: string,
  extraFolders = 0,
): CoverageNotice {
  const coverage = document.coverage;
  const graphStatus = coverage.analysis?.graph.status ?? null;
  const unplaceable = document.findings.filter((finding) => !hasPlace(finding)).length;
  const policySuppressed = document.policy?.suppressed ?? 0;

  const nothingRan = checkedNothing({
    status: document.scan.status === 'pending' ? 'idle' : document.scan.status,
    scanners: document.scanners,
    findings: document.findings,
  });
  const failed = nothingRan || document.scan.status === 'failed';
  // A scan of a different tree would put its findings under this workspace's
  // paths. That is a claim about files nobody looked at, so it narrows the
  // surface to nothing and the sentence says which target was analysed.
  const elsewhere = root !== undefined && elsewhereTarget(document, root);
  const narrowed =
    failed ||
    elsewhere ||
    extraFolders > 0 ||
    coverage.completed < coverage.requested ||
    coverage.failed > 0 ||
    unplaceable > 0 ||
    policySuppressed > 0 ||
    suppressionsOf(document).ignored.length > 0;

  const parts: string[] = [];
  if (elsewhere && document.scan.target.value) {
    parts.push(
      `Arniko analysed ${document.scan.target.value} rather than this workspace, so these positions describe another tree.`,
    );
  }
  if (failed) {
    parts.push(`Arniko did not complete this analysis, so silence here is not a result. ${coverageLine(document)}`);
  } else if (narrowed) {
    parts.push(`Arniko analysed part of this target. ${coverageLine(document)}`);
  } else {
    parts.push(headline(document));
  }
  if (extraFolders > 0) {
    parts.push(
      `Arniko analysed one of ${extraFolders + 1} workspace folders, so files in the others are not in this view.`,
    );
  }
  if (unplaceable > 0) {
    parts.push(
      `${unplaceable} ${unplaceable === 1 ? 'finding carries' : 'findings carry'} no file or no line, so no editor can show ${unplaceable === 1 ? 'it' : 'them'}.`,
    );
  }
  if (policySuppressed > 0) {
    parts.push(`${policySuppressed} findings were removed by policy rules before this surface saw them.`);
  }
  const ignored = suppressionsOf(document).ignored.length;
  if (ignored > 0) {
    parts.push(`${ignored} exclusion rules matched and were not applied. The document names each one.`);
  }
  if (failed && document.scan.error) {
    parts.push(`The scan reported: ${document.scan.error}`);
  }

  return {
    state: failed ? 'failed' : narrowed ? 'partial' : 'complete',
    sentence: parts.join(' '),
    unplaceable,
    policySuppressed,
    graphStatus,
  };
}

/**
 * The line a client shows against the whole file.
 *
 * Zero-based, one character wide, at the first line. A client clamps it to a
 * zero-width caret when the file is shorter than that, which is fine: the point
 * is that the message is attached to the file rather than only to a popup.
 */
export function fileRange(): LspRange {
  return { start: { line: 0, character: 0 }, end: { line: 0, character: 1 } };
}

/** Where one finding sits, or null when it has no place in an editor. */
export function findingRange(finding: ContractFinding): LspRange | null {
  if (!hasPlace(finding)) return null;
  const line = (finding.location as { line: number }).line - 1;
  const column = finding.location?.column;
  const character = typeof column === 'number' && column > 0 ? column - 1 : 0;
  return { start: { line, character }, end: { line, character: character + 1 } };
}

/** `Reachable, high severity, high confidence: <title> — opengrep (rule)`. */
export function findingMessage(finding: ContractFinding, proof?: ProofNote | undefined): string {
  const state = STATE_WORDS[proof?.verdict === 'proven' ? 'exploitable' : finding.state];
  const rule = finding.rule ? ` (${finding.rule})` : '';
  const suffix = proof ? ` Proof: ${proof.verdict}.` : '';
  return `${state}, ${finding.severity} severity, ${finding.judgement.confidence} confidence: ${finding.title} — ${finding.scanner}${rule}.${suffix}`;
}

/** The diagnostic for one finding, with its state and the evidence kind. */
export function findingDiagnostic(finding: ContractFinding, proof?: ProofNote | undefined): LspDiagnostic | null {
  const range = findingRange(finding);
  if (!range) return null;
  const proven = proof?.verdict === 'proven';
  const suppression = finding.suppression;
  return {
    range,
    severity: proven ? 1 : suppression ? 4 : STATE_SEVERITY[finding.state][finding.severity],
    source: DIAGNOSTIC_SOURCE,
    code: suppression ? DIAGNOSTIC_CODES.suppressed : DIAGNOSTIC_CODES.finding,
    message: suppression
      ? `Suppressed by ${suppression.kind} (${suppression.source}): ${suppression.reason}. ${findingMessage(finding, proof)}`
      : findingMessage(finding, proof),
    data: { findingId: finding.id },
  };
}

export interface DiagnosticInput {
  document: ContractDocument;
  /** Absolute path of the workspace root, which `location.file` is relative to. */
  root: string;
  /** Absolute paths of the documents the client has open. */
  openFiles: readonly string[];
  /**
   * Files whose text has moved since the analysis read them, and how.
   * `unsaved` is an editor buffer with edits the scan never saw; `saved` is a
   * file written after the scan read it, which happens on every save when the
   * analysis is not triggered by one.
   */
  staleFiles?: ReadonlyMap<string, 'unsaved' | 'saved'>;
  /** ISO 8601 of the analysis these diagnostics describe. Null when none finished. */
  analysedAt?: string | null;
  /** Proof attempts made from the editor, by finding id. */
  proofs?: ReadonlyMap<string, ProofNote>;
  /** True when an analysis is running and none has finished yet. */
  pending?: boolean;
  /** Workspace folders the client opened beyond the one analysed. */
  extraFolders?: number;
}

export interface DiagnosticSet {
  /** Diagnostics per absolute file path. A file with none is absent from the map. */
  byFile: Map<string, LspDiagnostic[]>;
  notice: CoverageNotice;
}

/**
 * Turns a document into diagnostics, one file at a time.
 *
 * The banner is written for every open file, including one with no findings:
 * that file is exactly where "no findings here" would otherwise be read as
 * "nothing is wrong here". The per-file "did not analyse" set is written only
 * when the code analysis ran or was asked and failed, because a graph that was
 * never asked produced no answer about any file.
 */
export function diagnosticsFor(input: DiagnosticInput): DiagnosticSet {
  const { document, root } = input;
  const notice = summariseCoverage(document, root, input.extraFolders ?? 0);
  const byFile = new Map<string, LspDiagnostic[]>();
  const push = (file: string, diagnostic: LspDiagnostic): void => {
    const existing = byFile.get(file);
    if (existing) existing.push(diagnostic);
    else byFile.set(file, [diagnostic]);
  };

  // `pending` means there is no analysis to describe. A caller that passes a
  // document with it would be asking for two answers at once, and the honest one
  // is the one that says nothing is known yet.
  if (!input.pending) {
    for (const finding of document.findings) {
      if (!hasPlace(finding)) continue;
      const diagnostic = findingDiagnostic(finding, finding.id ? input.proofs?.get(finding.id) : undefined);
      if (!diagnostic) continue;
      push(absolute(root, (finding.location as { file: string }).file), diagnostic);
    }
  }

  const analysedPeriod = input.analysedAt ? ` at ${input.analysedAt}` : '';
  const analysedAtKnown = Boolean(input.analysedAt);

  for (const file of input.openFiles) {
    if (input.pending) {
      push(file, {
        range: fileRange(),
        severity: DIAGNOSTIC_SEVERITY.information,
        source: DIAGNOSTIC_SOURCE,
        code: DIAGNOSTIC_CODES.pending,
        message: 'Arniko has not finished an analysis of this workspace. Nothing here is a result yet.',
        data: { coverage: true },
      });
      continue;
    }
    const stale = input.staleFiles?.get(file);
    if (stale) {
      push(file, {
        range: fileRange(),
        severity: DIAGNOSTIC_SEVERITY.warning,
        source: DIAGNOSTIC_SOURCE,
        code: DIAGNOSTIC_CODES.stale,
        message:
          stale === 'unsaved'
            ? `Unsaved edits since the analysis${analysedPeriod}. These positions describe the saved file, and nothing is re-analysed until you save.`
            : `This file was written after the analysis${analysedPeriod}. These positions describe the text the analysis read. Run an analysis to refresh them.`,
        data: { coverage: true },
      });
    }
    if (notice.state !== 'complete') {
      push(file, {
        range: fileRange(),
        severity: notice.state === 'failed' ? DIAGNOSTIC_SEVERITY.error : DIAGNOSTIC_SEVERITY.warning,
        source: DIAGNOSTIC_SOURCE,
        code: DIAGNOSTIC_CODES.coverage,
        message: analysedAtKnown ? `${notice.sentence} Analysed at ${input.analysedAt}.` : notice.sentence,
        data: { coverage: true },
      });
    }
  }

  for (const [file, diagnostics] of notAnalysed(input)) {
    for (const diagnostic of diagnostics) push(file, diagnostic);
  }

  for (const diagnostics of byFile.values()) diagnostics.sort(byPosition);
  return { byFile, notice };
}

/**
 * One diagnostic per file the code analysis did not read.
 *
 * A directory group names the directory, so its diagnostic lands on each open
 * file under it. A graph that was never asked (`idle`, `off`) contributes
 * nothing: it made no claim about any file, and a warning there would be this
 * server inventing a narrowing of its own.
 */
export function notAnalysed(input: DiagnosticInput): Map<string, LspDiagnostic[]> {
  const byFile = new Map<string, LspDiagnostic[]>();
  const analysis = input.document.coverage.analysis;
  if (!analysis) return byFile;
  const status = analysis.graph.status;
  if (status !== 'ready' && status !== 'failed') return byFile;

  for (const group of analysis.notAnalysed) {
    const phrase = UNANALYSED_PHRASE[group.reason];
    const severity =
      group.reason === 'parse_failure' || group.reason === 'analysis_not_run'
        ? DIAGNOSTIC_SEVERITY.warning
        : DIAGNOSTIC_SEVERITY.information;
    const message = `The code analysis did not read this file: ${phrase}. No code path through it is recorded.`;
    for (const entry of group.files) {
      if (entry.endsWith('/')) {
        const directory = absolute(input.root, entry);
        for (const file of input.openFiles) {
          if (file.startsWith(directory)) byFile.set(file, [{
            range: fileRange(),
            severity,
            source: DIAGNOSTIC_SOURCE,
            code: DIAGNOSTIC_CODES.notAnalysed,
            message,
            data: { coverage: true },
          }]);
        }
        continue;
      }
      byFile.set(absolute(input.root, entry), [{
        range: fileRange(),
        severity,
        source: DIAGNOSTIC_SOURCE,
        code: DIAGNOSTIC_CODES.notAnalysed,
        message,
        data: { coverage: true },
      }]);
    }
  }
  return byFile;
}

/**
 * What the editor shows when there is no result to show.
 *
 * A failure here is the one case where the editor must never publish an empty
 * set: an empty set on a file is the shape "nothing was found in it", and this is
 * the case where nothing was read.
 */
export function failureDiagnostics(
  openFiles: readonly string[],
  failure: { kind: string; reason: string; detail?: string | null },
): Map<string, LspDiagnostic[]> {
  const detail = failure.detail && failure.detail.trim().length > 0 ? ` The command said: ${failure.detail}` : '';
  const message = `Arniko has no analysis result for this workspace: ${failure.reason} (${failure.kind}). Silence here is not a result.${detail}`;
  const byFile = new Map<string, LspDiagnostic[]>();
  for (const file of openFiles) {
    byFile.set(file, [{
      range: fileRange(),
      severity: DIAGNOSTIC_SEVERITY.error,
      source: DIAGNOSTIC_SOURCE,
      code: DIAGNOSTIC_CODES.analysisFailed,
      message,
      data: { coverage: true },
    }]);
  }
  return byFile;
}

function byPosition(left: LspDiagnostic, right: LspDiagnostic): number {
  if (left.range.start.line !== right.range.start.line) return left.range.start.line - right.range.start.line;
  if (left.range.start.character !== right.range.start.character) {
    return left.range.start.character - right.range.start.character;
  }
  return left.severity - right.severity;
}

/**
 * Whether the scan analysed a different tree from the one the editor has open.
 *
 * Only an absolute target that differs is reported. A relative target is
 * resolved by the scan against this same root, so it is this tree.
 */
function elsewhereTarget(document: ContractDocument, root: string): boolean {
  const target = document.scan.target;
  if (target.kind !== 'path' || typeof target.value !== 'string') return false;
  if (!target.value.startsWith('/') && !/^[A-Za-z]:[\\/]/.test(target.value)) return false;
  const trim = (value: string): string => value.replace(/[\\/]+$/, '');
  return trim(target.value) !== trim(root);
}

/** A path from the document, resolved against the workspace root. */
export function absolute(root: string, file: string): string {
  if (file.startsWith('/') || /^[A-Za-z]:[\\/]/.test(file)) return file;
  return `${root.replace(/[\\/]+$/, '')}/${file.replace(/^\.\//, '')}`;
}
