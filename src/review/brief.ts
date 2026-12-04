/**
 * The brief: one bounded question, written once, so a reviewer cannot review a
 * different change than the receipt names.
 *
 * The brief is deterministic text. It carries the file, the lines the change
 * touched, the symbols the grammar found, the scanner's own candidates at that
 * file, and the graph's answer for each of them. It does not carry a verdict: a
 * reviewer that is told the answer agrees with it.
 *
 * Caps are part of the document. A thousand-line hunk is not a brief, and a
 * reviewer that receives one will summarise it; the cap says what was left out
 * and the receipt's `brief` digest makes the truncation visible.
 */

import { createHash } from 'node:crypto';
import type { ReviewChange, Candidate, ReviewUnit, GraphAnswer, BriefDependency } from './types.js';

export interface BriefCaps {
  /** Candidates shown per unit. */
  maxCandidates: number;
  /** Lines of one quoted candidate shown. */
  maxQuoteLines: number;
  /** Added line numbers printed. */
  maxAddedLines: number;
  /** Total characters of brief text. */
  maxChars: number;
  /** OSV findings and unknown dependency results shown. */
  maxDependencyFindings: number;
}

export const DEFAULT_CAPS: BriefCaps = {
  maxCandidates: 8,
  maxQuoteLines: 40,
  maxAddedLines: 400,
  maxChars: 24_000,
  maxDependencyFindings: 8,
};

/** One candidate as the brief presents it. */
export interface BriefCandidate {
  candidate: Candidate;
  graph: GraphAnswer | null;
}

export interface ReviewBrief {
  unit: ReviewUnit;
  text: string;
  /** Digest of `text`, so the receipt can name exactly what the reviewer saw. */
  digest: string;
  candidates: number;
  truncated: boolean;
}

/** Compress sorted line numbers into `12-18, 24` so a hunk is readable. */
export function lineRanges(lines: readonly number[]): string {
  if (lines.length === 0) return 'none';
  const sorted = [...new Set(lines)].sort((a, b) => a - b);
  const parts: string[] = [];
  let start = sorted[0] as number;
  let previous = start;
  for (let index = 1; index < sorted.length; index += 1) {
    const line = sorted[index] as number;
    if (line === previous + 1) {
      previous = line;
      continue;
    }
    parts.push(start === previous ? `${start}` : `${start}-${previous}`);
    start = line;
    previous = line;
  }
  parts.push(start === previous ? `${start}` : `${start}-${previous}`);
  return parts.join(', ');
}

function quoteLines(quote: string, cap: number): { text: string; omitted: number } {
  const lines = quote.split('\n');
  if (lines.length <= cap) return { text: quote, omitted: 0 };
  return { text: lines.slice(0, cap).join('\n'), omitted: lines.length - cap };
}

function graphLine(graph: GraphAnswer | null): string {
  if (!graph) return 'graph: not asked';
  if (graph.status !== 'analysed') return `graph: ${graph.status}${graph.reason ? ` (${graph.reason})` : ''}`;
  if (!graph.reachable) return `graph: no path recorded (${graph.analysisId ?? 'no analysis id'})`;
  const path = graph.path.map((hop) => `${hop.file}:${hop.line}`).join(' -> ');
  return `graph: path of ${graph.path.length} hop(s), sink ${graph.sinkConfirmed ? 'confirmed' : 'unconfirmed'} (${graph.analysisId ?? 'no analysis id'})${
    path ? `: ${path}` : ''
  }`;
}

export interface BuildBriefOptions {
  change: ReviewChange;
  unit: ReviewUnit;
  candidates: BriefCandidate[];
  conventions: readonly string[];
  /** The OSV pass, when the review ran one. */
  dependencies?: BriefDependency | null;
  caps?: Partial<BriefCaps>;
}

/**
 * Render one unit's brief. The text is capped at `maxChars` as a whole; the
 * omitted sections are named in the text, never quietly cut.
 */
export function buildBrief(options: BuildBriefOptions): ReviewBrief {
  const caps = { ...DEFAULT_CAPS, ...options.caps };
  const unit = options.unit;
  let truncated = false;

  const lines: string[] = [];
  lines.push(`# Review brief: ${unit.path}`);
  lines.push('');
  lines.push(
    `Change: ${options.change.base ?? '(no base)'}..${options.change.head} (${options.change.files} file(s), +${options.change.added} -${options.change.removed})`,
  );
  lines.push(
    `Unit: ${unit.path} · ${unit.language ?? 'no grammar'} · ${unit.lines} lines · added ${lineRanges(
      unit.addedLines.slice(0, caps.maxAddedLines),
    )}${unit.addedLines.length > caps.maxAddedLines ? ` (${unit.addedLines.length - caps.maxAddedLines} more not shown)` : ''}`,
  );
  if (unit.removedLines > 0) lines.push(`Removed lines: ${unit.removedLines}`);
  if (unit.syntax !== 'parsed') {
    lines.push(
      unit.syntax === 'unparseable'
        ? 'Syntax: the grammar read this file and reported errors; a structural summary is unavailable.'
        : 'Syntax: no grammar in this build models this file; a structural summary is unavailable.',
    );
  }
  if (unit.symbols.length > 0) lines.push(`Symbols: ${unit.symbols.join(', ')}`);
  if (unit.addedLines.length === 0) lines.push('Scope: the whole file, because this side has no diff to quote.');
  lines.push('');

  const shown = options.candidates.slice(0, caps.maxCandidates);
  if (shown.length === 0) {
    lines.push('Scanner candidates at this file: none.');
  } else {
    lines.push(`Scanner candidates at this file (${shown.length} of ${options.candidates.length}):`);
    for (const entry of shown) {
      const candidate = entry.candidate;
      const quoted = quoteLines(candidate.quote, caps.maxQuoteLines);
      if (quoted.omitted > 0) truncated = true;
      lines.push('');
      lines.push(`- [${candidate.severity}] ${candidate.title} (${candidate.file}:${candidate.line}) ${candidate.origin}`);
      if (candidate.cwe) lines.push(`  ${candidate.cwe}`);
      lines.push(`  ${graphLine(entry.graph)}`);
      lines.push('  Quote:');
      for (const line of quoted.text.split('\n')) lines.push(`    ${line}`);
      if (quoted.omitted > 0) lines.push(`    ... ${quoted.omitted} more line(s) not shown`);
    }
  }
  if (options.candidates.length > shown.length) {
    truncated = true;
    lines.push('');
    lines.push(`${options.candidates.length - shown.length} candidate(s) not shown, over the cap of ${caps.maxCandidates}.`);
  }

  if (options.dependencies) {
    const dependency = options.dependencies;
    const entries = [...dependency.findings, ...dependency.unknown];
    const shownDependencies = entries.slice(0, caps.maxDependencyFindings);
    lines.push('');
    lines.push(`Dependencies (OSV): ${dependency.status} — ${dependency.summary}`);
    if (entries.length === 0) {
      lines.push('Dependency findings: none in the packages OSV answered for.');
    } else {
      lines.push(`Dependency results (${shownDependencies.length} of ${entries.length}):`);
      for (const entry of shownDependencies) {
        lines.push(`- [${entry.severity}] ${entry.text}`);
      }
      if (entries.length > shownDependencies.length) {
        truncated = true;
        lines.push(
          `${entries.length - shownDependencies.length} dependency result(s) not shown, over the cap of ${caps.maxDependencyFindings}.`,
        );
      }
    }
  }

  lines.push('');
  lines.push('Conventions:');
  for (const convention of options.conventions) lines.push(`- ${convention}`);

  lines.push('');
  lines.push('What a finding may claim:');
  lines.push(`- ${'`present`'} at most from a reviewer. A graph path is required for ${'`reachable`'}, and an executed proof for ${'`exploitable`'}.`);
  lines.push('- Every finding must quote source text verbatim, with the line it appears on. A quote the verifier cannot find is refuted.');
  lines.push('- If the change is not shown to be defective, say nothing. Do not report a style preference as a security finding.');

  let text = lines.join('\n');
  if (text.length > caps.maxChars) {
    truncated = true;
    text = `${text.slice(0, caps.maxChars)}\n\n[brief truncated at ${caps.maxChars} characters]`;
  }

  return {
    unit,
    text,
    digest: `sha256:${createHash('sha256').update(text, 'utf8').digest('hex')}`,
    candidates: options.candidates.length,
    truncated,
  };
}

/** The conventions every brief carries, kept here so the CLI cannot vary them. */
export const REVIEW_CONVENTIONS: readonly string[] = [
  'The snapshot is read-only. Cite a path and a line; the verifier checks both.',
  'A candidate is a claim about the change, not a claim about reachability.',
  'Report only a defect the change introduces or leaves in place; name the line that carries it.',
  'A secret value is never quoted. Name the path and the line instead.',
];
