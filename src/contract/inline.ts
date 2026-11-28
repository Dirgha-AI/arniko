/**
 * `arniko:ignore` in the source: a suppression written where the finding is.
 *
 * The directive is read from the comment on the finding's own line
 * (`arniko:ignore`) or the comment on the line above it
 * (`arniko:ignore-next-line`), and it carries its reason after `--`:
 *
 *     // arniko:ignore-next-line -- the value is a fixture, not a credential
 *     const key = 'AKIAIOSFODNN7EXAMPLE';
 *
 * The token is only read from inside a comment, so a string literal that happens
 * to contain the text cannot suppress a finding. That matters more than
 * convenience: a false match hides a real finding, which is the failure this
 * product exists to avoid.
 */

import type { ContractDocument, ContractFinding, FindingSuppression } from './types.js';

export interface InlineReadOptions {
  /** The scan target, used to resolve a finding's relative path. */
  target: string;
  /** Reads a source file, returning null when it cannot be read. */
  read: (path: string) => string | null;
  /** The instant recorded on an inline exclusion. Defaults to the scan's completion or start. */
  recordedAt?: string | null;
}

/** The refusal record `suppress.ts` carries into the document. */
export interface InlineRefusal {
  source: string;
  findingId: string | null;
  reason: string;
}

export interface InlineOutcome {
  matched: Array<{ finding: ContractFinding; suppression: FindingSuppression }>;
  refused: InlineRefusal[];
}

/**
 * A comment marker followed immediately by the directive.
 *
 * The marker has to touch the token, so `const url = "http://example/arniko:ignore"`
 * is not a directive: the `//` there is followed by a host name, not by the token.
 * The remaining limit is real and worth stating: a string literal that contains a
 * comment marker and then the token, as `x = "// arniko:ignore"` does, reads as a
 * directive. That is a person typing the directive into a string, and the safe
 * direction to be wrong in is suppressing a finding that a human wrote the token
 * beside.
 */
const COMMENT_MARKERS = /(?:\/\/|\/\*|<!--|;|#|--|(?<=\s)\*)/;

const DIRECTIVE = new RegExp(`${COMMENT_MARKERS.source}\\s*!?\\s*arniko:ignore(-next-line)?\\b(.*)$`);

export interface Directive {
  applies: 'self' | 'next';
  /** The reason after `--`, trimmed. Null when the directive carries none. */
  reason: string | null;
}

/** Parses one line. Null when the line carries no directive. */
export function parseDirective(line: string): Directive | null {
  const match = DIRECTIVE.exec(line);
  if (!match) return null;
  const rest = (match[2] ?? '').replace(/(\*\/|-->)\s*$/, '').trim();
  const separator = rest.indexOf('--');
  const reason = separator >= 0 ? rest.slice(separator + 2).trim() : '';
  return { applies: match[1] ? 'next' : 'self', reason: reason.length > 0 ? reason : null };
}

/**
 * Every inline suppression this run observes, and every directive that was
 * found but refused (no reason recorded).
 */
export function inlineSuppressions(document: ContractDocument, options: InlineReadOptions): InlineOutcome {
  const recordedAt =
    options.recordedAt ??
    document.scan.completedAt ??
    document.scan.startedAt ??
    new Date().toISOString();

  const contentByFile = new Map<string, string[] | null>();
  const linesFor = (file: string): string[] | null => {
    if (contentByFile.has(file)) return contentByFile.get(file) ?? null;
    // The target first: a finding's `file` is relative to the tree that was
    // scanned, so resolving it against the process's own directory would read a
    // same-named file from wherever the CLI happened to be run, and a directive
    // in the wrong file is a suppression nobody wrote.
    const candidates = file.startsWith('/')
      ? [file]
      : [`${options.target.replace(/\/$/, '')}/${file}`, file];
    let lines: string[] | null = null;
    for (const candidate of candidates) {
      const text = options.read(candidate);
      if (text !== null) {
        lines = text.split('\n');
        break;
      }
    }
    contentByFile.set(file, lines);
    return lines;
  };

  const matched: InlineOutcome['matched'] = [];
  const refused: InlineRefusal[] = [];

  for (const finding of document.findings) {
    if (!finding.location || finding.location.line === null) continue;
    const lines = linesFor(finding.location.file);
    if (!lines) continue;
    const line = finding.location.line;

    for (const [index, applies] of [
      [line - 1, 'self'],
      [line - 2, 'next'],
    ] as Array<[number, Directive['applies']]>) {
      const text = lines[index];
      if (text === undefined) continue;
      const directive = parseDirective(text);
      if (!directive || directive.applies !== applies) continue;

      const source = `${finding.location.file}:${index + 1}`;
      if (directive.reason === null) {
        refused.push({
          source,
          findingId: finding.id,
          reason: 'the directive carries no reason after --, so the exclusion is not recorded',
        });
        break;
      }
      matched.push({
        finding,
        suppression: {
          kind: 'inline',
          source,
          reason: directive.reason,
          acceptedBy: null,
          recordedAt,
          expires: null,
        },
      });
      break;
    }
  }

  return { matched, refused };
}
