/**
 * Quote verification: is the sentence a reviewer cited actually in the snapshot?
 *
 * A review that cites text nobody can find is the failure this product exists to
 * replace, so a citation is checked three ways and each answer is recorded:
 *
 * 1. **The file** must be one the snapshot manifest lists, and reading it must
 *    stay inside the snapshot.
 * 2. **The line** must hold the quoted block. A quote found elsewhere is
 *    refuted and the receipt names where it really is; "I paraphrased it" is not
 *    a citation.
 * 3. **The boundaries** must not cut a token. The text may be present and still
 *    be `n(user_input` rather than `run(user_input)`, which is a fragment chosen
 *    to look like evidence. tree-sitter answers that question; a language the
 *    graph has no grammar for records `not_modelled` and the quote still counts
 *    on the text check.
 *
 * The answer is `verified`, `refuted` or `unknown` and never a boolean, because
 * "the parser is not installed" is not "the quote is false".
 */

import { langOf, getParser, hasErrorDeep, type TsNode } from '../graph/languages.js';
import { QuoteClaimSchema, type QuoteEvidence } from './types.js';
import { isAbsolute } from 'node:path';
import type { Snapshot } from './snapshot.js';

const stripCR = (line: string): string => (line.endsWith('\r') ? line.slice(0, -1) : line);

function firstNonSpace(line: string): number {
  const match = /\S/.exec(line);
  return match?.index ?? line.length;
}

function lastNonSpace(line: string): number {
  let index = line.length - 1;
  while (index >= 0 && /\s/.test(line[index] ?? '')) index -= 1;
  return index;
}

/** How two lines compare: exact, equal once indentation is dropped, or different. */
type LineMatch = 'exact' | 'indentation' | 'none';

function matchLine(source: string, quoted: string): LineMatch {
  if (source === quoted) return 'exact';
  if (source.trim() === quoted.trim()) return 'indentation';
  return 'none';
}

interface Located {
  line: number;
  match: 'exact' | 'indentation';
}

/**
 * Find the quoted block at one 1-based line.
 *
 * Indentation is allowed to differ because a model that copies a block out of a
 * nested function rarely reproduces four spaces, and the anchor is the line
 * number, not the leading whitespace. Every other byte has to match.
 */
function blockAt(lines: readonly string[], quote: readonly string[], line: number): Located | null {
  if (line < 1 || line + quote.length - 1 > lines.length) return null;
  let indentation = false;
  for (let index = 0; index < quote.length; index += 1) {
    const source = lines[line - 1 + index] ?? '';
    const match = matchLine(source, quote[index] ?? '');
    if (match === 'none') return null;
    if (match === 'indentation') indentation = true;
  }
  return { line, match: indentation ? 'indentation' : 'exact' };
}

function findBlock(lines: readonly string[], quote: readonly string[]): Located | null {
  for (let start = 1; start + quote.length - 1 <= lines.length; start += 1) {
    const found = blockAt(lines, quote, start);
    if (found) return found;
  }
  return null;
}

/** Whether a position sits on a node edge or inside a token. */
function boundary(node: TsNode, row: number, column: number): 'edge' | 'inside' {
  const startsHere = node.startPosition.row === row && node.startPosition.column === column;
  const endsHere = node.endPosition.row === row && node.endPosition.column === column;
  if (startsHere || endsHere) return 'edge';

  const contains = (child: TsNode): boolean => {
    const afterStart =
      row > child.startPosition.row || (row === child.startPosition.row && column >= child.startPosition.column);
    const beforeEnd = row < child.endPosition.row || (row === child.endPosition.row && column < child.endPosition.column);
    return afterStart && beforeEnd;
  };

  const child = node.namedChildren.find(contains);
  // A leaf the position sits strictly inside is a token cut in half. A container
  // with no child at the position is whitespace between tokens, which is a
  // boundary rather than a cut.
  if (!child) return node.namedChildren.length === 0 ? 'inside' : 'edge';
  return boundary(child, row, column);
}

/**
 * Check whether the quote's first and last characters fall on syntax edges.
 *
 * A file the grammar cannot read is `parse_error`; a language it does not model
 * is `not_modelled`. Neither is a refutation, and neither is silently reported as
 * aligned.
 */
async function alignment(
  file: string,
  text: string,
  startLine: number,
  startColumn: number,
  endLine: number,
  endColumn: number,
): Promise<QuoteEvidence['syntax']> {
  const lang = langOf(file);
  if (lang === null) return 'not_modelled';
  let root: TsNode;
  try {
    const parser = await getParser(lang);
    root = parser.parse(text).rootNode;
  } catch {
    return 'not_modelled';
  }
  if (hasErrorDeep(root)) return 'parse_error';
  if (startColumn < 0 || endColumn < 0) return 'not_checked';
  if (boundary(root, startLine, startColumn) === 'inside') return 'mid_token';
  if (boundary(root, endLine, endColumn) === 'inside') return 'mid_token';
  return 'aligned';
}

/**
 * Verify one quote against one snapshot.
 *
 * The claim is parsed with zod first. A malformed claim is `unknown` with the
 * validator's own message: a citation this build cannot read is not a false
 * sentence, and calling it one would overstate what was checked.
 */
export async function checkQuote(snapshot: Snapshot, claim: unknown): Promise<QuoteEvidence> {
  const parsed = QuoteClaimSchema.safeParse(claim);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    return {
      file: '',
      line: 1,
      status: 'unknown',
      locatedAt: null,
      lines: 0,
      match: 'none',
      syntax: 'not_checked',
      reason: `the quote is malformed: ${issue?.path.join('.') ?? '(root)'} ${issue?.message ?? 'does not validate'}`,
    };
  }

  const { file, line, quote } = parsed.data;
  if (isAbsolute(file) || file.split(/[\\/]/).includes('..')) {
    return {
      file,
      line,
      status: 'refuted',
      locatedAt: null,
      lines: 0,
      match: 'none',
      syntax: 'not_checked',
      reason: `the quote names ${file}, which is outside the snapshot; a reviewer is given a tree and not the filesystem`,
    };
  }

  if (!snapshot.paths.has(file)) {
    return {
      file,
      line,
      status: 'refuted',
      locatedAt: null,
      lines: 0,
      match: 'none',
      syntax: 'not_checked',
      reason: `the snapshot holds no file at ${file}, so the quote has no source`,
    };
  }

  const text = snapshot.read(file);
  if (text === null) {
    return {
      file,
      line,
      status: 'unknown',
      locatedAt: null,
      lines: 0,
      match: 'none',
      syntax: 'not_checked',
      reason: `${file} is in the snapshot but could not be read, so the quote was not checked`,
    };
  }

  const lines = text.split('\n').map(stripCR);
  const rawQuote = quote.split('\n').map(stripCR);
  // A model often ends a copied block with the newline after it. One trailing
  // empty line is not part of the quote.
  const quoteLines = rawQuote.length > 1 && rawQuote[rawQuote.length - 1] === '' ? rawQuote.slice(0, -1) : rawQuote;
  if (quoteLines.length === 0 || quoteLines.every((entry) => entry.trim() === '')) {
    return {
      file,
      line,
      status: 'unknown',
      locatedAt: null,
      lines: 0,
      match: 'none',
      syntax: 'not_checked',
      reason: 'the quote is empty, so there is nothing to check',
    };
  }

  const found = blockAt(lines, quoteLines, line);
  if (!found) {
    const elsewhere = findBlock(lines, quoteLines);
    if (elsewhere) {
      return {
        file,
        line,
        status: 'refuted',
        locatedAt: elsewhere.line,
        lines: quoteLines.length,
        match: elsewhere.match,
        syntax: 'not_checked',
        reason: `the quote exists at ${file}:${elsewhere.line}, not at the line the reviewer named (${line})`,
      };
    }
    return {
      file,
      line,
      status: 'refuted',
      locatedAt: null,
      lines: quoteLines.length,
      match: 'none',
      syntax: 'not_checked',
      reason: `the quote does not appear in the snapshot's copy of ${file}`,
    };
  }

  const first = quoteLines.findIndex((entry) => entry.trim() !== '');
  const last = quoteLines.length - 1 - [...quoteLines].reverse().findIndex((entry) => entry.trim() !== '');
  const startIndex = first === -1 ? 0 : first;
  const endIndex = last < 0 ? quoteLines.length - 1 : last;
  const startSource = lines[line - 1 + startIndex] ?? '';
  const endSource = lines[line - 1 + endIndex] ?? '';
  const startColumn = firstNonSpace(startSource);
  // tree-sitter's end position is exclusive, so the edge after the last visible
  // character is what a whole-token quote should land on.
  const endColumn = lastNonSpace(endSource) + 1;

  const syntax = await alignment(file, text, line - 1 + startIndex, startColumn, line - 1 + endIndex, endColumn);
  const base = {
    file,
    line,
    locatedAt: found.line,
    lines: quoteLines.length,
    match: found.match,
    syntax,
  } as const;

  if (syntax === 'mid_token') {
    return {
      ...base,
      status: 'unknown',
      reason: `the text is at ${file}:${line} but the quote begins or ends inside a token, so it is a fragment rather than a citation`,
    };
  }

  return {
    ...base,
    status: 'verified',
    reason:
      found.match === 'exact'
        ? `the quote is verbatim at ${file}:${line}`
        : `the quote matches ${file}:${line} once indentation is ignored`,
  };
}
