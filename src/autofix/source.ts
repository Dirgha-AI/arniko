/**
 * Reading a file into something a recipe can edit, and building the patched
 * text from it.
 *
 * Offsets are JavaScript string indices, which is what this tree-sitter binding
 * counts. Its `column` is a UTF-16 code-unit index into the text that was
 * parsed, not a byte column: on a line holding `"é"`, the column and the byte
 * offset of the next token differ by one, and on an emoji they differ by two.
 * Adding a code-unit column to a byte line start therefore edits the wrong
 * place on any line with a non-ASCII character before the code, and the result
 * usually still parses, so nothing downstream notices. One unit, both sides.
 */

import { getParser, hasErrorDeep, langOf } from '../graph/languages.js';
import type { AutofixLanguage, Edit, TsNodeLike } from './types.js';

export function languageOfFile(file: string): AutofixLanguage | null {
  const lang = langOf(file);
  return lang === 'py' || lang === 'js' || lang === 'ts' ? lang : null;
}

/** A file that parsed, with what a recipe needs to address it. */
export interface ParsedSource {
  ok: true;
  root: TsNodeLike;
  /** String index of each row's first character. */
  lineStarts: number[];
}

/** A file that did not parse, with the first place the grammar gave up. */
export interface UnparseableSource {
  ok: false;
  reason: string;
}

export type ParseOutcome = ParsedSource | UnparseableSource;

function lineStartsOf(text: string): number[] {
  const starts = [0];
  for (let i = 0; i < text.length; i += 1) {
    if (text[i] === '\n') starts.push(i + 1);
  }
  return starts;
}

/**
 * The first node the grammar marked as an error or a missing token.
 *
 * tree-sitter recovers from a syntax error and still returns a tree, so the
 * presence of a tree is not evidence that the file parsed. The reason names the
 * line so a reader can see what stopped the fixer.
 */
function firstBadNode(node: TsNodeLike): TsNodeLike | null {
  const flags = node as TsNodeLike & { isError?: boolean; isMissing?: boolean };
  if (flags.isError || flags.isMissing) return node;
  for (const child of node.children) {
    const found = firstBadNode(child);
    if (found) return found;
  }
  return null;
}

export async function parseSource(
  file: string,
  text: string,
  /** The file's real byte length, so a lossy decode can be detected. */
  byteLength: number = Buffer.byteLength(text, 'utf8'),
): Promise<ParseOutcome> {
  const language = languageOfFile(file);
  if (!language) return { ok: false, reason: `no parser for ${file}` };

  // A file whose bytes do not survive a decode and an encode is not patched:
  // the bytes written back would differ from the bytes on disk, and every
  // offset after the first invalid sequence is about a file that is not this
  // one.
  if (Buffer.byteLength(text, 'utf8') !== byteLength) {
    return { ok: false, reason: 'the file is not valid UTF-8, so the bytes written back would differ from the bytes on disk' };
  }

  const parser = await getParser(language);
  const tree = parser.parse(text);
  const root = tree.rootNode as unknown as TsNodeLike;
  if (hasErrorDeep(root as unknown as Parameters<typeof hasErrorDeep>[0])) {
    const bad = firstBadNode(root);
    const where = bad
      ? ` at line ${bad.startPosition.row + 1}, column ${bad.startPosition.column + 1} ("${bad.type}")`
      : '';
    return { ok: false, reason: `the grammar reported a syntax error${where}` };
  }

  return { ok: true, root, lineStarts: lineStartsOf(text) };
}

/** String index of a tree-sitter position. */
export function offsetAt(lineStarts: number[], position: { row: number; column: number }): number {
  const start = lineStarts[position.row];
  if (start === undefined) throw new Error(`row ${position.row} is outside the file`);
  return start + position.column;
}

/** True when the node's extent contains the 1-based line a finding reported. */
export function containsLine(node: TsNodeLike, line: number): boolean {
  const row = line - 1;
  return node.startPosition.row <= row && row <= node.endPosition.row;
}

/** Applies non-overlapping edits to the original text. */
export function applyEdits(text: string, edits: readonly Edit[]): string {
  const ordered = [...edits].sort((a, b) => a.start - b.start);
  let out = '';
  let cursor = 0;
  for (const edit of ordered) {
    if (edit.start < cursor) throw new Error('two edits overlap');
    out += text.slice(cursor, edit.start) + edit.text;
    cursor = edit.end;
  }
  return out + text.slice(cursor);
}

/** True when any two edits touch the same text. */
export function editsCollide(edits: readonly Edit[]): boolean {
  const ordered = [...edits].sort((a, b) => a.start - b.start);
  for (let i = 1; i < ordered.length; i += 1) {
    const previous = ordered[i - 1];
    const current = ordered[i];
    if (!previous || !current) continue;
    if (current.start < previous.end) return true;
  }
  return false;
}

/** The whitespace at the start of the row containing `offset`. */
export function indentationAt(text: string, offset: number): string {
  let lineStart = offset;
  while (lineStart > 0 && text[lineStart - 1] !== '\n') lineStart -= 1;
  let end = lineStart;
  while (end < text.length && (text[end] === ' ' || text[end] === '\t')) end += 1;
  return text.slice(lineStart, end);
}

/** The text of a node, read from the original source rather than re-serialised. */
export function textOf(text: string, node: TsNodeLike, lineStarts: number[]): string {
  return text.slice(offsetAt(lineStarts, node.startPosition), offsetAt(lineStarts, node.endPosition));
}
