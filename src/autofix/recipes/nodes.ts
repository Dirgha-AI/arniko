/**
 * The tree-reading helpers every recipe shares.
 *
 * A recipe decides from the parse tree and never from a regular expression over
 * the file: a comment that mentions `shell=True` is not a call, and a string
 * that contains `hashlib.md5` is not a hash. Every offset this module returns is
 * a byte range in the original source, because that is what an edit is.
 */

import { offsetAt, textOf } from '../source.js';
import type { Edit, RecipeContext, TsNodeLike } from '../types.js';

/** Depth-first over named children. */
export function walk(node: TsNodeLike, visit: (node: TsNodeLike) => void): void {
  visit(node);
  for (const child of node.namedChildren) walk(child, visit);
}

/** Every call in the file, in source order. */
export function callsOf(ctx: RecipeContext): TsNodeLike[] {
  const type = ctx.language === 'py' ? 'call' : 'call_expression';
  const found: TsNodeLike[] = [];
  walk(ctx.root, (node) => {
    if (node.type === type) found.push(node);
  });
  return found;
}

/** The callee's source text, e.g. `hashlib.md5` or `createHash`. */
export function calleeText(ctx: RecipeContext, call: TsNodeLike): string {
  const fn = call.childForFieldName('function');
  return fn ? textOf(ctx.text, fn, ctx.lineStarts) : '';
}

export function text(ctx: RecipeContext, node: TsNodeLike): string {
  return textOf(ctx.text, node, ctx.lineStarts);
}

/** The call's argument list node. */
export function argumentsOf(call: TsNodeLike): TsNodeLike | null {
  return call.childForFieldName('arguments');
}

/** A call's arguments that are values, without names or commas. */
export function positionalArguments(args: TsNodeLike | null): TsNodeLike[] {
  if (!args) return [];
  return args.namedChildren.filter((child) => child.type !== 'keyword_argument' && child.type !== 'comment');
}

/** A call's `name=value` arguments, Python style. */
export function keywordArguments(args: TsNodeLike | null): Array<{ name: string; value: TsNodeLike; node: TsNodeLike }> {
  if (!args) return [];
  const found: Array<{ name: string; value: TsNodeLike; node: TsNodeLike }> = [];
  for (const child of args.namedChildren) {
    if (child.type !== 'keyword_argument') continue;
    const name = child.childForFieldName('name');
    const value = child.childForFieldName('value');
    if (!name || !value) continue;
    found.push({ name: textOfValue(name), value, node: child });
  }
  return found;
}

/** Python's `shell=True` and JavaScript's `shell: true` are the same decision. */
export function optionsOf(ctx: RecipeContext, args: TsNodeLike | null): Array<{ name: string; value: TsNodeLike; node: TsNodeLike }> {
  if (!args) return [];
  const found: Array<{ name: string; value: TsNodeLike; node: TsNodeLike }> = [];
  // JavaScript passes its options as an object literal argument, so the pairs
  // sit one level below the argument list.
  const pairs = args.namedChildren.flatMap((child) =>
    child.type === 'object' ? child.namedChildren.filter((inner) => inner.type === 'pair') : child.type === 'pair' ? [child] : [],
  );
  for (const child of pairs) {
    const key = child.childForFieldName('key');
    const value = child.childForFieldName('value');
    if (!key || !value) continue;
    found.push({ name: stripQuotes(text(ctx, key)), value, node: child });
  }
  return found;
}

function textOfValue(node: TsNodeLike): string {
  return node.text;
}

export function stripQuotes(value: string): string {
  const trimmed = value.trim();
  if (trimmed.length >= 2) {
    const first = trimmed[0];
    const last = trimmed[trimmed.length - 1];
    if ((first === '"' || first === "'" || first === '`') && last === first) return trimmed.slice(1, -1);
  }
  return trimmed;
}

/** True when the node is a string literal with no interpolation. */
export function isPlainString(node: TsNodeLike): boolean {
  if (node.type === 'string') {
    // A Python f-string is a `string` node with an `interpolation` child; a
    // JavaScript string with a substitution is a `template_string`.
    return !node.namedChildren.some((child) => child.type === 'interpolation');
  }
  if (node.type === 'template_string') {
    return !node.namedChildren.some((child) => child.type === 'template_substitution');
  }
  return false;
}

/** The literal's value, quotes removed. Only for `isPlainString` nodes. */
export function stringValue(ctx: RecipeContext, node: TsNodeLike): string {
  const raw = text(ctx, node);
  if (node.type === 'template_string') return raw.replace(/^`|`$/g, '');
  // Python allows a prefix (`r"…"`, `b"…"`), so the quote is found by position.
  const match = /^[a-zA-Z]*("""|'''|"|')([\s\S]*)\1$/.exec(raw);
  return match?.[2] ?? raw;
}

/** True when the argument list is a list or tuple, whose shape needs no shell. */
export function isSequenceLiteral(node: TsNodeLike | undefined): boolean {
  if (!node) return false;
  return node.type === 'list' || node.type === 'tuple' || node.type === 'array';
}

/**
 * The byte range to delete so that one keyword argument leaves a valid call.
 *
 * Semgrep's own write-up on autofix describes the bug this avoids: deleting
 * `secure=False` from `f(, secure=True)` in text left a stray comma. Taking the
 * following comma when there is one, and the preceding comma otherwise, is
 * decided from the argument list's children rather than guessed.
 */
export function removalRangeFor(ctx: RecipeContext, argument: TsNodeLike): Edit | null {
  const parent = argument.parent;
  if (!parent) return null;
  const index = parent.children.indexOf(argument);
  if (index === -1) return null;

  const after = parent.children.slice(index + 1).find((child) => !isTrivia(child));
  if (after && after.type === ',') {
    return { start: offsetAt(ctx.lineStarts, argument.startPosition), end: offsetAt(ctx.lineStarts, after.endPosition), text: '' };
  }
  const before = parent.children.slice(0, index).reverse().find((child) => !isTrivia(child));
  if (before && before.type === ',') {
    return { start: offsetAt(ctx.lineStarts, before.startPosition), end: offsetAt(ctx.lineStarts, argument.endPosition), text: '' };
  }
  // The only argument: take the trailing comma-free argument and its whitespace.
  return { start: offsetAt(ctx.lineStarts, argument.startPosition), end: offsetAt(ctx.lineStarts, argument.endPosition), text: '' };
}

function isTrivia(node: TsNodeLike): boolean {
  return node.type === 'comment' || node.type === '\n' || node.type === ' ';
}

/** The nearest ancestor of one of these types, for reading the statement a call sits in. */
export function enclosing(node: TsNodeLike, types: readonly string[]): TsNodeLike | null {
  let cursor = node.parent;
  let depth = 0;
  while (cursor && depth < 8) {
    if (types.includes(cursor.type)) return cursor;
    cursor = cursor.parent;
    depth += 1;
  }
  return null;
}

/** Byte offset of an edit boundary, from a node edge. */
export function startOffset(ctx: RecipeContext, node: TsNodeLike): number {
  return offsetAt(ctx.lineStarts, node.startPosition);
}

export function endOffset(ctx: RecipeContext, node: TsNodeLike): number {
  return offsetAt(ctx.lineStarts, node.endPosition);
}

/** `dbPassword` → `DB_PASSWORD`; returns null when no usable name comes out. */
export function environmentNameFrom(identifier: string): string | null {
  const tail = identifier.split(/[.]/).pop() ?? '';
  const snake = tail
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/[^A-Za-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .toUpperCase();
  if (!/^[A-Z][A-Z0-9_]*$/.test(snake)) return null;
  return `ARNIKO_${snake}`;
}

/** True when a Python module already imports `os` at the top level. */
export function importsOs(ctx: RecipeContext): boolean {
  return ctx.root.namedChildren.some(
    (child) =>
      (child.type === 'import_statement' || child.type === 'import_from_statement') &&
      (/^import\s[^\n]*\bos\b/.test(child.text) || /^from\s+os\b/.test(child.text)),
  );
}

/**
 * Where `import os` goes when a patch needs it.
 *
 * After the last module-level import, so the new line joins the block rather
 * than separating it; after a module docstring when there is no import block;
 * and at the top otherwise. The edit inserts nothing else, so the rest of the
 * file keeps its formatting.
 */
export function importOsEdit(ctx: RecipeContext): Edit {
  const top = ctx.root.namedChildren;
  const imports = top.filter((child) => child.type === 'import_statement' || child.type === 'import_from_statement');
  const last = imports[imports.length - 1];
  if (last) return { start: endOffset(ctx, last), end: endOffset(ctx, last), text: '\nimport os' };

  const first = top[0];
  if (first && first.type === 'expression_statement' && first.namedChildren[0]?.type === 'string') {
    return { start: endOffset(ctx, first), end: endOffset(ctx, first), text: '\n\nimport os' };
  }
  return { start: 0, end: 0, text: 'import os\n\n' };
}
