/**
 * A Terraform HCL reader, written for the checks Arniko runs.
 *
 * It reads the subset of HCL that configuration uses: blocks with labels,
 * attributes, lists, maps, template strings, heredocs and expressions. An
 * expression is kept as its source text and marked unresolved, because that is
 * what it is to a static reader — `var.bucket_name` is not a string, and a check
 * that compared it to one would be inventing an answer.
 *
 * The output shape is Checkov's, deliberately: a block becomes
 * `attributes: { key: value }` where a repeated nested block is an array of its
 * instances, so a check that must look at every `ingress` block iterates.
 *
 * Nothing here evaluates Terraform. `count = 0` is read as the number 0 so a
 * check can answer "this resource does not exist"; `${var.x}` is not resolved.
 */

export const UNRESOLVED = Symbol.for('arniko.hcl.unresolved');

export interface UnresolvedValue {
  readonly [UNRESOLVED]: true;
  /** The expression as written, for the check's reason string. */
  readonly expression: string;
}

export type HclValue = string | number | boolean | null | HclValue[] | { [key: string]: HclValue } | UnresolvedValue;

export interface HclBlock {
  type: string;
  labels: string[];
  /** Where the block's own header sits, 1-based. */
  line: number;
  attributes: Record<string, HclValue>;
  blocks: HclBlock[];
}

export function isUnresolved(value: unknown): value is UnresolvedValue {
  return typeof value === 'object' && value !== null && UNRESOLVED in value;
}

function unresolved(expression: string): UnresolvedValue {
  return { [UNRESOLVED]: true, expression } as UnresolvedValue;
}

interface Token {
  kind: 'ident' | 'string' | 'number' | 'punct' | 'heredoc';
  value: string;
  line: number;
}

const PUNCT = ['===', '!==', '==', '!=', '>=', '<=', '&&', '||', '=>', '...', '=', '{', '}', '[', ']', '(', ')', ',', '.', ':', '?', '+', '-', '*', '/', '%', '<', '>', '!', '~'];

export class HclParseError extends Error {}

/** A tokenizer that never throws on content: unknown characters become part of an expression. */
function tokenize(source: string): Token[] {
  const tokens: Token[] = [];
  let index = 0;
  let line = 1;

  const push = (kind: Token['kind'], value: string, at: number): void => {
    tokens.push({ kind, value, line: at });
  };

  while (index < source.length) {
    const char = source[index] ?? '';
    if (char === '\n') {
      line += 1;
      index += 1;
      continue;
    }
    if (char === ' ' || char === '\t' || char === '\r') {
      index += 1;
      continue;
    }
    if (char === '#' || (char === '/' && source[index + 1] === '/')) {
      while (index < source.length && source[index] !== '\n') index += 1;
      continue;
    }
    if (char === '/' && source[index + 1] === '*') {
      const end = source.indexOf('*/', index + 2);
      const slice = source.slice(index, end === -1 ? source.length : end + 2);
      line += (slice.match(/\n/g) ?? []).length;
      index = end === -1 ? source.length : end + 2;
      continue;
    }
    if (char === '"') {
      const startLine = line;
      let cursor = index + 1;
      let text = '';
      while (cursor < source.length && source[cursor] !== '"') {
        if (source[cursor] === '\\' && cursor + 1 < source.length) {
          const next = source[cursor + 1] ?? '';
          text += next === 'n' ? '\n' : next === 't' ? '\t' : next;
          cursor += 2;
          continue;
        }
        if (source[cursor] === '\n') line += 1;
        text += source[cursor];
        cursor += 1;
      }
      push('string', text, startLine);
      index = cursor + 1;
      continue;
    }
    if (char === '<' && source[index + 1] === '<') {
      const startLine = line;
      const header = /^<<-?\s*([A-Za-z_][A-Za-z0-9_]*)\n/.exec(source.slice(index));
      if (header?.[1]) {
        const bodyStart = index + (header[0]?.length ?? 0);
        const rest = source.slice(bodyStart);
        const end = new RegExp(`\\n\\s*${header[1]}\\s*(\\n|$)`).exec(rest);
        const body = end ? rest.slice(0, end.index) : rest;
        line += (source.slice(index, bodyStart + body.length).match(/\n/g) ?? []).length;
        push('heredoc', body, startLine);
        index = bodyStart + (end ? (end.index ?? 0) + end[0].length : rest.length);
        continue;
      }
    }
    if (/\d/.test(char)) {
      const match = /^\d+(\.\d+)?([eE][+-]?\d+)?/.exec(source.slice(index));
      if (match) {
        push('number', match[0], line);
        index += match[0].length;
        continue;
      }
    }
    if (/[A-Za-z_]/.test(char)) {
      const match = /^[A-Za-z_][A-Za-z0-9_-]*/.exec(source.slice(index));
      if (match) {
        push('ident', match[0], line);
        index += match[0].length;
        continue;
      }
    }
    const punct = PUNCT.find((candidate) => source.startsWith(candidate, index));
    if (punct) {
      push('punct', punct, line);
      index += punct.length;
      continue;
    }
    // Anything else is part of an expression the parser keeps verbatim.
    push('punct', char, line);
    index += 1;
  }
  return tokens;
}

interface Cursor {
  tokens: Token[];
  index: number;
}

function peek(cursor: Cursor): Token | undefined {
  return cursor.tokens[cursor.index];
}

function next(cursor: Cursor): Token | undefined {
  const token = cursor.tokens[cursor.index];
  cursor.index += 1;
  return token;
}

function expect(cursor: Cursor, value: string): Token {
  const token = next(cursor);
  if (!token || token.value !== value) {
    throw new HclParseError(`expected '${value}' but found '${token?.value ?? 'end of file'}' at line ${token?.line ?? 0}`);
  }
  return token;
}

/** Parses a whole file into its top-level blocks. */
export function parseHcl(source: string): HclBlock[] {
  const cursor: Cursor = { tokens: tokenize(source), index: 0 };
  const blocks: HclBlock[] = [];
  while (peek(cursor)) {
    const block = parseBlock(cursor);
    if (block) blocks.push(block);
  }
  return blocks;
}

function parseBlock(cursor: Cursor): HclBlock | null {
  const start = next(cursor);
  if (!start) return null;
  if (start.kind !== 'ident') {
    // A stray token is skipped rather than read as structure: guessing here
    // would produce a resource that is not in the file.
    return null;
  }
  const labels: string[] = [];
  while (peek(cursor)?.kind === 'string' || peek(cursor)?.kind === 'ident') {
    const label = next(cursor);
    if (label) labels.push(label.value);
  }

  if (peek(cursor)?.value === '=') {
    // An attribute at block level with no block: `locals { a = 1 }` is handled by
    // the caller; here it means the file has a bare assignment, which is skipped.
    next(cursor);
    parseValue(cursor);
    return null;
  }

  expect(cursor, '{');
  const block: HclBlock = { type: start.value, labels, line: start.line, attributes: {}, blocks: [] };
  while (peek(cursor) && peek(cursor)?.value !== '}') {
    const token = peek(cursor);
    if (!token) break;
    if (token.kind === 'ident' && cursor.tokens[cursor.index + 1]?.value === '=') {
      next(cursor);
      next(cursor);
      block.attributes[token.value] = parseValue(cursor);
      continue;
    }
    if (token.kind === 'ident') {
      const nested = parseBlock(cursor);
      if (nested) block.blocks.push(nested);
      continue;
    }
    // Something the reader does not model: skip one token so the block can still
    // be read.
    next(cursor);
  }
  expect(cursor, '}');
  return block;
}

/**
 * The object a string holds when that string is a JSON document.
 *
 * A policy document is often written as a heredoc of JSON. The text is JSON, so
 * parsing it costs nothing and turns an unreadable string into a structure the
 * checks can walk. Anything that does not parse stays the string it was.
 */
function embeddedJson(text: string): HclValue | null {
  const trimmed = text.trim();
  if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) return null;
  try {
    return JSON.parse(trimmed) as HclValue;
  } catch {
    return null;
  }
}

function parseValue(cursor: Cursor): HclValue {
  const token = next(cursor);
  if (!token) return unresolved('');
  if (token.kind === 'string') {
    // A template with an interpolation carries a value string interpolation makes
    // unknowable; a string with no `${` is the string.
    return token.value.includes('${') ? unresolved(`"${token.value}"`) : token.value;
  }
  if (token.kind === 'heredoc') {
    if (token.value.includes('${')) return unresolved('heredoc');
    return embeddedJson(token.value) ?? token.value;
  }
  // `jsonencode({ … })` is how a policy document is written in Terraform, and a
  // policy written that way is a real object once encoded. Reading it as an
  // opaque expression left every IAM check with nothing to look at.
  if (token.kind === 'ident' && token.value === 'jsonencode' && peek(cursor)?.value === '(') {
    next(cursor);
    const inner = parseValue(cursor);
    // A literal argument leaves the `)` for us. An expression argument is
    // consumed to its closing bracket by the scanner below, so expecting another
    // `)` there reported a valid Terraform file as a syntax error and dropped
    // every resource in it.
    if (isUnresolved(inner)) {
      // The scanner consumed the call's closing bracket into the argument text,
      // so the bracket is dropped and the call is quoted whole. A reason that
      // read `jsonencode(var.doc))` pointed at the wrong call.
      const argument = inner.expression.endsWith(')') ? inner.expression.slice(0, -1) : inner.expression;
      return unresolved(`jsonencode(${argument})`);
    }
    expect(cursor, ')');
    return inner;
  }
  if (token.kind === 'number') return Number(token.value);
  if (token.value === 'true') return true;
  if (token.value === 'false') return false;
  if (token.value === 'null') return null;
  if (token.value === '[') {
    const items: HclValue[] = [];
    while (peek(cursor) && peek(cursor)?.value !== ']') {
      items.push(parseValue(cursor));
      if (peek(cursor)?.value === ',') next(cursor);
    }
    expect(cursor, ']');
    return items;
  }
  if (token.value === '{') {
    const object: Record<string, HclValue> = {};
    while (peek(cursor) && peek(cursor)?.value !== '}') {
      const key = next(cursor);
      if (!key) break;
      if (peek(cursor)?.value === '=' || peek(cursor)?.value === ':') next(cursor);
      object[key.value] = parseValue(cursor);
      if (peek(cursor)?.value === ',') next(cursor);
    }
    expect(cursor, '}');
    return object;
  }
  // Anything else is an expression: keep the source text so a check can say what
  // it could not evaluate, and so an edge can be found in it.
  //
  // HCL ends an attribute at the end of its line, so a newline at bracket depth
  // zero terminates the expression. Without that rule `vpc_id = var.vpc_id`
  // swallows the `ingress { … }` block that follows it, and the security group
  // arrives with no rules at all — which reads downstream as "nothing is open".
  let expression = token.value;
  let depth = token.value === '(' || token.value === '[' || token.value === '{' ? 1 : 0;
  let lastLine = token.line;
  while (peek(cursor)) {
    const upcoming = peek(cursor);
    if (!upcoming) break;
    if (depth === 0) {
      if (upcoming.line > lastLine) break;
      if (upcoming.value === '}' || upcoming.value === ',') break;
      if (upcoming.kind === 'ident' && cursor.tokens[cursor.index + 1]?.value === '=') break;
    }
    if (upcoming.value === '(' || upcoming.value === '[' || upcoming.value === '{') depth += 1;
    if (upcoming.value === ')' || upcoming.value === ']' || upcoming.value === '}') {
      depth -= 1;
      if (depth <= 0) {
        expression += `${upcoming.kind === 'string' ? `"${upcoming.value}"` : upcoming.value}`;
        next(cursor);
        break;
      }
    }
    expression += `${upcoming.kind === 'string' ? `"${upcoming.value}"` : upcoming.value}`;
    lastLine = upcoming.line;
    next(cursor);
  }
  return unresolved(expression);
}

/** Every `block_type.label` reference inside an expression, in source order. */
export function referencesIn(value: HclValue): string[] {
  if (typeof value === 'string') return stringReferences(value);
  if (isUnresolved(value)) return stringReferences(value.expression);
  if (Array.isArray(value)) return value.flatMap((entry) => referencesIn(entry));
  if (value && typeof value === 'object') return Object.values(value).flatMap((entry) => referencesIn(entry));
  return [];
}

const RESOURCE_REF = /\b([a-z][a-z0-9_]*)\.([a-z0-9_-]+)(?:\.([a-z0-9_]+))?/g;

/**
 * A reference is a resource address (`aws_s3_bucket.logs`), a module
 * (`module.network`), a variable or a local. Data sources are `data.type.name`.
 */
function stringReferences(text: string): string[] {
  const out: string[] = [];
  for (const match of text.matchAll(RESOURCE_REF)) {
    const [whole, type, name] = match;
    if (!type || !name) continue;
    if (['var', 'local', 'each', 'self', 'path', 'terraform', 'aws', 'google', 'azurerm', 'count'].includes(type)) continue;
    out.push(whole.replace(/\.[a-z0-9_]+$/, ''));
  }
  return [...new Set(out)];
}
