/**
 * Source probe.
 *
 * A template can only drive code it can call, so this module answers three
 * questions about the finding: which function contains the sink, is that
 * function reachable from outside, and which of its parameters feeds the sink.
 *
 * The taint walk is deliberately shallow — direct use, one assignment chain,
 * and nothing through a call, a closure or an object property. When it cannot
 * follow the value it refuses with a reason, because a harness that feeds the
 * wrong parameter could produce a proof of something that is not the finding.
 */

import { readFileSync } from 'fs';
import type { SupportedCwe, UnresolvedTarget } from './types.js';

export interface ProbeInput {
  /** Absolute path of the file holding the sink. */
  absolutePath: string;
  /** 1-based line of the sink call. */
  line: number;
  cwe: SupportedCwe;
  language: 'typescript' | 'javascript' | 'python';
}

export interface ProbedTarget {
  resolved: true;
  /** Exported name the generated check imports and calls. */
  symbol: string;
  params: string[];
  /** Index of the parameter carrying attacker-controlled data into the sink. */
  taintedParams: number[];
  /** The sink statement, collapsed to one line. */
  sinkCall: string;
  /** The enclosing function is declared async. */
  async: boolean;
  /** Driver module behind a database sink, when one is named in the file. */
  driver?: string;
}

const IDENTIFIER = /[A-Za-z_$][\w$]*/g;

function identifiersIn(text: string): string[] {
  return text.match(IDENTIFIER) ?? [];
}

interface CallRegion {
  /** The call, from its `(` to its matching `)`. */
  call: string;
  /** The rest of the line the call ends on, so `prepare(...).all(x)` keeps `.all(x)`. */
  statement: string;
  endLine: number;
}

/**
 * The call starting at `line`: from its first `(` to its matching `)`, plus
 * the remainder of that last line. Multi-line calls (a template literal
 * spanning lines) are the common case in real code, so this walks characters
 * rather than trusting one line to hold the whole expression.
 */
function callRegion(lines: string[], line: number, maxLines = 40): CallRegion {
  const start = line - 1;
  const slice = lines.slice(start, start + maxLines);
  const text = slice.join('\n');
  const open = text.indexOf('(');
  if (open === -1) return { call: slice[0] ?? '', statement: slice[0] ?? '', endLine: line };
  let depth = 0;
  let quote: string | null = null;
  for (let i = open; i < text.length; i++) {
    const char = text[i];
    if (quote) {
      if (char === '\\') i++;
      else if (char === quote) quote = null;
      continue;
    }
    if (char === '"' || char === "'" || char === '`') {
      quote = char;
      continue;
    }
    if (char === '(') depth++;
    else if (char === ')') {
      depth--;
      if (depth === 0) {
        const consumed = text.slice(0, i + 1);
        const endLine = start + consumed.split('\n').length;
        const head = consumed.slice(consumed.lastIndexOf('\n') + 1);
        const rest = (lines[endLine - 1] ?? '').slice(head.length);
        return { call: consumed, statement: `${head}${rest}`, endLine };
      }
    }
  }
  return { call: text, statement: text, endLine: Math.min(start + maxLines, lines.length) };
}

interface FunctionHeader {
  index: number;
  name: string;
  params: string[];
  exported: boolean;
  /** Line holding the end of the parameter list and the start of the body. */
  headerEndLine: number;
  /** The body is a block (`{ ... }`); an expression-bodied arrow is not. */
  braceBody: boolean;
  isAsync: boolean;
}

/**
 * Does the sink line sit inside this function's body?
 *
 * The backward search alone would attribute a module-level statement to the
 * last function declared above it, and a harness that calls an unrelated
 * function can prove something the finding never said. Braces are counted on
 * the line, which is a heuristic: a `{` inside a string literal in the body
 * would inflate the depth, and the depth only ever has to answer "inside or
 * not", so an over-count cannot turn a module-level sink into a member of a
 * function.
 */
function jsContains(header: FunctionHeader, lines: string[], sinkLine: number): boolean {
  if (header.index + 1 === sinkLine) return true;
  if (!header.braceBody) return false;
  let depth = 0;
  for (let index = header.index; index < Math.min(sinkLine, lines.length); index++) {
    for (const char of lines[index] ?? '') {
      if (char === '{') depth++;
      else if (char === '}') depth--;
    }
  }
  return depth > 0;
}

/** Split a parameter list on top-level commas. */
function splitParams(text: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let current = '';
  for (const char of text) {
    if (char === '(' || char === '[' || char === '{' || char === '<') depth++;
    else if (char === ')' || char === ']' || char === '}' || char === '>') depth--;
    if (char === ',' && depth === 0) {
      parts.push(current);
      current = '';
      continue;
    }
    current += char;
  }
  if (current.trim()) parts.push(current);
  return parts.map((part) => part.trim()).filter(Boolean);
}

/** Names only: `name: string = 'x'` becomes `name`. Destructuring is refused. */
function paramNames(params: string[]): string[] | null {
  const names: string[] = [];
  for (const param of params) {
    const body = param.replace(/^\.\.\./, '').split('=')[0]?.split(':')[0]?.trim() ?? '';
    if (!/^[A-Za-z_$][\w$]*$/.test(body)) return null;
    names.push(body);
  }
  return names;
}

function headerParams(headerText: string): string[] | null {
  const open = headerText.indexOf('(');
  if (open === -1) return null;
  let depth = 0;
  for (let i = open; i < headerText.length; i++) {
    if (headerText[i] === '(') depth++;
    else if (headerText[i] === ')') {
      depth--;
      if (depth === 0) return paramNames(splitParams(headerText.slice(open + 1, i)));
    }
  }
  return null;
}

const JS_FUNCTION = /^\s*(export\s+(default\s+)?)?(async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*(?:<[^>]*>)?\s*\(/;
const JS_ARROW = /^\s*(export\s+(default\s+)?)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(async\s+)?(function\s*\*?\s*[A-Za-z_$]*\s*)*/;

/** Function declarations and arrow functions in a file, in file order. */
function jsFunctionHeaders(lines: string[]): FunctionHeader[] {
  const headers: FunctionHeader[] = [];
  lines.forEach((text, index) => {
    const declaration = JS_FUNCTION.exec(text);
    if (declaration) {
      const name = declaration[4];
      if (!name) return;
      const afterName = lines
        .slice(index, index + 8)
        .join('\n')
        .slice(text.indexOf(name) + name.length);
      const params = headerParams(afterName);
      if (params && jsContains({ index, name, params, exported: Boolean(declaration[1]), headerEndLine: index + 1, braceBody: true, isAsync: Boolean(declaration[3]) }, lines, index + 1)) {
        headers.push({ index, name, params, exported: Boolean(declaration[1]), headerEndLine: index + 1, braceBody: true, isAsync: Boolean(declaration[3]) });
      }
      return;
    }
    const arrow = JS_ARROW.exec(text);
    if (arrow) {
      const name = arrow[3];
      if (!name) return;
      const rest = lines.slice(index, index + 8).join('\n').slice(arrow[0].length);
      const params = arrowParams(rest);
      if (!params) return;
      // `= resolve(root, name)` is an assignment, not a function: an arrow must
      // follow the parameter list before the statement ends.
      const close = params.consumed;
      const tail = rest.slice(close);
      const arrowMatch = /^\s*(?::[^=]*)?=>/.exec(tail);
      if (!arrowMatch) return;
      const afterArrow = tail.slice(arrowMatch[0].length);
      headers.push({
        index,
        name,
        params: params.names,
        exported: Boolean(arrow[1]),
        headerEndLine: index + (rest.slice(0, close).split('\n').length - 1),
        braceBody: afterArrow.trimStart().startsWith('{'),
        isAsync: Boolean(arrow[4]),
      });
    }
  });
  return headers;
}

/**
 * Parameters of an arrow function whose `=` has just been consumed: either
 * `(a, b) =>` or `a =>`. The returned `consumed` is how much of the text the
 * parameter list took, so the caller can look for the arrow after it.
 */
function arrowParams(rest: string): { names: string[]; consumed: number } | null {
  const trimmed = rest.trimStart();
  const leading = rest.length - trimmed.length;
  if (trimmed.startsWith('(')) {
    const names = headerParams(trimmed);
    if (!names) return null;
    let depth = 0;
    for (let index = 0; index < trimmed.length; index++) {
      if (trimmed[index] === '(') depth++;
      else if (trimmed[index] === ')') {
        depth--;
        if (depth === 0) return { names, consumed: leading + index + 1 };
      }
    }
    return null;
  }
  const bare = /^([A-Za-z_$][\w$]*)/.exec(trimmed);
  if (!bare?.[1]) return null;
  return { names: [bare[1]], consumed: leading + bare[1].length };
}

function detectDriver(source: string): string | undefined {
  const candidates = ['node:sqlite', 'better-sqlite3', 'sqlite3', 'pg', 'mysql2', 'knex'];
  for (const candidate of candidates) {
    const escaped = candidate.replace(/[/:.]/g, '.');
    const pattern = new RegExp(`(?:from\\s*['"]${escaped}['"]|require\\(\\s*['"]${escaped}['"]\\s*\\))`);
    if (pattern.test(source)) return candidate;
  }
  return undefined;
}

const ASSIGNMENT = /^\s*(?:const|let|var|export\s+const|export\s+let)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(.+)$/;
const PY_ASSIGNMENT = /^(\s*)([A-Za-z_]\w*)\s*=\s*([^=].*)$/;

/**
 * Which parameters can reach the given identifiers, following plain
 * assignments inside the function body. `resolved = resolve(root, name)` makes
 * `resolved` carry `name`; a value that passes through a function call, an
 * arrow body or an object property is not followed.
 */
function taintFrom(bodyLines: string[], params: string[], used: string[], python: boolean): string[] {
  const origins = new Map<string, string>();
  for (const param of params) origins.set(param, param);
  for (let pass = 0; pass < 6; pass++) {
    let changed = false;
    for (const text of bodyLines) {
      const match = (python ? PY_ASSIGNMENT : ASSIGNMENT).exec(text);
      if (!match) continue;
      const target = python ? match[2] : match[1];
      const value = python ? match[3] : match[2];
      if (!target || !value|| origins.has(target)) continue;
      const source = identifiersIn(value).map((name) => origins.get(name)).find((origin) => origin !== undefined);
      if (source) {
        origins.set(target, source);
        changed = true;
      }
    }
    if (!changed) break;
  }
  const reached = new Set<string>();
  for (const identifier of used) {
    const origin = origins.get(identifier);
    if (origin) reached.add(origin);
  }
  return [...reached];
}

function probeJavaScript(input: ProbeInput, source: string, lines: string[]): ProbedTarget | UnresolvedTarget {
  const region = callRegion(lines, input.line);
  const headers = jsFunctionHeaders(lines);
  const enclosing = headers.filter((header) => header.index < input.line).pop();
  if (!enclosing) {
    return { resolved: false, reason: `no function declaration encloses line ${input.line}` };
  }
  if (!jsContains(enclosing, lines, input.line)) {
    return {
      resolved: false,
      reason: `line ${input.line} is not inside '${enclosing.name}'; it is a module-level statement and no exported function encloses it`,
    };
  }
  if (!enclosing.exported) {
    return {
      resolved: false,
      reason: `'${enclosing.name}' is not exported, so a generated check cannot call it; a model is needed to build a harness that reaches it`,
    };
  }
  const body = lines.slice(enclosing.index, region.endLine);
  const tainted = taintFrom(body, enclosing.params, identifiersIn(region.statement), false);
  if (tainted.length === 0) {
    return {
      resolved: false,
      reason: `no parameter of '${enclosing.name}' reaches the sink at line ${input.line}; the tainted value arrives some other way`,
    };
  }
  if (tainted.length > 1) {
    return {
      resolved: false,
      reason: `the sink statement mixes several parameters (${tainted.join(', ')}); v1 templates drive exactly one`,
    };
  }
  const driver = input.cwe === 'CWE-89' ? detectDriver(source) : undefined;
  if (input.cwe === 'CWE-89' && !driver) {
    return { resolved: false, reason: 'the sink reaches a database but no driver module is named in the file' };
  }
  const taintedParams = tainted.map((name) => enclosing.params.indexOf(name)).filter((index) => index >= 0);
  return {
    resolved: true,
    symbol: enclosing.name,
    params: enclosing.params,
    taintedParams,
    sinkCall: region.statement.replace(/\s+/g, ' ').trim(),
    async: enclosing.isAsync,
    driver,
  };
}

const PY_DEF = /^(\s*)(async\s+)?def\s+([A-Za-z_]\w*)\s*\((.*)/;

function probePython(input: ProbeInput, lines: string[]): ProbedTarget | UnresolvedTarget {
  const region = callRegion(lines, input.line);
  let header: FunctionHeader | null = null;
  let indentOfHeader = 0;
  for (let index = Math.min(input.line, lines.length) - 1; index >= 0; index--) {
    const text = lines[index] ?? '';
    const match = PY_DEF.exec(text);
    if (!match) continue;
    indentOfHeader = match[1]?.length ?? 0;
    const name = match[3];
    if (!name) continue;
    const collected = lines.slice(index, index + 8).join('\n');
    const params = headerParams(collected.slice(collected.indexOf(name) + name.length));
    if (!params) return { resolved: false, reason: `could not parse the parameters of '${name}'` };
    header = {
      index,
      name,
      params: params.filter((param) => param !== 'self' && param !== 'cls'),
      exported: indentOfHeader === 0,
      headerEndLine: index + 1,
      braceBody: true,
      isAsync: Boolean(match[2]),
    };
    break;
  }
  if (!header) return { resolved: false, reason: `no def encloses line ${input.line}` };
  if (!header.exported) {
    return { resolved: false, reason: `'${header.name}' is a method, not a module-level function; a v1 harness cannot construct its owner` };
  }
  if (!pyContains(header.index, indentOfHeader, lines, input.line)) {
    return {
      resolved: false,
      reason: `line ${input.line} is not inside '${header.name}'; it is a module-level statement and no module-level function encloses it`,
    };
  }
  const body = lines.slice(header.index, region.endLine);
  const tainted = taintFrom(body, header.params, identifiersIn(region.statement), true);
  if (tainted.length === 0) {
    return { resolved: false, reason: `no parameter of '${header.name}' reaches the sink at line ${input.line}` };
  }
  if (tainted.length > 1) {
    return { resolved: false, reason: `the sink statement mixes several parameters (${tainted.join(', ')})` };
  }
  const taintedParams = tainted.map((name) => header?.params.indexOf(name) ?? -1).filter((index) => index >= 0);
  return {
    resolved: true,
    symbol: header.name,
    params: header.params,
    taintedParams,
    sinkCall: region.statement.replace(/\s+/g, ' ').trim(),
    async: header.isAsync,
    driver: input.cwe === 'CWE-89' ? 'sqlite3' : undefined,
  };
}

/**
 * Python block containment: a line at the def's own indentation closes the
 * body. Blank lines and lines inside an open bracket are continuations, not
 * statements, so they do not end it.
 */
function pyContains(headerIndex: number, indent: number, lines: string[], sinkLine: number): boolean {
  let depth = 0;
  for (let index = headerIndex + 1; index < Math.min(sinkLine, lines.length); index++) {
    const text = lines[index] ?? '';
    if (!text.trim() || text.trimStart().startsWith('#')) continue;
    const lineIndent = (text.match(/^\s*/) ?? [''])[0].length;
    if (depth === 0 && lineIndent <= indent) return false;
    for (const char of text) {
      if (char === '(' || char === '[' || char === '{') depth++;
      else if (char === ')' || char === ']' || char === '}') depth--;
    }
  }
  return true;
}

export function probe(input: ProbeInput): ProbedTarget | UnresolvedTarget {
  let source: string;
  try {
    source = readFileSync(input.absolutePath, 'utf8');
  } catch (error) {
    return { resolved: false, reason: `cannot read ${input.absolutePath}: ${(error as Error).message}` };
  }
  const lines = source.split('\n');
  if (input.line < 1 || input.line > lines.length) {
    return { resolved: false, reason: `line ${input.line} is outside ${input.absolutePath}` };
  }
  return input.language === 'python' ? probePython(input, lines) : probeJavaScript(input, source, lines);
}
