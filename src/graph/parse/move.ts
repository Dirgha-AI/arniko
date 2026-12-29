/**
 * Deterministic core reader for Move on Aptos and Sui (SEM-LANG-043/044).
 *
 * Modules, attributes, imports, resources, constants, scoped visibility,
 * literal struct abilities, generics, local calls and references are read
 * without a new dependency or toolchain. This is not a compiler, address linker
 * or an ownership/analyzability claim.
 * An event is a call, not an invented file-write or command-execution sink.
 */
import { createHash } from 'node:crypto';
import type { CallRec, ClassRec, FuncRec, ImportRec, ParsedFile, RefSet } from '../types.js';

interface Token {
  text: string;
  start: number;
  end: number;
  line: number;
}
const NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;
const PAIRS: Record<string, string> = { '(': ')', '[': ']', '{': '}' };
const CONTROL_WORDS = new Set(['if', 'while', 'loop', 'return', 'abort', 'let', 'fun', 'struct', 'const']);
const MOVE_ABILITIES = new Set(['copy', 'drop', 'key', 'store']);

/** Comments and literals have no tokens; a byte position maps to exactly one token. */
function tokenize(input: string): Token[] {
  const out: Token[] = [];
  let at = 0;
  let line = 1;
  const advance = (end: number): void => {
    for (let i = at; i < end; i++) if (input[i] === '\n') line++;
    at = end;
  };
  while (at < input.length) {
    if (/\s/.test(input[at] as string)) {
      advance(at + 1);
      continue;
    }
    if (input.startsWith('//', at)) {
      const end = input.indexOf('\n', at + 2);
      advance(end < 0 ? input.length : end);
      continue;
    }
    if (input.startsWith('/*', at)) {
      let depth = 1;
      let end = at + 2;
      while (depth > 0 && end < input.length) {
        if (input.startsWith('/*', end)) {
          depth++;
          end += 2;
        } else if (input.startsWith('*/', end)) {
          depth--;
          end += 2;
        } else end++;
      }
      if (depth > 0) throw new Error(`unterminated block comment at line ${line}`);
      advance(end);
      continue;
    }
    const start = at;
    const startLine = line;
    const c = input[at] as string;
    if (c === '"' || c === "'" || ((c === 'b' || c === 'x') && input[at + 1] === '"')) {
      const quote = c === '"' || c === "'" ? c : '"';
      let end = at + (c === 'b' || c === 'x' ? 2 : 1);
      while (end < input.length && input[end] !== quote) {
        if (input[end] === '\n') throw new Error(`unterminated string at line ${startLine}`);
        end += input[end] === '\\' ? 2 : 1;
      }
      if (end >= input.length) throw new Error(`unterminated string at line ${startLine}`);
      advance(end + 1);
      out.push({
        text: input.slice(start, at),
        start,
        end: at,
        line: startLine,
      });
      continue;
    }
    if (input.startsWith('::', at) || input.startsWith('=>', at) || input.startsWith('..', at)) {
      advance(at + 2);
      out.push({
        text: input.slice(start, at),
        start,
        end: at,
        line: startLine,
      });
      continue;
    }
    if (/[A-Za-z0-9_]/.test(c)) {
      let end = at + 1;
      while (end < input.length && /[A-Za-z0-9_]/.test(input[end] as string)) end++;
      advance(end);
      out.push({
        text: input.slice(start, at),
        start,
        end: at,
        line: startLine,
      });
      continue;
    }
    advance(at + 1);
    out.push({ text: c, start, end: at, line: startLine });
  }
  return out;
}

function id(file: string, ns: string, name: string, line: number): string {
  return `${file}:${ns}::${name}:${line}`;
}

class Reader {
  private readonly pairs = new Map<number, number>();
  private readonly out: ParsedFile;
  private ordinal = 0;
  private modules = 0;

  constructor(
    file: string,
    private readonly input: string,
    private readonly tokens: Token[],
  ) {
    this.out = {
      path: file,
      lang: 'move',
      sha: createHash('sha256').update(input).digest('hex').slice(0, 16),
      lines: input.split('\n').length,
      imports: [],
      functions: [],
      classes: [],
      calls: [],
      assigns: [],
      returns: [],
      sinks: [],
      control: [],
      routes: [],
      sources: [],
      console: [],
      callbacks: [],
    };
    const stack: Array<{ text: string; index: number }> = [];
    tokens.forEach((token, index) => {
      if (token.text in PAIRS) stack.push({ text: token.text, index });
      else if ([')', ']', '}'].includes(token.text)) {
        const open = stack.pop();
        if (!open || PAIRS[open.text] !== token.text) {
          throw new Error(`unexpected ${token.text} at line ${token.line}`);
        }
        this.pairs.set(open.index, index);
      }
    });
    const open = stack[0];
    if (open) throw new Error(`unclosed ${open.text} at line ${tokens[open.index]?.line ?? 1}`);
  }

  /** A declaration error marks the file; declarations already read stay available. */
  read(): ParsedFile {
    for (let at = 0; at < this.tokens.length; at++) {
      try {
        if (this.tokens[at]?.text !== 'module') continue;
        const brace = this.index('{', at + 1, this.tokens.length);
        if (brace < 0) throw new Error(`module declaration has no body at line ${this.token(at).line}`);
        const end = this.pairs.get(brace);
        if (end === undefined) throw new Error(`module has an unclosed body at line ${this.token(at).line}`);
        const name = this.source(at + 1, brace).replace(/\s/g, '');
        if (!/^[A-Za-z0-9_]+::[A-Za-z_][A-Za-z0-9_]*$/.test(name)) {
          throw new Error(`unsupported module name at line ${this.token(at).line}`);
        }
        this.modules++;
        this.module(name, brace + 1, end);
        at = end;
      } catch (error) {
        this.out.parseError = error instanceof Error ? error.message : String(error);
      }
    }
    if (this.modules === 0) this.out.parseError ??= 'no supported module declaration found';
    return this.out;
  }

  private module(ns: string, start: number, end: number): void {
    for (let at = start; at < end; at++) {
      const token = this.token(at).text;
      if (token === '#' && this.tokens[at + 1]?.text === '[') {
        at = this.end(at + 1);
        continue;
      }
      const headerEnd = this.declarationEnd(at, end, token === 'use');
      if (this.tokens[headerEnd]?.text === ';') {
        if (token === 'use') this.use(at + 1, headerEnd);
        else if (token === 'const') this.constant(ns, at, headerEnd);
        else if (this.index('fun', at, headerEnd) >= 0) this.fun(ns, at, headerEnd);
        at = headerEnd;
        continue;
      }
      const bodyEnd = this.end(headerEnd);
      const structAt =
        token === 'struct'
          ? at
          : token === 'public' && this.tokens[at + 1]?.text === 'struct'
            ? at + 1
            : -1;
      if (structAt >= 0) this.struct(ns, structAt, headerEnd, bodyEnd);
      else if (this.index('fun', at, headerEnd) >= 0) this.fun(ns, at, bodyEnd);
      at = this.pairs.get(headerEnd) ?? at;
    }
  }

  private declarationEnd(start: number, limit: number, grouped: boolean): number {
    for (let i = start; i < limit; i++) {
      const text = this.token(i).text;
      if (text === ';') return i;
      if (text === '{') {
        if (grouped) i = this.end(i);
        else return i;
      }
      if (text === '(' || text === '[') i = this.end(i);
    }
    throw new Error(`declaration has no body at line ${this.token(start).line}`);
  }

  private use(start: number, end: number): void {
    const statement = this.tokens.slice(start, end);
    const group = statement.findIndex((token) => token.text === '{');
    const alias = statement.findIndex((token) => token.text === 'as');
    const close = group < 0 ? -1 : statement.findIndex((token) => token.text === '}');
    const prefix = this.text(statement.slice(0, group < 0 ? (alias < 0 ? undefined : alias) : group))
      .replace(/\s/g, '')
      .replace(/::$/, '');
    if (!/^[A-Za-z0-9_]+(?:::[A-Za-z_][A-Za-z0-9_]*)+$/.test(prefix)) {
      throw new Error(`invalid use at line ${this.token(start).line}`);
    }
    const source = prefix;
    const names: Array<{ imported: string; local: string }> = [];
    const add = (parts: Token[]): void => {
      const words = parts.map((token) => token.text);
      if (words.length === 0) throw new Error(`empty use item at line ${this.token(start).line}`);
      const as = words.indexOf('as');
      const imported = words[0] ?? '';
      if (!NAME.test(imported) || (as >= 0 && words.length !== 3)) {
        throw new Error(`invalid use alias at line ${this.token(start).line}`);
      }
      const local = as >= 0 ? words[as + 1] : imported;
      if (local && NAME.test(local)) names.push({ imported, local });
    };
    if (group >= 0) {
      if (close < group || close !== statement.length - 1) {
        throw new Error(`invalid use group at line ${this.token(start).line}`);
      }
      let part: Token[] = [];
      for (const token of statement.slice(group + 1, close)) {
        if (token.text === ',') {
          add(part);
          part = [];
        } else part.push(token);
      }
      add(part);
    } else {
      const as = statement.findIndex((token) => token.text === 'as');
      const local = statement[as + 1]?.text;
      if (as < 0)
        names.push({
          imported: prefix.split('::').at(-1) as string,
          local: prefix.split('::').at(-1) as string,
        });
      else if (local && NAME.test(local) && as === statement.length - 2)
        names.push({ imported: prefix.split('::').at(-1) as string, local });
      else throw new Error(`invalid use alias at line ${this.token(start).line}`);
    }
    this.out.imports.push({ source, names, line: this.token(start).line });
  }

  private struct(ns: string, start: number, bodyOpen: number, end: number): void {
    const name = this.tokens[start + 1];
    if (!name || !NAME.test(name.text))
      throw new Error(`struct has no name at line ${this.token(start).line}`);
    const has = this.index('has', start + 2, bodyOpen);
    let abilities: string[] | undefined;
    if (has >= 0) {
      abilities = [];
      let expectsName = true;
      for (let at = has + 1; at < bodyOpen; at++) {
        const text = this.token(at).text;
        if (expectsName) {
          if (!MOVE_ABILITIES.has(text) || abilities.includes(text)) {
            throw new Error(`invalid struct ability at line ${this.token(at).line}`);
          }
          abilities.push(text);
        } else if (text !== ',') {
          throw new Error(`invalid struct ability separator at line ${this.token(at).line}`);
        }
        expectsName = !expectsName;
      }
      if (expectsName) throw new Error(`struct ability list is empty or incomplete at line ${name.line}`);
    }
    this.out.classes.push({
      name: `${ns}::${name.text}`,
      file: this.out.path,
      startLine: name.line,
      endLine: this.token(end).line,
      bases: [],
      ...(abilities ? { abilities } : {}),
    });
  }

  private constant(ns: string, start: number, end: number): void {
    const name = this.tokens[start + 1];
    const colon = this.index(':', start, end);
    const eq = this.index('=', start, end);
    if (
      !name ||
      !NAME.test(name.text) ||
      colon !== start + 2 ||
      eq <= colon + 1 ||
      eq + 1 >= end
    ) {
      throw new Error(`invalid constant declaration at line ${this.token(start).line}`);
    }
    this.out.assigns.push({
      func: id(this.out.path, ns, name.text, name.line),
      target: name.text,
      value: this.refs(ns, start + eq + 1, end),
      line: name.line,
    });
  }

  private fun(ns: string, start: number, end: number): void {
    const keyword = this.index('fun', start, end);
    const name = this.tokens[keyword + 1];
    if (!name || !NAME.test(name.text))
      throw new Error(`function has no name at line ${this.token(start).line}`);
    const intro = this.text(this.tokens.slice(start, keyword));
    const scoped = /(?:^|\s)public\s*\(\s*(script|package|friend)\s*\)(?:\s|$)/.exec(intro);
    const scope = scoped?.[1];
    const exported =
      /(?:^|\s)public(?:\s*\(\s*script\s*\))?$/.test(intro) ||
      /(?:^|\s)entry$/.test(intro);
    let paren = keyword + 2;
    if (this.tokens[paren]?.text === '<') paren = this.angleEnd(paren) + 1;
    if (this.tokens[paren]?.text !== '(' || this.end(paren) > end) {
      throw new Error(`invalid parameters for ${name.text}`);
    }
    const close = this.end(paren);
    if (paren + 1 < close && this.token(close - 1).text === ',') {
      throw new Error(`trailing parameter comma for ${name.text}`);
    }
    const params: FuncRec['params'] = [];
    for (const [from, to] of this.split(paren + 1, close, true)) {
      const colon = this.index(':', from, to);
      const param = this.tokens[from];
      if (colon !== from + 1 || to <= colon + 1 || !param || !NAME.test(param.text))
        throw new Error(`invalid parameter for ${name.text}`);
      params.push({
        name: param.text,
        index: params.length,
        line: param.line,
        type: this.text(this.tokens.slice(colon + 1, to)),
      });
    }
    const fnId = id(this.out.path, ns, name.text, name.line);
    this.out.functions.push({
      id: fnId,
      name: name.text,
      kind: 'function',
      file: this.out.path,
      qname: `${ns}::${name.text}`,
      startLine: name.line,
      endLine: this.token(end).line,
      exported,
      params,
      async: false,
      decorators: scope ? [`public(${scope})`] : [],
    });
    const entry = /(?:^|\s)(?:entry|public\s*\(\s*script\s*\))$/.test(intro);
    if (entry) {
      this.out.console.push({
        line: name.line,
        kind: 'script',
        handlerId: fnId,
        detail: `Move transaction entry ${ns}::${name.text}`,
      });
    }
    const body = this.index('{', close + 1, end + 1);
    if (body >= 0) this.expression(fnId, body + 1, end);
    else if (this.tokens[end]?.text !== ';' || !/(?:^|\s)native(?:\s|$)/.test(intro)) {
      throw new Error(`function ${name.text} has no body or native declaration`);
    }
  }

  private expression(fnId: string, start: number, end: number): void {
    for (let at = start; at < end; at++) {
      const token = this.token(at);
      if (token.text === '[') {
        at = this.end(at);
        continue;
      }
      if (token.text === '(') {
        const close = this.end(at);
        this.expression(fnId, at + 1, close);
        at = close;
        continue;
      }
      // A block follows `if (...)`, `while (...)`, `loop` or `else`. It is
      // expression scope, not an opaque delimiter to skip.
      if (token.text === 'let') {
        const eq = this.index('=', at + 1, end);
        const stop = this.index(';', at + 1, end);
        if (stop < 0) throw new Error(`unterminated let at line ${token.line}`);
        const colon = this.index(':', at + 1, eq < 0 ? stop : eq);
        const names = this.tokens
          .slice(at + 1, colon < 0 ? (eq < 0 ? stop : eq) : colon)
          .filter((item) => NAME.test(item.text));
        if (eq >= 0 && eq < stop) this.expression(fnId, eq + 1, stop);
        if (eq >= 0 && eq < stop && names.length === 1) {
          this.out.assigns.push({
            func: fnId,
            target: (names[0] as Token).text,
            value: this.refs(fnId, eq + 1, stop),
            line: token.line,
          });
        }
        at = stop;
        continue;
      }
      if (token.text === 'return' || token.text === 'abort') {
        const stop = this.index(';', at + 1, end);
        this.out.returns.push({
          func: fnId,
          value: this.refs(fnId, at + 1, stop < 0 ? end : stop),
          line: token.line,
        });
        this.expression(fnId, at + 1, stop < 0 ? end : stop);
        at = stop < 0 ? end : stop;
        continue;
      }
      if (NAME.test(token.text) && this.token(at + 1).text === '=') {
        const stop = this.index(';', at + 2, end);
        this.out.assigns.push({
          func: fnId,
          target: token.text,
          value: this.refs(fnId, at + 2, stop < 0 ? end : stop),
          line: token.line,
        });
        this.expression(fnId, at + 2, stop < 0 ? end : stop);
        at = stop < 0 ? end : stop;
        continue;
      }
      const paren = this.callAt(at);
      if (paren < 0) continue;
      const callee = this.callName(at);
      if (CONTROL_WORDS.has(callee.split('::').at(-1) ?? '')) {
        this.expression(fnId, paren + 1, this.end(paren));
        at = this.end(paren);
        continue;
      }
      this.call(fnId, at, paren);
      // Read nested calls in the arguments, not the qualified callee twice.
      this.expression(fnId, paren + 1, this.end(paren));
      at = this.end(paren);
    }
  }

  /** `( :: NAME )?` with optional generic arguments, never a comparison scan. */
  private callAt(at: number): number {
    if (!NAME.test(this.token(at).text)) return -1;
    let cursor = at + 1;
    while (this.token(cursor).text === '::') {
      if (!NAME.test(this.token(cursor + 1).text)) return -1;
      cursor += 2;
    }
    if (this.token(cursor).text !== '<') return this.token(cursor).text === '(' ? cursor : -1;
    const depth = this.genericCallEnd(cursor);
    return depth < 0 ? -1 : depth + 1;
  }

  private callName(start: number): string {
    return this.source(start, this.callAt(start)).replace(/\s/g, '');
  }

  private call(fnId: string, start: number, paren: number): void {
    const callee = this.source(start, paren).replace(/\s/g, '');
    const name = (callee.split('::').at(-1) ?? '').split('<')[0] ?? '';
    if (!NAME.test(name)) return;
    const end = this.end(paren);
    const args = this.split(paren + 1, end).map(([from, to]) => this.refs(fnId, from, to));
    const root = callee.split('::').slice(0, -1).join('::');
    const dynamic =
      !root && this.out.assigns.some((assign) => assign.func === fnId && assign.target === callee);
    this.out.calls.push({
      id: `${this.out.path}:${this.ordinal++}@${this.token(start).line}`,
      caller: fnId,
      calleeText: callee,
      root,
      prop: root ? name : null,
      file: this.out.path,
      line: this.token(start).line,
      args,
      ...(dynamic ? { dynamic: true } : {}),
    });
  }

  private refs(owner: string, start: number, end: number): RefSet {
    const refs: string[] = [];
    const calls: string[] = [];
    for (let at = start; at < end; at++) {
      const token = this.token(at);
      if (
        !NAME.test(token.text) ||
        /^\d/.test(token.text) ||
        CONTROL_WORDS.has(token.text) ||
        ['true', 'false'].includes(token.text)
      )
        continue;
      // Names inside a qualified path, a field's label, a type argument or a
      // struct constructor have no local value edge. Their value expressions
      // are still walked, including calls nested inside arguments.
      if (this.tokens[at - 1]?.text === '::' || this.tokens[at + 1]?.text === ':') continue;
      if (this.tokens[at - 1]?.text === '<' || this.tokens[at + 1]?.text === '>') continue;
      const callee = this.callAt(at);
      if (callee >= 0) {
        calls.push(this.callName(at));
        continue;
      }
      if (this.tokens[at + 1]?.text === '::') {
        while (this.tokens[at + 1]?.text === '::' && this.tokens[at + 2]) at += 2;
        continue;
      }
      if (this.tokens[at + 1]?.text === '{') continue;
      refs.push(`${owner}::${token.text}`);
    }
    return {
      refs: [...new Set(refs)].sort(),
      calls: [...new Set(calls)].sort(),
    };
  }

  private split(start: number, end: number, parameterTypes = false): Array<[number, number]> {
    const out: Array<[number, number]> = [];
    let from = start;
    for (let at = start; at < end; at++) {
      // Commas separate parameters, not type arguments. Do not apply this to
      // call arguments: `<` there may be a comparison, not a generic list.
      if (parameterTypes && this.token(at).text === '<') {
        const close = this.angleEnd(at);
        if (close >= end) throw new Error(`generic parameter crosses its declaration at line ${this.token(at).line}`);
        at = close;
        continue;
      }
      if (['(', '[', '{'].includes(this.token(at).text)) {
        at = this.end(at);
        continue;
      }
      if (this.token(at).text === ',') {
        out.push([from, at]);
        from = at + 1;
      }
    }
    if (from < end) out.push([from, end]);
    return out;
  }

  /** A comparison is not a generic error; a malformed signature still is. */
  private genericCallEnd(at: number): number {
    let depth = 0;
    for (let i = at; i < this.tokens.length; i++) {
      const text = this.token(i).text;
      if (text === '<') depth++;
      else if (text === '>') {
        depth--;
        if (depth === 0) return this.token(i + 1).text === '(' ? i : -1;
      } else if ([';', '{', '}', '(', ')', '='].includes(text)) return -1;
    }
    return -1;
  }

  private angleEnd(at: number): number {
    let depth = 0;
    for (let i = at; i < this.tokens.length; i++) {
      const text = this.token(i).text;
      if (text === '<') depth++;
      else if (text === '>') {
        depth--;
        if (depth === 0) return i;
      } else if ([';', '{', '}', '(', ')', '='].includes(text)) {
        throw new Error(`unclosed generic at line ${this.token(at).line}`);
      }
    }
    throw new Error(`unclosed generic at line ${this.token(at).line}`);
  }

  private index(text: string, start: number, end: number): number {
    for (let i = start; i < end; i++) if (this.tokens[i]?.text === text) return i;
    return -1;
  }

  private end(at: number): number {
    return this.pairs.get(at) ?? at + 1;
  }

  private token(at: number): Token {
    return (
      this.tokens[at] ?? {
        text: '',
        start: this.input.length,
        end: this.input.length,
        line: 1,
      }
    );
  }

  private source(start: number, end: number): string {
    const from = this.tokens[start];
    const to = this.tokens[end - 1];
    return from && to ? this.input.slice(from.start, to.end) : '';
  }

  private text(tokens: Token[]): string {
    return tokens
      .map((token) => token.text)
      .join(' ')
      .trim();
  }
}

/** A typed parse failure is never an apparently empty, successfully analysed file. */
export async function parseMoveFile(file: string, input: string): Promise<ParsedFile> {
  try {
    return new Reader(file, input, tokenize(input)).read();
  } catch (error) {
    return {
      path: file,
      lang: 'move',
      sha: createHash('sha256').update(input).digest('hex').slice(0, 16),
      lines: input.split('\n').length,
      parseError: error instanceof Error ? error.message : String(error),
      imports: [],
      functions: [],
      classes: [],
      calls: [],
      assigns: [],
      returns: [],
      sinks: [],
      control: [],
      routes: [],
      sources: [],
      console: [],
      callbacks: [],
    };
  }
}
