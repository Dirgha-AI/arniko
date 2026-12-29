/**
 * Jsonnet reader: tokens in, a deterministic ParsedFile out. This is a reader
 * of the constructs documented below, not a Jsonnet evaluator. Anything else
 * produces one parseError and no executable-looking partial records.
 *
 * Supported: comments and scalar literals (including text and verbatim
 * strings), objects and fixed fields, arrays, recursive lexical locals,
 * functions with defaults and named arguments, calls, indexing, conditionals,
 * `- ! ~`, comparisons and interpolation. Dynamic imports, `importbin`,
 * `self`, `super`, `error`, assertions, comprehensions, computed fields and
 * host native functions are unsupported. Parameters and object fields are data,
 * never attacker sources merely because of their name.
 */
import { createHash } from 'node:crypto';
import { createSinkMatcher } from '../sinks.js';
import { isSourceCall } from '../sources.js';
import type { CallRec, FuncRec, ParsedFile, RefSet } from '../types.js';

interface Token { text: string; at: number; line: number; string: boolean }
interface Scope { ref: string | null; importSource?: string; functionId?: string | null; ambiguous?: boolean; binderAt?: number }
interface Value extends RefSet { importSource?: string; keyword?: string; object?: boolean; functionId?: string; fieldFunctions?: string[] }
interface Callee { text: string; ref: string | null; importSource?: string; importReceiver?: string; localTarget?: string | null }
const EMPTY: Value = { refs: [], calls: [], built: false };
const OPERATORS: Readonly<Record<string, number>> = {
  '||': 1, '&&': 2, '|': 3, '^': 4, '&': 5, '==': 6, '!=': 6,
  '<': 7, '>': 7, '<=': 7, '>=': 7, in: 7, '<<': 8, '>>': 8,
  '+': 9, '-': 9, '*': 10, '/': 10, '%': 10,
};
const KEYWORDS = new Set(['assert', 'else', 'error', 'for', 'function', 'if', 'import', 'importstr', 'in', 'local', 'self', 'super', 'tailstrict', 'then']);
const UNSUPPORTED = new Set(['assert', 'error', 'for', 'self', 'super', 'tailstrict']);

function tokens(source: string, origin = 0): Token[] {
  const out: Token[] = [];
  let at = 0;
  let line = 1;
  while (at < source.length) {
    if (out.length >= 100_000) throw Error(`line ${line}: parser limit: token count exceeded`);
    const rest = source.slice(at);
    const space = /^(?:\s+|#[^\r\n]*(?:\r?\n|$)|\/\/[^\r\n]*(?:\r?\n|$))/.exec(rest);
    if (space) { line += (space[0].match(/\n/g) ?? []).length; at += space[0].length; continue; }
    if (rest.startsWith('/*')) {
      const end = source.indexOf('*/', at + 2);
      if (end < 0) throw Error(`line ${line}: unterminated block comment`);
      line += (source.slice(at, end + 2).match(/\n/g) ?? []).length;
      at = end + 2;
      continue;
    }
    const block = /^\|\|\|[ \t]*\r?\n/.exec(rest);
    if (block) {
      const body = at + block[0].length;
      let firstIndent: number | null = null;
      let textBlockClosed = false;
      for (let cursor = body; cursor < source.length;) {
        const lineEnd = source.indexOf('\n', cursor);
        const end = lineEnd < 0 ? source.length : lineEnd;
        const row = source.slice(cursor, end).replace(/\r$/, '');
        const closing = /^([ \t]*)\|\|\|$/.exec(row);
        if (closing) {
          if (firstIndent === null || closing[1]!.length >= firstIndent) throw Error(`line ${line}: invalid text block indentation`);
          out.push({ text: source.slice(at, end), at: at + origin, line, string: true });
          line += (source.slice(at, end).match(/\n/g) ?? []).length;
          at = end;
          textBlockClosed = true;
          break;
        }
        if (firstIndent === null) {
          const indentation = /^[ \t]*/.exec(row)?.[0].length ?? 0;
          if (indentation === 0 || row.trim().length === 0) throw Error(`line ${line}: text block must begin with an indented non-blank line`);
          firstIndent = indentation;
        } else if (row.trim().length > 0 && (/^[ \t]*/.exec(row)?.[0].length ?? 0) < firstIndent) {
          throw Error(`line ${line}: text block content is less indented than its first line`);
        }
        if (lineEnd < 0) throw Error(`line ${line}: unterminated text block`);
        cursor = lineEnd + 1;
      }
      if (!textBlockClosed) throw Error(`line ${line}: unterminated text block`);
      continue;
    }
    const quoteAt = rest.startsWith('@') && (rest[1] === '"' || rest[1] === "'") ? at + 1 : at;
    const quote = source[quoteAt];
    if (quote === '"' || quote === "'") {
      const verbatim = quoteAt !== at;
      let end = quoteAt + 1;
      for (;;) {
        if (end >= source.length || source[end] === '\n' || source[end] === '\r') throw Error(`line ${line}: unterminated string`);
        if (!verbatim && source[end] === '\\') { end += 2; continue; }
        if (source[end] === quote) {
          if (verbatim && source[end + 1] === quote) { end += 2; continue; }
          end++;
          break;
        }
        end++;
      }
      out.push({ text: source.slice(at, end), at: at + origin, line, string: true });
      at = end;
      continue;
    }
    const match = /^(?:[A-Za-z_][A-Za-z0-9_]*|\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|:::|::|==|!=|<=|>=|&&|\|\||<<|>>|[{}[\]().,;:$%+\-*/~!<>&^|=])/.exec(rest);
    if (!match) throw Error(`line ${line}: unsupported character ${JSON.stringify(rest[0])}`);
    const text = match[0];
    if (/^\d/.test(text) && /^[A-Za-z_]/.test(rest.slice(text.length))) throw Error(`line ${line}: invalid number suffix`);
    out.push({ text, at: at + origin, line, string: false });
    at += text.length;
  }
  return out;
}

function literal(token: Token, allowInterpolation = false): string | null {
  let text = token.text;
  if (text.includes('%(') && !allowInterpolation) return null;
  if (text.startsWith('|||')) return text;
  if (text.startsWith('@')) {
    const quote = text[1];
    if (!quote) return null;
    return text.slice(2, -1).replaceAll(quote + quote, quote);
  }
  const body = text.slice(1, -1);
  let value = '';
  const escape: Record<string, string> = { '"': '"', "'": "'", '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' };
  for (let i = 0; i < body.length; i++) {
    if (body[i] !== '\\') { value += body[i]; continue; }
    const next = body[++i];
    const decoded = next === undefined ? undefined : escape[next];
    if (decoded !== undefined) { value += decoded; continue; }
    if (next === 'u' && /^[0-9A-Fa-f]{4}$/.test(body.slice(i + 1, i + 5))) {
      const unit = Number.parseInt(body.slice(i + 1, i + 5), 16);
      if (unit >= 0xd800 && unit <= 0xdbff) {
        const low = /^\\u([0-9A-Fa-f]{4})$/.exec(body.slice(i + 5, i + 11));
        const pair = low?.[1] === undefined ? 0 : Number.parseInt(low[1], 16);
        if (pair < 0xdc00 || pair > 0xdfff) throw Error('unpaired high Unicode escape surrogate');
        value += String.fromCodePoint((unit - 0xd800) * 0x400 + pair - 0xdc00 + 0x10000);
        i += 9;
        continue;
      }
      if (unit >= 0xdc00 && unit <= 0xdfff) throw Error('unpaired low Unicode escape surrogate');
      value += String.fromCharCode(unit);
      i += 4;
      continue;
    }
    throw Error('unsupported or malformed string escape');
  }
  return value;
}

function merge(...values: readonly Value[]): Value {
  return {
    refs: [...new Set(values.flatMap((v) => v.refs))], calls: [...new Set(values.flatMap((v) => v.calls))],
    built: values.some((v) => v.built), keyword: values.find((v) => v.keyword !== undefined)?.keyword,
    object: values.some((v) => v.object),
  };
}

class Reader {
  private at = 0;
  private readonly fn: FuncRec;
  constructor(
    private readonly file: string,
    private readonly input: Token[],
    private readonly out: ParsedFile,
    owner: FuncRec,
    private scopes: Map<string, Scope>,
    private readonly parent?: Reader,
  ) { this.fn = owner; }
  private depth(): number { return (this.parent?.depth() ?? -1) + 1; }
  private expressionDepth = 0;
  private guard(): boolean { return this.depth() > 128 || this.at > this.input.length; }
  private peek(text?: string): boolean { return text === undefined ? this.at < this.input.length : this.input[this.at]?.text === text; }
  private take(text?: string): Token {
    const token = this.input[this.at];
    if (!token || text !== undefined && token.text !== text) throw Error(`line ${token?.line ?? this.input.at(-1)?.line ?? 1}: expected ${text ?? 'expression'}, got ${token?.text ?? 'end of input'}`);
    this.at++;
    return token;
  }
  private identifier(token?: Token): Token {
    const actual = token ?? this.take();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(actual.text) || KEYWORDS.has(actual.text)) throw Error(`line ${actual.line}: expected identifier, got ${actual.text}`);
    return actual;
  }

  parse(): void {
    if (!this.peek()) throw Error('empty input');
    const value = this.expression();
    if (this.peek()) throw Error(`line ${this.input[this.at]?.line}: unsupported trailing token ${this.input[this.at]?.text}`);
    // Only fields of the root object expression are import-visible. A nested
    // object-local name or a same-named method buried in another object is not.
    for (const id of value.fieldFunctions ?? []) {
      const fn = this.out.functions.find((entry) => entry.id === id);
      if (fn) fn.jsonnetField = true;
    }
    const returnValue: RefSet = { refs: value.refs, calls: value.calls, built: value.built };
    this.out.returns.push({ line: this.input.at(-1)?.line ?? 1, func: this.fn.id, value: returnValue });
  }

  private expression(precedence = 0): Value {
    if (this.guard() || ++this.expressionDepth > 160) throw Error('parser limit: expression nesting exceeded');
    try {
      return this.expressionBody(precedence);
    } finally {
      this.expressionDepth--;
    }
  }

  private expressionBody(precedence: number): Value {
    let value = this.primary();
    for (;;) {
      const operator = this.input[this.at];
      if (!operator) break;
      const level = OPERATORS[operator.text];
      if (level === undefined || level < precedence) break;
      this.at++;
      const left = value;
      const right = this.expression(level + 1);
      if (operator.text === '%') {
        // `%` is the language's string-format operator. Keep the complete
        // operation, including the embedded field references, in the body.
        const call = this.call('%', operator, [left, right]);
        value = merge(left, right, { ...EMPTY, calls: [call.id], built: true });
      } else {
        value = merge(left, right, { ...EMPTY, built: true });
      }
    }
    if (this.peek() && ![')', ']', '}', ',', ';', ':', '::', ':::', '=', 'then', 'else'].includes(this.input[this.at]?.text ?? '')) {
      const token = this.input[this.at] as Token;
      throw Error(`line ${token.line}: unsupported operator or token ${token.text}`);
    }
    return value;
  }

  private primary(): Value {
    const token = this.take();
    if (UNSUPPORTED.has(token.text)) throw Error(`line ${token.line}: unsupported construct ${token.text}`);
    if (token.string) return this.interpolation(token);
    if (/^\d/.test(token.text) || ['null', 'true', 'false'].includes(token.text)) return EMPTY;
    if (['-', '!', '~'].includes(token.text)) return merge(this.expression(11), { ...EMPTY, built: true });
    if (token.text === '(') { const value = this.expression(); this.take(')'); return value; }
    if (token.text === '[') return this.array();
    if (token.text === '{') return this.object();
    if (token.text === 'local') return this.locals();
    if (token.text === 'function') return this.function(undefined, token.line, null);
    if (token.text === 'if') {
      const condition = this.expression(); this.take('then'); const yes = this.expression();
      return merge(condition, yes, this.peek('else') ? (this.take('else'), this.expression()) : EMPTY);
    }
    if (token.text === 'importbin') throw Error(`line ${token.line}: importbin is unsupported`);
    if (token.text === 'import' || token.text === 'importstr') return this.import(token);
    const name = this.identifier(token);
    const scope = this.scopes.get(name.text);
    return this.postfix({ text: name.text, ref: scope?.ref ?? null, importSource: scope?.importSource, localTarget: scope?.functionId }, token, true);
  }

  private postfix(callee: Callee, token: Token, reference = false): Value {
    const args: Value[] = [];
    let indexed = false;
    while (this.peek('.') || this.peek('[') || this.peek('(')) {
      if (this.peek('.')) {
        this.take('.');
        const property = this.identifier();
        callee = {
          text: `${callee.text}.${property.text}`, ref: callee.ref === null ? null : `${callee.ref}.${property.text}`,
          importSource: callee.importSource,
          importReceiver: callee.importReceiver ?? (callee.text.includes('.') ? undefined : callee.ref ?? undefined),
        };
      } else if (this.peek('[')) {
        indexed = true;
        this.take('[');
        args.push(this.expression());
        this.take(']');
        callee = { ...callee, text: `${callee.text}[...]` };
      } else {
        if (indexed) throw Error(`line ${token.line}: calls through indexed values are unsupported`);
        const callArgs = this.arguments();
        if (callee.text === 'std.native') throw Error(`line ${token.line}: std.native is a host-dependent unsupported function`);
        const call = this.call(callee.text, token, callArgs, callee.importSource, callee.localTarget, callee.importReceiver);
        args.push(...callArgs, { ...EMPTY, calls: [call.id], built: true });
        callee = { text: `${callee.text}(…)`, ref: null };
      }
    }
    const ref = reference ? callee.ref : null;
    return merge(...args, { ...EMPTY, refs: ref ? [ref] : [] });
  }

  private array(): Value {
    const values: Value[] = [];
    while (!this.peek(']')) {
      if (this.peek('for')) throw Error(`line ${this.take().line}: unsupported array comprehension`);
      values.push(this.expression());
      if (this.peek(',')) this.take(','); else break;
    }
    this.take(']');
    return { ...merge(...values), object: true };
  }

  private object(): Value {
    const previous = this.scopes;
    this.scopes = new Map(previous);
    try {
      const values: Value[] = [];
      while (!this.peek('}')) {
        if (this.peek('assert')) throw Error(`line ${this.take().line}: unsupported object assertion`);
        if (this.peek('local')) {
          this.take('local');
          const binding = this.bindingHeaders('}');
          this.readBindings(binding);
          // readBindings owns separators between local bindings. The following
          // token can be an ordinary object field, not just another local.
          continue;
        } else {
          const key = this.take();
          if (key.text === '[' || key.text === 'for') throw Error(`line ${key.line}: computed fields and object comprehensions are unsupported`);
          const name = key.string ? literal(key) : this.identifier(key).text;
          if (name === null) throw Error(`line ${key.line}: computed field name is unsupported`);
          if (this.peek('+')) this.take('+');
          if (this.peek('(')) {
            values.push(this.function(name, key.line, ':'));
          } else {
            const separator = this.take();
            if (![':', '::', ':::'].includes(separator.text)) throw Error(`line ${separator.line}: expected field separator after ${name}`);
            values.push(this.expression());
          }
        }
        if (this.peek(',')) this.take(','); else break;
      }
      this.take('}');
      const fieldFunctions = values.flatMap((value) => value.functionId === undefined ? [] : [value.functionId]);
      return { ...merge(...values), fieldFunctions, object: true };
    } finally {
      // Object locals are visible in this object's fields, not in its lexical
      // parent. In particular, an import alias cannot authorise a later call.
      this.scopes = previous;
    }
  }

  private bindingHeaders(stop?: string): Token[] {
    const headers: Token[] = [];
    const declared = new Set<string>();
    let cursor = this.at;
    let depth = 0;
    let needName = true;
    while (cursor < this.input.length) {
      const token = this.input[cursor] as Token;
      if (depth === 0 && (token.text === ';' || token.text === stop)) break;
      if (needName) {
        if (KEYWORDS.has(token.text) || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(token.text)) throw Error(`line ${token.line}: local needs a binding name`);
        headers.push(token);
        const previous = this.scopes.get(token.text);
        const duplicate = declared.has(token.text) || previous?.binderAt !== undefined;
        declared.add(token.text);
        this.scopes.set(token.text, {
          ref: `${this.fn.id}::${token.text}`,
          functionId: duplicate ? null : undefined,
          ambiguous: duplicate || undefined,
          importSource: duplicate ? undefined : previous?.importSource,
          binderAt: token.at,
        });
        needName = false;
        cursor++;
        continue;
      }
      if (['(', '[', '{'].includes(token.text)) depth++;
      else if ([')', ']', '}'].includes(token.text)) depth--;
      else if (depth === 0 && token.text === ',') {
        const after = this.input[cursor + 2]?.text;
        if (stop === '}' && after !== '=' && after !== '(') break;
        if (stop === '}' && after === '(') {
          let close = cursor + 2;
          let parameters = 0;
          do {
            const text = this.input[close]?.text;
            if (text === '(') parameters++;
            else if (text === ')') parameters--;
            close++;
          } while (close < this.input.length && parameters > 0);
          if (this.input[close]?.text !== '=') break;
        }
        needName = true;
      }
      cursor++;
    }
    return headers;
  }

  private locals(): Value {
    const previous = this.scopes;
    this.scopes = new Map(previous);
    const names = this.bindingHeaders();
    this.readBindings(names);
    if (!this.peek(';')) throw Error(`line ${this.input[this.at]?.line}: local expected ';' after its final binding`);
    this.take(';');
    const value = this.expression();
    this.scopes = previous;
    return value;
  }

  private readBindings(names: Token[]): void {
    for (const name of names) {
      const importCount = this.out.imports.length;
      const actual = this.identifier();
      if (actual.text !== name.text) throw Error(`line ${actual.line}: inconsistent local header ${actual.text}`);
      const ambiguous = this.scopes.get(name.text)?.ambiguous === true;
      let value: Value;
      if (this.peek('(')) {
        value = this.function(name.text, name.line);
      } else {
        this.take('=');
        value = this.expression();
      }
      this.out.assigns.push({
        target: name.text, line: name.line, func: this.fn.id, value,
        closureId: value.functionId,
      });
      if (ambiguous) this.scopes.set(name.text, { ref: `${this.fn.id}::${name.text}`, functionId: null, ambiguous: true, binderAt: name.at });
      else if (value.functionId !== undefined) this.scopes.set(name.text, { ref: value.functionId, functionId: value.functionId, binderAt: name.at });
      if (!ambiguous && value.importSource !== undefined && this.out.imports.length === importCount + 1) {
        this.out.imports[importCount]!.namespace = name.text;
        this.out.imports[importCount]!.namespaceRef = `${this.fn.id}::${name.text}`;
        this.scopes.set(name.text, { ref: `${this.fn.id}::${name.text}`, importSource: value.importSource, binderAt: name.at });
      }
      if (this.peek(',')) this.take(',');
    }
  }

  private parameters(): Map<string, Scope> {
    this.take('(');
    const scope = new Map(this.scopes);
    const defaults: Array<{ name: Token; value: Value }> = [];
    const names = new Set<string>();
    let sawDefault = false;
    while (!this.peek(')')) {
      const token = this.identifier();
      if (names.has(token.text)) throw Error(`line ${token.line}: duplicate parameter ${token.text}`);
      if (sawDefault && !this.peek('=')) throw Error(`line ${token.line}: required parameter after optional parameter`);
      names.add(token.text);
      scope.set(token.text, { ref: `${this.fn.id}::${token.text}` });
      this.fn.params.push({ index: this.fn.params.length, line: token.line, name: token.text });
      if (this.peek('=')) {
        this.take('=');
        sawDefault = true;
        const saved = this.scopes;
        this.scopes = new Map(scope);
        defaults.push({ name: token, value: this.expression() });
        this.scopes = saved;
      }
      if (this.peek(',')) this.take(','); else break;
    }
    this.take(')');
    for (const defaultValue of defaults) this.out.assigns.push({ target: defaultValue.name.text, line: defaultValue.name.line, func: this.fn.id, value: defaultValue.value });
    return scope;
  }

  private function(name: string | undefined, line: number, separator: '=' | ':' | null = '='): Value {
    const qname = name ?? `__lambda_${line}`;
    const fn: FuncRec = {
      id: `${this.file}:${qname}:${line}:${this.input[this.at]?.at ?? 0}`, file: this.file, qname, name: qname,
      kind: separator === ':' ? 'method' : 'function', exported: false, params: [], startLine: line, endLine: line,
      jsonnetField: separator === ':' ? false : undefined,
      async: false, decorators: [],
    };
    this.out.functions.push(fn);
    const reader = new Reader(this.file, this.input, this.out, fn, this.scopes, this);
    const declared = name !== undefined && separator === '=' ? this.scopes.get(name) : undefined;
    if (name !== undefined && separator === '=') {
      reader.scopes.set(name, { ref: fn.id, functionId: declared?.ambiguous ? null : fn.id, binderAt: declared?.binderAt });
    }
    reader.at = this.at;
    reader.scopes = reader.parameters();
    if (separator !== null) reader.take(separator);
    const value = reader.expression();
    this.at = reader.at;
    fn.endLine = this.input[Math.max(0, this.at - 1)]?.line ?? line;
    this.out.returns.push({ line, func: fn.id, value });
    if (name !== undefined && separator === '=' && !declared?.ambiguous) this.scopes.set(name, { ref: fn.id, functionId: fn.id, binderAt: declared?.binderAt });
    return { ...EMPTY, functionId: fn.id };
  }

  private arguments(): Value[] {
    this.take('(');
    const values: Value[] = [];
    const named = new Set<string>();
    while (!this.peek(')')) {
      if (this.peek('tailstrict')) throw Error(`line ${this.take().line}: tailstrict calls are unsupported`);
      if (this.peek() && this.input[this.at + 1]?.text === '=' && /^[A-Za-z_]\w*$/.test(this.input[this.at]?.text ?? '')) {
        const name = this.identifier();
        this.take('=');
        if (named.has(name.text)) throw Error(`line ${name.line}: duplicate named argument ${name.text}`);
        named.add(name.text);
        values.push({ ...this.expression(), keyword: name.text });
      } else {
        if (named.size > 0) throw Error(`line ${this.input[this.at]?.line}: positional argument after named argument`);
        values.push(this.expression());
      }
      if (this.peek(',')) this.take(','); else break;
    }
    this.take(')');
    return values;
  }

  private import(token: Token): Value {
    const path = this.take();
    const source = path.string && !path.text.startsWith('|||') ? literal(path) : null;
    if (source === null) throw Error(`line ${token.line}: import path must be a literal string without interpolation`);
    const text = source.replace(/^\.\//, '');
    if (source.startsWith('/') || text.split('/').includes('..')) throw Error(`line ${token.line}: only repository-local relative import paths are supported`);
    const mode = token.text === 'importstr' ? 'importstr' as const : 'code' as const;
    this.out.imports.push({ source, kind: mode, names: [], line: token.line });
    if (mode === 'importstr') {
      this.out.sinks.push({
        id: `${this.file}:importstr:${token.line}:${this.out.sinks.length}`, file: this.file, func: this.fn.id,
        line: token.line, kind: 'fs_read', cwe: 'CWE-22', text: `importstr ${source}`,
        args: { refs: [], calls: [] }, dynamic: false,
      });
    }
    return { ...EMPTY, importSource: mode === 'code' ? source : undefined };
  }

  private interpolation(token: Token): Value {
    // Parsing a scalar is not a license to accept an invalid escape. Validate
    // the complete string before extracting its interpolation expressions.
    literal(token, true);
    const values: Value[] = [];
    for (let at = token.text.indexOf('%('); at >= 0; at = token.text.indexOf('%(', at + 2)) {
      let end = at + 2;
      let depth = 1;
      while (end < token.text.length && depth > 0) {
        if (token.text[end] === '\\') end++;
        else if (token.text[end] === '(') depth++;
        else if (token.text[end] === ')') depth--;
        end++;
      }
      if (depth !== 0) throw Error(`line ${token.line}: unterminated string interpolation`);
      const input = tokens(token.text.slice(at + 2, end - 1), token.at + at + 2).map((t) => ({ ...t, line: token.line + t.line - 1 }));
      const reader = new Reader(this.file, input, this.out, this.fn, this.scopes, this.parent ?? this);
      const value = reader.expression();
      if (reader.peek()) throw Error(`line ${token.line}: unsupported string interpolation expression`);
      values.push(value);
    }
    return { ...merge(...values), built: values.length > 0 };
  }

  private call(text: string, token: Token, args: Value[], importSource?: string, localTarget?: string | null, importReceiver?: string): CallRec {
    const dot = text.lastIndexOf('.');
    const record: CallRec = {
      id: `${this.file}:${token.at}:${this.out.calls.length}:call`, caller: this.fn.id,
      calleeText: text, root: dot < 0 ? text : text.slice(0, dot), prop: dot < 0 ? null : text.slice(dot + 1),
      args: args.map((value) => ({ refs: value.refs, calls: value.calls, built: value.built })),
      fnArgs: args.flatMap((value, index) => value.functionId === undefined ? [] : [{ index, name: text }]),
      file: this.file, line: token.line,
    };
    if (importSource !== undefined) record.importSource = importSource;
    if (localTarget !== undefined) record.localTarget = localTarget;
    if (importReceiver !== undefined) record.importReceiver = importReceiver;
    const source = isSourceCall('jsonnet', text);
    if (source) {
      record.source = true;
      this.out.sources.push({ root: text, line: token.line, func: this.fn.id, kind: 'stdin' });
    }
    const kwargs = args.flatMap((value) => value.keyword === undefined ? [] : [{ name: value.keyword, value: null, literal: value.refs.length === 0 }]);
    if (kwargs.length > 0) record.kwargs = kwargs;
    const matcher = createSinkMatcher({ lang: 'jsonnet', imports: this.out.imports });
    const match = matcher(text, record.root, record.prop, kwargs.map((kwarg) => kwarg.name));
    if (match) {
      this.out.sinks.push({
        id: `${this.file}:${token.line}:${this.out.sinks.length}:sink`, file: this.file, func: this.fn.id, line: token.line,
        kind: match.kind, cwe: match.cwe, text, args: merge(...args),
        dynamic: args.some((arg) => arg.refs.length > 0 || arg.calls.length > 0 || arg.built),
      });
    }
    this.out.calls.push(record);
    return record;
  }
}

export async function parseJsonnetFile(file: string, source: string): Promise<ParsedFile> {
  const out: ParsedFile = {
    path: file, lang: 'jsonnet', sha: createHash('sha256').update(source).digest('hex'), lines: source.split('\n').length,
    functions: [], calls: [], assigns: [], returns: [], sinks: [], imports: [], classes: [], routes: [], sources: [], console: [], control: [], callbacks: [],
  };
  const module: FuncRec = {
    id: `${file}:__module:1`, file, name: '__module', qname: '__module', kind: 'module', exported: false,
    params: [], startLine: 1, endLine: out.lines, async: false, decorators: [],
  };
  try { new Reader(file, tokens(source), out, module, new Map()).parse(); }
  catch (cause) {
    return {
      ...out, functions: [], calls: [], assigns: [], returns: [], sinks: [], imports: [], sources: [], console: [],
      parseError: `Jsonnet ${file}: ${cause instanceof Error ? cause.message : String(cause)}`,
    };
  }
  out.functions = [module, ...out.functions];
  out.console = [{ kind: 'script', handlerId: module.id, line: 1, detail: 'jsonnet config evaluation' }];
  return out;
}
