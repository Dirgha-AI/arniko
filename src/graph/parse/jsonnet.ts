/**
 * Jsonnet extractor.
 *
 * Same contract as the other extractors: one pass producing functions, calls
 * with the symbol references in their arguments, assignments, imports and
 * sinks. No npm package ships a prebuilt Jsonnet grammar, so this module reads
 * the language itself with a tokenizer and a precedence-climbing parser: no
 * compiler runs at install time and no binary is vendored.
 *
 * `local f(x) = …;` and `function(x) …` define functions, `local x = …;` and
 * object fields are assignments, and a call is an identifier or member chain
 * followed by arguments. `import`, `importstr` and `importbin` name a file and
 * are imports and file reads; `std.extVar("name")` reads a caller-supplied
 * value and is a source; `std.parseJson` and `std.parseYaml` are
 * deserialization sinks. A syntax error sets `parseError` and keeps what was
 * recorded before it.
 */

import { createSinkMatcher, type SinkMatch } from '../sinks.js';
import { isSourceCall } from '../sources.js';
import type { CallRec, FuncRec, ImportRec, ParamRec, ParsedFile, RefSet } from '../types.js';

interface Token { kind: 'ident' | 'keyword' | 'number' | 'string' | 'op'; text: string; line: number; }
interface Binding { name: string; params?: string[]; value: Expr; line: number; }
type Expr =
  | { kind: 'ident'; name: string; line: number }
  | { kind: 'literal'; line: number }
  | { kind: 'string'; line: number }
  | { kind: 'call'; callee: Expr; args: Expr[]; line: number }
  | { kind: 'member'; object: Expr; name: string; line: number }
  | { kind: 'index'; object: Expr; index: Expr; line: number }
  | { kind: 'local'; bindings: Binding[]; body: Expr; line: number }
  | { kind: 'func'; params: string[]; body: Expr; line: number }
  | { kind: 'import'; flavor: string; path: string; line: number }
  | { kind: 'binary'; op: string; left: Expr; right: Expr; line: number }
  | { kind: 'unary'; operand: Expr; line: number }
  | { kind: 'if'; cond: Expr; then: Expr; else: Expr; line: number }
  | { kind: 'object'; fields: Binding[]; line: number }
  | { kind: 'array'; elements: Expr[]; line: number };

const KEYWORDS = new Set([
  'local', 'function', 'if', 'then', 'else', 'for', 'in', 'import', 'importstr', 'importbin',
  'error', 'assert', 'self', 'super', 'null', 'true', 'false', 'tailstrict',
]);
const MULTI_OPS = ['+:::', '+::', '+:', ':::', '::', '==', '!=', '<=', '>=', '&&', '||', '<<', '>>'];
const SINGLE_OPS = '{}[](),;:.=+-*/%<>!~&|^$';
const BINARY_PREC: Record<string, number> = {
  '*': 12, '/': 12, '%': 12, '+': 11, '-': 11, '<<': 10, '>>': 10,
  '<': 9, '>': 9, '<=': 9, '>=': 9, in: 9, '==': 8, '!=': 8,
  '&': 7, '^': 6, '|': 5, '&&': 4, '||': 3,
};
const UNARY_PREC = 14;
const POSTFIX_PREC = 15;

function tokenize(source: string): Token[] {
  const tokens: Token[] = [];
  let index = 0;
  let line = 1;
  const advance = (): string => {
    const ch = source[index] ?? '';
    index += 1;
    if (ch === '\n') line += 1;
    return ch;
  };
  const quoted = (quote: string, atLine: number, verbatim: boolean): string => {
    let text = '';
    for (;;) {
      if (index >= source.length) throw new SyntaxError(`unterminated string at line ${atLine}`);
      const next = advance();
      if (next === '\n' && !verbatim) throw new SyntaxError(`unterminated string at line ${atLine}`);
      if (next === quote) {
        if (verbatim && source[index] === quote) { advance(); text += quote; continue; }
        return text;
      }
      if (!verbatim && next === '\\') { text += advance(); continue; }
      text += next;
    }
  };
  while (index < source.length) {
    const ch = source[index] as string;
    if (ch === '\n' || ch === ' ' || ch === '\t' || ch === '\r') { advance(); continue; }
    if (ch === '#' || (ch === '/' && source[index + 1] === '/')) {
      while (index < source.length && source[index] !== '\n') advance();
      continue;
    }
    if (ch === '/' && source[index + 1] === '*') {
      advance(); advance();
      while (index < source.length && !(source[index] === '*' && source[index + 1] === '/')) advance();
      if (index >= source.length) throw new SyntaxError(`unterminated comment at line ${line}`);
      advance(); advance();
      continue;
    }
    const atLine = line;
    if (ch === '@' && (source[index + 1] === '"' || source[index + 1] === "'")) {
      advance();
      tokens.push({ kind: 'string', text: quoted(advance(), atLine, true), line: atLine });
      continue;
    }
    if (ch === '"' || ch === "'") {
      tokens.push({ kind: 'string', text: quoted(advance(), atLine, false), line: atLine });
      continue;
    }
    if (ch === '|' && source[index + 1] === '|' && source[index + 2] === '|') {
      advance(); advance(); advance();
      let text = '';
      for (;;) {
        if (index >= source.length) throw new SyntaxError(`unterminated text block at line ${atLine}`);
        if (source[index] === '|' && source[index + 1] === '|' && source[index + 2] === '|') {
          advance(); advance(); advance();
          break;
        }
        text += advance();
      }
      tokens.push({ kind: 'string', text, line: atLine });
      continue;
    }
    if (/[0-9]/.test(ch)) {
      let text = '';
      while (index < source.length && /[0-9.eE+-]/.test(source[index] as string)) {
        if ((source[index] === '+' || source[index] === '-') && !/[eE]/.test(source[index - 1] ?? '')) break;
        text += advance();
      }
      tokens.push({ kind: 'number', text, line: atLine });
      continue;
    }
    if (/[A-Za-z_$]/.test(ch)) {
      let text = '';
      while (index < source.length && /[A-Za-z0-9_$]/.test(source[index] as string)) text += advance();
      tokens.push({ kind: KEYWORDS.has(text) ? 'keyword' : 'ident', text, line: atLine });
      continue;
    }
    const multi = MULTI_OPS.find((op) => source.startsWith(op, index));
    if (multi) {
      for (let i = 0; i < multi.length; i += 1) advance();
      tokens.push({ kind: 'op', text: multi, line: atLine });
      continue;
    }
    if (SINGLE_OPS.includes(ch)) {
      advance();
      tokens.push({ kind: 'op', text: ch, line: atLine });
      continue;
    }
    throw new SyntaxError(`unexpected character ${ch} at line ${atLine}`);
  }
  return tokens;
}

class Parser {
  private pos = 0;
  constructor(private readonly tokens: Token[]) {}
  private peek(offset = 0): Token | undefined { return this.tokens[this.pos + offset]; }
  private isOp(text: string): boolean { const token = this.peek(); return token?.kind === 'op' && token.text === text; }
  private isKeyword(text: string): boolean { const token = this.peek(); return token?.kind === 'keyword' && token.text === text; }
  private fail(what: string): never { throw new SyntaxError(`${what} at line ${this.peek()?.line ?? 'end'}`); }
  private expectOp(text: string): void { if (!this.isOp(text)) this.fail(`expected ${text}`); this.pos += 1; }
  private expectKeyword(text: string): void { if (!this.isKeyword(text)) this.fail(`expected ${text}`); this.pos += 1; }
  private takeIdent(): Token {
    const token = this.peek();
    if (!token || (token.kind !== 'ident' && token.kind !== 'keyword')) this.fail('expected a name');
    this.pos += 1;
    return token;
  }
  parse(): Expr {
    const expr = this.parseExpression(0);
    const leftover = this.peek();
    if (leftover) throw new SyntaxError(`unexpected ${leftover.text} at line ${leftover.line}`);
    return expr;
  }
  private parseParams(): string[] {
    this.expectOp('(');
    const params: string[] = [];
    if (this.isOp(')')) { this.pos += 1; return params; }
    for (;;) {
      params.push(this.takeIdent().text);
      if (this.isOp('=')) { this.pos += 1; this.parseExpression(0); }
      if (this.isOp(',')) { this.pos += 1; continue; }
      this.expectOp(')');
      return params;
    }
  }
  private parseCompSpecs(): void {
    for (;;) {
      if (this.isKeyword('for')) {
        this.pos += 1;
        this.takeIdent();
        this.expectKeyword('in');
        this.parseExpression(0);
      } else if (this.isKeyword('if')) {
        this.pos += 1;
        this.parseExpression(0);
      } else return;
      if (this.isOp(',')) this.pos += 1;
    }
  }
  private parseObject(): Expr {
    const line = this.peek()?.line ?? 1;
    this.expectOp('{');
    const fields: Binding[] = [];
    while (!this.isOp('}')) {
      if (this.peek() === undefined) this.fail('unterminated object');
      if (this.isOp(',')) { this.pos += 1; continue; }
      if (this.isOp('...')) { this.pos += 1; continue; }
      if (this.isKeyword('local')) {
        this.pos += 1;
        const nameToken = this.takeIdent();
        const params = this.isOp('(') ? this.parseParams() : undefined;
        this.expectOp('=');
        const value = this.parseExpression(0);
        fields.push({ name: nameToken.text, ...(params ? { params } : {}), value, line: nameToken.line });
        continue;
      }
      if (this.isKeyword('assert')) {
        this.pos += 1;
        this.parseExpression(0);
        if (this.isOp(':')) { this.pos += 1; this.parseExpression(0); }
        continue;
      }
      if (this.isOp('[')) {
        this.pos += 1;
        this.parseExpression(0);
        this.expectOp(']');
        this.expectOp(':');
        fields.push({ name: '[...]', value: this.parseExpression(0), line });
        if (this.isKeyword('for')) { this.parseCompSpecs(); break; }
        continue;
      }
      const key = this.peek();
      if (!key || (key.kind !== 'ident' && key.kind !== 'keyword' && key.kind !== 'string')) this.fail('unexpected object field');
      this.pos += 1;
      const params = this.isOp('(') ? this.parseParams() : undefined;
      const op = this.peek();
      if (!op || op.kind !== 'op' || ![':', '::', ':::', '+:', '+::', '+:::'].includes(op.text)) this.fail(`expected : after field ${key.text}`);
      this.pos += 1;
      const value = this.parseExpression(0);
      fields.push({ name: key.kind === 'string' ? `"${key.text}"` : key.text, ...(params ? { params } : {}), value, line: key.line });
    }
    this.expectOp('}');
    return { kind: 'object', fields, line };
  }
  private parseArray(): Expr {
    const line = this.peek()?.line ?? 1;
    this.expectOp('[');
    const elements: Expr[] = [];
    if (this.isOp(']')) { this.pos += 1; return { kind: 'array', elements, line }; }
    elements.push(this.parseExpression(0));
    if (this.isKeyword('for')) {
      this.parseCompSpecs();
      this.expectOp(']');
      return { kind: 'array', elements, line };
    }
    for (;;) {
      if (this.isOp(',')) { this.pos += 1; continue; }
      if (this.isOp(']')) { this.pos += 1; return { kind: 'array', elements, line }; }
      elements.push(this.parseExpression(0));
    }
  }
  private parseArgs(): Expr[] {
    this.expectOp('(');
    const args: Expr[] = [];
    if (this.isOp(')')) { this.pos += 1; return args; }
    for (;;) {
      const token = this.peek();
      const after = this.peek(1);
      if (token?.kind === 'ident' && after?.kind === 'op' && after.text === '=') this.pos += 2;
      args.push(this.parseExpression(0));
      if (this.isOp(',')) { this.pos += 1; continue; }
      this.expectOp(')');
      return args;
    }
  }
  private parsePrefix(): Expr {
    const token = this.peek();
    if (!token) this.fail('unexpected end of input');
    const { line } = token;
    if (token.kind === 'keyword') {
      switch (token.text) {
        case 'local': {
          this.pos += 1;
          const bindings: Binding[] = [];
          for (;;) {
            const nameToken = this.takeIdent();
            const params = this.isOp('(') ? this.parseParams() : undefined;
            this.expectOp('=');
            const value = this.parseExpression(0);
            bindings.push({ name: nameToken.text, ...(params ? { params } : {}), value, line: nameToken.line });
            if (!this.isOp(',')) break;
            this.pos += 1;
          }
          this.expectOp(';');
          return { kind: 'local', bindings, body: this.parseExpression(0), line };
        }
        case 'function':
          this.pos += 1;
          return { kind: 'func', params: this.parseParams(), body: this.parseExpression(0), line };
        case 'if': {
          this.pos += 1;
          const cond = this.parseExpression(0);
          this.expectKeyword('then');
          const thenExpr = this.parseExpression(0);
          this.expectKeyword('else');
          return { kind: 'if', cond, then: thenExpr, else: this.parseExpression(0), line };
        }
        case 'error':
          this.pos += 1;
          return { kind: 'unary', operand: this.parseExpression(0), line };
        case 'assert':
          this.pos += 1;
          this.parseExpression(0);
          if (this.isOp(':')) { this.pos += 1; this.parseExpression(0); }
          if (this.isOp(';')) this.pos += 1;
          return this.parseExpression(0);
        case 'import':
        case 'importstr':
        case 'importbin': {
          this.pos += 1;
          const pathToken = this.peek();
          if (pathToken?.kind !== 'string') this.fail(`expected a path after ${token.text}`);
          this.pos += 1;
          return { kind: 'import', flavor: token.text, path: pathToken.text, line };
        }
        case 'self':
        case 'super':
          this.pos += 1;
          return { kind: 'ident', name: token.text, line };
        case 'null':
        case 'true':
        case 'false':
          this.pos += 1;
          return { kind: 'literal', line };
        default:
          this.fail(`unexpected ${token.text}`);
      }
    }
    if (token.kind === 'ident') { this.pos += 1; return { kind: 'ident', name: token.text, line }; }
    if (token.kind === 'number') { this.pos += 1; return { kind: 'literal', line }; }
    if (token.kind === 'string') { this.pos += 1; return { kind: 'string', line }; }
    if (token.text === '(') {
      this.pos += 1;
      const inner = this.parseExpression(0);
      this.expectOp(')');
      return inner;
    }
    if (token.text === '{') return this.parseObject();
    if (token.text === '[') return this.parseArray();
    if (token.text === '-' || token.text === '+' || token.text === '!' || token.text === '~') {
      this.pos += 1;
      return { kind: 'unary', operand: this.parseExpression(UNARY_PREC), line };
    }
    this.fail(`unexpected ${token.text}`);
  }
  private parseExpression(minPrec: number): Expr {
    let left = this.parsePrefix();
    for (;;) {
      const token = this.peek();
      if (!token) return left;
      if (token.kind === 'op' && (token.text === '.' || token.text === '[' || token.text === '(' || token.text === '{')) {
        if (POSTFIX_PREC < minPrec) return left;
        if (token.text === '.') {
          this.pos += 1;
          left = { kind: 'member', object: left, name: this.takeIdent().text, line: token.line };
        } else if (token.text === '[') {
          this.pos += 1;
          const index = this.parseExpression(0);
          this.expectOp(']');
          left = { kind: 'index', object: left, index, line: token.line };
        } else if (token.text === '(') {
          left = { kind: 'call', callee: left, args: this.parseArgs(), line: token.line };
          if (this.isKeyword('tailstrict')) this.pos += 1;
        } else {
          left = { kind: 'binary', op: '+', left, right: this.parseObject(), line: token.line };
        }
        continue;
      }
      const opText = token.kind === 'op' || (token.kind === 'keyword' && token.text === 'in') ? token.text : null;
      const prec = opText ? BINARY_PREC[opText] : undefined;
      if (opText === null || prec === undefined || prec < minPrec) return left;
      this.pos += 1;
      left = { kind: 'binary', op: opText, left, right: this.parseExpression(prec + 1), line: token.line };
    }
  }
}

function emptyRefs(): RefSet {
  return { refs: [], calls: [], built: false };
}

export class JsonnetExtractor {
  private readonly out: ParsedFile;
  private readonly scopes: string[] = [];
  private matcherFn: ((callee: string, root: string, prop: string | null) => SinkMatch | null) | null = null;
  constructor(private readonly rel: string, private readonly source: string) {
    this.out = {
      path: rel, lang: 'jsonnet', sha: '', lines: source.split('\n').length,
      imports: [], functions: [], classes: [], calls: [], assigns: [], returns: [], sinks: [],
      control: [], routes: [], sources: [], console: [], callbacks: [],
    };
  }
  private matcher(callee: string, root: string, prop: string | null): SinkMatch | null {
    this.matcherFn ??= createSinkMatcher({ lang: 'jsonnet', imports: this.out.imports });
    return this.matcherFn(callee, root, prop);
  }
  parse(): ParsedFile {
    let root: Expr | null = null;
    try {
      root = new Parser(tokenize(this.source)).parse();
    } catch {
      this.out.parseError = 'syntax errors present';
    }
    const moduleId = `${this.rel}:__module:1`;
    this.out.functions.push({
      id: moduleId, file: this.rel, qname: '__module', name: '__module', kind: 'module',
      startLine: 1, endLine: this.out.lines, params: [], exported: true, async: false, decorators: [],
    });
    this.scopes.push(moduleId);
    if (root) this.visit(root);
    this.scopes.pop();
    return this.out;
  }
  private currentFunc(): string { return this.scopes[this.scopes.length - 1] ?? `${this.rel}:__module:1`; }
  private chainText(expr: Expr): string | null {
    if (expr.kind === 'ident') return expr.name;
    if (expr.kind === 'member' || expr.kind === 'index' || expr.kind === 'call') {
      const base = this.chainText(expr.kind === 'call' ? expr.callee : expr.object);
      if (base === null) return null;
      if (expr.kind === 'member') return `${base}.${expr.name}`;
      return expr.kind === 'index' ? `${base}[...]` : `${base}(…)`;
    }
    return null;
  }
  private merge(into: RefSet, from: RefSet): void {
    into.refs.push(...from.refs);
    into.calls.push(...from.calls);
    if (from.built) into.built = true;
  }
  private visit(expr: Expr): RefSet {
    const out = emptyRefs();
    switch (expr.kind) {
      case 'ident':
        out.refs.push(`${this.currentFunc()}::${expr.name}`);
        return out;
      case 'member':
      case 'index': {
        const chain = this.chainText(expr);
        this.merge(out, this.visit(expr.object));
        if (expr.kind === 'index') this.merge(out, this.visit(expr.index));
        if (chain !== null) out.refs.push(`${this.currentFunc()}::${chain}`);
        return out;
      }
      case 'call': {
        const calleeText = this.chainText(expr.callee);
        const args = expr.args.map((arg) => this.visit(arg));
        if (calleeText === null) this.merge(out, this.visit(expr.callee));
        const text = calleeText ?? '(…)';
        const dot = calleeText ? calleeText.lastIndexOf('.') : -1;
        const prop = dot > 0 && calleeText ? calleeText.slice(dot + 1) : null;
        const root = dot > 0 && calleeText ? calleeText.slice(0, dot) : text;
        const id = `${this.rel}:${expr.line}:${text}:${this.out.calls.length}`;
        const source = isSourceCall('jsonnet', text);
        const call: CallRec = {
          id, caller: this.currentFunc(), calleeText: text, root, prop,
          file: this.rel, line: expr.line, args, source: source || undefined,
          ...(calleeText === null ? { dynamic: true } : {}),
        };
        this.out.calls.push(call);
        if (source && !this.out.sources.some((entry) => entry.func === call.caller && entry.root === text)) {
          this.out.sources.push({ func: call.caller, kind: 'stdin', root: text, line: call.line });
        }
        const sink = this.matcher(text, root, prop);
        if (sink) {
          const positions = sink.valueArgs ?? expr.args.map((_, index) => index);
          const merged = emptyRefs();
          for (const index of positions) {
            const arg = args[index];
            if (arg) this.merge(merged, arg);
          }
          const dangerous = positions.map((index) => expr.args[index]).filter((arg): arg is Expr => arg !== undefined);
          this.out.sinks.push({
            id: `sink:${id}`, file: this.rel, func: call.caller, line: call.line,
            kind: sink.kind, cwe: sink.cwe, text, args: merged,
            dynamic: dangerous.some((arg) => !this.isLiteral(arg)),
          });
        }
        out.calls.push(id);
        return out;
      }
      case 'local': {
        for (const binding of expr.bindings) {
          if (binding.params) {
            this.recordFunction(binding.name, binding.params, binding.value, binding.line);
          } else {
            const value = this.visit(binding.value);
            this.out.assigns.push({ func: this.currentFunc(), target: binding.name, value, line: binding.line });
          }
        }
        return this.visit(expr.body);
      }
      case 'func':
        return this.visit(expr.body);
      case 'import': {
        const rec: ImportRec = { source: expr.path, names: [], line: expr.line };
        this.out.imports.push(rec);
        const sink = this.matcher(expr.flavor, expr.flavor, null);
        if (sink) {
          const id = `${this.rel}:${expr.line}:${expr.flavor}:${this.out.calls.length}`;
          this.out.calls.push({
            id, caller: this.currentFunc(), calleeText: expr.flavor, root: expr.flavor, prop: null,
            file: this.rel, line: expr.line, args: [],
          });
          this.out.sinks.push({
            id: `sink:${id}`, file: this.rel, func: this.currentFunc(), line: expr.line,
            kind: sink.kind, cwe: sink.cwe, text: expr.flavor, args: emptyRefs(), dynamic: false,
          });
        }
        return out;
      }
      case 'binary': {
        this.merge(out, this.visit(expr.left));
        this.merge(out, this.visit(expr.right));
        if (expr.op === '+') out.built = true;
        return out;
      }
      case 'unary':
        return this.visit(expr.operand);
      case 'if': {
        this.merge(out, this.visit(expr.cond));
        this.merge(out, this.visit(expr.then));
        this.merge(out, this.visit(expr.else));
        return out;
      }
      case 'object': {
        for (const field of expr.fields) {
          if (field.params) {
            this.recordFunction(field.name, field.params, field.value, field.line);
          } else {
            const value = this.visit(field.value);
            this.out.assigns.push({ func: this.currentFunc(), target: field.name, value, line: field.line });
            this.merge(out, value);
          }
        }
        return out;
      }
      case 'array': {
        for (const element of expr.elements) this.merge(out, this.visit(element));
        return out;
      }
      default:
        return out;
    }
  }
  private recordFunction(name: string, params: string[], body: Expr, at: number): void {
    const id = `${this.rel}:${name}:${at}`;
    const rec: FuncRec = {
      id, file: this.rel, qname: name, name, kind: 'function', startLine: at, endLine: at,
      params: params.map((param, index): ParamRec => ({ name: param, index, line: at })),
      exported: !/^_/.test(name), async: false, decorators: [],
    };
    this.out.functions.push(rec);
    this.scopes.push(id);
    this.visit(body);
    this.scopes.pop();
  }
  private isLiteral(expr: Expr): boolean {
    if (expr.kind === 'literal' || expr.kind === 'string') return true;
    if (expr.kind === 'array') return expr.elements.every((element) => this.isLiteral(element));
    if (expr.kind === 'object') return expr.fields.every((field) => !field.params && this.isLiteral(field.value));
    if (expr.kind === 'unary') return this.isLiteral(expr.operand);
    return false;
  }
}

export function parseJsonnetFile(rel: string, source: string): ParsedFile {
  return new JsonnetExtractor(rel, source).parse();
}
