/**
 * Circom extractor.
 *
 * Same contract as the other extractors, read from a tokenizer and a
 * statement-level parser written for this module: no npm package ships a
 * prebuilt Circom grammar, so nothing compiles at install time and no binary is
 * vendored.
 *
 * `template Name(params) { … }` and `function name(params) { … }` are
 * functions, `include "path";` is an import and a file read, and
 * `component main = Name();` is the circuit's entry: the template it
 * instantiates. Inside a body an assignment is `<==`, `<--`, `=` or a compound
 * form, a call is an identifier followed by arguments, and a member chain
 * `c.in` is one symbol reference. `for`, `while` and `if` are recorded as
 * control.
 *
 * Nothing here decides a finding's state. The extractor produces structure; the
 * tracer walks it, and the contract caps a graph path at `reachable`.
 */

import { createSinkMatcher, type SinkMatch } from '../sinks.js';
import type { FuncRec, ParamRec, ParsedFile, RefSet } from '../types.js';

interface Token { kind: 'ident' | 'keyword' | 'number' | 'string' | 'op'; text: string; line: number; }

const KEYWORDS = new Set([
  'pragma', 'include', 'template', 'function', 'component', 'signal', 'input', 'output', 'public', 'private',
  'var', 'bus', 'custom', 'parallel', 'for', 'while', 'if', 'else', 'return', 'assert', 'log',
]);
const MULTI_OPS = [
  '<==', '===>', '<--', '-->', '===', '==', '!=', '<=', '>=', '&&', '||', '**', '<<', '>>', '++', '--',
  '+=', '-=', '*=', '/=', '%=', '&=', '|=', '^=', '<<=', '>>=', '=>',
];
const SINGLE_OPS = '{}()[];,.:=+-*/%<>!&|^~?';
const ASSIGN_OPS = new Set(['<==', '<--', '=', '+=', '-=', '*=', '/=', '%=', '&=', '|=', '^=', '<<=', '>>=']);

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
  while (index < source.length) {
    const ch = source[index] as string;
    if (ch === '\n' || ch === ' ' || ch === '\t' || ch === '\r') { advance(); continue; }
    if (ch === '/' && source[index + 1] === '/') {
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
    if (ch === '"') {
      advance();
      let text = '';
      for (;;) {
        if (index >= source.length || source[index] === '\n') throw new SyntaxError(`unterminated string at line ${atLine}`);
        const next = advance();
        if (next === '\\') { text += advance(); continue; }
        if (next === '"') break;
        text += next;
      }
      tokens.push({ kind: 'string', text, line: atLine });
      continue;
    }
    if (/[0-9]/.test(ch)) {
      let text = '';
      while (index < source.length && /[0-9a-fA-FxX._]/.test(source[index] as string)) text += advance();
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

function emptyRefs(): RefSet {
  return { refs: [], calls: [], built: false };
}

export class CircomExtractor {
  private readonly out: ParsedFile;
  private readonly scopes: string[] = [];
  private readonly templates = new Map<string, string>();
  private tokens: Token[] = [];
  private pos = 0;
  private matcherFn: ((callee: string, root: string, prop: string | null) => SinkMatch | null) | null = null;

  constructor(private readonly rel: string, private readonly source: string) {
    this.out = {
      path: rel, lang: 'circom', sha: '', lines: source.split('\n').length,
      imports: [], functions: [], classes: [], calls: [], assigns: [], returns: [], sinks: [],
      control: [], routes: [], sources: [], console: [], callbacks: [],
    };
  }

  private matcher(callee: string, root: string, prop: string | null): SinkMatch | null {
    this.matcherFn ??= createSinkMatcher({ lang: 'circom', imports: this.out.imports });
    return this.matcherFn(callee, root, prop);
  }

  parse(): ParsedFile {
    let tokens: Token[] | null = null;
    try { tokens = tokenize(this.source); } catch { this.out.parseError = 'syntax errors present'; }
    const moduleId = `${this.rel}:__module:1`;
    this.out.functions.push({
      id: moduleId, file: this.rel, qname: '__module', name: '__module', kind: 'module',
      startLine: 1, endLine: this.out.lines, params: [], exported: true, async: false, decorators: [],
    });
    this.scopes.push(moduleId);
    if (tokens) {
      this.tokens = tokens;
      this.pos = 0;
      try { this.parseStatements(); } catch { this.out.parseError = 'syntax errors present'; }
    }
    this.scopes.pop();
    return this.out;
  }

  private currentFunc(): string { return this.scopes[this.scopes.length - 1] ?? `${this.rel}:__module:1`; }
  private peek(offset = 0): Token | undefined { return this.tokens[this.pos + offset]; }
  private isOp(text: string): boolean { const token = this.peek(); return token?.kind === 'op' && token.text === text; }
  private isKeyword(text: string): boolean { const token = this.peek(); return token?.kind === 'keyword' && token.text === text; }
  private fail(what: string): never { throw new SyntaxError(`${what} at line ${this.peek()?.line ?? 'end'}`); }
  private expectOp(text: string): void { if (!this.isOp(text)) this.fail(`expected ${text}`); this.pos += 1; }

  private takeIdent(): Token {
    const token = this.peek();
    if (!token || token.kind !== 'ident') this.fail('expected a name');
    this.pos += 1;
    return token;
  }

  private skipToSemicolon(): void {
    let depth = 0;
    while (this.peek()) {
      const token = this.peek() as Token;
      if (token.kind === 'op' && (token.text === '(' || token.text === '[' || token.text === '{')) depth += 1;
      if (token.kind === 'op' && (token.text === ')' || token.text === ']' || token.text === '}')) {
        if (depth === 0) return;
        depth -= 1;
      }
      this.pos += 1;
      if (token.kind === 'op' && token.text === ';' && depth === 0) return;
    }
  }

  private parseStatements(): void {
    while (this.peek()) {
      if (this.isOp('}')) return;
      this.parseStatement();
    }
  }

  private collectStatement(): Token[] {
    const tokens: Token[] = [];
    let depth = 0;
    while (this.peek()) {
      const token = this.peek() as Token;
      if (token.kind === 'op' && (token.text === '(' || token.text === '[')) depth += 1;
      if (token.kind === 'op' && (token.text === ')' || token.text === ']')) depth -= 1;
      if (depth === 0 && token.kind === 'op' && (token.text === ';' || token.text === '{' || token.text === '}')) {
        if (token.text === ';') this.pos += 1;
        return tokens;
      }
      tokens.push(token);
      this.pos += 1;
    }
    return tokens;
  }

  private collectParen(): Token[] {
    if (!this.isOp('(')) return [];
    this.pos += 1;
    const tokens: Token[] = [];
    let depth = 1;
    while (this.peek()) {
      const token = this.peek() as Token;
      this.pos += 1;
      if (token.kind === 'op' && token.text === '(') depth += 1;
      if (token.kind === 'op' && token.text === ')') {
        depth -= 1;
        if (depth === 0) break;
      }
      tokens.push(token);
    }
    return tokens;
  }

  private parseParams(): ParamRec[] {
    const inner = this.collectParen();
    const params: ParamRec[] = [];
    let depth = 0;
    let current: Token | null = null;
    for (const token of inner) {
      if (token.kind === 'op' && (token.text === '(' || token.text === '[')) depth += 1;
      if (token.kind === 'op' && (token.text === ')' || token.text === ']')) depth -= 1;
      if (depth === 0 && token.kind === 'op' && token.text === ',') {
        if (current) params.push({ name: current.text, index: params.length, line: current.line });
        current = null;
        continue;
      }
      if (current === null && token.kind === 'ident') current = token;
    }
    if (current) params.push({ name: current.text, index: params.length, line: current.line });
    return params;
  }

  private parseStatement(): void {
    const token = this.peek();
    if (!token) return;
    if (token.kind === 'op' && token.text === '{') {
      this.pos += 1;
      this.parseStatements();
      this.expectOp('}');
      return;
    }
    if (token.kind === 'keyword') {
      switch (token.text) {
        case 'pragma':
          this.skipToSemicolon();
          return;
        case 'include': {
          this.pos += 1;
          const pathToken = this.peek();
          if (pathToken?.kind !== 'string') this.fail('expected a path after include');
          this.pos += 1;
          this.out.imports.push({ source: pathToken.text, names: [], line: pathToken.line });
          const sink = this.matcher('include', 'include', null);
          if (sink) {
            const id = `${this.rel}:${pathToken.line}:include:${this.out.calls.length}`;
            this.out.calls.push({
              id, caller: this.currentFunc(), calleeText: 'include', root: 'include', prop: null,
              file: this.rel, line: pathToken.line, args: [],
            });
            this.out.sinks.push({
              id: `sink:${id}`, file: this.rel, func: this.currentFunc(), line: pathToken.line,
              kind: sink.kind, cwe: sink.cwe, text: 'include', args: emptyRefs(), dynamic: false,
            });
          }
          this.skipToSemicolon();
          return;
        }
        case 'template':
        case 'function': {
          this.pos += 1;
          const nameToken = this.takeIdent();
          const params = this.parseParams();
          const id = `${this.rel}:${nameToken.text}:${nameToken.line}`;
          const rec: FuncRec = {
            id, file: this.rel, qname: nameToken.text, name: nameToken.text,
            kind: 'function',
            startLine: nameToken.line, endLine: nameToken.line, params,
            exported: true, async: false, decorators: [],
          };
          this.out.functions.push(rec);
          if (token.text === 'template') this.templates.set(nameToken.text, id);
          if (!this.isOp('{')) return;
          this.pos += 1;
          this.scopes.push(id);
          this.parseStatements();
          this.expectOp('}');
          this.scopes.pop();
          return;
        }
        case 'component':
          this.parseComponent();
          return;
        case 'var': {
          this.pos += 1;
          const tokens = this.collectStatement();
          this.analyzeTokens(tokens);
          return;
        }
        case 'for':
        case 'while': {
          this.pos += 1;
          const inner = this.collectParen();
          this.analyzeTokens(inner);
          this.out.control.push({
            func: this.currentFunc(), fromLine: token.line, toLine: token.line, kind: 'loop',
          });
          this.parseStatement();
          return;
        }
        case 'if': {
          this.pos += 1;
          const inner = this.collectParen();
          this.analyzeTokens(inner);
          this.out.control.push({
            func: this.currentFunc(), fromLine: token.line, toLine: token.line, kind: 'branch',
          });
          this.parseStatement();
          if (this.isKeyword('else')) { this.pos += 1; this.parseStatement(); }
          return;
        }
        case 'return': {
          this.pos += 1;
          const tokens = this.collectStatement();
          this.out.returns.push({ func: this.currentFunc(), value: this.refsOfTokens(tokens), line: token.line });
          return;
        }
        case 'assert':
        case 'log':
          this.pos += 1;
          this.collectStatement();
          return;
        case 'signal':
        case 'bus':
          this.pos += 1;
          this.analyzeTokens(this.collectStatement());
          return;
        default:
          break;
      }
    }
    const tokens = this.collectStatement();
    if (tokens.length > 0) this.analyzeTokens(tokens);
  }

  private parseComponent(): void {
    this.pos += 1;
    const nameToken = this.takeIdent();
    if (this.isOp('{')) {
      this.pos += 1;
      let depth = 1;
      while (this.peek() && depth > 0) {
        const token = this.peek() as Token;
        this.pos += 1;
        if (token.kind === 'op' && token.text === '{') depth += 1;
        if (token.kind === 'op' && token.text === '}') depth -= 1;
      }
    }
    if (this.isOp('=')) this.pos += 1;
    const templateToken = this.peek();
    if (templateToken?.kind !== 'ident') {
      this.skipToSemicolon();
      return;
    }
    this.pos += 1;
    const argTokens = this.collectParen();
    if (this.isOp(';')) this.pos += 1;
    const args = this.splitArgs(argTokens).map((arg) => this.refsOfTokens(arg));
    const id = `${this.rel}:${nameToken.line}:${templateToken.text}:${this.out.calls.length}`;
    this.out.calls.push({
      id, caller: this.currentFunc(), calleeText: templateToken.text, root: templateToken.text, prop: null,
      file: this.rel, line: nameToken.line, args,
    });
    const value = emptyRefs();
    value.calls.push(id);
    this.out.assigns.push({ func: this.currentFunc(), target: nameToken.text, value, line: nameToken.line });
    if (nameToken.text === 'main') {
      const handlerId = this.templates.get(templateToken.text);
      this.out.console.push({
        line: nameToken.line, kind: 'script', handlerName: templateToken.text,
        ...(handlerId ? { handlerId } : {}), detail: 'circom main component',
      });
    }
  }

  private splitArgs(tokens: Token[]): Token[][] {
    const args: Token[][] = [];
    let current: Token[] = [];
    let depth = 0;
    for (const token of tokens) {
      if (token.kind === 'op' && (token.text === '(' || token.text === '[')) depth += 1;
      if (token.kind === 'op' && (token.text === ')' || token.text === ']')) depth -= 1;
      if (depth === 0 && token.kind === 'op' && token.text === ',') {
        args.push(current);
        current = [];
        continue;
      }
      current.push(token);
    }
    if (current.length > 0) args.push(current);
    return args;
  }

  private chainOf(tokens: Token[]): string | null {
    const parts: string[] = [];
    for (let i = 0; i < tokens.length; i += 1) {
      const token = tokens[i] as Token;
      if (i % 2 === 0) {
        if (token.kind !== 'ident') return null;
        parts.push(token.text);
      } else if (!(token.kind === 'op' && token.text === '.')) return null;
    }
    return tokens.length % 2 === 1 ? parts.join('.') : null;
  }

  private analyzeTokens(tokens: Token[]): RefSet {
    let depth = 0;
    let assignAt = -1;
    for (let i = 0; i < tokens.length; i += 1) {
      const token = tokens[i] as Token;
      if (token.kind === 'op' && (token.text === '(' || token.text === '[' || token.text === '{')) depth += 1;
      if (token.kind === 'op' && (token.text === ')' || token.text === ']' || token.text === '}')) depth -= 1;
      if (depth === 0 && token.kind === 'op' && ASSIGN_OPS.has(token.text)) { assignAt = i; break; }
    }
    if (assignAt > 0) {
      const lhs = tokens.slice(0, assignAt);
      const rhs = tokens.slice(assignAt + 1);
      let target = this.chainOf(lhs);
      if (target === null) {
        const first = lhs.find((token) => token.kind === 'ident');
        target = first ? (lhs.some((token) => token.kind === 'op' && token.text === '[') ? `${first.text}[...]` : first.text) : null;
      }
      if (target !== null) {
        this.out.assigns.push({
          func: this.currentFunc(), target, value: this.refsOfTokens(rhs), line: (tokens[0] as Token).line,
        });
      }
      const merged = emptyRefs();
      this.merge(merged, this.refsOfTokens(rhs));
      for (const ref of this.refsOfTokens(lhs).refs) if (!merged.refs.includes(ref)) merged.refs.push(ref);
      return merged;
    }
    return this.refsOfTokens(tokens);
  }

  private merge(into: RefSet, from: RefSet): void {
    into.refs.push(...from.refs);
    into.calls.push(...from.calls);
    if (from.built) into.built = true;
  }

  private refsOfTokens(tokens: Token[]): RefSet {
    const out = emptyRefs();
    let i = 0;
    while (i < tokens.length) {
      const token = tokens[i] as Token;
      if (token.kind !== 'ident') { i += 1; continue; }
      if (tokens[i + 1]?.kind === 'op' && tokens[i + 1]?.text === '(') {
        const start = i + 2;
        let depth = 1;
        let end = start;
        while (end < tokens.length && depth > 0) {
          const current = tokens[end] as Token;
          if (current.kind === 'op' && current.text === '(') depth += 1;
          if (current.kind === 'op' && current.text === ')') depth -= 1;
          end += 1;
        }
        const inner = tokens.slice(start, Math.max(start, end - 1));
        const args = this.splitArgs(inner).map((arg) => this.refsOfTokens(arg));
        const id = `${this.rel}:${token.line}:${token.text}:${this.out.calls.length}`;
        this.out.calls.push({
          id, caller: this.currentFunc(), calleeText: token.text, root: token.text, prop: null,
          file: this.rel, line: token.line, args,
        });
        out.calls.push(id);
        i = end;
        continue;
      }
      const chain: string[] = [token.text];
      let j = i + 1;
      while (j + 1 < tokens.length && tokens[j]?.kind === 'op' && tokens[j]?.text === '.' && tokens[j + 1]?.kind === 'ident') {
        chain.push((tokens[j + 1] as Token).text);
        j += 2;
      }
      let text = chain.join('.');
      if (tokens[j]?.kind === 'op' && tokens[j]?.text === '[') text = `${text}[...]`;
      const ref = `${this.currentFunc()}::${text}`;
      if (!out.refs.includes(ref)) out.refs.push(ref);
      i = j;
    }
    return out;
  }
}

export function parseCircomFile(rel: string, source: string): ParsedFile {
  return new CircomExtractor(rel, source).parse();
}
