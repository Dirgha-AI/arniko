/**
 * Cairo extractor.
 *
 * Read from a tokenizer and declaration/statement parser written for this
 * module: no npm package ships a prebuilt Cairo grammar (`tree-sitter-cairo`
 * compiles from source at install time), so nothing compiles at install time.
 *
 * `mod` and `impl` hold functions, `#[external(v0)]`, `#[constructor]` and
 * `#[l1_handler]` functions are contract entries whose parameters are chosen by
 * whoever sends the transaction, `use` paths are imports, `let` and `=` are
 * assignments, and `library_call_syscall` runs code from a class hash the
 * caller names, so it is a code-injection sink.
 */

import { createSinkMatcher, type SinkMatch } from '../sinks.js';
import type { CallRec, FuncRec, ImportName, ParamRec, ParsedFile, RefSet } from '../types.js';

interface Token { kind: 'ident' | 'number' | 'string' | 'op'; text: string; line: number; }

const KEYWORDS = new Set([
  'fn', 'let', 'mut', 'ref', 'return', 'if', 'else', 'match', 'loop', 'while', 'for', 'in', 'mod', 'use',
  'pub', 'struct', 'enum', 'trait', 'impl', 'of', 'const', 'type', 'as', 'self', 'super', 'true', 'false',
]);
const MACRO_NAMES = new Set(['array', 'assert', 'panic', 'println', 'print', 'format']);
const MULTI_OPS = ['::', '->', '=>', '==', '!=', '<=', '>=', '&&', '||', '<<', '>>', '+=', '-=', '*=', '/=', '%=', '&=', '|=', '^=', '..=', '..'];
const SINGLE_OPS = '{}()[];,.:=+-*/%<>!&|^~?@#';
const ASSIGN_OPS = new Set(['=', '+=', '-=', '*=', '/=', '%=', '&=', '|=', '^=']);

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
      while (index < source.length && /[0-9a-fA-FxX_]/.test(source[index] as string)) text += advance();
      tokens.push({ kind: 'number', text, line: atLine });
      continue;
    }
    if (/[A-Za-z_]/.test(ch)) {
      let text = '';
      while (index < source.length && /[A-Za-z0-9_]/.test(source[index] as string)) text += advance();
      tokens.push({ kind: 'ident', text, line: atLine });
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

export class CairoExtractor {
  private readonly out: ParsedFile;
  private readonly scopes: string[] = [];
  private readonly owners: string[] = [];
  private tokens: Token[] = [];
  private pos = 0;
  private matcherFn: ((callee: string, root: string, prop: string | null) => SinkMatch | null) | null = null;

  constructor(private readonly rel: string, private readonly source: string) {
    this.out = {
      path: rel, lang: 'cairo', sha: '', lines: source.split('\n').length,
      imports: [], functions: [], classes: [], calls: [], assigns: [], returns: [], sinks: [],
      control: [], routes: [], sources: [], console: [], callbacks: [],
    };
  }

  private matcher(callee: string, root: string, prop: string | null): SinkMatch | null {
    this.matcherFn ??= createSinkMatcher({ lang: 'cairo', imports: this.out.imports });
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
      try { this.parseItems(); } catch { this.out.parseError = 'syntax errors present'; }
    }
    this.scopes.pop();
    return this.out;
  }

  private currentFunc(): string { return this.scopes[this.scopes.length - 1] ?? `${this.rel}:__module:1`; }
  private currentOwner(): string | null { return this.owners[this.owners.length - 1] ?? null; }
  private peek(offset = 0): Token | undefined { return this.tokens[this.pos + offset]; }
  private isOp(text: string): boolean { const token = this.peek(); return token?.kind === 'op' && token.text === text; }
  private isIdent(text: string): boolean { const token = this.peek(); return token?.kind === 'ident' && token.text === text; }
  private fail(what: string): never { throw new SyntaxError(`${what} at line ${this.peek()?.line ?? 'end'}`); }
  private expectOp(text: string): void { if (!this.isOp(text)) this.fail(`expected ${text}`); this.pos += 1; }

  private takeIdent(): Token {
    const token = this.peek();
    if (!token || token.kind !== 'ident') this.fail('expected a name');
    this.pos += 1;
    return token;
  }

  private collectBalanced(open: string, close: string): Token[] {
    this.expectOp(open);
    const tokens: Token[] = [];
    let depth = 1;
    while (this.peek()) {
      const token = this.peek() as Token;
      this.pos += 1;
      if (token.kind === 'op' && token.text === open) depth += 1;
      if (token.kind === 'op' && token.text === close) {
        depth -= 1;
        if (depth === 0) break;
      }
      tokens.push(token);
    }
    return tokens;
  }

  private skipBlock(): void {
    if (this.isOp('{')) this.collectBalanced('{', '}');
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

  private collectAttribute(): string {
    this.pos += 1;
    return this.collectBalanced('[', ']').map((token) => token.text).join('');
  }

  private parseItems(): void {
    let decorators: string[] = [];
    while (this.peek()) {
      if (this.isOp('#')) { decorators.push(this.collectAttribute()); continue; }
      if (this.isOp('}')) return;
      const token = this.peek() as Token;
      if (token.kind === 'ident' && token.text === 'use') {
        this.pos += 1;
        this.recordUse(this.collectStatement());
        decorators = [];
        continue;
      }
      if (token.kind === 'ident' && (token.text === 'mod' || token.text === 'impl')) {
        this.pos += 1;
        if (this.isIdent('unsafe') || this.isIdent('pub')) this.pos += 1;
        const nameToken = this.peek()?.kind === 'ident' ? this.takeIdent() : null;
        if (this.isOp('<')) this.collectBalanced('<', '>');
        while (this.peek() && !this.isOp('{') && !this.isOp(';')) this.pos += 1;
        if (nameToken) this.owners.push(nameToken.text);
        if (this.isOp('{')) {
          this.pos += 1;
          this.parseItems();
          this.expectOp('}');
        }
        if (nameToken) this.owners.pop();
        decorators = [];
        continue;
      }
      if (token.kind === 'ident' && token.text === 'trait') {
        this.pos += 1;
        while (this.peek() && !this.isOp('{')) this.pos += 1;
        this.skipBlock();
        decorators = [];
        continue;
      }
      if (token.kind === 'ident' && (token.text === 'struct' || token.text === 'enum')) {
        this.pos += 1;
        while (this.peek() && !this.isOp('{') && !this.isOp(';')) this.pos += 1;
        if (this.isOp('{')) this.skipBlock();
        else this.skipToSemicolon();
        decorators = [];
        continue;
      }
      if (token.kind === 'ident' && token.text === 'fn') {
        this.pos += 1;
        this.recordFunction(decorators);
        decorators = [];
        continue;
      }
      if (token.kind === 'ident' && (token.text === 'const' || token.text === 'type')) {
        this.skipToSemicolon();
        decorators = [];
        continue;
      }
      if (this.isOp(';')) { this.pos += 1; decorators = []; continue; }
      this.pos += 1;
      decorators = [];
    }
  }

  private recordUse(tokens: Token[]): void {
    let index = 0;
    while (index < tokens.length) {
      const token = tokens[index] as Token;
      if (token.kind !== 'ident') { index += 1; continue; }
      const parts: string[] = [token.text];
      index += 1;
      while (index + 1 < tokens.length && tokens[index]?.kind === 'op' && tokens[index]?.text === '::' && tokens[index + 1]?.kind === 'ident') {
        parts.push((tokens[index + 1] as Token).text);
        index += 2;
      }
      if (tokens[index]?.kind === 'op' && tokens[index]?.text === '::' && tokens[index + 1]?.kind === 'op' && tokens[index + 1]?.text === '{') {
        index += 2;
        const names: ImportName[] = [];
        while (index < tokens.length && !(tokens[index]?.kind === 'op' && tokens[index]?.text === '}')) {
          const item = tokens[index] as Token;
          if (item.kind === 'ident') {
            let local = item.text;
            if (tokens[index + 1]?.kind === 'ident' && tokens[index + 1]?.text === 'as' && tokens[index + 2]?.kind === 'ident') {
              local = (tokens[index + 2] as Token).text;
              index += 2;
            }
            names.push({ imported: item.text, local });
          }
          index += 1;
        }
        this.out.imports.push({ source: parts.join('::'), names, line: token.line });
        index += 1;
        continue;
      }
      const last = parts[parts.length - 1] as string;
      this.out.imports.push({
        source: parts.slice(0, -1).join('::'), names: [{ imported: last, local: last }], line: token.line,
      });
    }
  }

  private parseParams(): ParamRec[] {
    const params: ParamRec[] = [];
    for (const group of this.splitTop(this.collectBalanced('(', ')'))) {
      const colon = group.findIndex((token) => token.kind === 'op' && token.text === ':');
      if (colon <= 0) continue;
      let nameIndex = colon - 1;
      while (nameIndex >= 0 && (group[nameIndex] as Token).kind !== 'ident') nameIndex -= 1;
      const nameToken = nameIndex >= 0 ? (group[nameIndex] as Token) : null;
      if (!nameToken || nameToken.text === 'self') continue;
      const typeText = group.slice(colon + 1).map((token) => token.text).join('');
      params.push({ name: nameToken.text, index: params.length, line: nameToken.line, ...(typeText ? { type: typeText } : {}) });
    }
    return params;
  }

  private recordFunction(decorators: string[]): void {
    const nameToken = this.takeIdent();
    if (this.isOp('<')) this.collectBalanced('<', '>');
    const params = this.isOp('(') ? this.parseParams() : [];
    while (this.peek() && !this.isOp('{') && !this.isOp(';')) this.pos += 1;
    const owner = this.currentOwner();
    const qname = owner ? `${owner}.${nameToken.text}` : nameToken.text;
    const id = `${this.rel}:${qname}:${nameToken.line}`;
    const rec: FuncRec = {
      id, file: this.rel, qname, name: nameToken.text, kind: owner ? 'method' : 'function',
      startLine: nameToken.line, endLine: nameToken.line, params,
      exported: !/^_/.test(nameToken.text), async: false, decorators,
    };
    if (owner) rec.className = owner;
    this.out.functions.push(rec);
    if (this.isOp(';')) { this.pos += 1; return; }
    if (!this.isOp('{')) return;
    this.pos += 1;
    this.scopes.push(id);
    this.parseStatements();
    this.expectOp('}');
    this.scopes.pop();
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

  private parseStatements(): void {
    while (this.peek()) {
      if (this.isOp('}')) return;
      if (this.isOp('{')) {
        this.pos += 1;
        this.parseStatements();
        this.expectOp('}');
        continue;
      }
      const token = this.peek() as Token;
      if (token.kind === 'ident') {
        if (token.text === 'let') {
          this.pos += 1;
          const tokens = this.collectStatement();
          const assignAt = tokens.findIndex((entry) => entry.kind === 'op' && ASSIGN_OPS.has(entry.text));
          const nameToken = tokens.find((entry) => entry.kind === 'ident' && entry.text !== 'mut');
          if (assignAt > 0 && nameToken) {
            this.out.assigns.push({
              func: this.currentFunc(), target: nameToken.text,
              value: this.refsOfTokens(tokens.slice(assignAt + 1)), line: token.line,
            });
            this.analyzeTokens(tokens.slice(assignAt + 1));
          } else this.analyzeTokens(tokens);
          continue;
        }
        if (token.text === 'return') {
          this.pos += 1;
          const tokens = this.collectStatement();
          this.out.returns.push({ func: this.currentFunc(), value: this.refsOfTokens(tokens), line: token.line });
          this.analyzeTokens(tokens);
          continue;
        }
        if (token.text === 'if' || token.text === 'while' || token.text === 'for' || token.text === 'loop') {
          this.pos += 1;
          if (token.text !== 'loop') this.analyzeTokens(this.collectStatement());
          this.out.control.push({ func: this.currentFunc(), fromLine: token.line, toLine: token.line, kind: token.text === 'if' ? 'branch' : 'loop' });
          this.parseBlockOrStatement();
          if (token.text === 'if' && this.isIdent('else')) { this.pos += 1; this.parseBlockOrStatement(); }
          continue;
        }
        if (token.text === 'match') {
          this.pos += 1;
          this.analyzeTokens(this.collectStatement());
          if (this.isOp('{')) this.parseMatchArms();
          continue;
        }
      }
      const tokens = this.collectStatement();
      if (tokens.length > 0) this.analyzeTokens(tokens);
    }
  }

  private parseBlockOrStatement(): void {
    if (this.isOp('{')) { this.pos += 1; this.parseStatements(); this.expectOp('}'); return; }
    const tokens = this.collectStatement();
    if (tokens.length > 0) this.analyzeTokens(tokens);
  }

  private parseMatchArms(): void {
    this.expectOp('{');
    while (this.peek() && !this.isOp('}')) {
      let depth = 0;
      while (this.peek()) {
        const token = this.peek() as Token;
        if (depth === 0 && token.kind === 'op' && token.text === '=>') { this.pos += 1; break; }
        if (token.kind === 'op' && (token.text === '(' || token.text === '[' || token.text === '{')) depth += 1;
        if (token.kind === 'op' && (token.text === ')' || token.text === ']' || token.text === '}')) depth -= 1;
        this.pos += 1;
      }
      this.parseBlockOrStatement();
      if (this.isOp(',')) this.pos += 1;
    }
    this.expectOp('}');
  }

  private splitTop(tokens: Token[]): Token[][] {
    const groups: Token[][] = [];
    let current: Token[] = [];
    let depth = 0;
    for (const token of tokens) {
      const op = token.kind === 'op' ? token.text : '';
      if (op.length === 1 && '([{<'.includes(op)) depth += 1;
      if (op.length === 1 && ')]}>'.includes(op)) depth -= 1;
      if (depth === 0 && op === ',') { groups.push(current); current = []; continue; }
      current.push(token);
    }
    if (current.length > 0) groups.push(current);
    return groups;
  }

  private analyzeTokens(tokens: Token[]): RefSet {
    let depth = 0;
    let assignAt = -1;
    for (let i = 0; i < tokens.length; i += 1) {
      const token = tokens[i] as Token;
      if (token.kind !== 'op') continue;
      if ('([{'.includes(token.text)) depth += 1;
      if (')]}'.includes(token.text)) depth -= 1;
      if (depth === 0 && ASSIGN_OPS.has(token.text)) { assignAt = i; break; }
    }
    if (assignAt <= 0) return this.analyzeCalls(tokens);
    const lhs = tokens.slice(0, assignAt);
    const rhs = tokens.slice(assignAt + 1);
    const target = this.chainOf(lhs);
    const value = this.refsOfTokens(rhs);
    if (target !== null) this.out.assigns.push({ func: this.currentFunc(), target, value, line: (tokens[0] as Token).line });
    this.analyzeCalls(rhs);
    return value;
  }

  private chainOf(tokens: Token[]): string | null {
    const parts: string[] = [];
    for (let i = 0; i < tokens.length; i += 1) {
      const token = tokens[i] as Token;
      if (i % 2 === 0) {
        if (token.kind !== 'ident') return null;
        parts.push(token.text);
      } else if (!(token.kind === 'op' && (token.text === '.' || token.text === '::'))) return null;
    }
    return tokens.length % 2 === 1 ? parts.join('.') : null;
  }

  /** Walks a token list, recording every call and returning the symbol references it carries. */
  private analyzeCalls(tokens: Token[]): RefSet {
    const out = emptyRefs();
    let i = 0;
    while (i < tokens.length) {
      const token = tokens[i] as Token;
      if (token.kind !== 'ident') { i += 1; continue; }
      const chain: string[] = [token.text];
      let j = i + 1;
      while (j + 1 < tokens.length && tokens[j]?.kind === 'op' && (tokens[j]?.text === '.' || tokens[j]?.text === '::') && tokens[j + 1]?.kind === 'ident') {
        chain.push((tokens[j + 1] as Token).text);
        j += 2;
      }
      const macro = tokens[j]?.kind === 'op' && tokens[j]?.text === '!' && (tokens[j + 1]?.text === '(' || tokens[j + 1]?.text === '[');
      if (macro) j += 1;
      if (tokens[j]?.kind === 'op' && (tokens[j]?.text === '(' || tokens[j]?.text === '[')) {
        const open = tokens[j]?.text as string;
        const close = open === '(' ? ')' : ']';
        let depth = 1;
        let end = j + 1;
        while (end < tokens.length && depth > 0) {
          const current = tokens[end] as Token;
          if (current.kind === 'op' && current.text === open) depth += 1;
          if (current.kind === 'op' && current.text === close) depth -= 1;
          end += 1;
        }
        const inner = tokens.slice(j + 1, Math.max(j + 1, end - 1));
        const args = this.splitTop(inner).map((arg) => this.refsOfTokens(arg));
        const calleeText = `${chain.join('::')}${macro ? '!' : ''}`;
        const lastSep = Math.max(calleeText.lastIndexOf('.'), calleeText.lastIndexOf('::'));
        const prop = lastSep > 0 ? calleeText.slice(lastSep + (calleeText[lastSep] === ':' ? 2 : 1)) : null;
        const root = lastSep > 0 ? calleeText.slice(0, lastSep) : calleeText;
        const id = `${this.rel}:${token.line}:${calleeText}:${this.out.calls.length}`;
        const call: CallRec = {
          id, caller: this.currentFunc(), calleeText, root, prop,
          file: this.rel, line: token.line, args,
        };
        this.out.calls.push(call);
        out.calls.push(id);
        const sink = this.matcher(calleeText, root, prop);
        if (sink) {
          const merged = args.reduce((acc, arg) => {
            acc.refs.push(...arg.refs);
            acc.calls.push(...arg.calls);
            acc.built = acc.built || arg.built;
            return acc;
          }, emptyRefs());
          this.out.sinks.push({
            id: `sink:${id}`, file: this.rel, func: call.caller, line: call.line,
            kind: sink.kind, cwe: sink.cwe, text: calleeText, args: merged,
            dynamic: this.splitTop(inner).some((arg) => !this.isLiteralTokens(arg)),
          });
        }
        i = end;
        continue;
      }
      if (!KEYWORDS.has(token.text)) {
        const text = chain.join('.');
        const ref = `${this.currentFunc()}::${text}`;
        if (!out.refs.includes(ref)) out.refs.push(ref);
      }
      i = j;
    }
    return out;
  }

  private refsOfTokens(tokens: Token[]): RefSet {
    const out = this.analyzeCalls(tokens);
    for (const token of tokens) {
      if (token.kind === 'ident' && token.text === 'self') {
        const ref = `${this.currentFunc()}::self`;
        if (!out.refs.includes(ref)) out.refs.push(ref);
      }
    }
    return out;
  }

  private isLiteralTokens(tokens: Token[]): boolean {
    for (const token of tokens) {
      if (token.kind === 'number' || token.kind === 'string') continue;
      if (token.kind === 'ident' && (token.text === 'true' || token.text === 'false' || MACRO_NAMES.has(token.text))) continue;
      if (token.kind === 'op' && '[]()!,.-'.includes(token.text)) continue;
      return false;
    }
    return tokens.length > 0;
  }
}

export function parseCairoFile(rel: string, source: string): ParsedFile {
  return new CairoExtractor(rel, source).parse();
}
