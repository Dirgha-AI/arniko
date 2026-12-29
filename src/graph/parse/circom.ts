/**
 * Deterministic native Circom ParsedFile boundary.
 *
 * A conservative reader for declarations, component construction and local
 * value edges, not a Circom compiler. It does not instantiate parameters,
 * validate constraints, infer entries, or claim nonlocal dataflow or taint.
 * Unsupported syntax fails the entire file instead of emitting a partial pass.
 */
import type { CallRec, FuncRec, ParsedFile, ParamRec, RefSet } from '../types.js';

interface Token { text: string; start: number; end: number; line: number }
const REFERENCE = /^[A-Za-z_]\w*$/;
const KEYWORDS = new Set('assert component else for function if include input let log main output parallel pragma public return signal template var'.split(' '));
const NUMBER = /^(?:0[xX][0-9A-Fa-f]+|[0-9]+)$/;
const ASSIGN = new Set(['=', '<-', '<--', '<==', '==>', '-->', '===', '+=', '-=', '*=', '/=']);
const PUNCTUATION = '(){}[];,.:?~+-*/%<>=!&|^';
const OPERATORS = ['<--', '<==', '==>', '-->', '===', '<=', '>=', '<<', '>>', '**', '++', '--', '&&', '||', '+=', '-=', '*=', '/=', '==', '!=', '<-'];
const INFIX = new Set([...ASSIGN, '+', '-', '*', '/', '%', '**', '<', '>', '<=', '>=', '==', '!=', '&&', '||', '&', '|', '^', '<<', '>>']);
const UNARY = new Set(['+', '-', '!', '~', '++', '--']);
type Pair = [number, number];

class CircomError extends Error {
  constructor(readonly line: number, detail: string) { super(detail); }
}

/** Single-pass lexer: no regular expression is run over the whole document. */
function lex(source: string): Token[] {
  const out: Token[] = [];
  let line = 1;
  let cursor = 0;
  const countLines = (text: string): void => { line += text.split('\n').length - 1; };
  while (cursor < source.length) {
    const char = source[cursor] ?? '';
    if (/\s/.test(char)) { countLines(char); cursor++; continue; }
    if (source.startsWith('//', cursor)) {
      const end = source.indexOf('\n', cursor + 2);
      if (end < 0) break;
      cursor = end;
      continue;
    }
    if (source.startsWith('/*', cursor)) {
      const end = source.indexOf('*/', cursor + 2);
      if (end < 0) throw new CircomError(line, 'unterminated comment');
      countLines(source.slice(cursor, end + 2));
      cursor = end + 2;
      continue;
    }
    const start = cursor;
    const startLine = line;
    if (char === '"') {
      cursor++;
      while (cursor < source.length && !['"', '\n', '\r'].includes(source[cursor] ?? '')) {
        cursor += source[cursor] === '\\' ? 2 : 1;
      }
      if (source[cursor] !== '"') throw new CircomError(line, 'unterminated string');
      cursor++;
    } else if (/[A-Za-z_]/.test(char)) {
      cursor++;
      while (/[A-Za-z0-9_]/.test(source[cursor] ?? '')) cursor++;
    } else if (/\d/.test(char)) {
      if (char === '0' && /[xX]/.test(source[cursor + 1] ?? '')) {
        cursor += 2;
        if (!/[\da-fA-F]/.test(source[cursor] ?? '')) throw new CircomError(line, 'hex literal needs digits');
        while (/[\da-fA-F]/.test(source[cursor] ?? '')) cursor++;
        if (/[A-Za-z0-9_]/.test(source[cursor] ?? '')) throw new CircomError(line, 'invalid hexadecimal literal');
      } else {
        cursor++;
        while (/\d/.test(source[cursor] ?? '')) cursor++;
        if (/[A-Za-z0-9_]/.test(source[cursor] ?? '')) throw new CircomError(line, 'invalid decimal literal');
      }
    } else {
      const operator = OPERATORS.find((candidate) => source.startsWith(candidate, cursor));
      if (operator) cursor += operator.length;
      else if (PUNCTUATION.includes(char)) cursor++;
      else throw new CircomError(line, `unsupported character ${JSON.stringify(char)}`);
    }
    out.push({ text: source.slice(start, cursor), start, end: cursor, line: startLine });
  }
  return out;
}

export class CircomExtractor {
  private readonly out: ParsedFile;
  private readonly tokens: Token[];
  private readonly moduleId: string;
  private readonly callAt = new Map<number, string>();
  private readonly callSpans = new Map<string, { callee: { start: number; end: number }; args: { start: number; end: number }[] }>();

  constructor(rel: string, private readonly source: string) {
    this.tokens = lex(source);
    this.moduleId = `${rel}:__module:1`;
    this.out = {
      path: rel, lang: 'circom', sha: '', lines: source.split('\n').length,
      imports: [], functions: [], classes: [], calls: [], assigns: [], returns: [],
      sinks: [], control: [], routes: [], sources: [], console: [], callbacks: [],
    };
    // Top-level component wiring has a caller, but is not a scan entry point.
    this.out.functions.push({
      id: this.moduleId, file: rel, qname: '__module', name: '__module', kind: 'module',
      startLine: 1, endLine: this.out.lines, params: [], exported: false, async: false, decorators: [],
    });
  }

  parse(): ParsedFile {
    if (this.tokens.length === 0) this.fail(0, 'empty input has no Circom declaration');
    this.sequence(0, this.tokens.length, this.moduleId, true);
    return this.out;
  }

  private at(index: number): string { return this.tokens[index]?.text ?? ''; }
  private line(index: number): number { return this.tokens[index]?.line ?? 1; }
  private fail(index: number, detail: string): never { throw new CircomError(this.line(index), detail); }

  private span(from: number, to: number): { start: number; end: number } {
    const first = this.tokens[from];
    const last = this.tokens[to - 1];
    if (from >= to || !first || !last) this.fail(from, 'empty source span');
    return { start: first.start, end: last.end };
  }

  /** Native call spans for source-boundary comparison; not persisted record fields. */
  callSourceSpans(callId: string): { callee: { start: number; end: number }; args: { start: number; end: number }[] } | undefined {
    return this.callSpans.get(callId);
  }

  /** Return the token after the matching close; validate every nested pair. */
  private matching(index: number, open = '(', close = ')'): number {
    if (this.at(index) !== open) this.fail(index, `expected ${open}`);
    const closing = new Map([['(', ')'], ['[', ']'], ['{', '}']]);
    const stack = [close];
    for (let i = index + 1; i < this.tokens.length; i++) {
      const token = this.at(i);
      const nested = closing.get(token);
      if (nested) stack.push(nested);
      else if ([')', ']', '}'].includes(token)) {
        if (stack.pop() !== token) this.fail(i, 'mismatched delimiter');
        if (stack.length === 0) return i + 1;
      }
    }
    return this.fail(index, `missing ${close}`);
  }

  /** Exact UTF-16 source offsets for the span, including comments and spaces. */
  private expression(from: number, to: number, allowDeclaration = false): string {
    const first = this.tokens[from];
    const last = this.tokens[to - 1];
    if (from >= to || !first || !last) this.fail(from, 'empty expression');
    if (allowDeclaration && ['var', 'let'].includes(this.at(from))) from++;
    let operand = false;
    let ternary = 0;
    let i = from;
    while (i < to) {
      const token = this.at(i);
      if (['(', '[', '{'].includes(token)) {
        if (operand && token === '{') this.fail(i, 'invalid expression');
        const end = this.matching(i, token, token === '(' ? ')' : token === '[' ? ']' : '}');
        if (end > to) this.fail(i, 'unterminated expression');
        if ((end === i + 2 && (!operand || token === '[')) || (!operand && token !== '(')) this.fail(i, 'invalid expression');
        if (operand && token === '(') {
          for (const [start, stop] of this.parts(i + 1, end - 1)) this.expression(start, stop);
        } else if (end > i + 2) this.expression(i + 1, end - 1);
        operand = true;
        i = end;
        continue;
      }
      if ([')', ']', '}'].includes(token)) this.fail(i, 'unexpected delimiter');
      if (!operand) {
        if (NUMBER.test(token) || REFERENCE.test(token) || token.startsWith('"')) operand = true;
        else if (!UNARY.has(token)) this.fail(i, 'expected an operand');
      } else if (['++', '--'].includes(token)) {
        // Postfix increment and decrement leave a complete operand.
      } else if (token === '?') {
        ternary++;
        operand = false;
      } else if (token === ':') {
        if (ternary === 0) this.fail(i, 'unmatched ternary colon');
        ternary--;
        operand = false;
      } else if (token === ';') {
        operand = false; // A for header's three expressions are scanned as one span.
      } else if (INFIX.has(token)) {
        operand = false;
      } else if (token === '.' && (REFERENCE.test(this.at(i + 1)) || (NUMBER.test(this.at(i - 1)) && NUMBER.test(this.at(i + 1))))) {
        i++; // Member suffixes and a pragma's dotted integer version.
      } else this.fail(i, 'invalid expression sequence');
      i++;
    }
    if (!operand) this.fail(to, 'incomplete expression');
    if (ternary !== 0) this.fail(from, 'incomplete ternary expression');
    return this.source.slice(first.start, last.end);
  }

  private parts(from: number, to: number, separator = ','): Pair[] {
    if (from === to) return [];
    const out: Pair[] = [];
    let start = from;
    let i = from;
    while (i < to) {
      const token = this.at(i);
      if (['(', '[', '{'].includes(token)) {
        const end = this.matching(i, token, token === '(' ? ')' : token === '[' ? ']' : '}');
        if (end > to) this.fail(i, 'unterminated argument or declaration');
        i = end;
      } else {
        if (token === separator) {
          if (start === i) this.fail(i, 'empty list member');
          out.push([start, i]); start = i + 1;
        }
        i++;
      }
    }
    if (start === to) this.fail(start - 1, 'trailing comma is unsupported');
    out.push([start, to]);
    return out;
  }

  /** References are scoped exactly as other native function record readers do. */
  private values(from: number, to: number, func: string): RefSet {
    const refs: string[] = [];
    const calls: string[] = [];
    for (const [position, id] of this.callAt) {
      if (position >= from && position < to) calls.push(id);
    }
    const add = (name: string): void => {
      const ref = `${func}::${name}`;
      if (!refs.includes(ref)) refs.push(ref);
    };
    let i = from;
    while (i < to) {
      if (this.callAt.has(i) || !REFERENCE.test(this.at(i))) { i++; continue; }
      let name = this.at(i);
      let next = i + 1;
      const indexRefs: string[] = [];
      const array = (open: number): number => {
        const end = this.matching(open, '[', ']');
        if (end <= to) {
          for (const ref of this.values(open + 1, end - 1, func).refs) indexRefs.push(ref.slice(func.length + 2));
          name += '[...]';
          return end;
        }
        return open + 1;
      };
      while (this.at(next) === '[' || (this.at(next) === '.' && REFERENCE.test(this.at(next + 1)))) {
        if (this.at(next) === '[') {
          next = array(next);
        } else {
          name += `.${this.at(next + 1)}`;
          next += 2;
        }
      }
      if (!KEYWORDS.has(name) && !this.callAt.has(next)) add(name);
      for (const ref of indexRefs) add(ref);
      i = next;
    }
    return { refs, calls };
  }

  /** Descend into an argument exactly once, not again in the outer scanner. */
  private callsIn(from: number, to: number, func: string): void {
    let i = from;
    while (i < to) {
      if (!REFERENCE.test(this.at(i))) { i++; continue; }
      let nameEnd = i + 1;
      while (this.at(nameEnd) === '.' && REFERENCE.test(this.at(nameEnd + 1))) nameEnd += 2;
      if (this.at(nameEnd) !== '(') { i++; continue; }
      if (nameEnd !== i + 1 || this.at(i - 1) === '.') this.fail(i, 'qualified calls are outside the declared subset');
      const close = this.matching(nameEnd);
      if (close > to) this.fail(nameEnd, 'unterminated call arguments');
      this.call(i, nameEnd, func);
      i = close;
    }
  }

  private call(nameIndex: number, parens: number, func: string): void {
    const calleeText = this.expression(nameIndex, parens);
    const callee = this.span(nameIndex, parens);
    const close = this.matching(parens);
    const spans = this.parts(parens + 1, close - 1);
    for (const [from, to] of spans) { this.expression(from, to); this.callsIn(from, to, func); }
    const args = spans.map(([from, to]) => this.values(from, to, func));
    const argSpans = spans.map(([from, to]) => this.span(from, to));
    const dot = calleeText.lastIndexOf('.');
    const call: CallRec = {
      id: `${this.out.path}:${this.line(nameIndex)}:${calleeText}:${this.out.calls.length}`,
      caller: func, calleeText, root: dot < 0 ? calleeText : calleeText.slice(0, dot),
      prop: dot < 0 ? null : calleeText.slice(dot + 1), dynamic: false, file: this.out.path,
      line: this.line(nameIndex), args,
    };
    this.out.calls.push(call);
    this.callSpans.set(call.id, { callee, args: argSpans });
    this.callAt.set(nameIndex, call.id);
  }

  private assignment(from: number, operator: number, to: number, func: string, target?: string): void {
    this.callsIn(from, operator, func);
    this.expression(operator + 1, to);
    this.callsIn(operator + 1, to, func);
    const reverse = ['-->', '==>'].includes(this.at(operator));
    this.out.assigns.push({
      func, target: target ?? this.expression(reverse ? operator + 1 : from, reverse ? to : operator),
      value: this.values(reverse ? from : operator + 1, reverse ? operator : to, func), line: this.line(from),
    });
  }

  private statement(from: number, to: number, func: string): void {
    if (from === to) return;
    const first = this.at(from);
    if (first === 'return') {
      this.expression(from + 1, to);
      this.callsIn(from + 1, to, func);
      this.out.returns.push({ func, value: this.values(from + 1, to, func), line: this.line(from) });
      return;
    }
    let start = from;
    let declaration = false;
    let main = false;
    if (first === 'signal') {
      if (func === this.moduleId || func.startsWith(`${this.out.path}#function `)) {
        this.fail(start, 'signal declaration is only valid in a template');
      }
      start += ['input', 'output'].includes(this.at(start + 1)) ? 2 : 1;
      if (this.at(start) === '{') start = this.matching(start, '{', '}');
      declaration = true;
    } else if (first === 'component') {
      start++;
      if (this.at(start) === 'main') {
        main = true;
        start++;
        if (this.at(start) === '{') start = this.matching(start, '{', '}');
      } else declaration = true;
    } else if (['var', 'let'].includes(first)) { start++; declaration = true; }
    for (const [left, right] of this.parts(start, to)) {
      let operator = -1;
      for (let i = left; i < right; i++) {
        const token = this.at(i);
        if (['(', '['].includes(token)) {
          const end = this.matching(i, token, token === '(' ? ')' : ']');
          if (end > right) this.fail(i, 'unterminated statement expression');
          i = end - 1;
        } else if (ASSIGN.has(token)) { operator = i; break; }
      }
      if (operator >= 0) this.assignment(left, operator, right, func, main ? 'main' : undefined);
      else if (declaration) this.out.assigns.push({
        func, target: this.expression(left, right), value: { refs: [], calls: [] }, line: this.line(from),
      });
      else {
        if (!['assert', 'log'].includes(this.at(left))) this.fail(left, 'unsupported statement');
        this.expression(left, right);
      }
      if (operator < 0) this.callsIn(left, right, func);
    }
  }

  private control(from: number, to: number, func: string): number {
    const kind = this.at(from) === 'for' ? 'loop' : 'branch';
    let cursor = from + 1;
    if (this.at(cursor) === '(') {
      const close = this.matching(cursor);
      const header = this.parts(cursor + 1, close - 1, kind === 'loop' ? ';' : ',');
      if (header.length !== (kind === 'loop' ? 3 : 1)) this.fail(cursor, 'invalid control header');
      header.forEach(([start, end], index) => this.expression(start, end, kind === 'loop' && index === 0));
      this.callsIn(cursor + 1, close - 1, func);
      cursor = close;
    } else this.fail(from, 'control condition needs parentheses');
    if (this.at(cursor) !== '{') this.fail(cursor, 'control body needs braces');
    const end = this.matching(cursor, '{', '}');
    if (end > to) this.fail(cursor, 'unterminated control body');
    this.out.control.push({ func, fromLine: this.line(from), toLine: this.line(end - 1), kind });
    this.sequence(cursor + 1, end - 1, func, false);
    if (kind === 'branch' && this.at(end) === 'else') {
      if (this.at(end + 1) === 'if') return end + 1;
      const close = this.matching(end + 1, '{', '}');
      if (close > to) this.fail(end, 'unterminated else');
      this.sequence(end + 2, close - 1, func, false);
      return close;
    }
    return end;
  }

  private declaration(from: number): number {
    const kind = this.at(from);
    let name = from + 1;
    if (kind === 'template' && this.at(name) === 'parallel') name++;
    if (!REFERENCE.test(this.at(name))) this.fail(name, `${kind} needs a name`);
    const paramsClose = this.matching(name + 1);
    const params: ParamRec[] = this.parts(name + 2, paramsClose - 1).map(([start, end], index) => {
      const text = this.expression(start, end).replace(/\s+/g, '');
      if (!/^[A-Za-z_]\w*(?:\[[^\]]+\])*$/.test(text)) this.fail(start, 'unsupported parameter');
      return { name: text, index, line: this.line(start) };
    });
    if (this.at(paramsClose) !== '{') this.fail(paramsClose, `${kind} needs a body`);
    const close = this.matching(paramsClose, '{', '}');
    const id = `${this.out.path}#${kind} ${this.at(name)}:${this.line(from)}`;
    const fn: FuncRec = {
      id, file: this.out.path, qname: this.at(name), name: this.at(name), kind: 'function',
      startLine: this.line(from), endLine: this.line(close - 1), params, exported: false, async: false, decorators: [],
    };
    this.out.functions.push(fn);
    this.sequence(paramsClose + 1, close - 1, id, false);
    return close;
  }

  private sequence(from: number, to: number, func: string, top: boolean): void {
    let cursor = from;
    while (cursor < to) {
      const text = this.at(cursor);
      if (text === 'pragma' && top) {
        if (this.at(cursor + 1) !== 'circom') this.fail(cursor, 'invalid pragma');
        this.expression(cursor + 2, this.terminated(cursor, to));
        cursor = this.terminated(cursor, to) + 1;
      } else if (text === 'include' && top) {
        if (!/^".+"$/.test(this.at(cursor + 1))) this.fail(cursor, 'include needs a string');
        const end = this.terminated(cursor, to);
        if (end !== cursor + 2) this.fail(cursor, 'invalid include');
        this.out.imports.push({ source: this.at(cursor + 1).slice(1, -1), names: [], line: this.line(cursor) });
        cursor = end + 1;
      } else if ((text === 'template' || text === 'function') && top) cursor = this.declaration(cursor);
      else if (['if', 'for'].includes(text) && !top) cursor = this.control(cursor, to, func);
      else {
        if (top && !['component', 'assert', 'log'].includes(text)) this.fail(cursor, 'unsupported top-level syntax');
        const end = this.terminated(cursor, to);
        this.statement(cursor, end, func);
        cursor = end + 1;
      }
    }
  }

  private terminated(from: number, to: number): number {
    let i = from;
    while (i < to) {
      const token = this.at(i);
      if (token === ';') return i;
      if (['(', '[', '{'].includes(token)) {
        const end = this.matching(i, token, token === '(' ? ')' : token === '[' ? ']' : '}');
        if (end > to) this.fail(i, 'unterminated statement');
        i = end;
      } else {
        if ([')', ']', '}'].includes(token)) this.fail(i, 'unbalanced block or missing semicolon');
        i++;
      }
    }
    this.fail(from, 'missing semicolon');
  }
}

export async function parseCircomFile(rel: string, source: string): Promise<ParsedFile> {
  try { return new CircomExtractor(rel, source).parse(); }
  catch (error) {
    // A parse failure discards all partial records and keeps its exact line.
    const line = error instanceof CircomError ? error.line : 1;
    return {
      path: rel, lang: 'circom', sha: '', lines: source.split('\n').length,
      imports: [], functions: [], classes: [], calls: [], assigns: [], returns: [],
      sinks: [], control: [], routes: [], sources: [], console: [], callbacks: [],
      parseError: `circom parse error at line ${line}: ${error instanceof Error ? error.message : 'invalid input'}`,
    };
  }
}
