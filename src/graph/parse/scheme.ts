/**
 * Scheme extractor.
 *
 * Same contract as the other extractors: one pass over a tree-sitter AST
 * producing functions, calls with the symbol references in their arguments,
 * assignments, returns and sinks. The grammar is upstream (`tree-sitter-wasm`
 * 2.0.5, MIT, the `scheme` WebAssembly grammar), read through
 * `web-tree-sitter` so nothing compiles at install time.
 *
 * A Scheme file is a sequence of forms. `(define (run cmd) ...)` and
 * `(define run (lambda (cmd) ...))` define functions, `(define-library (demo
 * lib) ...)` names the file's library and records its `import` clauses, and a
 * list whose head is a symbol outside the special forms is a call. A list whose
 * head is not a symbol is a call through a value: `((car fns) arg)` names
 * nothing at the call site. `let`, `let*`, `letrec`, named `let`, `do` and
 * `let-values` bindings are assignments, and so is `set!`. `(command-line)` is
 * the process argv, `(read-line)` and `(read-char)` read stdin, and
 * `(system ...)` runs a command.
 *
 * A quoted form is data, not code: `'(system "ls")` is not a call. A macro's
 * own syntax is not modelled: its template is skipped, and no function is
 * invented for it.
 */

import { createSinkMatcher, type SinkMatch } from '../sinks.js';
import { isSourceCall } from '../sources.js';
import { getParser, hasErrorDeep, type TsNode } from '../languages.js';
import type { CallRec, ParamRec, ParsedFile, RefSet } from '../types.js';

const DEFINE_FORMS = new Set(['define', 'define-values', 'define-library']);
const BINDING_FORMS = new Set(['let', 'let*', 'letrec', 'letrec*', 'let-values', 'let*-values', 'do']);
const IMPORT_FORMS = new Set(['import', 'use-modules', 'require']);
/** Macro definitions are templates rather than runtime code. */
const SKIP_FORMS = new Set([
  'define-syntax', 'let-syntax', 'letrec-syntax', 'syntax-rules', 'syntax-case', 'define-record-type', 'struct',
]);
/** Heads that are syntax rather than a call; their arguments are still walked. */
const SPECIAL_FORMS = new Set([
  'if', 'cond', 'case', 'when', 'unless', 'begin', 'and', 'or', 'lambda', 'case-lambda', 'quote', 'quasiquote',
  'unquote', 'unquote-splicing', 'set!', 'export', 'provide', 'else', '=>', 'try', 'catch', 'finally', 'guard',
  'parameterize', 'define-syntax', 'let-syntax', 'letrec-syntax', 'syntax-rules', 'syntax-case',
]);
const LITERALS = new Set(['string', 'number', 'boolean', 'character', 'keyword']);

const line = (node: TsNode): number => node.startPosition.row + 1;
const text = (node: TsNode): string => node.text;

function unquote(raw: string): string {
  return raw.replace(/^["']|["']$/g, '');
}

function libraryName(node: TsNode): string {
  const parts = node.namedChildren.map((child) => text(child));
  return parts.length > 0 ? parts.join(' ') : text(node);
}

export class SchemeExtractor {
  private readonly out: ParsedFile;
  private readonly scopes: string[] = [];
  private matcherFn: ((callee: string, root: string, prop: string | null) => SinkMatch | null) | null = null;

  constructor(
    private readonly rel: string,
    private readonly source: string,
  ) {
    this.out = {
      path: rel, lang: 'scm', sha: '', lines: source.split('\n').length,
      imports: [], functions: [], classes: [], calls: [], assigns: [], returns: [], sinks: [],
      control: [], routes: [], sources: [], console: [], callbacks: [],
    };
  }

  private matcher(callee: string, root: string, prop: string | null): SinkMatch | null {
    this.matcherFn ??= createSinkMatcher({ lang: 'scm', imports: this.out.imports });
    return this.matcherFn(callee, root, prop);
  }

  async parse(): Promise<ParsedFile> {
    const tree = (await getParser('scm')).parse(this.source);
    const root = tree.rootNode;
    const id = `${this.rel}:__module:1`;
    this.out.functions.push({
      id, file: this.rel, qname: '__module', name: '__module', kind: 'module',
      startLine: 1, endLine: root.endPosition.row + 1, params: [], exported: true, async: false, decorators: [],
    });
    this.out.console.push({ line: 1, kind: 'argv', handlerId: id, detail: 'script body' });
    this.scopes.push(id);
    this.walk(root);
    this.scopes.pop();
    if (hasErrorDeep(root)) this.out.parseError = 'syntax errors present';
    return this.out;
  }

  private currentFunc(): string {
    return this.scopes[this.scopes.length - 1] ?? `${this.rel}:__module:1`;
  }

  private walk(node: TsNode): void {
    if (node.type !== 'list') {
      for (const child of node.namedChildren) this.walk(child);
      return;
    }
    const children = node.namedChildren;
    const head = children[0];
    const headText = head?.type === 'symbol' ? head.text : null;
    if (headText === 'define' || headText === 'define-values') {
      this.recordDefine(node, headText);
      return;
    }
    if (headText === 'define-library') {
      this.recordLibrary(node);
      return;
    }
    if (headText && IMPORT_FORMS.has(headText)) {
      this.recordImport(node);
      return;
    }
    if (headText === 'load') {
      const target = children[1];
      if (target?.type === 'string') {
        this.out.imports.push({ source: unquote(text(target)), names: [], line: line(node) });
      }
      this.recordCall(node);
      return;
    }
    if (headText === 'quote' || headText === 'quasiquote') return;
    if (headText && SKIP_FORMS.has(headText)) return;
    if (headText && BINDING_FORMS.has(headText)) {
      this.recordBindings(node, headText);
      return;
    }
    if (headText === 'set!') {
      this.recordSet(node);
      return;
    }
    if (headText === 'case') {
      this.recordCase(node);
      return;
    }
    if (headText === 'cond') {
      for (const clause of children.slice(1)) {
        if (clause.type === 'list') for (const form of clause.namedChildren) this.walk(form);
      }
      return;
    }
    if (headText === 'lambda' || headText === 'case-lambda') {
      const forms = headText === 'lambda'
        ? children.slice(2)
        : children.slice(1).flatMap((clause) => (clause.type === 'list' ? clause.namedChildren.slice(1) : []));
      for (const form of forms) this.walk(form);
      return;
    }
    if (headText && SPECIAL_FORMS.has(headText)) {
      for (const child of children.slice(1)) this.walk(child);
      return;
    }
    if (headText) this.recordCall(node);
    else this.recordDynamicCall(node);
  }

  private paramsOf(paramsNode: TsNode | undefined): ParamRec[] {
    const params: ParamRec[] = [];
    if (!paramsNode) return params;
    if (paramsNode.type === 'symbol') {
      return [{ name: paramsNode.text, index: 0, line: line(paramsNode) }];
    }
    for (const child of paramsNode.namedChildren) {
      if (child.type !== 'symbol' || child.text === '.') continue;
      params.push({ name: child.text, index: params.length, line: line(child) });
    }
    return params;
  }

  private addFunction(id: string, name: string, node: TsNode, paramsNode: TsNode | undefined, forms: TsNode[]): void {
    this.out.functions.push({
      id, file: this.rel, qname: name, name, kind: 'function',
      startLine: line(node), endLine: node.endPosition.row + 1,
      params: this.paramsOf(paramsNode), exported: true, async: false, decorators: [],
    });
    this.scopes.push(id);
    for (const form of forms) this.walk(form);
    this.scopes.pop();
  }

  private recordDefine(node: TsNode, headText: string): void {
    const children = node.namedChildren;
    const target = children[1];
    if (!target) return;
    if (headText === 'define-values') {
      const expr = children[2];
      const value = expr ? this.refsOf(expr) : { refs: [], calls: [], built: false };
      if (target.type === 'list') {
        for (const name of target.namedChildren) {
          if (name.type === 'symbol') this.out.assigns.push({ func: this.currentFunc(), target: name.text, value, line: line(node) });
        }
      }
      return;
    }
    if (target.type === 'list') {
      const nameNode = target.namedChildren[0];
      if (nameNode?.type !== 'symbol') {
        for (const form of children.slice(2)) this.walk(form);
        return;
      }
      const name = nameNode.text;
      this.addFunction(`${this.rel}:${name}:${line(node)}`, name, node, target.namedChildren[1], children.slice(2));
      return;
    }
    if (target.type !== 'symbol') {
      for (const form of children.slice(2)) this.walk(form);
      return;
    }
    const name = target.text;
    const expr = children.slice(2).find((child) => child.type !== 'comment');
    const lambdaHead = expr?.type === 'list' && expr.namedChildren[0]?.type === 'symbol' ? expr.namedChildren[0].text : null;
    if (expr && (lambdaHead === 'lambda' || lambdaHead === 'case-lambda')) {
      let paramsNode: TsNode | undefined = expr.namedChildren[1];
      let forms = expr.namedChildren.slice(2);
      if (lambdaHead === 'case-lambda') {
        const first = expr.namedChildren[1];
        paramsNode = first?.namedChildren[0];
        forms = expr.namedChildren.slice(1).flatMap((clause) => clause.namedChildren.slice(1));
      }
      this.addFunction(`${this.rel}:${name}:${line(node)}`, name, node, paramsNode, forms);
      return;
    }
    if (expr) {
      this.out.assigns.push({ func: this.currentFunc(), target: name, value: this.refsOf(expr), line: line(node) });
    }
  }

  private recordLibrary(node: TsNode): void {
    const children = node.namedChildren;
    const nameNode = children[1];
    if (nameNode?.type === 'list') this.out.pkg = libraryName(nameNode);
    for (const clause of children.slice(2)) {
      if (clause.type !== 'list') continue;
      const kind = clause.namedChildren[0]?.type === 'symbol' ? clause.namedChildren[0].text : '';
      if (kind === 'import') {
        this.recordImport(clause);
      } else if (kind === 'begin') {
        for (const form of clause.namedChildren.slice(1)) this.walk(form);
      }
    }
  }

  private recordImport(node: TsNode): void {
    for (const spec of node.namedChildren.slice(1)) {
      if (spec.type === 'list') {
        this.out.imports.push({ source: libraryName(spec), names: [], line: line(spec) });
      } else if (spec.type === 'symbol' || spec.type === 'string') {
        this.out.imports.push({ source: unquote(text(spec)), names: [], line: line(spec) });
      }
    }
  }

  private recordBindings(node: TsNode, headText: string): void {
    const children = node.namedChildren;
    if (headText === 'do') {
      const bindings = children[1];
      for (const binding of bindings?.type === 'list' ? bindings.namedChildren : []) {
        if (binding.type !== 'list') continue;
        const target = binding.namedChildren[0];
        const init = binding.namedChildren[1];
        const step = binding.namedChildren[2];
        if (target?.type !== 'symbol') continue;
        const value: RefSet = init ? this.refsOf(init) : { refs: [], calls: [], built: false };
        this.out.assigns.push({ func: this.currentFunc(), target: target.text, value, line: line(binding) });
        if (step) this.walk(step);
      }
      for (const form of children.slice(2)) this.walk(form);
      return;
    }
    let index = 1;
    if (children[1]?.type === 'symbol') index = 2;
    const bindings = children[index];
    if (bindings?.type === 'list') {
      for (const binding of bindings.namedChildren) {
        if (binding.type !== 'list') continue;
        const target = binding.namedChildren[0];
        const init = binding.namedChildren[1];
        const value: RefSet = init ? this.refsOf(init) : { refs: [], calls: [], built: false };
        if (target?.type === 'symbol') {
          this.out.assigns.push({ func: this.currentFunc(), target: target.text, value, line: line(binding) });
        } else if (target?.type === 'list') {
          for (const name of target.namedChildren) {
            if (name.type === 'symbol') this.out.assigns.push({ func: this.currentFunc(), target: name.text, value, line: line(binding) });
          }
        }
      }
    }
    for (const form of children.slice(index + 1)) this.walk(form);
  }

  private recordSet(node: TsNode): void {
    const target = node.namedChildren[1];
    const value = node.namedChildren[2];
    if (target?.type !== 'symbol') return;
    const refs: RefSet = value ? this.refsOf(value) : { refs: [], calls: [], built: false };
    this.out.assigns.push({ func: this.currentFunc(), target: target.text, value: refs, line: line(node) });
  }

  /** `(case x ((1) (system "one")) (else ...))`: a clause's datum is data, not a call. */
  private recordCase(node: TsNode): void {
    const children = node.namedChildren;
    const key = children[1];
    if (key) this.refsOf(key);
    for (const clause of children.slice(2)) {
      if (clause.type !== 'list') continue;
      for (const form of clause.namedChildren.slice(1)) this.walk(form);
    }
  }

  private recordCall(node: TsNode): CallRec | null {
    const children = node.namedChildren;
    const head = children[0];
    if (head?.type !== 'symbol') return null;
    const calleeText = head.text;
    const argNodes = children.slice(1);
    const args = argNodes.map((arg) => this.refsOf(arg));
    const id = `${this.rel}:${line(node)}:${calleeText}:${this.out.calls.length}`;
    const source = isSourceCall('scm', calleeText);
    const call: CallRec = {
      id, caller: this.currentFunc(), calleeText, root: calleeText, prop: null,
      file: this.rel, line: line(node), args, source: source || undefined,
    };
    this.out.calls.push(call);
    if (source && !this.out.sources.some((entry) => entry.func === call.caller && entry.root === calleeText)) {
      this.out.sources.push({ func: call.caller, kind: 'stdin', root: calleeText, line: call.line });
    }
    const sink = this.matcher(calleeText, calleeText, null);
    if (sink) {
      const positions = sink.valueArgs ?? argNodes.map((_, index) => index);
      const merged: RefSet = { refs: [], calls: [], built: false };
      for (const index of positions) {
        const arg = args[index];
        if (!arg) continue;
        merged.refs.push(...arg.refs);
        merged.calls.push(...arg.calls);
        if (arg.built) merged.built = true;
      }
      const dangerous = positions.map((index) => argNodes[index]).filter((arg): arg is TsNode => arg !== undefined);
      this.out.sinks.push({
        id: `sink:${id}`, file: this.rel, func: call.caller, line: call.line,
        kind: sink.kind, cwe: sink.cwe, text: calleeText, args: merged,
        dynamic: dangerous.some((arg) => !this.isLiteralNode(arg)),
      });
    }
    return call;
  }

  /** `((car fns) arg)` names no function at the call site: the callee is a value. */
  private recordDynamicCall(node: TsNode): CallRec | null {
    const children = node.namedChildren;
    const head = children[0];
    if (!head) return null;
    const calleeText = text(head).slice(0, 80);
    const call: CallRec = {
      id: `${this.rel}:${line(node)}:${calleeText}:${this.out.calls.length}`,
      caller: this.currentFunc(), calleeText, root: calleeText, prop: null,
      file: this.rel, line: line(node),
      args: [this.refsOf(head), ...children.slice(1).map((arg) => this.refsOf(arg))],
      dynamic: true,
    };
    this.out.calls.push(call);
    return call;
  }

  private isLiteralNode(node: TsNode): boolean {
    if (LITERALS.has(node.type) || node.type === 'quote') return true;
    return node.type === 'list' && node.namedChildren[0]?.type === 'symbol' && node.namedChildren[0].text === 'quote';
  }

  private refsOf(node: TsNode): RefSet {
    const out: RefSet = { refs: [], calls: [], built: false };
    this.collectRefs(node, out);
    return out;
  }

  private collectRefs(node: TsNode, out: RefSet): void {
    if (node.type === 'symbol') {
      const name = text(node);
      if (name === '&' || name === '.') return;
      const ref = `${this.currentFunc()}::${name}`;
      if (!out.refs.includes(ref)) out.refs.push(ref);
      return;
    }
    if (LITERALS.has(node.type) || node.type === 'quote' || node.type === 'quasiquote') return;
    if (node.type === 'list') {
      const head = node.namedChildren[0];
      if (head?.type === 'symbol') {
        const headText = head.text;
        const callHead =
          !SPECIAL_FORMS.has(headText) && !DEFINE_FORMS.has(headText) && !BINDING_FORMS.has(headText) &&
          !IMPORT_FORMS.has(headText) && !SKIP_FORMS.has(headText) && headText !== 'load';
        if (callHead) {
          const call = this.recordCall(node);
          if (call && !out.calls.includes(call.id)) out.calls.push(call.id);
          return;
        }
        for (const child of node.namedChildren.slice(1)) this.collectRefs(child, out);
        return;
      }
      const call = this.recordDynamicCall(node);
      if (call && !out.calls.includes(call.id)) out.calls.push(call.id);
      return;
    }
    for (const child of node.namedChildren) this.collectRefs(child, out);
  }
}

export async function parseSchemeFile(rel: string, source: string): Promise<ParsedFile> {
  const extractor = new SchemeExtractor(rel, source);
  return extractor.parse();
}
