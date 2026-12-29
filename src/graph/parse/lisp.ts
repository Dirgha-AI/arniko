/**
 * Common Lisp extractor.
 *
 * Same contract as the other extractors: one pass over a tree-sitter AST
 * producing functions, calls with the symbol references in their arguments,
 * assignments and sinks. The grammar is upstream (`tree-sitter-commonlisp`,
 * MIT, 0.4.1), a Common Lisp adaptation of the Clojure grammar.
 *
 * Lisp has no statement syntax: every form is a list whose head names the
 * operator. `(defun run (cmd) ...)` defines, `(run x)` calls, `(setf q v)`
 * assigns, and a quoted form is data. Macros cannot be enumerated, so the core
 * binding and clause forms are read by name and any other head is the call its
 * syntax says it is. The extractor produces structure; the tracer walks it.
 */

import { createSinkMatcher, SINK_CWE, type SinkMatch } from '../sinks.js';
import { isSourceCall } from '../sources.js';
import { getParser, hasErrorDeep, type TsNode } from '../languages.js';
import type { CallRec, FuncRec, ParamRec, ParsedFile, RefSet } from '../types.js';

/** Heads that define a function rather than call one. */
const DEFINITION_HEADS = new Set(['defun', 'defmacro', 'defmethod', 'defgeneric']);

/** Forms whose arguments are evaluated expressions and call nothing themselves. */
const SPECIAL_HEADS = new Set([
  'if', 'when', 'unless', 'and', 'or', 'progn', 'prog1', 'prog2', 'locally', 'tagbody', 'go',
  'unwind-protect', 'ignore-errors', 'eval-when', 'catch', 'throw', 'declaim', 'proclaim', 'declare',
  'defpackage', 'in-package', 'defclass', 'defstruct', 'deftype', 'define-condition', 'do', 'do*', 'prog', 'prog*',
]);

/** Assignment heads. `setf` and `setq` take target/value pairs. */
const ASSIGNMENT_HEADS = new Set(['setf', 'setq', 'psetf', 'defparameter', 'defvar', 'defconstant']);

/** Binding forms and the shape each one's first argument has. */
const LET_HEADS = new Set(['let', 'let*']);
const LOOP_HEADS = new Set(['dolist', 'dotimes']);
const CLAUSE_HEADS = new Set(['cond', 'case', 'ecase', 'ccase', 'typecase', 'etypecase', 'ctypecase', 'handler-case', 'restart-case']);

/** Symbols a Common Lisp program reads its command line from. */
const ARGV_SYMBOLS = new Set([
  'uiop:command-line-arguments',
  'uiop:*command-line-arguments*',
  'sb-ext:*posix-argv*',
  'ext:*posix-argv*',
  '*posix-argv*',
  'command-line-arguments',
]);

interface Scope {
  funcId: string;
}

function line(node: TsNode): number {
  return node.startPosition.row + 1;
}

function text(node: TsNode): string {
  return node.text;
}

function named(node: TsNode): TsNode[] {
  return node.namedChildren.filter((child) => child.type !== 'comment');
}

function headOf(list: TsNode): TsNode | null {
  const first = named(list)[0];
  return first && (first.type === 'sym_lit' || first.type === 'package_lit') ? first : null;
}

function splitCallee(callee: string): { root: string; prop: string | null } {
  const match = /^(.+?)(:{1,2})([^:]+)$/.exec(callee);
  return match ? { root: match[1] ?? callee, prop: match[3] ?? null } : { root: callee, prop: null };
}

function leafName(head: string): string {
  return head.split(/:+/).pop() ?? head;
}



function isLiteral(node: TsNode): boolean {
  if (['str_lit', 'num_lit', 'nil_lit', 'char_lit', 'complex_num_lit', 'fancy_literal', 'path_lit', 'kwd_lit', 'quoting_lit'].includes(node.type)) {
    return true;
  }
  return node.type === 'sym_lit' && text(node) === 't';
}

export class LispExtractor {
  private readonly out: ParsedFile;
  private readonly scopes: Scope[] = [];
  private matcherFn: ((callee: string, root: string, prop: string | null) => SinkMatch | null) | null = null;

  constructor(
    private readonly rel: string,
    private readonly source: string,
  ) {
    this.out = {
      path: rel,
      lang: 'lisp',
      sha: '',
      lines: source.split('\n').length,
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

  private matcher(callee: string, root: string, prop: string | null): SinkMatch | null {
    this.matcherFn ??= createSinkMatcher({ lang: 'lisp', imports: this.out.imports });
    return this.matcherFn(callee, root, prop);
  }

  async parse(): Promise<ParsedFile> {
    const parser = await getParser('lisp');
    const root = parser.parse(this.source).rootNode;
    this.out.functions.push({
      id: `${this.rel}:__module:1`,
      file: this.rel,
      qname: '__module',
      name: '__module',
      kind: 'module',
      startLine: 1,
      endLine: root.endPosition.row + 1,
      params: [],
      exported: true,
      async: false,
      decorators: [],
    });
    // Loading or compiling a file runs its top-level forms. That is a start,
    // not a command line: the file's arguments are not this module's.
    this.out.console.push({ line: 1, kind: 'script', handlerId: `${this.rel}:__module:1`, detail: 'file body' });
    this.scopes.push({ funcId: `${this.rel}:__module:1` });
    this.walk(root);
    this.scopes.pop();
    if (hasErrorDeep(root)) this.out.parseError = 'syntax errors present';
    return this.out;
  }

  private currentFunc(): string {
    return this.scopes[this.scopes.length - 1]?.funcId ?? `${this.rel}:__module:1`;
  }
  private walk(node: TsNode): void {
    if (node.type === 'defun') {
      this.recordDefinition(node);
      return;
    }
    if (node.type === 'loop_macro') this.out.control.push({ func: this.currentFunc(), fromLine: line(node), toLine: node.endPosition.row + 1, kind: 'loop' });
    else if (node.type === 'list_lit' && this.recordForm(node)) return;
    for (const child of node.namedChildren) this.walk(child);
  }
  private recordDefinition(node: TsNode): void {
    const header = named(node).find((child) => child.type === 'defun_header');
    if (!header) return;
    const keywordNode = named(header).find((child) => child.type === 'defun_keyword');
    const keyword = keywordNode ? text(keywordNode) : 'defun';
    if (keyword === 'defgeneric') return;
    const headerChildren = named(header).filter((child) => child.type !== 'defun_keyword');
    const nameNode = headerChildren.find((child) => child.type === 'sym_lit');
    const params = this.paramsOf(headerChildren.find((child) => child.type === 'list_lit'));
    const body = named(node).filter((child) => child.type !== 'defun_header');
    const at = line(node);

    if (keyword === 'lambda' || !nameNode) {
      const qname = `<lambda@L${at}>`;
      const id = `${this.rel}:${qname}:${at}`;
      this.out.functions.push({ id, file: this.rel, qname, name: qname, kind: 'function', startLine: at, endLine: node.endPosition.row + 1, params, exported: false, async: false, decorators: [] });
      this.out.callbacks.push({ caller: this.currentFunc(), callee: id, line: at });
      this.scopes.push({ funcId: id });
      for (const child of body) this.walk(child);
      this.scopes.pop();
      return;
    }
    const qname = text(nameNode);
    const id = `${this.rel}:${qname}:${at}`;
    this.out.functions.push({
      id, file: this.rel, qname, name: leafName(qname),
      kind: keyword === 'defmethod' ? 'method' : 'function',
      startLine: at, endLine: node.endPosition.row + 1, params,
      exported: true, async: false, decorators: [],
    });
    this.scopes.push({ funcId: id });
    for (const child of body) this.walk(child);
    this.scopes.pop();
  }
  private paramsOf(node: TsNode | undefined): ParamRec[] {
    const params: ParamRec[] = [];
    for (const child of node ? named(node) : []) {
      const source = child.type === 'list_lit' ? named(child)[0] : child;
      if (!source || source.type !== 'sym_lit') continue;
      const name = text(source);
      if (!name.startsWith('&')) params.push({ name, index: params.length, line: line(source) });
    }
    return params;
  }
  private recordForm(list: TsNode): boolean {
    const head = headOf(list);
    if (!head) return false;
    const callee = text(head);
    const leaf = leafName(callee);
    const args = named(list).slice(1);

    if (leaf === 'quote') return true;
    if (leaf === 'function') {
      if (args[0]?.type === 'defun') this.recordDefinition(args[0]);
      return true;
    }
    if (DEFINITION_HEADS.has(leaf)) return true;
    if (ASSIGNMENT_HEADS.has(leaf)) {
      this.recordAssignment(list, leaf, args);
      return true;
    }
    if (LET_HEADS.has(leaf)) {
      for (const binding of args[0] ? named(args[0]) : []) {
        const [target, ...values] = named(binding);
        if (target?.type !== 'sym_lit') continue;
        const value: RefSet = { refs: [], calls: [], built: false };
        for (const expr of values) this.mergeRefs(value, this.refsOf(expr));
        this.out.assigns.push({ func: this.currentFunc(), target: text(target), value, line: line(list) });
      }
      for (const child of args.slice(1)) this.walk(child);
      return true;
    }
    if (LOOP_HEADS.has(leaf)) {
      this.recordLoop(list, args);
      return true;
    }
    if (leaf === 'with-open-file') {
      this.recordWithOpenFile(args);
      return true;
    }
    if (CLAUSE_HEADS.has(leaf)) {
      this.out.control.push({ func: this.currentFunc(), fromLine: line(list), toLine: list.endPosition.row + 1, kind: 'branch' });
      for (const clause of args) {
        if (clause.type === 'list_lit') for (const child of named(clause).slice(1)) this.walk(child);
        else this.walk(clause);
      }
      return true;
    }
    if (leaf === 'if' || leaf === 'when' || leaf === 'unless') {
      this.out.control.push({ func: this.currentFunc(), fromLine: line(list), toLine: list.endPosition.row + 1, kind: 'branch' });
      for (const child of args) this.walk(child);
      return true;
    }
    if (leaf === 'block' || leaf === 'the' || leaf === 'with-slots' || leaf === 'with-accessors') {
      for (const child of args.slice(1)) this.walk(child);
      return true;
    }
    if (SPECIAL_HEADS.has(leaf)) {
      for (const child of args) this.walk(child);
      return true;
    }
    this.recordCall(list);
    return true;
  }

  private recordCall(list: TsNode): CallRec | null {
    const items = named(list);
    const head = items[0];
    if (!head || (head.type !== 'sym_lit' && head.type !== 'package_lit')) return null;
    let calleeText = text(head);
    let argNodes = items.slice(1);

    // `(funcall #'run x)` runs `run`; the function is named, not carried by a
    // value, so the call is recorded against it and its arguments keep position.
    if ((calleeText === 'funcall' || calleeText === 'apply') && argNodes[0]?.type === 'var_quoting_lit') {
      const namedFn = named(argNodes[0]).find((child) => child.type === 'sym_lit');
      if (namedFn) {
        calleeText = text(namedFn);
        argNodes = argNodes.slice(1);
      }
    }
    const { root, prop } = splitCallee(calleeText);
    const args = argNodes.map((arg) => this.refsOf(arg));
    const id = `${this.rel}:${line(list)}:${calleeText}:${this.out.calls.length}`;
    const source = isSourceCall('lisp', calleeText);
    const call: CallRec = {
      id, caller: this.currentFunc(), calleeText, root, prop, file: this.rel, line: line(list), args,
      source: source || undefined,
    };
    this.out.calls.push(call);

    if (source && !this.out.sources.some((entry) => entry.func === call.caller && entry.root === calleeText)) {
      this.out.sources.push({ func: call.caller, kind: 'stdin', root: calleeText, line: call.line });
    }
    const sink = this.sinkFor(calleeText, root, argNodes);
    if (sink) {
      const positions = sink.valueArgs ?? argNodes.map((_, index) => index);
      const merged: RefSet = { refs: [], calls: [], built: false };
      for (const index of positions) {
        const arg = args[index];
        if (arg) this.mergeRefs(merged, arg);
      }
      const dangerous = positions.map((index) => argNodes[index]).filter((arg): arg is TsNode => arg !== undefined);
      this.out.sinks.push({
        id: `sink:${id}`, file: this.rel, func: call.caller, line: call.line,
        kind: sink.kind, cwe: sink.cwe, text: calleeText, args: merged,
        dynamic: dangerous.some((arg) => !isLiteral(arg)),
      });
    }
    return call;
  }
  private sinkFor(calleeText: string, root: string, argNodes: TsNode[]): SinkMatch | null {
    const matched = this.matcher(calleeText, root, null);
    if (!matched || leafName(calleeText) !== 'open') return matched;
    const direction = this.directionOf(argNodes);
    return direction === 'output' || direction === 'io' ? { kind: 'fs_write', cwe: SINK_CWE.fs_write } : matched;
  }

  private directionOf(nodes: TsNode[]): string | null {
    for (let index = 0; index < nodes.length; index++) {
      const node = nodes[index];
      if (node?.type !== 'kwd_lit' || text(node).replace(/^:/, '') !== 'direction') continue;
      const value = nodes[index + 1];
      return value?.type === 'kwd_lit' ? text(value).replace(/^:/, '') : null;
    }
    return null;
  }
  private recordWithOpenFile(args: TsNode[]): void {
    const binding = args[0];
    if (binding?.type === 'list_lit') {
      const parts = named(binding);
      const [stream, path] = parts;
      if (stream?.type === 'sym_lit' && path) {
        const value = this.refsOf(path);
        this.out.assigns.push({ func: this.currentFunc(), target: text(stream), value, line: line(binding) });
        const write = ['output', 'io'].includes(this.directionOf(parts) ?? '');
        this.out.sinks.push({
          id: `sink:${this.rel}:${line(binding)}:with-open-file`, file: this.rel, func: this.currentFunc(),
          line: line(binding), kind: write ? 'fs_write' : 'fs_read',
          cwe: write ? SINK_CWE.fs_write : SINK_CWE.fs_read,
          text: 'with-open-file', args: value, dynamic: !isLiteral(path),
        });
      }
    }
    for (const child of args.slice(1)) this.walk(child);
  }
  private recordAssignment(list: TsNode, leaf: string, args: TsNode[]): void {
    if (leaf === 'defparameter' || leaf === 'defvar' || leaf === 'defconstant') {
      const [target, value] = args;
      if (target?.type === 'sym_lit' && value) {
        this.out.assigns.push({ func: this.currentFunc(), target: text(target), value: this.refsOf(value), line: line(list) });
      }
      return;
    }
    for (let index = 0; index + 1 < args.length; index += 2) {
      const [target, value] = [args[index], args[index + 1]];
      if (target && value) this.out.assigns.push({ func: this.currentFunc(), target: text(target), value: this.refsOf(value), line: line(list) });
    }
  }
      private recordLoop(list: TsNode, args: TsNode[]): void {
    const target = args[0] ? named(args[0])[0] : undefined;
    const valueNode = args[1];
    if (target?.type === 'sym_lit' && valueNode) {
      this.out.assigns.push({ func: this.currentFunc(), target: text(target), value: this.refsOf(valueNode), line: line(list) });
    }
    this.out.control.push({ func: this.currentFunc(), fromLine: line(list), toLine: list.endPosition.row + 1, kind: 'loop' });
    for (const child of args.slice(2)) this.walk(child);
  }

  private mergeRefs(into: RefSet, from: RefSet): void {
    into.refs.push(...from.refs);
    into.calls.push(...from.calls);
    if (from.built) into.built = true;
  }
  private refsOf(node: TsNode): RefSet {
    const out: RefSet = { refs: [], calls: [], built: false };
    this.collectRefs(node, out);
    return out;
  }
  private collectRefs(node: TsNode, out: RefSet): void {
    switch (node.type) {
      case 'sym_lit':
      case 'package_lit': {
        const name = text(node);
        if (node.type === 'sym_lit' && name === 't') return;
        const ref = `${this.currentFunc()}::${name}`;
        if (!out.refs.includes(ref)) out.refs.push(ref);
        if (ARGV_SYMBOLS.has(name) && !this.out.sources.some((entry) => entry.func === this.currentFunc() && entry.root === name)) {
          this.out.sources.push({ func: this.currentFunc(), kind: 'cli', root: name, line: line(node) });
        }
        return;
      }
      case 'var_quoting_lit':
        // A function name is not a value path; it is recorded as `fnArgs`.
        return;
      case 'quoting_lit':
        // `'run` and `'(a b)` are data the program wrote, not a value read.
        return;
      case 'defun':
        // A `lambda` handed to a call is still a function whose body runs.
        this.recordDefinition(node);
        return;
      case 'list_lit': {
        const head = headOf(node);
        const leaf = head ? leafName(text(head)) : null;
        if (head && leaf && !SPECIAL_HEADS.has(leaf) && !DEFINITION_HEADS.has(leaf) && !ASSIGNMENT_HEADS.has(leaf) &&
          !LET_HEADS.has(leaf) && !LOOP_HEADS.has(leaf) && !CLAUSE_HEADS.has(leaf) &&
          leaf !== 'quote' && leaf !== 'function' && leaf !== 'with-open-file' && leaf !== 'the' && leaf !== 'block' && leaf !== 'with-slots' && leaf !== 'with-accessors') {
          const call = this.recordCall(node);
          if (call && !out.calls.includes(call.id)) out.calls.push(call.id);
          return;
        }
        for (const child of node.namedChildren) this.collectRefs(child, out);
        return;
      }
      default:
        for (const child of node.namedChildren) this.collectRefs(child, out);
    }
  }
}

export async function parseLispFile(rel: string, source: string): Promise<ParsedFile> {
  return new LispExtractor(rel, source).parse();
}
