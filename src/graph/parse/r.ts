/**
 * R extractor.
 *
 * Same contract as the other extractors: one pass over a tree-sitter AST
 * producing functions, calls with the symbol references in their arguments,
 * assignments, returns and sinks. The grammar is upstream
 * (`@davisvaughan/tree-sitter-r`, MIT, r-lib).
 *
 * An R script's body is its entry, and `commandArgs` is the command line. A
 * function is an assignment whose right-hand side is a `function` definition,
 * so `run <- function(cmd)` defines `run`; a literal handed to a call
 * (`lapply(xs, function(x) ...)`) is recorded as an anonymous function and as a
 * callback of the caller. A call binds to the function whose name it spells.
 * `system`/`system2`/`shell` are command sinks, `eval`/`source` execute text,
 * `readRDS`/`load` deserialise, `file` is a read or a write by its `open`
 * argument, and `commandArgs`/`readline`/`scan` are stdin sources. A call whose
 * function expression is not a name — `get("f")(x)`, `fns[[1]](x)` — is a
 * dynamic call.
 *
 * Nothing here decides a finding's state. The extractor produces structure; the
 * tracer walks it, and the contract caps a graph path at `reachable`.
 */

import { createSinkMatcher, SINK_CWE, type SinkMatch } from '../sinks.js';
import { isSourceCall } from '../sources.js';
import { getParser, hasErrorDeep, type TsNode } from '../languages.js';
import type { CallRec, FuncRec, ParsedFile, ParamRec, RefSet } from '../types.js';

const ASSIGNMENT_OPERATORS = new Set(['<-', '<<-', '=', '->', '->>', ':=']);

/** Calls whose result is a string built from their arguments, not a literal. */
const BUILT_CALLS = new Set(['paste', 'paste0', 'sprintf', 'format', 'glue', 'str_c']);

const LITERAL_TYPES = new Set([
  'string',
  'integer',
  'float',
  'complex',
  'true',
  'false',
  'null',
  'na',
  'nan',
  'inf',
]);

interface Scope {
  funcId: string;
  locals: Set<string>;
}

function line(node: TsNode): number {
  return node.startPosition.row + 1;
}

function text(node: TsNode): string {
  return node.text;
}

function assignmentOperator(node: TsNode): string | null {
  for (const child of node.children) {
    if (ASSIGNMENT_OPERATORS.has(child.type)) return child.type;
  }
  return null;
}

export class RExtractor {
  private readonly out: ParsedFile;
  private readonly scopes: Scope[] = [];
  private matcherFn: ((callee: string, root: string, prop: string | null) => SinkMatch | null) | null = null;

  constructor(
    private readonly rel: string,
    private readonly source: string,
  ) {
    this.out = {
      path: rel,
      lang: 'r',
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
    this.matcherFn ??= createSinkMatcher({ lang: 'r', imports: this.out.imports });
    return this.matcherFn(callee, root, prop);
  }

  async parse(): Promise<ParsedFile> {
    const parser = await getParser('r');
    const tree = parser.parse(this.source);
    const root = tree.rootNode;
    const moduleId = this.moduleFunction(root);
    this.scopes.push({ funcId: moduleId, locals: new Set() });
    this.walk(root);
    this.scopes.pop();
    if (hasErrorDeep(root)) this.out.parseError = 'syntax errors present';
    return this.out;
  }

  private currentFunc(): string {
    return this.scopes[this.scopes.length - 1]?.funcId ?? `${this.rel}:__module:1`;
  }

  private moduleFunction(root: TsNode): string {
    const id = `${this.rel}:__module:1`;
    this.out.functions.push({
      id,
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
    this.out.console.push({ line: 1, kind: 'argv', handlerId: id, detail: 'script body' });
    return id;
  }

  private walk(node: TsNode): void {
    switch (node.type) {
      case 'binary_operator':
        if (this.recordAssignment(node)) return;
        break;
      case 'function_definition':
        this.recordFunction(node, `<anon@${line(node)}>`, 'function');
        return;
      case 'call':
        this.recordCall(node);
        return;
      case 'if_statement':
      case 'for_statement':
      case 'while_statement':
      case 'repeat_statement':
        this.out.control.push({
          func: this.currentFunc(),
          fromLine: line(node),
          toLine: node.endPosition.row + 1,
          kind: node.type === 'if_statement' ? 'branch' : 'loop',
        });
        break;
      default:
        break;
    }
    for (const child of node.namedChildren) this.walk(child);
  }

  /**
   * A named function is an assignment, not a declaration: `run <- function(x)`
   * and `run = function(x)` both define `run`, and `function -> run` assigns it
   * in the other direction. When the right-hand side is a literal the record is
   * a function, not an assignment whose value is a function.
   */
  private recordAssignment(node: TsNode): boolean {
    const operator = assignmentOperator(node);
    if (!operator) return false;
    const lhs = node.childForFieldName('lhs');
    const rhs = node.childForFieldName('rhs');
    if (!lhs || !rhs) return false;
    const target = operator === '->' || operator === '->>' ? rhs : lhs;
    const value = operator === '->' || operator === '->>' ? lhs : rhs;
    const targetText = text(target);
    if (value.type === 'function_definition') {
      this.recordFunction(value, targetText, 'function');
      this.scopes[this.scopes.length - 1]?.locals.add(targetText);
      return true;
    }
    const refs = this.refsOf(value);
    this.out.assigns.push({ func: this.currentFunc(), target: targetText, value: refs, line: line(node) });
    if (target.type === 'identifier') this.scopes[this.scopes.length - 1]?.locals.add(targetText);
    return true;
  }

  private recordFunction(node: TsNode, qname: string, kind: FuncRec['kind']): FuncRec {
    const paramsNode = node.childForFieldName('parameters');
    const body = node.childForFieldName('body');
    const params: ParamRec[] = [];
    for (const child of paramsNode?.namedChildren ?? []) {
      if (child.type !== 'parameter') continue;
      const nameNode = child.childForFieldName('name');
      if (nameNode) params.push({ name: text(nameNode), index: params.length, line: line(child) });
    }
    const name = qname.split(/[$@:]/).pop() ?? qname;
    const id = `${this.rel}:${qname}:${line(node)}`;
    const fn: FuncRec = {
      id,
      file: this.rel,
      qname,
      name,
      kind,
      startLine: line(node),
      endLine: node.endPosition.row + 1,
      params,
      exported: true,
      async: false,
      decorators: [],
    };
    this.out.functions.push(fn);
    this.scopes.push({ funcId: id, locals: new Set() });
    if (body) this.walk(body);
    this.scopes.pop();
    return fn;
  }

  /** The name a call runs, and whether the site names it by a value instead. */
  private calleeOf(node: TsNode): { text: string; root: string; prop: string | null; dynamic: boolean } {
    if (node.type === 'identifier') {
      const name = text(node);
      return { text: name, root: name, prop: null, dynamic: name === 'do.call' };
    }
    if (node.type === 'namespace_operator' || node.type === 'extract_operator') {
      const lhs = node.childForFieldName('lhs');
      const rhs = node.childForFieldName('rhs');
      const root = lhs ? text(lhs) : text(node);
      const prop = rhs ? text(rhs) : null;
      return { text: text(node), root, prop, dynamic: false };
    }
    return { text: text(node), root: text(node), prop: null, dynamic: true };
  }

  private argumentValue(argument: TsNode): TsNode {
    return argument.childForFieldName('value') ?? argument;
  }

  private recordCall(node: TsNode): CallRec | null {
    const fnNode = node.childForFieldName('function');
    if (!fnNode) return null;
    const argsNode = node.childForFieldName('arguments');
    const argNodes = (argsNode?.namedChildren ?? []).filter((child) => child.type === 'argument');
    const resolved = this.calleeOf(fnNode);
    const calleeText = resolved.text;
    const caller = this.currentFunc();
    const args = argNodes.map((arg) => this.refsOf(this.argumentValue(arg)));
    const id = `${this.rel}:${line(node)}:${calleeText}:${this.out.calls.length}`;
    const source = isSourceCall('r', calleeText);
    const call: CallRec = {
      id,
      caller,
      calleeText,
      root: resolved.root,
      prop: resolved.prop,
      file: this.rel,
      line: line(node),
      args,
      source: source || undefined,
      ...(resolved.dynamic ? { dynamic: true } : {}),
    };

    const closureArgs: Array<{ index: number; id: string }> = [];
    argNodes.forEach((arg, index) => {
      const value = this.argumentValue(arg);
      if (value.type !== 'function_definition') return;
      const closure = this.recordFunction(value, `<anon@${line(value)}>`, 'function');
      closureArgs.push({ index, id: closure.id });
      this.out.callbacks.push({ caller, callee: closure.id, line: call.line });
    });
    if (closureArgs.length > 0) call.closureArgs = closureArgs;

    this.out.calls.push(call);
    if (source && !this.out.sources.some((entry) => entry.func === caller && entry.root === calleeText)) {
      this.out.sources.push({ func: caller, kind: 'stdin', root: calleeText, line: call.line });
    }

    const bare = calleeText.replace(/^(?:base|utils|DBI|httr|curl)::/, '');
    if (bare === 'return') {
      const value: RefSet = { refs: [], calls: [], built: false };
      for (const arg of args) this.mergeRefs(value, arg);
      this.out.returns.push({ func: caller, value, line: call.line });
    }

    const sink = this.sinkFor(calleeText, bare, argNodes);
    if (sink) {
      const positions = sink.valueArgs ?? argNodes.map((_, index) => index);
      const merged: RefSet = { refs: [], calls: [], built: false };
      for (const index of positions) {
        const arg = args[index];
        if (arg) this.mergeRefs(merged, arg);
      }
      const dangerous = positions.map((index) => argNodes[index]).filter((arg): arg is TsNode => arg !== undefined);
      this.out.sinks.push({
        id: `sink:${id}`,
        file: this.rel,
        func: caller,
        line: call.line,
        kind: sink.kind,
        cwe: sink.cwe,
        text: calleeText,
        args: merged,
        dynamic: dangerous.some((arg) => !this.isLiteralNode(this.argumentValue(arg))),
      });
    }
    return call;
  }

  /** `file` is a read or a write by its `open` argument. */
  private sinkFor(calleeText: string, bare: string, argNodes: TsNode[]): SinkMatch | null {
    const matched = this.matcher(calleeText, calleeText, null);
    if (!matched || bare !== 'file') return matched;
    const openNode =
      argNodes.find((arg) => text(arg).startsWith('open')) ??
      argNodes[1];
    if (!openNode) return matched;
    const mode = text(this.argumentValue(openNode));
    if (/^["']/.test(mode)) {
      return /[wa+]/.test(mode) ? { kind: 'fs_write', cwe: SINK_CWE.fs_write } : matched;
    }
    return { kind: 'fs_write', cwe: SINK_CWE.fs_write };
  }

  private isLiteralNode(node: TsNode): boolean {
    if (LITERAL_TYPES.has(node.type)) return true;
    if (node.type === 'parenthesized_expression') {
      const body = node.childForFieldName('body');
      return body ? this.isLiteralNode(body) : false;
    }
    if (node.type === 'binary_operator' && !assignmentOperator(node)) {
      return node.namedChildren.every((child) => this.isLiteralNode(child));
    }
    return false;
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
      case 'identifier':
      case 'namespace_operator':
      case 'extract_operator': {
        const ref = `${this.currentFunc()}::${text(node)}`;
        if (!out.refs.includes(ref)) out.refs.push(ref);
        return;
      }
      case 'subset':
      case 'subset2': {
        // `args[1]` is an element of `args`, the way Lua's `arg[1]` is: the
        // container carries the taint and the index is not a value path.
        const base = node.childForFieldName('function') ?? node.namedChildren[0];
        const ref = `${this.currentFunc()}::${base ? text(base) : text(node)}[...]`;
        if (!out.refs.includes(ref)) out.refs.push(ref);
        return;
      }
      case 'call': {
        const call = this.recordCall(node);
        if (!call) return;
        if (!out.calls.includes(call.id)) out.calls.push(call.id);
        const bare = call.calleeText.replace(/^(?:base|utils)::/, '');
        if (!BUILT_CALLS.has(bare)) return;
        // `paste("echo", args[1])` is a string built from its arguments, so the
        // result carries their values. Without this the only R idiom for
        // composing a command would reach the sink as an opaque library value.
        let carries = false;
        for (const arg of call.args) {
          this.mergeRefs(out, arg);
          if (arg.refs.length > 0 || arg.calls.length > 0) carries = true;
        }
        if (carries) out.built = true;
        return;
      }
      case 'function_definition':
        // A literal in an argument is recorded by the call that receives it;
        // its body is not part of the enclosing function's value path.
        return;
      default:
        for (const child of node.namedChildren) this.collectRefs(child, out);
    }
  }
}

export async function parseRFile(rel: string, source: string): Promise<ParsedFile> {
  const extractor = new RExtractor(rel, source);
  return extractor.parse();
}
