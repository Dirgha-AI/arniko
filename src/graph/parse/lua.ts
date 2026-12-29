/**
 * Lua extractor.
 *
 * Same contract as the other extractors: one pass over a tree-sitter AST
 * producing functions, calls with the symbol references in their arguments,
 * assignments, returns and sinks. The grammar is upstream
 * (`@tree-sitter-grammars/tree-sitter-lua`, MIT).
 *
 * A Lua file's body is its entry, and `arg` is the command line. A table is the
 * only namespace: `function M.run(cmd)` defines `M.run`, `function M:run(cmd)`
 * defines `M:run` with `self` as its first parameter, and a call binds to the
 * function whose qualified name it spells. `os.execute` and `io.popen` are
 * command sinks, `load`/`loadstring`/`dofile`/`loadfile` execute text, `os.remove`
 * and `os.rename` write, `io.open` is a read or a write by its mode, and
 * `io.read`/`io.lines` are stdin sources.
 *
 * Nothing here decides a finding's state. The extractor produces structure; the
 * tracer walks it, and the contract caps a graph path at `reachable`.
 */

import { createSinkMatcher, SINK_CWE, type SinkMatch } from '../sinks.js';
import { isSourceCall } from '../sources.js';
import { getParser, hasErrorDeep, type TsNode } from '../languages.js';
import type { CallRec, FuncRec, ParamRec, ParsedFile, RefSet } from '../types.js';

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

export class LuaExtractor {
  private readonly out: ParsedFile;
  private readonly scopes: Scope[] = [];
  private matcherFn: ((callee: string, root: string, prop: string | null) => SinkMatch | null) | null = null;

  constructor(
    private readonly rel: string,
    private readonly source: string,
  ) {
    this.out = {
      path: rel,
      lang: 'lua',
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
    this.matcherFn ??= createSinkMatcher({ lang: 'lua', imports: this.out.imports });
    return this.matcherFn(callee, root, prop);
  }

  async parse(): Promise<ParsedFile> {
    const parser = await getParser('lua');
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
      case 'function_declaration':
        this.recordFunction(node);
        return;
      case 'function_call':
        this.recordCall(node);
        return;
      case 'assignment_statement':
        this.recordAssign(node);
        return;
      case 'return_statement':
        this.recordReturn(node);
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

  private recordFunction(node: TsNode): void {
    const nameNode = node.namedChildren.find(
      (child) => child.type !== 'parameters' && child.type !== 'block' && child.type !== 'comment',
    );
    const paramsNode = node.namedChildren.find((child) => child.type === 'parameters');
    const body = node.namedChildren.find((child) => child.type === 'block');
    if (!nameNode || !body) return;
    const qname = text(nameNode);
    const name = qname.split(/[.:]/).pop() ?? qname;
    const isMethod = nameNode.type === 'method_index_expression';
    const params: ParamRec[] = [];
    if (isMethod) params.push({ name: 'self', index: 0, line: line(node) });
    for (const child of paramsNode?.namedChildren ?? []) {
      if (child.type === 'identifier') params.push({ name: text(child), index: params.length, line: line(child) });
    }
    const id = `${this.rel}:${qname}:${line(node)}`;
    const fn: FuncRec = {
      id,
      file: this.rel,
      qname,
      name,
      kind: isMethod ? 'method' : 'function',
      startLine: line(node),
      endLine: node.endPosition.row + 1,
      params,
      exported: true,
      async: false,
      decorators: [],
    };
    this.out.functions.push(fn);
    this.scopes.push({ funcId: id, locals: new Set() });
    for (const child of body.namedChildren) this.walk(child);
    this.scopes.pop();
  }

  /**
   * A bracket callee is a table lookup: `H["run"]` names `H.run` exactly, while
   * `H[k]` is a key the file does not spell, so the call stays open.
   */
  private calleeOf(callee: TsNode): { text: string; dynamic: boolean } {
    if (callee.type !== 'bracket_index_expression') return { text: text(callee), dynamic: false };
    const table = callee.childForFieldName('table');
    const field = callee.childForFieldName('field');
    const key =
      field?.type === 'string'
        ? field.namedChildren.find((child) => child.type === 'string_content')?.text
        : undefined;
    if (table && key !== undefined && /^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) {
      const base = this.calleeOf(table);
      return { text: `${base.text}.${key}`, dynamic: base.dynamic };
    }
    return { text: text(callee), dynamic: true };
  }

  private recordCall(node: TsNode): CallRec | null {
    const callee = node.namedChildren.find((child) => child.type !== 'arguments' && child.type !== 'comment');
    const argsNode = node.namedChildren.find((child) => child.type === 'arguments');
    if (!callee) return null;
    const resolved = this.calleeOf(callee);
    const calleeText = resolved.text;
    const sep = calleeText.includes(':') ? ':' : '.';
    const parts = calleeText.split(sep);
    const prop = parts.length > 1 ? (parts[parts.length - 1] ?? null) : null;
    const root = parts.length > 1 ? parts.slice(0, -1).join(sep) : calleeText;
    const argNodes = argsNode?.namedChildren.filter((child) => child.type !== 'comment') ?? [];
    const args = argNodes.map((arg) => this.refsOf(arg));
    const id = `${this.rel}:${line(node)}:${calleeText}:${this.out.calls.length}`;
    const source = isSourceCall('lua', calleeText);
    const call: CallRec = {
      id,
      caller: this.currentFunc(),
      calleeText,
      root,
      prop,
      file: this.rel,
      line: line(node),
      args,
      source: source || undefined,
      ...(resolved.dynamic ? { dynamic: true } : {}),
    };
    this.out.calls.push(call);
    if (source && !this.out.sources.some((entry) => entry.func === call.caller && entry.root === calleeText)) {
      this.out.sources.push({ func: call.caller, kind: 'stdin', root: calleeText, line: call.line });
    }
    const sink = this.sinkFor(calleeText, argNodes);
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
        func: call.caller,
        line: call.line,
        kind: sink.kind,
        cwe: sink.cwe,
        text: calleeText,
        args: merged,
        dynamic: dangerous.some((arg) => !this.isLiteralNode(arg)),
      });
    }
    return call;
  }

  /** `io.open` is a read or a write by its mode argument. */
  private sinkFor(calleeText: string, argNodes: TsNode[]): SinkMatch | null {
    const matched = this.matcher(calleeText, calleeText, null);
    if (!matched || calleeText !== 'io.open') return matched;
    const modeNode = argNodes[1];
    if (!modeNode) return matched;
    const mode = text(modeNode);
    if (/^["']/.test(mode)) {
      return /[wa+]/.test(mode) ? { kind: 'fs_write', cwe: SINK_CWE.fs_write } : matched;
    }
    return { kind: 'fs_write', cwe: SINK_CWE.fs_write };
  }

  private recordAssign(node: TsNode): void {
    const varsNode = node.namedChildren.find((child) => child.type === 'variable_list');
    const exprsNode = node.namedChildren.find((child) => child.type === 'expression_list');
    if (!varsNode) return;
    const targets = varsNode.namedChildren.filter((child) => child.type !== 'comment');
    const exprs = exprsNode?.namedChildren.filter((child) => child.type !== 'comment') ?? [];
    const values = exprs.map((expr) => this.refsOf(expr));
    targets.forEach((targetNode, index) => {
      const value = values[index] ?? (values.length === 1 ? values[0] : undefined);
      if (!value) return;
      const target = text(targetNode);
      this.out.assigns.push({ func: this.currentFunc(), target, value, line: line(node) });
      if (targetNode.type === 'identifier') this.scopes[this.scopes.length - 1]?.locals.add(target);
      this.recordRequire(targetNode, exprs[index] ?? (exprs.length === 1 ? exprs[0] : undefined));
    });
  }

  /** `local M = require("a")` names the module `a` as `M`. */
  private recordRequire(targetNode: TsNode, expr: TsNode | undefined): void {
    if (!expr || expr.type !== 'function_call' || targetNode.type !== 'identifier') return;
    const callee = expr.namedChildren.find((child) => child.type !== 'arguments' && child.type !== 'comment');
    if (!callee || text(callee) !== 'require') return;
    const arg =
      expr.namedChildren.find((child) => child.type === 'arguments')?.namedChildren.find((child) => child.type !== 'comment') ??
      expr.namedChildren.find((child) => child.type === 'string');
    if (!arg || arg.type !== 'string') return;
    const source = arg.namedChildren.find((child) => child.type === 'string_content')?.text;
    if (!source) return;
    const local = text(targetNode);
    this.out.imports.push({ source, names: [{ imported: 'default', local }], namespace: local, line: line(expr) });
  }

  private recordReturn(node: TsNode): void {
    const exprs = node.namedChildren.find((child) => child.type === 'expression_list');
    const value: RefSet = { refs: [], calls: [], built: false };
    for (const expr of exprs?.namedChildren ?? []) this.mergeRefs(value, this.refsOf(expr));
    this.out.returns.push({ func: this.currentFunc(), value, line: line(node) });
  }

  private isLiteralNode(node: TsNode): boolean {
    if (node.type === 'string' || node.type === 'number' || node.type === 'nil' || node.type === 'true' || node.type === 'false') {
      return true;
    }
    if (node.type === 'binary_expression') return node.namedChildren.every((child) => this.isLiteralNode(child));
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
      case 'dot_index_expression':
      case 'method_index_expression': {
        const ref = `${this.currentFunc()}::${text(node)}`;
        if (!out.refs.includes(ref)) out.refs.push(ref);
        return;
      }
      case 'bracket_index_expression': {
        // `arg[1]` is an element of `arg`, the way Python's `sys.argv[1]` is
        // recorded as `sys.argv[...]`: the container is the value that carries
        // the taint, and the index is not a value path of its own.
        const base = node.namedChildren[0];
        const ref = `${this.currentFunc()}::${base ? text(base) : text(node)}[...]`;
        if (!out.refs.includes(ref)) out.refs.push(ref);
        return;
      }
      case 'function_call': {
        const call = this.recordCall(node);
        if (call && !out.calls.includes(call.id)) out.calls.push(call.id);
        return;
      }
      case 'binary_expression': {
        if (node.children.some((child) => child.type === '..')) out.built = true;
        for (const child of node.namedChildren) this.collectRefs(child, out);
        return;
      }
      default:
        for (const child of node.namedChildren) this.collectRefs(child, out);
    }
  }
}

export async function parseLuaFile(rel: string, source: string): Promise<ParsedFile> {
  const extractor = new LuaExtractor(rel, source);
  return extractor.parse();
}
