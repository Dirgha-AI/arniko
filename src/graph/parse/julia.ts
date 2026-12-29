/**
 * Julia extractor.
 *
 * Same contract as the other extractors: one pass over a tree-sitter AST
 * producing functions, calls, assignments, returns, classes and sinks. The
 * grammar is upstream (`tree-sitter-julia`, MIT).
 *
 * A file's body is its entry and `ARGS` is the command line. `function f(x) ...
 * end` and `f(x) = expr` declare a function; a module qualifies it
 * (`Web.run_job`). `run` executes a command, `read`/`open` execute a command
 * handed a backtick literal and read or write a file otherwise, `eval`,
 * `include` and `@eval` execute code, `Downloads.download` and `HTTP.get` make
 * an outbound request, and the SQL clients execute a statement. Nothing here
 * decides a finding's state: the tracer walks the structure, and the contract
 * caps a graph path at `reachable`.
 */

import { createSinkMatcher, SINK_CWE, type SinkMatch } from '../sinks.js';
import { isSourceCall } from '../sources.js';
import { getParser, hasErrorDeep, type TsNode } from '../languages.js';
import type { CallRec, ClassRec, FuncRec, ParamRec, ParsedFile, RefSet } from '../types.js';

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

/** Strip the signature, return-type and `where` wrappers from a signature. */
function unwrapSignature(node: TsNode): TsNode {
  let inner = node;
  while (inner.type === 'signature' || inner.type === 'typed_expression' || inner.type === 'where_expression') {
    const first = inner.namedChildren[0];
    if (!first) break;
    inner = first;
  }
  return inner;
}

export class JuliaExtractor {
  private readonly out: ParsedFile;
  private readonly scopes: Scope[] = [];
  private readonly modules: string[] = [];
  private matcherFn: ((callee: string, root: string, prop: string | null) => SinkMatch | null) | null = null;

  constructor(
    private readonly rel: string,
    private readonly source: string,
  ) {
    this.out = {
      path: rel,
      lang: 'jl',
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
    this.matcherFn ??= createSinkMatcher({ lang: 'jl', imports: this.out.imports });
    return this.matcherFn(callee, root, prop);
  }

  async parse(): Promise<ParsedFile> {
    const parser = await getParser('jl');
    const tree = parser.parse(this.source);
    const root = tree.rootNode;
    const moduleId = `${this.rel}:__module:1`;
    this.out.functions.push({
      id: moduleId,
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
    this.out.console.push({ line: 1, kind: 'argv', handlerId: moduleId, detail: 'script body' });
    this.scopes.push({ funcId: moduleId, locals: new Set() });
    this.walk(root);
    this.scopes.pop();
    if (hasErrorDeep(root)) this.out.parseError = 'syntax errors present';
    return this.out;
  }

  private currentFunc(): string {
    return this.scopes[this.scopes.length - 1]?.funcId ?? `${this.rel}:__module:1`;
  }

  private walk(node: TsNode): void {
    switch (node.type) {
      case 'function_definition':
      case 'macro_definition':
        this.recordFunction(node);
        return;
      case 'module_definition':
        this.recordModule(node);
        return;
      case 'struct_definition':
        this.recordStruct(node);
        return;
      case 'assignment':
        this.recordAssignment(node);
        return;
      case 'let_statement':
        this.recordLet(node);
        return;
      case 'for_statement':
        this.recordFor(node);
        return;
      case 'return_statement':
        this.recordReturn(node);
        return;
      case 'call_expression':
        this.recordCall(node);
        return;
      case 'macrocall_expression':
        this.recordMacroCall(node);
        return;
      case 'if_statement':
        this.recordControl(node, 'branch');
        break;
      case 'while_statement':
        this.recordControl(node, 'loop');
        break;
      case 'try_statement':
        this.recordControl(node, 'try');
        break;
      default:
        break;
    }
    for (const child of node.namedChildren) this.walk(child);
  }

  private recordControl(node: TsNode, kind: 'branch' | 'loop' | 'try'): void {
    this.out.control.push({ func: this.currentFunc(), fromLine: line(node), toLine: node.endPosition.row + 1, kind });
  }

  private recordModule(node: TsNode): void {
    const nameNode = node.childForFieldName('name') ?? node.namedChildren.find((child) => child.type === 'identifier');
    if (!nameNode) return;
    this.modules.push(text(nameNode));
    for (const child of node.namedChildren) if (child !== nameNode) this.walk(child);
    this.modules.pop();
  }

  private recordStruct(node: TsNode): void {
    const head = node.namedChildren.find((child) => child.type === 'type_head') ?? node.namedChildren[0];
    if (!head) return;
    const inner = head.type === 'binary_expression' ? (head.namedChildren[0] ?? head) : head;
    const nameNode = inner.type === 'identifier' ? inner : inner.namedChildren.find((child) => child.type === 'identifier');
    if (!nameNode) return;
    const bases: string[] = [];
    if (head.type === 'binary_expression') {
      const base = head.namedChildren[head.namedChildren.length - 1];
      if (base && base !== inner) bases.push(text(base));
    }
    const rec: ClassRec = { name: text(nameNode), file: this.rel, startLine: line(node), endLine: node.endPosition.row + 1, bases };
    this.out.classes.push(rec);
    for (const child of node.namedChildren) if (child !== head) this.walk(child);
  }

  private recordFunction(node: TsNode): void {
    const signature = node.namedChildren.find((child) => child.type !== 'comment');
    if (!signature) return;
    const head = unwrapSignature(signature);
    let callee: TsNode | undefined;
    let argsNode: TsNode | undefined;
    if (head.type === 'call_expression') {
      callee = head.namedChildren.find((child) => child.type !== 'argument_list' && child.type !== 'comment');
      argsNode = head.namedChildren.find((child) => child.type === 'argument_list');
    } else if (head.type === 'argument_list') {
      argsNode = head;
    } else if (head.type === 'identifier') {
      callee = head;
    }
    const raw = callee ? text(callee) : `<anon@L${line(node)}>`;
    const name = node.type === 'macro_definition' ? `@${raw}` : raw;
    const body = node.namedChildren.filter((child) => child !== signature && child.type !== 'comment');
    this.declareFunction(node, name, argsNode, body);
  }

  /** `f(x) = expr` declares a function with the same parameters as the long form. */
  private recordShortFunction(signature: TsNode, body: TsNode, node: TsNode): void {
    const callee = signature.namedChildren.find((child) => child.type !== 'argument_list' && child.type !== 'comment');
    const argsNode = signature.namedChildren.find((child) => child.type === 'argument_list');
    if (!callee) return;
    this.declareFunction(node, text(callee), argsNode, [body]);
  }

  private declareFunction(node: TsNode, name: string, argsNode: TsNode | undefined, body: TsNode[]): void {
    const qname = [...this.modules, name].join('.');
    const params = this.paramsOf(argsNode);
    const id = `${this.rel}:${qname}:${line(node)}`;
    this.out.functions.push({
      id,
      file: this.rel,
      qname,
      name: name.split('.').pop() ?? name,
      kind: 'function',
      startLine: line(node),
      endLine: node.endPosition.row + 1,
      params,
      exported: this.scopes.length === 1,
      async: false,
      decorators: [],
    });
    this.scopes.push({ funcId: id, locals: new Set(params.map((param) => param.name)) });
    for (const child of body) this.walk(child);
    this.scopes.pop();
  }

  private paramsOf(argsNode: TsNode | undefined): ParamRec[] {
    const params: ParamRec[] = [];
    for (const child of argsNode?.namedChildren ?? []) {
      if (child.type === 'comment') continue;
      const typed = child.type === 'typed_expression';
      const first = typed || child.type === 'named_argument' || child.type === 'splat_expression'
        ? child.namedChildren[0]
        : child.type === 'identifier' ? child : undefined;
      if (first?.type !== 'identifier') continue;
      const param: ParamRec = { name: text(first), index: params.length, line: line(child) };
      if (typed && child.namedChildren[1]) param.type = text(child.namedChildren[1] as TsNode);
      params.push(param);
    }
    return params;
  }

  private recordAssignment(node: TsNode): void {
    const named = node.namedChildren.filter((child) => child.type !== 'comment');
    const leftRaw = named[0];
    const right = named[named.length - 1];
    if (!leftRaw || !right || leftRaw === right) return;
    const left = unwrapSignature(leftRaw);
    if (left.type === 'call_expression') {
      this.recordShortFunction(left, right, node);
      return;
    }
    const target = text(leftRaw).trim();
    this.out.assigns.push({ func: this.currentFunc(), target, value: this.refsOf(right), line: line(node) });
    if (left.type === 'identifier') this.scopes[this.scopes.length - 1]?.locals.add(target);
  }

  private bindTarget(node: TsNode, valueNode: TsNode | undefined, at: number): void {
    if (!valueNode) return;
    const target = text(node).trim();
    this.out.assigns.push({ func: this.currentFunc(), target, value: this.refsOf(valueNode), line: at });
    if (node.type === 'identifier') this.scopes[this.scopes.length - 1]?.locals.add(target);
  }

  private recordLet(node: TsNode): void {
    for (const binding of node.namedChildren) {
      if (binding.type !== 'let_binding') continue;
      const named = binding.namedChildren.filter((child) => child.type !== 'comment');
      if (named.length >= 2) this.bindTarget(named[0] as TsNode, named[named.length - 1], line(binding));
    }
    for (const child of node.namedChildren) if (child.type !== 'let_binding') this.walk(child);
  }

  private recordFor(node: TsNode): void {
    this.recordControl(node, 'loop');
    const binding = node.namedChildren.find((child) => child.type === 'for_binding');
    if (binding) {
      const named = binding.namedChildren.filter((child) => child.type !== 'comment' && child.type !== 'operator');
      if (named.length >= 2) this.bindTarget(named[0] as TsNode, named[named.length - 1], line(binding));
    }
    for (const child of node.namedChildren) if (child !== binding) this.walk(child);
  }

  private recordReturn(node: TsNode): void {
    const value: RefSet = { refs: [], calls: [], built: false };
    const expr = node.namedChildren.find((child) => child.type !== 'comment');
    if (expr) this.mergeRefs(value, this.refsOf(expr));
    this.out.returns.push({ func: this.currentFunc(), value, line: line(node) });
  }

  private recordCall(node: TsNode): CallRec | null {
    const calleeNode = node.namedChildren.find(
      (child) => child.type !== 'argument_list' && child.type !== 'do_clause' && child.type !== 'comment',
    );
    if (!calleeNode) return null;
    const argsNode = node.namedChildren.find((child) => child.type === 'argument_list');
    const argNodes = argsNode?.namedChildren.filter((child) => child.type !== 'comment') ?? [];
    return this.pushCall(node, text(calleeNode), argNodes);
  }

  private recordMacroCall(node: TsNode): CallRec | null {
    const macroId = node.namedChildren.find((child) => child.type === 'macro_identifier');
    if (!macroId) return null;
    const argNodes: TsNode[] = [];
    for (const child of node.namedChildren) {
      if (child === macroId) continue;
      if (child.type === 'macro_argument_list' || child.type === 'argument_list') {
        argNodes.push(...child.namedChildren.filter((entry) => entry.type !== 'comment'));
      } else if (child.type !== 'comment') {
        argNodes.push(child);
      }
    }
    return this.pushCall(node, text(macroId), argNodes);
  }

  private pushCall(node: TsNode, calleeText: string, argNodes: TsNode[]): CallRec {
    const dynamic = !/^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$/.test(calleeText);
    const dot = calleeText.lastIndexOf('.');
    const prop = dot > 0 ? calleeText.slice(dot + 1) : null;
    const root = dot > 0 ? calleeText.slice(0, dot) : calleeText;
    const args = argNodes.map((arg) => this.refsOf(arg));
    const id = `${this.rel}:${line(node)}:${calleeText}:${this.out.calls.length}`;
    const source = isSourceCall('jl', calleeText);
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
      ...(dynamic ? { dynamic: true } : {}),
    };
    this.out.calls.push(call);
    if (source && !this.out.sources.some((entry) => entry.func === call.caller && entry.root === calleeText)) {
      this.out.sources.push({ func: call.caller, kind: 'stdin', root: calleeText, line: call.line });
    }
    const sink = this.sinkFor(calleeText, root, prop, argNodes);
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
    const doClause = node.namedChildren.find((child) => child.type === 'do_clause');
    if (doClause) {
      for (const child of doClause.namedChildren) {
        if (child.type === 'comment') continue;
        if (child.type === 'call_expression') this.recordCall(child);
        else this.walk(child);
      }
    }
    return call;
  }

  /** `read`, `readchomp` and `open` execute a command when handed a backtick literal. */
  private sinkFor(calleeText: string, root: string, prop: string | null, argNodes: TsNode[]): SinkMatch | null {
    const matched = this.matcher(calleeText, root, prop);
    if (!matched) return null;
    const short = calleeText.startsWith('Base.') ? calleeText.slice(5) : calleeText;
    if (short !== 'open' && short !== 'read' && short !== 'readchomp') return matched;
    const first = argNodes[0];
    if (first?.type === 'command_literal') return { kind: 'command_exec', cwe: SINK_CWE.command_exec, valueArgs: [0] };
    const mode = argNodes[1];
    if (short === 'open' && mode && mode.type === 'string_literal' && /[wa+]/.test(mode.text)) {
      return { kind: 'fs_write', cwe: SINK_CWE.fs_write, valueArgs: [0] };
    }
    return { kind: 'fs_read', cwe: SINK_CWE.fs_read, valueArgs: [0] };
  }

  private isLiteralNode(node: TsNode): boolean {
    const scalar = new Set(['integer_literal', 'float_literal', 'boolean_literal', 'character_literal']);
    if (scalar.has(node.type)) return true;
    if (node.type === 'string_literal' || node.type === 'command_literal') {
      return !node.namedChildren.some((child) => child.type === 'string_interpolation');
    }
    if (node.type === 'vector_expression' || node.type === 'tuple_expression') {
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
      case 'field_expression':
      case 'scoped_identifier': {
        const ref = `${this.currentFunc()}::${text(node)}`;
        if (!out.refs.includes(ref)) out.refs.push(ref);
        return;
      }
      case 'index_expression': {
        const base = node.namedChildren[0];
        const ref = `${this.currentFunc()}::${base ? text(base) : text(node)}[...]`;
        if (!out.refs.includes(ref)) out.refs.push(ref);
        return;
      }
      case 'string_interpolation': {
        out.built = true;
        for (const child of node.namedChildren) this.collectRefs(child, out);
        return;
      }
      case 'string_literal':
      case 'command_literal': {
        if (node.type === 'command_literal' || node.namedChildren.some((child) => child.type === 'string_interpolation')) {
          out.built = true;
        }
        for (const child of node.namedChildren) {
          if (child.type === 'string_interpolation') this.collectRefs(child, out);
        }
        return;
      }
      case 'binary_expression': {
        if (node.namedChildren.some((child) => child.type === 'string_literal' || child.type === 'string_interpolation')) {
          out.built = true;
        }
        for (const child of node.namedChildren) if (child.type !== 'operator') this.collectRefs(child, out);
        return;
      }
      case 'call_expression': {
        const call = this.recordCall(node);
        if (call && !out.calls.includes(call.id)) out.calls.push(call.id);
        return;
      }
      case 'macrocall_expression': {
        const call = this.recordMacroCall(node);
        if (call && !out.calls.includes(call.id)) out.calls.push(call.id);
        return;
      }
      default:
        for (const child of node.namedChildren) this.collectRefs(child, out);
    }
  }
}

export async function parseJuliaFile(rel: string, source: string): Promise<ParsedFile> {
  const extractor = new JuliaExtractor(rel, source);
  return extractor.parse();
}
