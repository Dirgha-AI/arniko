/**
 * OCaml extractor.
 *
 * Same contract as the other extractors: one pass over a tree-sitter AST
 * producing functions, calls with the symbol references in their arguments,
 * assignments, returns and sinks. The grammar is upstream (`tree-sitter-ocaml`,
 * MIT).
 *
 * A file's body is its entry and `Sys.argv` is the command line. `let f x = ...`
 * declares a function with its parameters, `let f = fun x -> ...` is the same
 * function written another way, and `let x = expr` is an assignment; a file's
 * functions are qualified by its module name (`web.ml` is `Web.f`) and a nested
 * `module M = struct ... end` adds a segment. `Sys.command`, `Unix.system` and
 * the `Unix` process calls execute a command, `open_out*` and `Sys.remove`
 * write, `open_in*` reads, `Marshal.from_*` deserialises, and `input_line` /
 * `read_line` read stdin. The `|>` operator is a call whose argument is the
 * value on its left.
 *
 * Nothing here decides a finding's state. The extractor produces structure; the
 * tracer walks it, and the contract caps a graph path at `reachable`.
 */

import path from 'node:path';
import { createSinkMatcher, SINK_CWE, type SinkMatch } from '../sinks.js';
import { isSourceCall } from '../sources.js';
import { getParser, hasErrorDeep, type TsNode } from '../languages.js';
import type { CallRec, FuncRec, ParamRec, ParsedFile, RefSet } from '../types.js';

interface Scope {
  funcId: string;
  qname: string;
  locals: Set<string>;
}

function line(node: TsNode): number {
  return node.startPosition.row + 1;
}

function text(node: TsNode): string {
  return node.text;
}

/** The module a file defines: `web.ml` is `Web`, `http_client.ml` is `Http_client`. */
function fileModule(rel: string): string {
  const base = path.posix.basename(rel, '.ml').replace(/[^A-Za-z0-9_]/g, '_');
  return base.charAt(0).toUpperCase() + base.slice(1);
}

export class OcamlExtractor {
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
      lang: 'ml',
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
    this.matcherFn ??= createSinkMatcher({ lang: 'ml', imports: this.out.imports });
    return this.matcherFn(callee, root, prop);
  }

  async parse(): Promise<ParsedFile> {
    const parser = await getParser('ml');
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
    this.modules.push(fileModule(this.rel));
    this.scopes.push({ funcId: moduleId, qname: '', locals: new Set() });
    this.walk(root);
    this.scopes.pop();
    this.modules.pop();
    if (hasErrorDeep(root)) this.out.parseError = 'syntax errors present';
    return this.out;
  }

  private currentFunc(): string {
    return this.scopes[this.scopes.length - 1]?.funcId ?? `${this.rel}:__module:1`;
  }

  private modulePrefix(): string {
    return this.modules.join('.');
  }

  private walk(node: TsNode): void {
    switch (node.type) {
      case 'value_definition':
        this.recordValueDefinition(node);
        return;
      case 'let_expression':
        this.recordLetExpression(node);
        return;
      case 'module_definition':
        this.recordModule(node);
        return;
      case 'application_expression':
        this.recordCall(node);
        return;
      case 'infix_expression':
        if (this.operatorOf(node) === '|>') {
          this.recordPipe(node);
          return;
        }
        break;
      case 'if_expression':
      case 'match_expression':
        this.recordControl(node, 'branch');
        break;
      case 'for_expression': {
        this.recordControl(node, 'loop');
        const nameNode = node.childForFieldName('name');
        const from = node.childForFieldName('from');
        if (nameNode && from) {
          const target = text(nameNode).trim();
          this.out.assigns.push({ func: this.currentFunc(), target, value: this.refsOf(from), line: line(node) });
          this.scopes[this.scopes.length - 1]?.locals.add(target);
        }
        for (const child of node.namedChildren) {
          if (child.type === 'do_clause') this.walk(child);
        }
        const to = node.childForFieldName('to');
        if (to) this.walk(to);
        return;
      }
      case 'while_expression':
        this.recordControl(node, 'loop');
        break;
      case 'try_expression':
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
    const binding = node.namedChildren.find((child) => child.type === 'module_binding');
    const nameNode = binding?.namedChildren.find((child) => child.type === 'module_name');
    const body = binding?.childForFieldName('body');
    if (!nameNode || !body) return;
    this.modules.push(text(nameNode));
    for (const child of body.namedChildren) this.walk(child);
    this.modules.pop();
  }

  private recordValueDefinition(node: TsNode): void {
    const binding = node.namedChildren.find((child) => child.type === 'let_binding');
    if (binding) this.recordLetBinding(binding);
  }

  private recordLetExpression(node: TsNode): void {
    const bodyId = node.childForFieldName('body')?.id;
    for (const child of node.namedChildren) {
      if (child.type === 'value_definition') this.recordValueDefinition(child);
      else if (child.id === bodyId) this.walk(child);
    }
  }

  private recordLetBinding(binding: TsNode): void {
    const pattern = binding.childForFieldName('pattern');
    if (!pattern) return;
    const parameterNodes = binding.namedChildren.filter((child) => child.type === 'parameter');
    let params = this.paramsOf(parameterNodes);
    let body = binding.childForFieldName('body');
    let isFunction = parameterNodes.length > 0;
    if (body?.type === 'fun_expression') {
      const funParams = body.namedChildren.filter((child) => child.type === 'parameter');
      const funBody = body.childForFieldName('body');
      if (!isFunction && funParams.length > 0 && funBody) {
        params = this.paramsOf(funParams);
        body = funBody;
        isFunction = true;
      }
    }
    if (pattern.type === 'unit') {
      if (body) this.walk(body);
      return;
    }
    if (pattern.type !== 'value_name') {
      if (body) this.walk(body);
      return;
    }
    const name = text(pattern);
    const top = this.scopes.length === 1;
    if (isFunction) {
      const prefix = top ? this.modulePrefix() : (this.scopes[this.scopes.length - 1]?.qname ?? this.modulePrefix());
      const qname = `${prefix}.${name}`;
      const id = `${this.rel}:${qname}:${line(binding)}`;
      const fn: FuncRec = {
        id,
        file: this.rel,
        qname,
        name,
        kind: 'function',
        startLine: line(binding),
        endLine: binding.endPosition.row + 1,
        params,
        exported: top,
        async: false,
        decorators: [],
      };
      this.out.functions.push(fn);
      this.scopes.push({ funcId: id, qname, locals: new Set(params.map((param) => param.name)) });
      if (body) {
        this.walk(body);
        this.out.returns.push({ func: id, value: this.refsOf(body, false), line: line(body) });
      }
      this.scopes.pop();
      return;
    }
    const value = body ? this.refsOf(body) : { refs: [], calls: [], built: false };
    this.out.assigns.push({ func: this.currentFunc(), target: name, value, line: line(binding) });
    this.scopes[this.scopes.length - 1]?.locals.add(name);
  }

  private paramsOf(nodes: TsNode[]): ParamRec[] {
    const params: ParamRec[] = [];
    for (const node of nodes) {
      const pattern = node.childForFieldName('pattern') ?? node.namedChildren[0];
      if (!pattern) continue;
      const inner = pattern.type === 'typed_pattern' ? pattern.namedChildren[0] : pattern;
      if (!inner || (inner.type !== 'value_pattern' && inner.type !== 'value_name')) continue;
      const name = text(inner);
      if (!/^[A-Za-z_][A-Za-z0-9_']*$/.test(name)) continue;
      params.push({ name, index: params.length, line: line(node) });
    }
    return params;
  }

  private operatorOf(node: TsNode): string {
    const op = node.namedChildren.find((child) => child.type.endsWith('_operator'));
    return op ? text(op) : '';
  }

  private recordPipe(node: TsNode): CallRec | null {
    const left = node.childForFieldName('left');
    const right = node.childForFieldName('right');
    if (!left || !right) return null;
    const dynamic = right.type !== 'value_path' && right.type !== 'field_get_expression';
    return this.pushCall(node, text(right), [left], dynamic);
  }

  private recordCall(node: TsNode): CallRec | null {
    const fnNode = node.childForFieldName('function') ?? node.namedChildren[0];
    if (!fnNode) return null;
    if (fnNode.type === 'constructor_path') {
      for (const arg of this.argumentsOf(node)) this.walk(arg);
      return null;
    }
    const calleeText = text(fnNode);
    const dynamic = fnNode.type !== 'value_path' && fnNode.type !== 'field_get_expression' && fnNode.type !== 'value_name';
    return this.pushCall(node, calleeText, this.argumentsOf(node), dynamic);
  }

  private argumentsOf(node: TsNode): TsNode[] {
    const args: TsNode[] = [];
    node.children.forEach((child, index) => {
      if (node.fieldNameForChild(index) === 'argument') args.push(child);
    });
    return args;
  }

  private pushCall(node: TsNode, calleeText: string, argNodes: TsNode[], dynamic = false): CallRec {
    const dot = calleeText.lastIndexOf('.');
    const prop = dot > 0 ? calleeText.slice(dot + 1) : null;
    const root = dot > 0 ? calleeText.slice(0, dot) : calleeText;
    const args = argNodes.map((arg) => this.refsOf(arg));
    const id = `${this.rel}:${line(node)}:${calleeText}:${this.out.calls.length}`;
    const source = isSourceCall('ml', calleeText);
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
    const sink = this.matcher(calleeText, root, prop);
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

  private isLiteralNode(node: TsNode): boolean {
    if (node.type === 'string' || node.type === 'number' || node.type === 'boolean' || node.type === 'unit' || node.type === 'character') {
      return true;
    }
    if (node.type === 'parenthesized_expression') {
      const inner = node.childForFieldName('expression') ?? node.namedChildren[0];
      return inner ? this.isLiteralNode(inner) : false;
    }
    if (node.type === 'list_expression' || node.type === 'tuple_expression' || node.type === 'array_expression') {
      return node.namedChildren.every((child) => this.isLiteralNode(child));
    }
    return false;
  }

  private mergeRefs(into: RefSet, from: RefSet): void {
    into.refs.push(...from.refs);
    into.calls.push(...from.calls);
    if (from.built) into.built = true;
  }

  private refsOf(node: TsNode, record = true): RefSet {
    const out: RefSet = { refs: [], calls: [], built: false };
    this.collectRefs(node, out, record);
    return out;
  }

  private findRecordedCall(node: TsNode, calleeText: string): string | null {
    const caller = this.currentFunc();
    for (let index = this.out.calls.length - 1; index >= 0; index -= 1) {
      const call = this.out.calls[index];
      if (call && call.file === this.rel && call.line === line(node) && call.calleeText === calleeText && call.caller === caller) {
        return call.id;
      }
    }
    return null;
  }

  private collectRefs(node: TsNode, out: RefSet, record = true): void {
    switch (node.type) {
      case 'value_path':
      case 'field_get_expression': {
        const ref = `${this.currentFunc()}::${text(node)}`;
        if (!out.refs.includes(ref)) out.refs.push(ref);
        return;
      }
      case 'array_get_expression': {
        const array = node.childForFieldName('array') ?? node.namedChildren[0];
        const ref = `${this.currentFunc()}::${array ? text(array) : text(node)}[...]`;
        if (!out.refs.includes(ref)) out.refs.push(ref);
        return;
      }
      case 'infix_expression': {
        const op = this.operatorOf(node);
        if (op === '|>') {
          if (record) {
            const call = this.recordPipe(node);
            if (call && !out.calls.includes(call.id)) out.calls.push(call.id);
          } else {
            const right = node.childForFieldName('right');
            const id = right ? this.findRecordedCall(node, text(right)) : null;
            if (id && !out.calls.includes(id)) out.calls.push(id);
          }
          return;
        }
        if (op === '^') out.built = true;
        const left = node.childForFieldName('left');
        const right = node.childForFieldName('right');
        if (left) this.collectRefs(left, out, record);
        if (right) this.collectRefs(right, out, record);
        return;
      }
      case 'application_expression': {
        if (record) {
          const call = this.recordCall(node);
          if (call && !out.calls.includes(call.id)) out.calls.push(call.id);
        } else {
          const fnNode = node.childForFieldName('function') ?? node.namedChildren[0];
          const id = fnNode ? this.findRecordedCall(node, text(fnNode)) : null;
          if (id && !out.calls.includes(id)) out.calls.push(id);
        }
        return;
      }
      case 'string':
        return;
      default:
        for (const child of node.namedChildren) this.collectRefs(child, out, record);
    }
  }
}

export async function parseOcamlFile(rel: string, source: string): Promise<ParsedFile> {
  const extractor = new OcamlExtractor(rel, source);
  return extractor.parse();
}
