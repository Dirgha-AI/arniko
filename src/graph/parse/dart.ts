/**
 * Dart extractor.
 *
 * Same contract as the other extractors: one pass over a tree-sitter AST
 * producing functions, calls with the symbol references in their arguments,
 * assignments, returns and sinks. The grammar is upstream
 * (`@sengac/tree-sitter-dart`, ISC, 1.1.6), which ships prebuilt binaries.
 *
 * A Dart file's body is its entry; `main(List<String> args)` is the command
 * line and its parameters are seeded. A class is a namespace: `class A { void
 * run() {} }` defines `A.run`, a constructor defines `A.A`, and `this` is a
 * parameter of a method. A postfix chain (`a.b(c).d`) is read one call segment
 * at a time; a segment after a call is on the call's result and stays dynamic.
 * `Process.run`/`Process.start` are command sinks, `File(p).writeAsString` and
 * its siblings write, `File(p).readAsString` and its siblings read, and
 * `stdin.readLineSync` is a stdin source. `import 'x' as y` names `y`.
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
}

const BASE_TYPES = new Set(['identifier', 'this', 'super']);

function line(node: TsNode): number {
  return node.startPosition.row + 1;
}

function text(node: TsNode): string {
  return node.text;
}

function unquote(raw: string): string {
  return raw.replace(/^['"]|['"]$/g, '');
}

export class DartExtractor {
  private readonly out: ParsedFile;
  private readonly scopes: Scope[] = [];
  private matcherFn: ((callee: string, root: string, prop: string | null) => SinkMatch | null) | null = null;

  constructor(
    private readonly rel: string,
    private readonly source: string,
  ) {
    this.out = {
      path: rel,
      lang: 'dart',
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
    this.matcherFn ??= createSinkMatcher({ lang: 'dart', imports: this.out.imports });
    return this.matcherFn(callee, root, prop);
  }

  async parse(): Promise<ParsedFile> {
    const parser = await getParser('dart');
    const tree = parser.parse(this.source);
    const root = tree.rootNode;
    const moduleId = this.moduleFunction(root);
    this.scopes.push({ funcId: moduleId });
    this.recordContainer(root, null);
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

  /** A program, a class body and a block can each hold function signatures. */
  private recordContainer(node: TsNode, prefix: string | null): void {
    const children = node.namedChildren;
    for (let index = 0; index < children.length; index++) {
      const child = children[index];
      if (!child) continue;
      if (child.type === 'class_definition') {
        this.recordClass(child);
        continue;
      }
      if (child.type === 'function_signature' || child.type === 'method_signature') {
        let body: TsNode | undefined;
        for (let next = index + 1; next < children.length; next++) {
          if (children[next]?.type === 'function_body') {
            body = children[next];
            index = next;
            break;
          }
          if (children[next]?.type !== 'comment') break;
        }
        this.recordSignature(child, body, prefix, 'function');
        continue;
      }
      if (child.type === 'declaration') {
        const ctor = child.namedChildren.find((inner) => inner.type === 'constructor_signature');
        if (ctor) {
          let body: TsNode | undefined;
          if (children[index + 1]?.type === 'function_body') {
            body = children[index + 1];
            index += 1;
          }
          this.recordSignature(ctor, body, prefix, 'constructor');
          continue;
        }
      }
      this.walk(child);
    }
  }

  private recordClass(node: TsNode): void {
    const nameNode = node.namedChildren.find((child) => child.type === 'identifier');
    const body = node.namedChildren.find((child) => child.type === 'class_body');
    const name = nameNode ? text(nameNode) : '__class';
    this.out.classes.push({
      file: this.rel,
      name,
      startLine: line(node),
      endLine: node.endPosition.row + 1,
      bases: [],
    });
    if (body) this.recordContainer(body, name);
  }

  private paramsOf(sig: TsNode): ParamRec[] {
    const list = this.findDescendant(sig, 'formal_parameter_list');
    if (!list) return [];
    const params: ParamRec[] = [];
    for (const param of list.namedChildren) {
      if (param.type === 'formal_parameter') {
        const nameNode = param.namedChildren.filter((child) => child.type === 'identifier').at(-1);
        if (nameNode) params.push({ name: text(nameNode), index: params.length, line: line(nameNode) });
        continue;
      }
      if (param.type === 'optional_formal_parameters' || param.type === 'named_formal_parameters') {
        for (const inner of param.namedChildren) {
          if (inner.type !== 'formal_parameter') continue;
          const nameNode = inner.namedChildren.filter((child) => child.type === 'identifier').at(-1);
          if (nameNode) params.push({ name: text(nameNode), index: params.length, line: line(nameNode) });
        }
      }
    }
    return params;
  }

  private findDescendant(node: TsNode, type: string): TsNode | null {
    if (node.type === type) return node;
    for (const child of node.namedChildren) {
      const found = this.findDescendant(child, type);
      if (found) return found;
    }
    return null;
  }

  private recordSignature(sig: TsNode, body: TsNode | undefined, prefix: string | null, kind: 'function' | 'constructor'): void {
    const inner = sig.type === 'method_signature'
      ? sig.namedChildren.find((child) => child.type === 'function_signature') ?? sig
      : sig;
    const nameNode = inner.namedChildren.find((child) => child.type === 'identifier');
    if (!nameNode) return;
    const name = text(nameNode);
    const qname = prefix ? `${prefix}.${name}` : name;
    const isMethod = prefix !== null;
    const params = this.paramsOf(inner);
    if (isMethod) params.unshift({ name: 'this', index: 0, line: line(sig) });
    const id = `${this.rel}:${qname}:${line(sig)}`;
    const fn: FuncRec = {
      id,
      file: this.rel,
      qname,
      name,
      kind: kind === 'constructor' ? 'constructor' : isMethod ? 'method' : 'function',
      startLine: line(sig),
      endLine: (body ?? sig).endPosition.row + 1,
      params,
      exported: true,
      async: body ? /\basync\b/.test(text(body).slice(0, 20)) : false,
      decorators: [],
    };
    this.out.functions.push(fn);
    if (!isMethod && name === 'main') {
      this.out.console.push({ line: line(sig), kind: 'argv', handlerId: id, detail: 'main arguments' });
    }
    this.scopes.push({ funcId: id });
    if (body) {
      for (const child of body.namedChildren) this.walk(child);
    }
    this.scopes.pop();
  }

  private recordImport(node: TsNode): void {
    const spec = this.findDescendant(node, 'import_specification');
    if (!spec) return;
    const literal = this.findDescendant(spec, 'string_literal');
    if (!literal) return;
    const source = unquote(text(literal));
    const alias = spec.namedChildren.find((child) => child.type === 'identifier');
    const local = alias ? text(alias) : (source.split('/').pop() ?? source).replace(/\.dart$/, '');
    this.out.imports.push({
      source,
      names: [{ imported: 'default', local }],
      namespace: local,
      line: line(node),
    });
  }

  private walk(node: TsNode): void {
    switch (node.type) {
      case 'class_definition':
        this.recordClass(node);
        return;
      case 'import_or_export':
        this.recordImport(node);
        return;
      case 'program':
      case 'class_body':
      case 'block':
        this.recordContainer(node, null);
        return;
      case 'initialized_variable_definition':
        this.recordAssign(node);
        break;
      case 'return_statement':
        this.recordReturn(node);
        break;
      case 'if_statement':
      case 'for_statement':
      case 'while_statement':
      case 'do_statement':
      case 'switch_statement':
        this.out.control.push({
          func: this.currentFunc(),
          fromLine: line(node),
          toLine: node.endPosition.row + 1,
          kind: node.type === 'if_statement' || node.type === 'switch_statement' ? 'branch' : 'loop',
        });
        break;
      default:
        break;
    }
    this.scanChains(node);
    for (const child of node.namedChildren) this.walk(child);
  }

  /** Records every call segment in a postfix chain at this level. */
  private scanChains(node: TsNode): void {
    const children = node.namedChildren;
    for (let index = 0; index < children.length; index++) {
      const base = children[index];
      if (!base || !BASE_TYPES.has(base.type)) continue;
      const selectors: TsNode[] = [];
      let next = index + 1;
      while (children[next]?.type === 'selector') {
        selectors.push(children[next] as TsNode);
        next++;
      }
      if (selectors.length > 0) this.recordChain(text(base), selectors);
    }
  }

  private recordChain(baseText: string, selectors: TsNode[]): void {
    let base = baseText;
    let dynamic = false;
    let path: string[] = [];
    let inherited: RefSet = { refs: [], calls: [], built: false };
    for (const selector of selectors) {
      const inner = selector.namedChildren[0];
      if (!inner) continue;
      if (inner.type === 'argument_part') {
        const calleeText = path.length > 0 ? `${base}.${path.join('.')}` : base;
        const argsNode = inner.namedChildren.find((child) => child.type === 'arguments');
        const argNodes = argsNode?.namedChildren.filter((child) => child.type !== 'comment') ?? [];
        this.recordCall(calleeText, argNodes, dynamic, line(selector), inherited);
        for (const arg of argNodes) this.mergeRefs(inherited, this.refsOf(arg));
        base = `${calleeText}(...)`;
        path = [];
        dynamic = true;
        continue;
      }
      if (inner.type === 'unconditional_assignable_selector' || inner.type === 'assignable_selector') {
        const nameNode = inner.namedChildren.find((child) => child.type === 'identifier');
        path.push(nameNode ? text(nameNode) : inner.text.replace(/^\./, ''));
        continue;
      }
    }
  }

  private recordCall(calleeText: string, argNodes: TsNode[], dynamic: boolean, at: number, inherited: RefSet): void {
    const props = calleeText.split('.');
    const prop = props.length > 1 ? (props[props.length - 1] ?? null) : null;
    const root = props.length > 1 ? props.slice(0, -1).join('.') : calleeText;
    const args = argNodes.map((arg) => this.refsOf(arg));
    const id = `${this.rel}:${at}:${calleeText}:${this.out.calls.length}`;
    const source = isSourceCall('dart', calleeText);
    const call: CallRec = {
      id,
      caller: this.currentFunc(),
      calleeText,
      root,
      prop,
      file: this.rel,
      line: at,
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
      if (positions.every((index) => argNodes[index] === undefined)) this.mergeRefs(merged, inherited);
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
  }

  private recordAssign(node: TsNode): void {
    const nameNode = node.namedChildren.find((child) => child.type === 'identifier');
    if (!nameNode) return;
    const value: RefSet = { refs: [], calls: [], built: false };
    let seenName = false;
    for (const child of node.namedChildren) {
      if (child === nameNode) {
        seenName = true;
        continue;
      }
      if (!seenName || child.type === 'inferred_type' || child.type.endsWith('_type')) continue;
      this.mergeRefs(value, this.refsOf(child));
    }
    this.out.assigns.push({ func: this.currentFunc(), target: text(nameNode), value, line: line(node) });
  }

  private recordReturn(node: TsNode): void {
    const value: RefSet = { refs: [], calls: [], built: false };
    for (const child of node.namedChildren) this.mergeRefs(value, this.refsOf(child));
    this.out.returns.push({ func: this.currentFunc(), value, line: line(node) });
  }

  private isLiteralNode(node: TsNode): boolean {
    if (node.type === 'string_literal') {
      return node.namedChildren.every((child) => child.type === 'string_content' || child.type === 'escape_sequence');
    }
    if (node.type === 'number_literal' || node.type === 'integer_literal' || node.type === 'true' || node.type === 'false' || node.type === 'null') {
      return true;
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
      case 'this':
      case 'super': {
        const ref = `${this.currentFunc()}::${text(node)}`;
        if (!out.refs.includes(ref)) out.refs.push(ref);
        return;
      }
      case 'string_literal': {
        for (const child of node.namedChildren) {
          if (child.type !== 'string_content' && child.type !== 'escape_sequence') out.built = true;
          this.collectRefs(child, out);
        }
        return;
      }
      case 'binary_expression': {
        out.built = true;
        for (const child of node.namedChildren) this.collectRefs(child, out);
        return;
      }
      default:
        for (const child of node.namedChildren) this.collectRefs(child, out);
    }
  }
}

export async function parseDartFile(rel: string, source: string): Promise<ParsedFile> {
  const extractor = new DartExtractor(rel, source);
  return extractor.parse();
}
