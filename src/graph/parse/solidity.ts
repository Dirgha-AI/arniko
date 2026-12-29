/**
 * Solidity extractor.
 *
 * Same contract as the other extractors: one pass over a tree-sitter AST
 * producing functions, calls with the symbol references in their arguments,
 * assignments, returns, classes and sinks. The grammar is upstream
 * (`tree-sitter-solidity`, MIT).
 *
 * A contract, interface or library is a class: its functions are methods whose
 * qualified name is `<Type>.<function>`. A public or external function is the
 * contract's attack surface, and the resolver's entry pass treats it as an
 * entry with tainted parameters. `delegatecall` and `callcode` run code chosen
 * by their callee, so they are code-injection sinks. An import names a file,
 * and a named import (`import {IERC20 as Token} from "./IERC20.sol"`) binds the
 * local alias.
 *
 * Nothing here decides a finding's state. The extractor produces structure; the
 * tracer walks it, and the contract caps a graph path at `reachable`.
 */

import { createSinkMatcher, type SinkMatch } from '../sinks.js';
import { isSourceCall } from '../sources.js';
import { getParser, hasErrorDeep, type TsNode } from '../languages.js';
import type { CallRec, ClassRec, FuncRec, ImportName, ParamRec, ParsedFile, RefSet } from '../types.js';

interface Scope {
  funcId: string;
  locals: Set<string>;
}

interface Callee {
  text: string;
  dynamic: boolean;
}

function line(node: TsNode): number {
  return node.startPosition.row + 1;
}

function text(node: TsNode): string {
  return node.text;
}

function unwrap(node: TsNode): TsNode {
  if (node.type === 'expression' && node.namedChildren.length === 1) return unwrap(node.namedChildren[0] as TsNode);
  return node;
}

export class SolidityExtractor {
  private readonly out: ParsedFile;
  private readonly scopes: Scope[] = [];
  private readonly classes: string[] = [];
  private matcherFn: ((callee: string, root: string, prop: string | null) => SinkMatch | null) | null = null;

  constructor(
    private readonly rel: string,
    private readonly source: string,
  ) {
    this.out = {
      path: rel,
      lang: 'sol',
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
    this.matcherFn ??= createSinkMatcher({ lang: 'sol', imports: this.out.imports });
    return this.matcherFn(callee, root, prop);
  }

  async parse(): Promise<ParsedFile> {
    const parser = await getParser('sol');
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

  private currentClass(): string | null {
    return this.classes[this.classes.length - 1] ?? null;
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
    return id;
  }

  private walk(node: TsNode): void {
    switch (node.type) {
      case 'contract_declaration':
      case 'interface_declaration':
      case 'library_declaration':
        this.recordClass(node);
        return;
      case 'function_definition':
      case 'constructor_definition':
      case 'fallback_receive_definition':
      case 'modifier_definition':
        this.recordFunction(node);
        return;
      case 'import_directive':
        this.recordImport(node);
        return;
      case 'call_expression':
        this.recordCall(node);
        return;
      case 'assignment_expression':
        this.recordAssign(node);
        return;
      case 'variable_declaration_statement':
        this.recordVariableDeclaration(node);
        return;
      case 'return_statement':
        this.recordReturn(node);
        return;
      case 'if_statement':
        this.recordControl(node, 'branch');
        break;
      case 'for_statement':
      case 'while_statement':
      case 'do_while_statement':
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

  private recordClass(node: TsNode): void {
    const nameNode = node.childForFieldName('name') ?? node.namedChildren.find((child) => child.type === 'identifier');
    const body = node.childForFieldName('body') ?? node.namedChildren.find((child) => child.type === 'contract_body');
    if (!nameNode) return;
    const name = text(nameNode);
    const bases = node.namedChildren
      .filter((child) => child.type === 'inheritance_specifier')
      .map((child) => child.childForFieldName('ancestor') ?? child.namedChildren[0])
      .filter((child): child is TsNode => child !== undefined)
      .map((child) => text(child));
    const rec: ClassRec = {
      name,
      file: this.rel,
      startLine: line(node),
      endLine: node.endPosition.row + 1,
      bases,
    };
    this.out.classes.push(rec);
    this.classes.push(name);
    for (const child of body?.namedChildren ?? []) this.walk(child);
    this.classes.pop();
  }

  private recordFunction(node: TsNode): void {
    const name = this.functionName(node);
    const body = node.childForFieldName('body') ?? node.namedChildren.find((child) => child.type === 'function_body');
    const className = this.currentClass();
    const params = this.paramsOf(node);
    const visibility = node.namedChildren.find((child) => child.type === 'visibility')?.text;
    const exported = node.type === 'constructor_definition'
      ? false
      : node.type === 'modifier_definition'
        ? false
        : visibility === 'public' || visibility === 'external' || node.type === 'fallback_receive_definition';
    const qname = className ? `${className}.${name}` : name;
    const id = `${this.rel}:${qname}:${line(node)}`;
    const fn: FuncRec = {
      id,
      file: this.rel,
      qname,
      name,
      kind: node.type === 'constructor_definition' ? 'constructor' : className ? 'method' : 'function',
      startLine: line(node),
      endLine: node.endPosition.row + 1,
      params,
      exported,
      async: false,
      decorators: node.namedChildren.filter((child) => child.type === 'modifier_invocation').map((child) => text(child)),
    };
    if (className) fn.className = className;
    this.out.functions.push(fn);
    this.scopes.push({ funcId: id, locals: new Set(params.map((param) => param.name)) });
    for (const child of body?.namedChildren ?? []) this.walk(child);
    this.scopes.pop();
  }

  private functionName(node: TsNode): string {
    const declared = node.childForFieldName('name');
    if (declared) return text(declared);
    if (node.type === 'constructor_definition') return 'constructor';
    if (node.type === 'fallback_receive_definition') {
      return node.children[0]?.type === 'receive' ? 'receive' : 'fallback';
    }
    return node.namedChildren.find((child) => child.type === 'identifier')?.text ?? '<anonymous>';
  }

  private paramsOf(node: TsNode): ParamRec[] {
    const params: ParamRec[] = [];
    for (const child of node.namedChildren) {
      if (child.type !== 'parameter') continue;
      const nameNode = child.childForFieldName('name');
      if (!nameNode) continue;
      const param: ParamRec = { name: text(nameNode), index: params.length, line: line(child) };
      const typeNode = child.childForFieldName('type');
      if (typeNode) param.type = text(typeNode);
      params.push(param);
    }
    return params;
  }

  private recordImport(node: TsNode): void {
    const sourceNode = node.childForFieldName('source') ?? node.namedChildren.find((child) => child.type === 'string');
    if (!sourceNode) return;
    const source = sourceNode.text.replace(/^["']|["']$/g, '');
    const names: ImportName[] = [];
    let namespace: string | undefined;
    const children = node.children;
    for (let index = 0; index < children.length; index += 1) {
      const child = children[index] as TsNode;
      if (child.type !== 'identifier') continue;
      const next = children[index + 1];
      if (next?.type === 'as') {
        const alias = children[index + 2];
        if (alias?.type === 'identifier') {
          names.push({ imported: text(child), local: text(alias) });
          index += 2;
        }
      } else {
        names.push({ imported: text(child), local: text(child) });
      }
    }
    if (/\*\s+as\s+[A-Za-z_$][\w$]*/.test(node.text)) {
      const alias = /as\s+([A-Za-z_$][\w$]*)/.exec(node.text)?.[1];
      if (alias) namespace = alias;
    }
    const rec: { source: string; names: ImportName[]; namespace?: string; line: number } = {
      source,
      names,
      line: line(node),
    };
    if (namespace) rec.namespace = namespace;
    this.out.imports.push(rec);
  }

  private recordControl(node: TsNode, kind: 'branch' | 'loop' | 'try'): void {
    this.out.control.push({
      func: this.currentFunc(),
      fromLine: line(node),
      toLine: node.endPosition.row + 1,
      kind,
    });
  }

  private calleeOf(node: TsNode): Callee {
    const inner = unwrap(node);
    switch (inner.type) {
      case 'identifier':
        return { text: text(inner), dynamic: false };
      case 'member_expression': {
        const object = inner.childForFieldName('object');
        const property = inner.childForFieldName('property');
        if (object && property) {
          const base = this.calleeOf(object);
          return { text: `${base.text}.${text(property)}`, dynamic: base.dynamic };
        }
        return { text: text(inner), dynamic: true };
      }
      case 'subscript_expression': {
        const base = this.calleeOf(inner.namedChildren[0] ?? inner);
        return { text: `${base.text}[...]`, dynamic: true };
      }
      case 'struct_expression': {
        const callable = inner.namedChildren[0];
        return callable ? this.calleeOf(callable) : { text: text(inner), dynamic: true };
      }
      case 'call_expression': {
        const fn = inner.childForFieldName('function');
        return fn ? this.calleeOf(fn) : { text: text(inner), dynamic: true };
      }
      default:
        return { text: text(inner), dynamic: true };
    }
  }

  private recordCall(node: TsNode): CallRec | null {
    const calleeNode = node.childForFieldName('function') ?? node.namedChildren[0];
    if (!calleeNode) return null;
    const resolved = this.calleeOf(calleeNode);
    const calleeText = resolved.text;
    const dot = calleeText.lastIndexOf('.');
    const prop = dot > 0 ? calleeText.slice(dot + 1) : null;
    const root = dot > 0 ? calleeText.slice(0, dot) : calleeText;
    const argNodes = node.namedChildren.filter((child) => child.type === 'call_argument');
    const args = argNodes.map((arg) => this.refsOf(arg));
    const id = `${this.rel}:${line(node)}:${calleeText}:${this.out.calls.length}`;
    const source = isSourceCall('sol', calleeText);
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

  private recordAssign(node: TsNode): void {
    const left = node.childForFieldName('left') ?? node.namedChildren[0];
    const right = node.childForFieldName('right') ?? node.namedChildren[1];
    if (!left || !right) return;
    const target = text(left).trim();
    const value = this.refsOf(right);
    this.out.assigns.push({ func: this.currentFunc(), target, value, line: line(node) });
    if (unwrap(left).type === 'identifier') this.scopes[this.scopes.length - 1]?.locals.add(target);
  }

  private recordVariableDeclaration(node: TsNode): void {
    const decl = node.namedChildren.find(
      (child) => child.type === 'variable_declaration' || child.type === 'variable_declaration_tuple',
    );
    const valueNode = node.childForFieldName('value') ?? node.namedChildren.find((child) => child.type === 'expression');
    if (!decl) return;
    const targets = decl.type === 'variable_declaration'
      ? [decl]
      : decl.namedChildren.filter((child) => child.type === 'variable_declaration');
    const value = valueNode ? this.refsOf(valueNode) : { refs: [], calls: [], built: false };
    for (const targetNode of targets) {
      const nameNode = targetNode.childForFieldName('name') ?? targetNode.namedChildren.find((child) => child.type === 'identifier');
      if (!nameNode) continue;
      const target = text(nameNode);
      this.out.assigns.push({ func: this.currentFunc(), target, value, line: line(node) });
      this.scopes[this.scopes.length - 1]?.locals.add(target);
    }
    if (!valueNode) for (const child of decl.namedChildren) this.walk(child);
  }

  private recordReturn(node: TsNode): void {
    const value: RefSet = { refs: [], calls: [], built: false };
    const expr = node.namedChildren.find((child) => child.type === 'expression');
    if (expr) this.mergeRefs(value, this.refsOf(expr));
    this.out.returns.push({ func: this.currentFunc(), value, line: line(node) });
  }

  private isLiteralNode(node: TsNode): boolean {
    let inner = unwrap(node);
    if (inner.type === 'call_argument' && inner.namedChildren[0]) inner = unwrap(inner.namedChildren[0] as TsNode);
    if (inner.type.endsWith('_literal') || inner.type === 'boolean_literal') return true;
    if (inner.type === 'binary_expression') {
      const left = inner.childForFieldName('left');
      const right = inner.childForFieldName('right');
      return (!left || this.isLiteralNode(left)) && (!right || this.isLiteralNode(right));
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
    const inner = unwrap(node);
    switch (inner.type) {
      case 'identifier':
      case 'member_expression': {
        const ref = `${this.currentFunc()}::${text(inner)}`;
        if (!out.refs.includes(ref)) out.refs.push(ref);
        return;
      }
      case 'subscript_expression': {
        const base = inner.namedChildren[0] ? unwrap(inner.namedChildren[0] as TsNode) : undefined;
        const ref = `${this.currentFunc()}::${base ? text(base) : text(inner)}[...]`;
        if (!out.refs.includes(ref)) out.refs.push(ref);
        return;
      }
      case 'call_expression': {
        const call = this.recordCall(inner);
        if (call && !out.calls.includes(call.id)) out.calls.push(call.id);
        return;
      }
      case 'binary_expression': {
        if (inner.children.some((child) => child.type === '+' || child.type === 'string_literal')) out.built = true;
        for (const child of inner.namedChildren) this.collectRefs(child, out);
        return;
      }
      default:
        for (const child of inner.namedChildren) this.collectRefs(child, out);
    }
  }
}

export async function parseSolidityFile(rel: string, source: string): Promise<ParsedFile> {
  const extractor = new SolidityExtractor(rel, source);
  return extractor.parse();
}
