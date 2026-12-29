/**
 * Hack extractor.
 *
 * Same contract as the other extractors: one pass over a tree-sitter AST
 * producing functions, calls with the symbol references in their arguments,
 * assignments, returns and sinks. The grammar is a fork of
 * `slackhq/tree-sitter-hack`, packaged with prebuilt binaries by
 * `@mmissey/tree-sitter-hacklang` (MIT).
 *
 * Hack is PHP's descendant, so the value model is PHP's: `$x` is a variable,
 * `A\f()` a namespaced function, `C::m()` a static call and `$o->m()` a method
 * call. A class body is a namespace: its methods are `C.m`, and a call that
 * spells the qualified name binds to it. Top-level code is the module body.
 * Sinks, sources and import resolution reuse the PHP tables because the
 * standard-library names are the same; nothing here decides a finding's state.
 */

import { createSinkMatcher, SINK_CWE, type SinkMatch } from '../sinks.js';
import { isSourceCall } from '../sources.js';
import { getParser, hasErrorDeep, type TsNode } from '../languages.js';
import type { CallRec, ClassRec, FuncRec, ParamRec, ParsedFile, RefSet } from '../types.js';

interface Scope {
  funcId: string;
  className: string | null;
}

function line(node: TsNode): number {
  return node.startPosition.row + 1;
}

function text(node: TsNode): string {
  return node.text;
}

function unquote(raw: string): string {
  return raw.replace(/^['"]|['"]$/g, '');
}

export class HackExtractor {
  private readonly out: ParsedFile;
  private readonly scopes: Scope[] = [];
  private matcherFn: ((callee: string, root: string, prop: string | null) => SinkMatch | null) | null = null;

  constructor(
    private readonly rel: string,
    private readonly source: string,
  ) {
    this.out = {
      path: rel,
      lang: 'hack',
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
    this.matcherFn ??= createSinkMatcher({ lang: 'php', imports: this.out.imports });
    return this.matcherFn(callee, root, prop);
  }

  async parse(): Promise<ParsedFile> {
    const parser = await getParser('hack');
    const tree = parser.parse(this.source);
    const root = tree.rootNode;
    const moduleId = this.moduleFunction(root);
    this.scopes.push({ funcId: moduleId, className: null });
    this.walk(root);
    this.scopes.pop();
    if (hasErrorDeep(root)) this.out.parseError = 'syntax errors present';
    return this.out;
  }

  private currentFunc(): string {
    return this.scopes[this.scopes.length - 1]?.funcId ?? `${this.rel}:__module:1`;
  }

  private currentClass(): string | null {
    return this.scopes[this.scopes.length - 1]?.className ?? null;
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
      case 'namespace_declaration':
        for (const child of node.namedChildren) this.walk(child);
        return;
      case 'namespace_use_declaration':
      case 'use_statement':
        this.recordUse(node);
        for (const child of node.namedChildren) this.walk(child);
        return;
      case 'function_declaration':
        this.recordFunction(node, null);
        return;
      case 'class_declaration':
      case 'interface_declaration':
      case 'trait_declaration':
      case 'enum_class_declaration':
      case 'abstract_enum_class_declaration':
        this.recordClass(node);
        return;
      case 'method_declaration':
        this.recordFunction(node, this.currentClass());
        return;
      case 'call_expression':
        this.recordCall(node);
        return;
      case 'binary_expression':
        if (this.operatorOf(node) === '=') this.recordAssign(node);
        else for (const child of node.namedChildren) this.walk(child);
        return;
      case 'return_statement':
        this.recordReturn(node);
        return;
      case 'if_statement':
      case 'for_statement':
      case 'foreach_statement':
      case 'while_statement':
      case 'switch_statement':
      case 'try_statement':
        this.out.control.push({
          func: this.currentFunc(),
          fromLine: line(node),
          toLine: node.endPosition.row + 1,
          kind: node.type === 'if_statement' || node.type === 'switch_statement' || node.type === 'try_statement' ? 'branch' : 'loop',
        });
        for (const child of node.namedChildren) this.walk(child);
        return;
      default:
        for (const child of node.namedChildren) this.walk(child);
    }
  }

  /** `use A\B\C;` and `use A\B\C as D;` name the same import PHP does. */
  private recordUse(node: TsNode): void {
    for (const clause of node.namedChildren) {
      const sourceNode =
        clause.type === 'use_clause'
          ? clause.namedChildren.find((child) => child.type === 'qualified_identifier')
          : node.childForFieldName('name');
      if (!sourceNode) continue;
      const source = text(sourceNode).replace(/^\\/, '');
      const aliasNode = clause.type === 'use_clause' ? clause.namedChildren.find((child) => child.type === 'identifier') : undefined;
      const local = aliasNode ? text(aliasNode) : (source.split('\\').pop() ?? source);
      this.out.imports.push({ source, names: [{ imported: local, local }], namespace: local, line: line(node) });
    }
  }

  private recordClass(node: TsNode): void {
    const nameNode = node.childForFieldName('name');
    const body = node.childForFieldName('body');
    if (!nameNode || !body) return;
    const name = text(nameNode);
    const bases = node.namedChildren
      .filter((child) => child.type === 'extends_clause' || child.type === 'implements_clause')
      .flatMap((clause) => clause.namedChildren.filter((child) => child.type === 'qualified_identifier' || child.type === 'identifier').map(text));
    const klass: ClassRec = {
      name,
      file: this.rel,
      startLine: line(node),
      endLine: node.endPosition.row + 1,
      bases,
    };
    this.out.classes.push(klass);
    for (const child of body.namedChildren) {
      if (child.type === 'method_declaration') this.recordFunction(child, name);
      else this.walk(child);
    }
  }

  private recordFunction(node: TsNode, className: string | null): void {
    const nameNode = node.childForFieldName('name');
    const body = node.childForFieldName('body');
    if (!nameNode || !body) return;
    const name = text(nameNode);
    const qname = className ? `${className}.${name}` : name;
    const paramsNode = node.namedChildren.find((child) => child.type === 'parameters');
    const params: ParamRec[] = [];
    if (className) params.push({ name: '$this', index: 0, line: line(node) });
    for (const parameter of paramsNode?.namedChildren.filter((child) => child.type === 'parameter') ?? []) {
      const varNode = parameter.childForFieldName('name');
      if (varNode) params.push({ name: text(varNode), index: params.length, line: line(parameter) });
    }
    const id = `${this.rel}:${qname}:${line(node)}`;
    const fn: FuncRec = {
      id,
      file: this.rel,
      qname,
      name,
      kind: className ? 'method' : 'function',
      startLine: line(node),
      endLine: node.endPosition.row + 1,
      params,
      exported: true,
      async: false,
      decorators: [],
      ...(className ? { className } : {}),
    };
    this.out.functions.push(fn);
    this.scopes.push({ funcId: id, className });
    for (const child of body.namedChildren) this.walk(child);
    this.scopes.pop();
  }

  private operatorOf(node: TsNode): string | null {
    const operator = node.children.find((child) => !child.isNamed);
    return operator ? operator.type : null;
  }

  /** The callee as written, and whether the site names no single function. */
  private calleeOf(node: TsNode): { text: string; dynamic: boolean } {
    switch (node.type) {
      case 'identifier':
      case 'qualified_identifier':
        return { text: text(node), dynamic: false };
      case 'scoped_identifier': {
        const [object, member] = node.namedChildren;
        if (!object || !member) return { text: text(node), dynamic: true };
        const base = this.calleeOf(object);
        return { text: `${base.text}::${text(member)}`, dynamic: base.dynamic };
      }
      case 'selection_expression': {
        const [object, member] = node.namedChildren;
        if (!object || !member) return { text: text(node), dynamic: true };
        const base = this.calleeOf(object);
        return { text: `${base.text}->${text(member)}`, dynamic: base.dynamic };
      }
      case 'variable':
        // `$f()` names no function the file spells; it is a call through a value.
        return { text: text(node), dynamic: true };
      default:
        return { text: text(node), dynamic: true };
    }
  }

  private recordCall(node: TsNode): CallRec | null {
    const calleeNode = node.childForFieldName('function');
    const argsNode = node.namedChildren.find((child) => child.type === 'arguments');
    if (!calleeNode) return null;
    const resolved = this.calleeOf(calleeNode);
    const calleeText = resolved.text;
    const sep = calleeText.includes('->') ? '->' : calleeText.includes('::') ? '::' : '.';
    const parts = calleeText.split(sep);
    const prop = parts.length > 1 ? (parts[parts.length - 1] ?? null) : null;
    const root = parts.length > 1 ? parts.slice(0, -1).join(sep) : calleeText;
    const argNodes = (argsNode?.namedChildren ?? []).filter((child) => child.type === 'argument');
    const args = argNodes.map((argument) => this.refsOf(argument));
    const id = `${this.rel}:${line(node)}:${calleeText}:${this.out.calls.length}`;
    const source = isSourceCall('php', calleeText);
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
        cwe: sink.cwe ?? SINK_CWE[sink.kind],
        text: calleeText,
        args: merged,
        dynamic: dangerous.some((arg) => !this.isLiteralNode(arg)),
      });
    }
    return call;
  }

  private recordAssign(node: TsNode): void {
    const left = node.childForFieldName('left');
    const right = node.childForFieldName('right');
    if (!left || !right) return;
    const target = text(left);
    this.out.assigns.push({ func: this.currentFunc(), target, value: this.refsOf(right), line: line(node) });
  }

  private recordReturn(node: TsNode): void {
    const value: RefSet = { refs: [], calls: [], built: false };
    for (const child of node.namedChildren) this.mergeRefs(value, this.refsOf(child));
    this.out.returns.push({ func: this.currentFunc(), value, line: line(node) });
  }

  private isLiteralNode(node: TsNode): boolean {
    if (node.type === 'argument') return node.namedChildren.every((child) => this.isLiteralNode(child));
    if (['string', 'integer', 'float', 'true', 'false', 'null', 'heredoc'].includes(node.type)) return true;
    if (node.type === 'binary_expression' && this.operatorOf(node) === '.') {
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
      case 'variable':
      case 'qualified_identifier':
      case 'scoped_identifier':
      case 'selection_expression': {
        const ref = `${this.currentFunc()}::${text(node)}`;
        if (!out.refs.includes(ref)) out.refs.push(ref);
        return;
      }
      case 'subscript_expression': {
        // `$argv[1]` is an element of `$argv`, the container that carries the taint.
        const base = node.namedChildren[0];
        const ref = `${this.currentFunc()}::${base ? text(base) : text(node)}[...]`;
        if (!out.refs.includes(ref)) out.refs.push(ref);
        return;
      }
      case 'call_expression': {
        const call = this.recordCall(node);
        if (call && !out.calls.includes(call.id)) out.calls.push(call.id);
        return;
      }
      case 'binary_expression': {
        if (this.operatorOf(node) === '.') out.built = true;
        for (const child of node.namedChildren) this.collectRefs(child, out);
        return;
      }
      default:
        for (const child of node.namedChildren) this.collectRefs(child, out);
    }
  }
}

export async function parseHackFile(rel: string, source: string): Promise<ParsedFile> {
  const extractor = new HackExtractor(rel, source);
  return extractor.parse();
}
