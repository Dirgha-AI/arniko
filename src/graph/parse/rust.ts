/**
 * Rust extractor.
 *
 * The same contract as the Go, Swift and C# extractors: one AST pass producing
 * functions, calls with their argument symbols, assignments, returns, sinks and
 * the declarations that make a function an entry point. Rust adds four things
 * the other trees do not have:
 *
 * - **A module path is part of a call's name.** `crate::util::run(x)` names a
 *   function, not a value with a `run` property, so the callee text keeps `::`
 *   and the resolver matches the tail against the repository's `impl`/module
 *   functions.
 * - **An `impl` owns its methods.** A method's qualified name is
 *   `Type::method`, and a `self.helper(x)` call binds to it through the caller's
 *   type rather than to a same-named free function elsewhere.
 * - **Handlers are declared, not called.** Actix and Rocket put a verb
 *   attribute on the function; Axum passes it to `Router::route`; Warp maps it;
 *   Tonic generates a trait `impl`. None of them has a call edge from `main`,
 *   so each is recorded as an entry point where it is declared.
 * - **`unsafe {}` is an effect, not a call.** It is recorded as a sink from the
 *   block itself, with the values it reads as arguments.
 *
 * Nothing here decides a finding's state. The extractor produces structure;
 * the tracer walks it, and a graph path stays a claim about reachability rather
 * than about an executed check.
 */

import { createSinkMatcher, SINK_CWE, type SinkMatch } from '../sinks.js';
import { isProcessSource, isSourceCall } from '../sources.js';
import { getParser, hasErrorDeep, type TsNode } from '../languages.js';
import type {
  CallRec,
  FuncKind,
  ImportName,
  ImportRec,
  ParamRec,
  ParsedFile,
  RefSet,
  RouteRec,
} from '../types.js';

const LITERALS = new Set([
  'string_literal',
  'raw_string_literal',
  'integer_literal',
  'float_literal',
  'char_literal',
  'boolean_literal',
  'unit',
]);

/** HTTP verbs written as route attributes by Actix-web, Rocket and Axum. */
const HTTP_VERBS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', 'TRACE']);
/** The same verbs written as `web::get()` / `routing::post()` handlers. */
const WEB_VERBS = new Set(['get', 'post', 'put', 'patch', 'delete', 'head', 'options']);

interface Scope {
  funcId: string;
  locals: Set<string>;
  className?: string;
  receiver?: string;
}

function line(node: TsNode): number {
  return node.startPosition.row + 1;
}

function text(node: TsNode): string {
  return node.text;
}

function unquote(raw: string): string {
  return raw.replace(/^[r#]*"/, '').replace(/"$/, '');
}

/** True when an expression carries no value from anywhere else. */
function isLiteralNode(node: TsNode): boolean {
  if (LITERALS.has(node.type)) return true;
  if (node.type === 'unary_expression' || node.type === 'reference_expression' || node.type === 'paren_expression') {
    const inner = node.namedChildren[0];
    return inner ? isLiteralNode(inner) : false;
  }
  if (node.type === 'call_expression') {
    // `String::from("x")` and `str::to_string()` are constructions from a
    // literal, not attacker input. A call with no arguments is not a literal.
    const args = node.childForFieldName('arguments')?.namedChildren ?? [];
    return args.length > 0 && args.every(isLiteralNode);
  }
  return false;
}

/** A path from a route attribute's token tree: `#[get("/run")]` → `/run`. */
function pathOf(node: TsNode): string {
  const match = /"(?:[^"\\]|\\.)*"/.exec(node.text);
  return match ? unquote(match[0]) : '';
}

export class RustExtractor {
  private readonly out: ParsedFile;
  private readonly scopes: Scope[] = [];
  private readonly modules: string[] = [];
  private readonly callsByNode = new WeakMap<TsNode, CallRec>();
  private matcherFn: ((callee: string, root: string, prop: string | null) => SinkMatch | null) | null = null;

  constructor(
    private readonly rel: string,
    private readonly source: string,
  ) {
    this.out = {
      path: rel,
      lang: 'rs',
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
    this.matcherFn ??= createSinkMatcher({ lang: 'rs', imports: this.out.imports });
    return this.matcherFn(callee, root, prop);
  }

  private framework(): string {
    const sources = this.out.imports.map((imp) => imp.source);
    if (sources.some((source) => source.startsWith('actix_web'))) return 'actix-web';
    if (sources.some((source) => source.startsWith('axum'))) return 'axum';
    if (sources.some((source) => source.startsWith('rocket'))) return 'rocket';
    if (sources.some((source) => source.startsWith('warp'))) return 'warp';
    return 'rust';
  }

  async parse(): Promise<ParsedFile> {
    const parser = await getParser('rs');
    const root = parser.parse(this.source).rootNode;
    this.scopes.push({ funcId: this.moduleFunction(root), locals: new Set() });
    this.walk(root);
    this.scopes.pop();
    if (hasErrorDeep(root)) this.out.parseError = 'syntax errors present';
    return this.out;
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

  private currentFunc(): string {
    const scope = this.scopes[this.scopes.length - 1];
    if (!scope) throw new Error('no Rust scope');
    return scope.funcId;
  }

  /** `mod foo { ... }` qualifies every function it declares with `foo::`. */
  private qname(name: string, className?: string): string {
    return [...this.modules, ...(className ? [className] : []), name].join('::');
  }

  /** The function a name belongs to: an outer scope's local wins over a new key. */
  private keyOwner(chain: string): string {
    const root = chain.split(/[.[]|::/)[0] ?? chain;
    for (let i = this.scopes.length - 1; i >= 0; i--) {
      const scope = this.scopes[i];
      if (scope?.locals.has(root)) return scope.funcId;
    }
    return this.currentFunc();
  }

  /** Names bound by a pattern: `name`, `mut name`, `Path(name)`, `(a, b)`. */
  private patternNames(node: TsNode): string[] {
    switch (node.type) {
      case 'identifier':
      case 'field_identifier':
        return [text(node)];
      case '_':
      case 'reference_pattern':
      case 'macro_invocation':
      case 'literal_pattern':
        return node.type === 'reference_pattern' ? node.namedChildren.flatMap((c) => this.patternNames(c)) : [];
      case 'tuple_struct_pattern':
      case 'tuple_pattern':
      case 'or_pattern':
      case 'slice_pattern':
        return node.namedChildren.flatMap((child) => {
          // The type name in `Path(name)` is not a value the pattern binds.
          if (child.type === 'type_identifier' && node.type === 'tuple_struct_pattern') return [];
          return this.patternNames(child);
        });
      default:
        return node.namedChildren.flatMap((child) => this.patternNames(child));
    }
  }

  private paramsOf(node: TsNode): ParamRec[] {
    const params: ParamRec[] = [];
    let list = node.childForFieldName('parameters');
    if (!list) list = node.namedChildren.find((child) => child.type === 'parameters') ?? null;
    if (!list) return params;
    let index = 0;
    for (const entry of list.namedChildren) {
      if (entry.type === 'self_parameter' || entry.type === 'self') continue;
      const pattern = entry.childForFieldName('pattern') ?? (entry.type === 'parameter' ? entry.namedChildren[0] : entry);
      if (!pattern) continue;
      for (const name of this.patternNames(pattern)) {
        params.push({ name, index, line: line(entry) });
        index += 1;
      }
    }
    return params;
  }

  private collectLocals(body: TsNode, params: ParamRec[]): Set<string> {
    const locals = new Set(params.map((param) => param.name));
    const visit = (node: TsNode): void => {
      if (node.type === 'let_declaration') {
        const pattern = node.childForFieldName('pattern');
        if (pattern) for (const name of this.patternNames(pattern)) locals.add(name);
      }
      if (node.type === 'function_item' || node.type === 'closure_expression') return;
      for (const child of node.namedChildren) visit(child);
    };
    visit(body);
    return locals;
  }

  /** The attribute items immediately above a declaration, in source order. */
  private attributesOf(node: TsNode): TsNode[] {
    const parent = node.parent;
    if (!parent) return [];
    const siblings = parent.namedChildren;
    const index = siblings.findIndex((child) => child === node);
    const out: TsNode[] = [];
    for (let i = index - 1; i >= 0 && siblings[i]?.type === 'attribute_item'; i--) {
      out.unshift(siblings[i] as TsNode);
    }
    return out;
  }

  private isTonic(attrs: TsNode[]): boolean {
    return attrs.some((attr) => /tonic/.test(text(attr)));
  }

  /** Actix and Rocket route attributes name their handler on the function itself. */
  private recordAttributeRoutes(fnId: string, fnName: string, attrs: TsNode[]): void {
    for (const attr of attrs) {
      const inner = attr.namedChildren.find((child) => child.type === 'attribute');
      if (!inner) continue;
      const nameNode = inner.namedChildren.find((child) => child.type === 'identifier');
      if (!nameNode) continue;
      const verb = text(nameNode).toUpperCase();
      if (!HTTP_VERBS.has(verb)) continue;
      const args = inner.childForFieldName('arguments');
      if (!args) continue;
      this.out.routes.push({
        framework: this.framework(),
        verb,
        path: pathOf(args),
        router: '',
        line: line(attr),
        handlerId: fnId,
        handlerName: fnName,
      });
    }
  }

  private walk(node: TsNode): void {
    switch (node.type) {
      case 'function_item':
        this.processFunction(node, undefined, this.attributesOf(node));
        return;
      case 'mod_item': {
        const nameNode = node.childForFieldName('name');
        const body = node.childForFieldName('body');
        if (!nameNode || !body) return;
        this.modules.push(text(nameNode));
        for (const child of body.namedChildren) this.walk(child);
        this.modules.pop();
        return;
      }
      case 'impl_item':
        this.processImpl(node);
        return;
      case 'use_declaration':
        this.recordImport(node);
        return;
      case 'let_declaration': {
        const pattern = node.childForFieldName('pattern');
        const value = node.childForFieldName('value');
        if (pattern && value) this.pushAssignment(pattern, value, node);
        return;
      }
      case 'assignment_expression': {
        const left = node.childForFieldName('left');
        const right = node.childForFieldName('right');
        if (left && right) this.pushAssignment(left, right, node);
        return;
      }
      case 'return_expression': {
        const value = node.namedChildren[0];
        this.out.returns.push({ func: this.currentFunc(), value: value ? this.collectRefs(value) : { refs: [], calls: [] }, line: line(node) });
        return;
      }
      case 'expression_statement': {
        const inner = node.namedChildren.find((child) => child.type !== 'comment');
        if (inner) this.walkExpression(inner);
        return;
      }
      case 'unsafe_block':
        this.recordUnsafe(node);
        for (const child of node.namedChildren) this.walk(child);
        return;
      case 'closure_expression':
        this.recordClosure(node);
        return;
      case 'if_expression':
      case 'for_expression':
      case 'while_expression':
      case 'loop_expression':
      case 'match_expression':
        for (const child of node.namedChildren) this.walk(child);
        return;
      case 'call_expression':
        this.recordCall(node);
        return;
      case 'macro_invocation':
        this.collectRefs(node);
        return;
      default:
        for (const child of node.namedChildren) this.walk(child);
    }
  }

  private walkExpression(node: TsNode): void {
    switch (node.type) {
      case 'call_expression':
        this.recordCall(node);
        return;
      case 'closure_expression':
        this.recordClosure(node);
        return;
      case 'unsafe_block':
        this.recordUnsafe(node);
        return;
      default:
        this.collectRefs(node);
    }
  }

  private recordImport(node: TsNode): void {
    const scoped = node.namedChildren.find((child) => child.type === 'scoped_identifier' || child.type === 'scoped_use_list');
    const simple = node.namedChildren.find((child) => child.type === 'identifier');
    if (!scoped && !simple) return;
    const names: ImportName[] = [];
    let source = '';
    if (scoped?.type === 'scoped_identifier') {
      const parts = text(scoped).split('::');
      source = parts.slice(0, -1).join('::');
      const imported = parts[parts.length - 1] ?? text(scoped);
      names.push({ imported, local: imported });
    } else if (scoped?.type === 'scoped_use_list') {
      const root = scoped.namedChildren.find((child) => child.type === 'identifier');
      source = root ? text(root) : '';
      const list = scoped.namedChildren.find((child) => child.type === 'use_list');
      for (const entry of list?.namedChildren ?? []) {
        const parts = text(entry).split('::');
        const imported = parts[parts.length - 1] ?? text(entry);
        if (imported === '*') continue;
        names.push({ imported, local: imported });
      }
    } else if (simple) {
      source = text(simple);
    }
    const rec: ImportRec = { source, names, line: line(node) };
    if (this.out.imports.some((entry) => entry.source === rec.source)) return;
    this.out.imports.push(rec);
  }

  private processImpl(node: TsNode): void {
    const typeNode = node.childForFieldName('type') ?? node.namedChildren.find((child) => child.type === 'type_identifier');
    if (!typeNode) return;
    const className = text(typeNode).split('::').pop() ?? text(typeNode);
    const traitNode = node.childForFieldName('trait');
    const attrs = this.attributesOf(node);
    const body = node.childForFieldName('body');
    this.out.classes.push({
      name: className,
      file: this.rel,
      startLine: line(node),
      endLine: node.endPosition.row + 1,
      bases: traitNode ? [text(traitNode)] : [],
    });
    if (!body) return;
    for (const child of body.namedChildren) {
      if (child.type !== 'function_item') continue;
      const before = this.out.functions.length;
      this.processFunction(child, className, this.attributesOf(child));
      if (this.isTonic(attrs)) {
        for (const fn of this.out.functions.slice(before)) {
          this.out.routes.push({
            framework: 'tonic',
            verb: 'RPC',
            path: fn.name,
            router: className,
            line: fn.startLine,
            handlerId: fn.id,
            handlerName: fn.name,
          });
        }
      }
    }
  }

  private processFunction(node: TsNode, className: string | undefined, attrs: TsNode[]): void {
    const nameNode = node.childForFieldName('name');
    if (!nameNode) return;
    const name = text(nameNode);
    const qualification = this.qname(name, className);
    const id = `${this.rel}:${qualification}:${line(node)}`;
    const params = this.paramsOf(node);
    const modifiers = node.namedChildren.find((child) => child.type === 'function_modifiers');
    const isAsync = modifiers ? /\basync\b/.test(text(modifiers)) : false;
    const isExtern = modifiers ? /\bextern\b/.test(text(modifiers)) : false;
    const hasSelf = node.childForFieldName('parameters')?.namedChildren.some(
      (child) => child.type === 'self_parameter' || child.type === 'self',
    ) ?? false;
    const kind: FuncKind = className && hasSelf ? 'method' : 'function';
    this.out.functions.push({
      id,
      file: this.rel,
      qname: qualification,
      name,
      kind,
      ...(className ? { className } : {}),
      startLine: line(node),
      endLine: node.endPosition.row + 1,
      params,
      exported:
        node.namedChildren.some((child) => child.type === 'visibility_modifier') || name === 'main' || isExtern,
      async: isAsync,
      decorators: attrs.map((attr) => text(attr)),
      ...(hasSelf ? { receiver: 'self' } : {}),
    });

    if (name === 'main') {
      this.out.console.push({ line: line(node), kind: 'argv', handlerName: name, detail: 'rust main' });
    } else if (isExtern) {
      this.out.console.push({ line: line(node), kind: 'ffi', handlerName: name, detail: `ffi export ${qualification}` });
    }
    this.recordAttributeRoutes(id, name, attrs);

    const body = node.childForFieldName('body');
    if (!body) return;
    const scope: Scope = { funcId: id, locals: this.collectLocals(body, params) };
    if (className) scope.className = className;
    if (hasSelf) scope.receiver = 'self';
    this.scopes.push(scope);
    this.walk(body);
    this.scopes.pop();
  }

  private recordClosure(node: TsNode): CallRec | null {
    const id = `${this.rel}:<anon@L${line(node)}>:${line(node)}`;
    if (this.out.functions.some((fn) => fn.id === id)) return null;
    const params = this.paramsOf(node);
    this.out.functions.push({
      id,
      file: this.rel,
      qname: `<anon@L${line(node)}>`,
      name: `<anon@L${line(node)}>`,
      kind: 'function',
      startLine: line(node),
      endLine: node.endPosition.row + 1,
      params,
      exported: false,
      async: false,
      decorators: [],
    });
    this.out.callbacks.push({ caller: this.currentFunc(), callee: id, line: line(node) });
    const body = node.childForFieldName('body') ?? node.namedChildren.find((child) => child.type === 'block');
    if (body) {
      this.scopes.push({ funcId: id, locals: this.collectLocals(body, params) });
      this.walk(body);
      this.scopes.pop();
    }
    return null;
  }

  /** A string, module path, index read or call result that carries a value. */
  private chainText(node: TsNode): string | null {
    switch (node.type) {
      case 'identifier':
      case 'field_identifier':
      case 'type_identifier':
      case 'self':
      case 'crate':
        return text(node);
      case 'scoped_identifier':
        // A path's text is the path. Its named children are nested
        // `scoped_identifier`s plus the last identifier, so collecting only
        // identifiers would turn `std::env::args` into `args` and lose the
        // module that decides whether the call is a source or a sink.
        return text(node);
      case 'field_expression': {
        const value = node.childForFieldName('value');
        const field = node.childForFieldName('field');
        if (!value || !field) return null;
        const base = this.chainText(value);
        return base === null ? text(field) : `${base}.${text(field)}`;
      }
      case 'index_expression': {
        const value = node.childForFieldName('value') ?? node.namedChildren[0];
        const base = value ? this.chainText(value) : null;
        return base === null ? null : `${base}[...]`;
      }
      case 'call_expression': {
        const fn = node.childForFieldName('function') ?? node.namedChildren[0];
        return fn ? this.chainText(fn) : null;
      }
      case 'generic_function': {
        const fn = node.childForFieldName('function') ?? node.namedChildren[0];
        return fn ? this.chainText(fn) : null;
      }
      case 'paren_expression':
      case 'reference_expression':
      case 'try_expression':
      case 'cast_expression': {
        const inner = node.namedChildren[0];
        return inner ? this.chainText(inner) : null;
      }
      default:
        return null;
    }
  }

  private argumentsOf(node: TsNode): TsNode[] {
    const args = node.childForFieldName('arguments');
    if (!args) return [];
    return args.namedChildren.filter((child) => child.type !== 'comment');
  }

  private pushChain(chain: string, refs: Set<string>): void {
    const trimmed = chain.replace(/\[\.\.\.\]/g, '');
    refs.add(`${this.keyOwner(trimmed)}::${trimmed}`);
    if (trimmed !== chain) refs.add(`${this.keyOwner(trimmed)}::${chain}`);
    // The receiver of a method call is a value too: `req.query_string()` reads
    // `req`, and a handler's parameter is what seeds it.
    const root = chain.split(/[.[]|::/)[0] ?? chain;
    if (root !== trimmed) refs.add(`${this.keyOwner(root)}::${root}`);
  }

  collectRefs(node: TsNode): RefSet {
    const refs = new Set<string>();
    const calls: string[] = [];
    let built = false;

    const visit = (current: TsNode): void => {
      switch (current.type) {
        case 'identifier':
        case 'field_identifier':
        case 'type_identifier':
        case 'scoped_identifier':
        case 'self':
        case 'crate':
        case 'field_expression':
        case 'index_expression': {
          const chain = this.chainText(current);
          if (chain !== null) this.pushChain(chain, refs);
          else for (const child of current.namedChildren) visit(child);
          return;
        }
        case 'call_expression': {
          const rec = this.recordCall(current);
          if (rec) calls.push(rec.id);
          const fn = current.childForFieldName('function') ?? current.namedChildren[0];
          if (fn) visit(fn);
          return;
        }
        case 'macro_invocation': {
          built = true;
          const tree = current.namedChildren.find((child) => child.type === 'token_tree');
          for (const child of tree?.namedChildren ?? []) {
            if (child.type === 'string_literal' || child.type === 'char_literal') continue;
            visit(child);
          }
          return;
        }
        case 'binary_expression': {
          const operator = current.childForFieldName('operator');
          if (operator && ['+', '+=', 'format!'].includes(text(operator))) built = true;
          for (const child of current.namedChildren) visit(child);
          return;
        }
        case 'closure_expression':
          this.recordClosure(current);
          return;
        case 'unsafe_block':
          this.recordUnsafe(current);
          for (const child of current.namedChildren) visit(child);
          return;
        case 'string_literal':
        case 'raw_string_literal':
        case 'integer_literal':
        case 'float_literal':
        case 'char_literal':
        case 'boolean_literal':
        case 'comment':
          return;
        default:
          for (const child of current.namedChildren) visit(child);
      }
    };

    visit(node);
    const set: RefSet = { refs: [...refs], calls };
    if (built) set.built = true;
    return set;
  }

  private pushAssignment(target: TsNode, valueNode: TsNode, at: TsNode): void {
    // Collect the value even for `let _ = expr`: the discarded binding is the
    // common way Rust calls a sink or opens an `unsafe` block, and skipping the
    // expression would lose the call and its arguments entirely.
    const value = this.collectRefs(valueNode);
    const name = this.chainText(target);
    if (name === null || name === '_') return;
    this.out.assigns.push({ func: this.currentFunc(), target: name, value, line: line(at) });
  }

  /** `unsafe` is an effect with no callee; its block reads the values it uses. */
  private recordUnsafe(node: TsNode): void {
    const at = line(node);
    const args: RefSet = { refs: [], calls: [] };
    const block = node.namedChildren.find((child) => child.type === 'block') ?? node;
    for (const child of block.namedChildren) {
      const part = this.collectRefs(child);
      args.refs.push(...part.refs);
      args.calls.push(...part.calls);
      if (part.built) args.built = true;
    }
    this.out.sinks.push({
      id: `sink:${this.rel}:${at}:unsafe`,
      file: this.rel,
      func: this.currentFunc(),
      line: at,
      kind: 'code_injection',
      cwe: SINK_CWE.code_injection,
      text: 'unsafe',
      args,
      dynamic: true,
    });
  }

  private recordCall(node: TsNode): CallRec | null {
    const recorded = this.callsByNode.get(node);
    if (recorded) return recorded;
    const fn = node.childForFieldName('function') ?? node.namedChildren[0];
    if (!fn) return null;

    // `Command::new(cmd).status().unwrap()` is three calls. The inner spawn is
    // the sink; recording only the outer method would lose the command value.
    for (const child of fn.namedChildren) this.recordNestedCalls(child, node);

    const calleeText = this.chainText(fn) ?? text(fn);
    const parts = calleeText.split('.');
    const prop = parts.length > 1 ? parts[parts.length - 1] ?? null : null;
    const root = parts.length > 1 ? parts.slice(0, -1).join('.') : calleeText;
    const argNodes = this.argumentsOf(node);
    const args = argNodes.map((arg) => this.collectRefs(arg));
    const id = `${this.rel}:${line(node)}:${calleeText}:${this.out.calls.length}`;
    const rec: CallRec = {
      id,
      caller: this.currentFunc(),
      calleeText,
      root,
      prop,
      file: this.rel,
      line: line(node),
      args,
      source: isSourceCall('rs', calleeText) || undefined,
    };
    this.out.calls.push(rec);
    this.callsByNode.set(node, rec);

    this.recordRouteCall(calleeText, root, prop, argNodes, node);
    if (isProcessSource('rs', calleeText) || isSourceCall('rs', calleeText)) this.noteSource(calleeText, line(node));

    const matched = this.matcher(calleeText, root, prop);
    const sink = matched && this.isRealSink(matched, argNodes) ? matched : null;
    if (sink) {
      const positions = sink.valueArgs;
      const chosen = positions ? args.filter((_, index) => positions.includes(index)) : args;
      const merged: RefSet = { refs: [], calls: [], built: false };
      for (const arg of chosen) {
        merged.refs.push(...arg.refs);
        merged.calls.push(...arg.calls);
        if (arg.built) merged.built = true;
      }
      this.out.sinks.push({
        id: `sink:${id}`,
        file: this.rel,
        line: rec.line,
        func: rec.caller,
        kind: sink.kind,
        cwe: sink.cwe,
        text: calleeText,
        args: merged,
        dynamic: argNodes.some((arg) => !isLiteralNode(arg)),
      });
    }
    return rec;
  }

  private recordNestedCalls(node: TsNode, outer: TsNode): void {
    if (node === outer) return;
    if (node.type === 'call_expression') {
      this.recordCall(node);
      return;
    }
    for (const child of node.namedChildren) this.recordNestedCalls(child, outer);
  }

  /**
   * SQL and filesystem calls are sinks only when the argument can carry a
   * value. `sqlx::query("SELECT 1")` is fixed text and `fs::read("config.toml")`
   * is a fixed path; neither is a finding the graph should claim.
   */
  private isRealSink(sink: SinkMatch, args: TsNode[]): boolean {
    if (args.length === 0) return false;
    const positions = sink.valueArgs ?? args.map((_, index) => index);
    const dangerous = positions.map((index) => args[index]).filter((node): node is TsNode => node !== undefined);
    if (!sink.kind.startsWith('fs_')) return dangerous.some((node) => node.type === 'macro_invocation' || !isLiteralNode(node)) || sink.kind === 'command_exec';
    return dangerous.some((node) => !isLiteralNode(node));
  }

  private noteSource(root: string, at: number): void {
    const func = this.currentFunc();
    if (this.out.sources.some((entry) => entry.func === func && entry.root === root)) return;
    this.out.sources.push({ func, kind: isProcessSource('rs', root) ? 'cli' : 'http', root, line: at });
  }

  /** A handler registered by `Router::route`, `web::get().to` or Warp's `.map`. */
  private recordRouteCall(calleeText: string, root: string, prop: string | null, args: TsNode[], at: TsNode): void {
    if (!prop || args.length === 0) return;

    if (prop === 'route' && args.length >= 2 && args[0]?.type === 'string_literal') {
      const handler = this.handlerOf(args[1]);
      if (!handler) return;
      this.out.routes.push({
        framework: calleeText.includes('App') ? 'actix-web' : this.framework(),
        verb: 'ANY',
        path: pathOf(args[0]),
        router: root,
        line: line(at),
        ...handler,
      });
      return;
    }

    if (prop === 'to' && /web::(get|post|put|patch|delete|head|options)/.test(calleeText)) {
      const verb = [...WEB_VERBS].find((candidate) => calleeText.includes(`web::${candidate}()`))?.toUpperCase() ?? 'ANY';
      const handler = this.handlerOf(args[0]);
      if (!handler) return;
      const path = this.enclosingRoutePath(args[0]);
      this.out.routes.push({
        framework: 'actix-web',
        verb,
        path,
        router: root,
        line: line(at),
        ...handler,
      });
      return;
    }

    if (prop === 'map' && /warp::/.test(`${calleeText} ${root}`)) {
      const handler = this.handlerOf(args[0]);
      if (!handler) return;
      const path = this.warpPathOf(at);
      this.out.routes.push({ framework: 'warp', verb: 'ANY', path, router: root, line: line(at), ...handler });
    }
  }

  /** The literal a `warp::path("...")` filter was built with. */
  private warpPathOf(node: TsNode): string {
    if (node.type === 'call_expression') {
      const fn = node.childForFieldName('function');
      if (fn && text(fn) === 'warp::path') {
        const first = this.argumentsOf(node)[0];
        if (first?.type === 'string_literal') return pathOf(first);
      }
    }
    for (const child of node.namedChildren) {
      const found = this.warpPathOf(child);
      if (found) return found;
    }
    return '';
  }

  /** The function a router argument names, or the closure it declares. */
  private handlerOf(node: TsNode | undefined): Pick<RouteRec, 'handlerId' | 'handlerName'> | null {
    if (!node) return null;
    let target: TsNode = node;
    if (target.type === 'call_expression') {
      const fn = target.childForFieldName('function');
      const name = fn ? text(fn) : '';
      if (!WEB_VERBS.has(name)) return null;
      const args = this.argumentsOf(target);
      if (!args[0]) return null;
      target = args[0];
    }
    if (target.type === 'closure_expression') {
      const at = line(target);
      const id = `${this.rel}:<anon@L${at}>:${at}`;
      this.recordClosure(target);
      return { handlerId: id };
    }
    const name = this.chainText(target);
    if (!name) return null;
    return { handlerName: name };
  }

  /** The path of the `.route("/x", ...)` call a handler was passed into. */
  private enclosingRoutePath(node: TsNode | undefined): string {
    let current = node?.parent ?? null;
    for (let depth = 0; current && depth < 6; depth++) {
      if (current.type === 'call_expression') {
        const fn = current.childForFieldName('function');
        if (fn && text(fn).endsWith('.route')) {
          const first = this.argumentsOf(current)[0];
          if (first?.type === 'string_literal') return pathOf(first);
        }
      }
      current = current.parent;
    }
    return '';
  }
}

export async function parseRustFile(rel: string, source: string): Promise<ParsedFile> {
  const extractor = new RustExtractor(rel, source);
  return extractor.parse();
}
