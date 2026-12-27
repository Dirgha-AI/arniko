/**
 * Ruby extractor.
 *
 * Same contract as the Python, TypeScript, Java and Go extractors: one pass over
 * the tree-sitter AST producing functions, calls with their argument symbols,
 * assignments, returns, sinks, and the registrations that make a function an
 * entry point. Four things are Ruby's own and worth naming:
 *
 * - **A class is a global constant, not an imported name.** `Foo.bar` names the
 *   class `Foo` wherever it was defined, and `require_relative 'foo'` is a hint
 *   rather than the binding. The resolver therefore looks a constant up across
 *   the repository, and binds only when exactly one class declares that name.
 * - **`self.x` and a bare `x` inside a method are the same method lookup.**
 *   Ruby has one method namespace per class, so both are recorded with the
 *   receiver `self`, which the resolver already reads as 'a method of this
 *   class'.
 * - **A code block is a function.** `get '/run' do … end` and `[...].each do
 *   … end` both run later than the line that writes them, so the block becomes a
 *   function with a callback edge, exactly as a JavaScript arrow does.
 * - **The routes are calls.** Rails writes `get '/users/:id', to: 'users#show'`
 *   and Sinatra writes `get '/run' do … end`; both are a verb-named call whose
 *   first argument is the path, which is all the route record needs.
 *
 * Nothing here decides a finding's state. The extractor produces structure; the
 * tracer walks it, and the contract caps a graph path at `reachable` because a
 * path is not an executed check.
 */

import { containsNodeType, getParser, hasErrorDeep, type TsNode } from '../languages.js';
import { createSinkMatcher, SINK_CWE, type SinkMatch } from '../sinks.js';
import { isProcessSource, isSourceCall } from '../sources.js';
import type {
  CallRec,
  ClassRec,
  ConsoleEntryRec,
  ControlRec,
  FuncKind,
  FuncRec,
  ImportRec,
  ParamRec,
  ParsedFile,
  RefSet,
  SourceRec,
} from '../types.js';

type Visibility = 'public' | 'private' | 'protected';

/** Node types that build a function value in Ruby. */
const CLOSURE_NODES: ReadonlySet<string> = new Set(['lambda', 'block', 'do_block']);

const LITERALS = new Set([
  'integer',
  'float',
  'true',
  'false',
  'nil',
  'simple_symbol',
  'regex',
  'character',
  'self',
]);

/** Router methods that register a handler, and the verb each one implies. */
const ROUTE_VERBS: Record<string, string> = {
  get: 'GET',
  post: 'POST',
  put: 'PUT',
  patch: 'PATCH',
  delete: 'DELETE',
  head: 'HEAD',
  options: 'OPTIONS',
  match: 'ANY',
  root: 'ANY',
};

/** Receivers whose verb-named method is a route registration rather than a call. */
const ROUTER_ROOT =
  /^(routes|app|map|draw|resources|http|server|api|router|sinatra)$/i;

/** Processes that run a Ruby file: the check a script uses to find itself. */
const SCRIPT_GUARD = /__FILE__/;

/** Methods that call a method the program names at run time. */
const DYNAMIC_DISPATCH = new Set([
  'send',
  'public_send',
  '__send__',
  'instance_variable_get',
  'instance_variable_set',
]);

/** The process boundary: a script's arguments and its standard input. */
const PROCESS_ROOTS = new Set(['ARGV', '$stdin', 'STDIN']);

/** Methods that read a request's values in Rails and Sinatra. */
const REQUEST_ROOTS = new Set(['params', 'cookies', 'session', 'request']);

interface Scope {
  funcId: string;
  locals: Set<string>;
  /** The class whose method body this is, so `@field` belongs to the class. */
  klass?: string;
}

function line(node: TsNode): number {
  return node.startPosition.row + 1;
}

function text(node: TsNode): string {
  return node.text;
}

function unquote(raw: string): string {
  return raw.replace(/^['']|['']$/g, '');
}

/**
 * True when an expression carries no value from anywhere else.
 *
 * A string with `#{}` in it is not a literal however constant the rest looks,
 * and reading it as one would make an interpolated shell command invisible.
 */
function isLiteralNode(node: TsNode): boolean {
  if (LITERALS.has(node.type)) return true;
  if (node.type === 'string')
    return !node.namedChildren.some((child) => child.type === 'interpolation');
  if (
    node.type === 'array' ||
    node.type === 'hash' ||
    node.type === 'argument_list'
  ) {
    return node.namedChildren.every((child) => isLiteralNode(child));
  }
  if (node.type === 'pair') {
    return node.namedChildren.every(
      (child) => child.type === 'hash_key_symbol' || isLiteralNode(child),
    );
  }
  return false;
}

export class RubyExtractor {
  private readonly out: ParsedFile;
  private readonly scopes: Scope[] = [];
  private matcherFn:
    | ((callee: string, root: string, prop: string | null) => SinkMatch | null)
    | null = null;
  /** The class or module nesting a `def` inside a `class` body belongs to. */
  private readonly klassStack: Array<{ name: string; bases: string[] }> = [];
  private readonly moduleStack: string[] = [];
  /** The visibility Ruby's `private`/`protected`/`public` call last set. */
  private readonly visibilityStack: Visibility[] = [];

  constructor(
    private readonly rel: string,
    private readonly source: string,
  ) {
    this.out = {
      path: rel,
      lang: 'rb',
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

  private matcher(
    callee: string,
    root: string,
    prop: string | null,
  ): SinkMatch | null {
    this.matcherFn ??= createSinkMatcher({
      lang: 'rb',
      imports: this.out.imports,
    });
    return this.matcherFn(callee, root, prop);
  }

  async parse(): Promise<ParsedFile> {
    const parser = await getParser('rb');
    const tree = parser.parse(this.source);
    const root = tree.rootNode;
    const moduleId = this.moduleFunction(root);
    this.scopes.push({ funcId: moduleId, locals: this.collectLocals(root) });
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
    if (!scope) throw new Error('no scope');
    return scope.funcId;
  }

  private currentClass(): string | undefined {
    return this.klassStack[this.klassStack.length - 1]?.name;
  }

  /**
   * Where a chain's value lives.
   *
   * `@field` written in one method of `Foo` and read in another is one value,
   * so a receiver's instance variable is keyed by the class. Everything else
   * belongs to the innermost function that declares the name.
   */
  private keyOwner(chain: string): string {
    const rootName = chain.split(/[.[(]/)[0] ?? chain;
    if (rootName.startsWith('@') || rootName === 'self') {
      const klass = this.currentClass();
      if (klass) return `${this.rel}#${klass}`;
    }
    for (let i = this.scopes.length - 1; i >= 0; i--) {
      const scope = this.scopes[i];
      if (scope && scope.locals.has(rootName)) return scope.funcId;
    }
    return this.currentFunc();
  }

  private collectLocals(body: TsNode): Set<string> {
    const locals = new Set<string>();
    const visit = (node: TsNode): void => {
      switch (node.type) {
        case 'assignment':
        case 'operator_assignment': {
          const left = node.childForFieldName('left');
          for (const name of left ? this.declaredNames(left) : [])
            locals.add(name);
          break;
        }
        case 'method':
        case 'singleton_method':
        case 'lambda':
        case 'block':
        case 'do_block': {
          // A nested function's names belong to its own body, which is walked
          // with its parameters already in scope. Harvesting them here would
          // hand every outer scope a parameter name from somewhere else.
          const name = node.childForFieldName('name');
          if (name) locals.add(text(name));
          return;
        }
        case 'for': {
          const pattern = node.childForFieldName('pattern');
          for (const name of pattern ? this.declaredNames(pattern) : [])
            locals.add(name);
          break;
        }
        default:
          break;
      }
      for (const child of node.namedChildren) visit(child);
    };
    visit(body);
    return locals;
  }

  private localsWithParams(body: TsNode, params: ParamRec[]): Set<string> {
    const locals = this.collectLocals(body);
    for (const param of params) locals.add(param.name);
    return locals;
  }

  /** The names a pattern on the left of `=` binds. */
  private declaredNames(node: TsNode): string[] {
    switch (node.type) {
      case 'identifier':
      case 'instance_variable':
      case 'class_variable':
      case 'global_variable':
        return [text(node)];
      case 'left_assignment_list':
      case 'multiple_assignment':
        return node.namedChildren.flatMap((child) => this.declaredNames(child));
      default:
        return [];
    }
  }

  private paramsOf(node: TsNode): ParamRec[] {
    const params: ParamRec[] = [];
    const list =
      node.childForFieldName('parameters') ??
      node.namedChildren.find(
        (child) =>
          child.type === 'method_parameters' ||
          child.type === 'lambda_parameters' ||
          child.type === 'block_parameters',
      ) ??
      null;
    if (!list) return params;
    let index = 0;
    for (const entry of list.namedChildren) {
      const name = this.parameterName(entry);
      if (name === null) continue;
      params.push({ name, index, line: line(entry) });
      index += 1;
    }
    return params;
  }

  private parameterName(node: TsNode): string | null {
    if (node.type === 'identifier') return text(node);
    if (node.type === 'comment') return null;
    const direct =
      node.childForFieldName('name') ??
      node.namedChildren.find(
        (child) =>
          child.type === 'identifier' || child.type === 'instance_variable',
      );
    if (direct) return text(direct);
    const inner = node.namedChildren.find((child) =>
      [
        'optional_parameter',
        'keyword_parameter',
        'splat_parameter',
        'hash_splat_parameter',
        'block_parameter',
        'destructured_parameter',
      ].includes(child.type),
    );
    return inner ? this.parameterName(inner) : null;
  }

  private walk(node: TsNode): void {
    switch (node.type) {
      case 'class':
        this.processClass(node);
        return;
      case 'module':
        this.processModule(node);
        return;
      case 'singleton_class': {
        const body = node.childForFieldName('body');
        if (body) {
          for (const child of body.namedChildren) this.walk(child);
        }
        return;
      }
      case 'method':
        this.processMethod(node, {
          kind: this.currentClass() ? 'method' : 'function',
        });
        return;
      case 'singleton_method':
        this.processMethod(node, { kind: 'method', singleton: true });
        return;
      case 'assignment':
      case 'operator_assignment':
        this.recordAssignment(node);
        return;
      case 'return': {
        const valueNode = node.namedChildren[0];
        const value = valueNode
          ? this.collectRefs(valueNode)
          : { refs: [], calls: [] };
        this.out.returns.push({
          func: this.currentFunc(),
          value,
          line: line(node),
        });
        return;
      }
      case 'body_statement':
      case 'block_body': {
        this.recordSequence(node);
        for (const child of node.namedChildren) this.walk(child);
        return;
      }
      case 'if':
      case 'unless':
      case 'while':
      case 'until':
      case 'for':
      case 'case':
      case 'begin': {
        this.recordBranch(node);
        this.recordScriptGuard(node);
        for (const child of node.namedChildren) this.walk(child);
        return;
      }
      case 'if_modifier':
      case 'unless_modifier':
      case 'while_modifier':
      case 'until_modifier': {
        for (const child of node.namedChildren) this.walk(child);
        return;
      }
      case 'call':
      case 'command':
      case 'command_call': {
        this.recordCall(node);
        return;
      }
      case 'identifier': {
        // `private`, `protected` and `public` are bare identifiers inside a
        // class body, and they decide whether the next `def` is an action.
        const name = text(node);
        if (
          this.klassStack.length > 0 &&
          (name === 'private' || name === 'protected' || name === 'public')
        ) {
          this.setVisibility(name);
        }
        return;
      }
      case 'subshell':
        this.recordSubshell(node);
        return;
      case 'heredoc_beginning':
        return;
      case 'alias':
      case 'undef':
        return;
      default:
        for (const child of node.namedChildren) this.walk(child);
    }
  }

  private setVisibility(next: Visibility): void {
    if (this.visibilityStack.length === 0) return;
    this.visibilityStack[this.visibilityStack.length - 1] = next;
  }

  private processClass(node: TsNode): void {
    const nameNode = node.childForFieldName('name');
    const rawName = nameNode ? text(nameNode) : `<class@L${line(node)}>`;
    const prefix = this.moduleStack.join('::');
    const name = prefix ? `${prefix}::${rawName}` : rawName;
    const bases: string[] = [];
    const superclass = node.childForFieldName('superclass');
    for (const child of superclass?.namedChildren ?? [])
      bases.push(text(child));
    const rec: ClassRec = {
      name,
      file: this.rel,
      startLine: line(node),
      endLine: node.endPosition.row + 1,
      bases,
    };
    this.out.classes.push(rec);

    this.klassStack.push({ name, bases });
    this.visibilityStack.push('public');
    const body = node.childForFieldName('body');
    if (body) this.walkClassBody(body);
    const defaultVisibility = this.visibilityStack.pop() ?? 'public';
    const klass = this.klassStack.pop();

    // A controller is a class the framework dispatches to: every public method
    // is an action, reachable from a request without any route written in this
    // file. That is the framework's contract, and the reason a Rails app has an
    // entry point at all.
    if (klass && this.isController(klass.name, klass.bases)) {
      for (const fn of this.out.functions) {
        if (fn.className !== klass.name || fn.kind !== 'method' || !fn.exported)
          continue;
        if (fn.name.startsWith('_') || fn.name === 'initialize') continue;
        // `def self.x` is a class method, which Rails does not dispatch to.
        if (
          fn.decorators.includes('singleton') ||
          fn.decorators.includes('private')
        )
          continue;
        this.out.routes.push({
          framework: 'rails',
          verb: 'ANY',
          path: `/${this.controllerSegment(klass.name)}/${fn.name}`,
          handlerId: fn.id,
          router: klass.name,
          line: fn.startLine,
        });
      }
    }
    void defaultVisibility;
  }

  private isController(name: string, bases: string[]): boolean {
    if (!/Controller$/.test(name)) return false;
    return bases.some((base) =>
      /(ApplicationController|ActionController|Controller)$/.test(base),
    );
  }

  /** `UsersController` → `users`, the segment Rails routes it under. */
  private controllerSegment(name: string): string {
    const simple = name.split('::').pop() ?? name;
    return simple
      .replace(/Controller$/, '')
      .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
      .toLowerCase();
  }

  /**
   * A module is a namespace whose singleton methods are called through its
   * constant: `module Shell; def self.run(cmd); end; end` is `Shell.run(cmd)`.
   *
   * It is pushed onto the class stack for that reason. A module cannot be a
   * controller, so it adds no routes of its own.
   */
  private processModule(node: TsNode): void {
    const nameNode = node.childForFieldName('name');
    const raw = nameNode ? text(nameNode) : `<module@L${line(node)}>`;
    const prefix = this.moduleStack.join('::');
    const name = prefix ? `${prefix}::${raw}` : raw;
    // A module is recorded as a namespace, because that is exactly what its
    // constant binds: `Shell.run` finds `Shell` the same way it finds a class.
    this.out.classes.push({
      name,
      file: this.rel,
      startLine: line(node),
      endLine: node.endPosition.row + 1,
      bases: [],
    });
    this.moduleStack.push(raw);
    this.klassStack.push({ name, bases: [] });
    this.visibilityStack.push('public');
    const body = node.childForFieldName('body');
    if (body) this.walkClassBody(body);
    this.visibilityStack.pop();
    this.klassStack.pop();
    this.moduleStack.pop();
  }

  /**
   * A class body is where `private` and `def` alternate, so it is walked in
   * order: the visibility call sets what the next `def` is.
   */
  private walkClassBody(body: TsNode): void {
    for (const child of body.namedChildren) {
      if (child.type === 'identifier') {
        const name = text(child);
        if (name === 'private' || name === 'protected' || name === 'public') {
          this.setVisibility(name);
          continue;
        }
      }
      this.walk(child);
    }
  }

  private processMethod(
    node: TsNode,
    options: { kind?: FuncKind; singleton?: boolean },
  ): void {
    const nameNode = node.childForFieldName('name');
    if (!nameNode) return;
    const name = text(nameNode);
    const klass = this.currentClass();
    const qname = klass ? `${klass}.${name}` : name;
    const id = `${this.rel}:${qname}:${line(node)}`;
    const params = this.paramsOf(node);
    const visibility =
      this.visibilityStack[this.visibilityStack.length - 1] ?? 'public';
    const rec: FuncRec = {
      id,
      file: this.rel,
      qname,
      name,
      kind: options.kind ?? 'method',
      ...(klass ? { className: klass } : {}),
      startLine: line(node),
      endLine: node.endPosition.row + 1,
      params,
      exported: visibility === 'public' && !name.startsWith('_'),
      async: false,
      // A singleton method is `def self.x`; the marker is what tells the two
      // apart when a class defines both `x` and `self.x`.
      decorators: options.singleton
        ? ['singleton']
        : visibility === 'public'
          ? []
          : [visibility],
    };
    this.out.functions.push(rec);

    const body = node.childForFieldName('body');
    const scope: Scope = {
      funcId: id,
      locals: body
        ? this.localsWithParams(body, params)
        : new Set(params.map((p) => p.name)),
    };
    if (klass) scope.klass = klass;
    this.scopes.push(scope);
    if (body) {
      if (body.type === 'body_statement' || body.type === 'block_body') {
        this.recordSequence(body);
        for (const child of body.namedChildren) this.walk(child);
      } else {
        this.walk(body);
      }
    }
    this.scopes.pop();
  }

  private recordAssignment(node: TsNode): void {
    const left = node.childForFieldName('left');
    const right = node.childForFieldName('right');
    if (!left) return;
    const compound = node.type === 'operator_assignment';
    const targets =
      left.type === 'left_assignment_list' ? left.namedChildren : [left];
    if (targets.length === 1) {
      const target = targets[0];
      if (!target) return;
      const chain = this.chainText(target);
      if (chain === null) return;
      const value = right ? this.collectRefs(right) : { refs: [], calls: [] };
      const merged: RefSet = compound
        ? {
            refs: [
              ...new Set([...value.refs, ...this.collectRefs(target).refs]),
            ],
            calls: value.calls,
            built: true,
          }
        : value;
      const ctor = right ? this.constructedType(right) : null;
      const closure =
        right && (right.type === 'lambda' || right.type === 'block' || right.type === 'do_block')
          ? this.recordClosure(right)
          : null;
      const holdsClosure = right ? containsNodeType(right, CLOSURE_NODES) : false;
      this.out.assigns.push({
        func: this.currentFunc(),
        target: chain,
        value: merged,
        line: line(node),
        ...(ctor ? { ctor } : {}),
        ...(closure ? { closureId: closure } : {}),
        ...(holdsClosure ? { holdsClosure: true } : {}),
      });
      return;
    }
    // `a, b = f()` binds every name to the same call's result.
    const merged = right ? this.collectRefs(right) : { refs: [], calls: [] };
    for (const target of targets) {
      const chain = this.chainText(target);
      if (chain === null) continue;
      this.out.assigns.push({
        func: this.currentFunc(),
        target: chain,
        value: merged,
        line: line(node),
      });
    }
  }

  /**
   * `Service.new` is the one place a Ruby variable's class is written down.
   *
   * Without it, `svc = Service.new; svc.handle(cmd)` is a call the resolver
   * cannot see: the receiver is neither `self` nor a constant, so the method
   * behind it loses its only incoming edge and a sink there reads
   * `unreachable` on no evidence at all.
   */
  private constructedType(node: TsNode): string | null {
    if (node.type !== 'call' && node.type !== 'command') return null;
    const method = node.childForFieldName('method');
    const receiver = node.childForFieldName('receiver');
    if (!method || !receiver || text(method) !== 'new') return null;
    const name = this.chainText(receiver);
    if (name === null) return null;
    return name.replace(/^::/, '');
  }

  private recordSequence(body: TsNode): void {
    const statements = body.namedChildren.filter(
      (child) => child.type !== 'comment',
    );
    for (let i = 0; i + 1 < statements.length; i++) {
      const from = statements[i];
      const to = statements[i + 1];
      if (!from || !to) continue;
      this.out.control.push({
        func: this.currentFunc(),
        fromLine: line(from),
        toLine: line(to),
        kind: 'seq',
      });
    }
  }

  private recordBranch(node: TsNode): void {
    const kind: ControlRec['kind'] =
      node.type === 'begin'
        ? 'try'
        : node.type === 'if' || node.type === 'unless' || node.type === 'case'
          ? 'branch'
          : 'loop';
    const head = line(node);
    for (const child of node.namedChildren) {
      if (
        child.type !== 'then' &&
        child.type !== 'body_statement' &&
        child.type !== 'else'
      )
        continue;
      const first = child.namedChildren[0];
      this.out.control.push({
        func: this.currentFunc(),
        fromLine: head,
        toLine: first ? line(first) : head,
        kind,
      });
    }
  }

  /**
   * `if __FILE__ == $0` is how a Ruby file says 'run me as a program'.
   *
   * The body is the module function, and the arguments it reads are `ARGV`, so
   * the start is recorded as an argv start rather than assumed for every file:
   * a library that is only ever required has no such guard.
   */
  private recordScriptGuard(node: TsNode): void {
    const condition =
      node.childForFieldName('condition') ?? node.namedChildren[0];
    if (!condition || !SCRIPT_GUARD.test(text(condition))) return;
    if (
      !text(condition).includes('$0') &&
      !text(condition).includes('$PROGRAM_NAME')
    )
      return;
    const existing = this.out.console.some(
      (entry) => entry.detail === 'ruby __FILE__ == $0',
    );
    if (existing) return;
    const entry: ConsoleEntryRec = {
      line: line(node),
      kind: 'argv',
      handlerId: this.scopes[0]?.funcId,
      detail: 'ruby __FILE__ == $0',
    };
    this.out.console.push(entry);
  }

  private chainText(node: TsNode): string | null {
    switch (node.type) {
      case 'identifier':
      case 'constant':
      case 'instance_variable':
      case 'class_variable':
      case 'global_variable':
      case 'self':
        return text(node);
      case 'scope_resolution': {
        const left = node.childForFieldName('scope');
        const right =
          node.childForFieldName('name') ??
          node.namedChildren[node.namedChildren.length - 1];
        if (!right) return text(node);
        const base = left ? this.chainText(left) : null;
        return base === null ? text(right) : `${base}::${text(right)}`;
      }
      case 'element_reference': {
        const object =
          node.childForFieldName('object') ?? node.namedChildren[0];
        const base = object ? this.chainText(object) : null;
        return base === null ? null : `${base}[...]`;
      }
      case 'call':
      case 'command':
      case 'command_call': {
        const receiver = node.childForFieldName('receiver');
        const method = node.childForFieldName('method');
        if (!method) return null;
        const base = receiver ? this.chainText(receiver) : null;
        return base === null ? text(method) : `${base}.${text(method)}`;
      }
      case 'instance_variable_name':
        return text(node);
      case 'begin': {
        const inner = node.namedChildren[0];
        return inner ? this.chainText(inner) : null;
      }
      case 'parenthesized_statements': {
        const inner = node.namedChildren[0];
        return inner ? this.chainText(inner) : null;
      }
      case 'string':
        return null;
      default:
        return null;
    }
  }

  private argumentsOf(node: TsNode): TsNode[] {
    const args = node.childForFieldName('arguments');
    if (args)
      return args.namedChildren.filter((child) => child.type !== 'comment');
    // `command` nodes hold their arguments as bare children after the method.
    return node.namedChildren.filter(
      (child) =>
        child.type !== 'identifier' &&
        child.type !== 'constant' &&
        child.type !== 'block' &&
        child.type !== 'do_block' &&
        child.type !== 'comment',
    );
  }

  collectRefs(node: TsNode): RefSet {
    const refs = new Set<string>();
    const calls: string[] = [];
    let built = false;

    const push = (chain: string): void => {
      refs.add(`${this.keyOwner(chain)}::${chain}`);
    };

    const visit = (current: TsNode): void => {
      switch (current.type) {
        case 'identifier':
        case 'constant':
        case 'instance_variable':
        case 'class_variable':
        case 'global_variable':
          push(text(current));
          return;
        case 'scope_resolution':
        case 'element_reference': {
          const chain = this.chainText(current);
          if (chain !== null) {
            push(chain);
            // `params[:cmd]` is a request read in the value-flow sense and a
            // source in the entry sense; both are recorded from the read.
            this.noteRequestRead(chain, line(current));
            for (const child of current.namedChildren) {
              if (child.type === 'interpolation') visit(child);
            }
            return;
          }
          for (const child of current.namedChildren) visit(child);
          return;
        }
        case 'call':
        case 'command':
        case 'command_call': {
          const rec = this.recordCall(current);
          if (rec) calls.push(rec.id);
          const receiver = current.childForFieldName('receiver');
          if (receiver) {
            const chain = this.chainText(receiver);
            if (chain !== null && !this.matcher(chain, chain, null))
              push(chain);
          }
          for (const arg of this.argumentsOf(current)) visit(arg);
          return;
        }
        case 'string': {
          const interpolated = current.namedChildren.some(
            (child) => child.type === 'interpolation',
          );
          if (interpolated) built = true;
          for (const child of current.namedChildren) {
            if (child.type === 'interpolation') visit(child);
          }
          return;
        }
        case 'subshell': {
          const shellId = this.recordSubshell(current);
          calls.push(shellId);
          for (const child of current.namedChildren) {
            if (child.type === 'string_content') continue;
            visit(child);
          }
          return;
        }
        case 'binary': {
          const operator = current.childForFieldName('operator');
          if (operator && (text(operator) === '+' || text(operator) === '<<'))
            built = true;
          for (const child of current.namedChildren) {
            if (child.type === 'comment') continue;
            visit(child);
          }
          return;
        }
        case 'lambda':
        case 'block':
        case 'do_block': {
          this.recordClosure(current);
          return;
        }
        case 'hash':
        case 'array': {
          for (const child of current.namedChildren) {
            if (child.type === 'comment') continue;
            visit(child);
          }
          return;
        }
        case 'pair': {
          const value =
            current.childForFieldName('value') ??
            current.namedChildren[current.namedChildren.length - 1];
          if (value) visit(value);
          return;
        }
        case 'interpolation': {
          for (const child of current.namedChildren) visit(child);
          return;
        }
        case 'comment':
        case 'heredoc_beginning':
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

  /** A request read or an argv read is a source the moment the file names one. */
  private noteRequestRead(chain: string, at: number): void {
    const root = chain.split(/[.[(]/)[0] ?? chain;
    if (PROCESS_ROOTS.has(root)) {
      this.recordSource(root, 'cli', at);
      return;
    }
    if (!REQUEST_ROOTS.has(root)) return;
    if (root === 'request' && !chain.includes('.')) return;
    this.recordSource(root, 'http', at);
  }

  private recordSource(
    root: string,
    kind: 'http' | 'cli' | 'stdin' | 'env',
    at: number,
  ): void {
    const func = this.currentFunc();
    if (
      this.out.sources.some(
        (entry) => entry.func === func && entry.root === root,
      )
    )
      return;
    const rec: SourceRec = { func, kind, root, line: at };
    this.out.sources.push(rec);
  }

  /** A closure is a function like any other; its body is walked, not skipped. */
  private recordClosure(node: TsNode): string {
    const at = line(node);
    const klass = this.currentClass();
    const id = `${this.rel}:${klass ? `${klass}.` : ''}<block@L${at}>:${at}`;
    if (this.out.functions.some((entry) => entry.id === id)) return id;
    const params = this.paramsOf(node);
    this.out.functions.push({
      id,
      file: this.rel,
      qname: `${klass ? `${klass}.` : ''}<block@L${at}>`,
      name: `<block@L${at}>`,
      kind: 'function',
      startLine: at,
      endLine: node.endPosition.row + 1,
      params,
      exported: false,
      async: false,
      decorators: [],
    });
    this.out.callbacks.push({
      caller: this.currentFunc(),
      callee: id,
      line: at,
    });
    const body = node.childForFieldName('body');
    const scope: Scope = {
      funcId: id,
      locals: body
        ? this.localsWithParams(body, params)
        : new Set(params.map((p) => p.name)),
    };
    if (klass) scope.klass = klass;
    this.scopes.push(scope);
    if (body) {
      if (body.type === 'body_statement' || body.type === 'block_body') {
        this.recordSequence(body);
        for (const child of body.namedChildren) this.walk(child);
      } else {
        this.walk(body);
      }
    }
    this.scopes.pop();
    return id;
  }

  private recordSubshell(node: TsNode): string {
    const func = this.currentFunc();
    const merged: RefSet = { refs: [], calls: [] };
    let dynamic = false;
    for (const child of node.namedChildren) {
      if (child.type === 'string_content') continue;
      dynamic = true;
      const refs = this.collectRefs(child);
      merged.refs.push(...refs.refs);
      merged.calls.push(...refs.calls);
    }
    const id = `${this.rel}:${line(node)}:\`subshell\`:${this.out.calls.length}`;
    this.out.calls.push({
      id,
      caller: func,
      calleeText: '`subshell`',
      root: '`subshell`',
      prop: null,
      file: this.rel,
      line: line(node),
      args: [merged],
    });
    this.out.sinks.push({
      id: `sink:${id}`,
      file: this.rel,
      func,
      line: line(node),
      kind: 'command_exec',
      cwe: SINK_CWE.command_exec,
      text: '`subshell`',
      args: merged,
      dynamic,
    });
    return id;
  }

  private recordCall(node: TsNode): CallRec | null {
    const methodNode = node.childForFieldName('method');
    if (!methodNode) return null;
    const receiverNode = node.childForFieldName('receiver');
    let calleeText: string;
    if (receiverNode) {
      const base = this.chainText(receiverNode);
      if (base === null) return null;
      calleeText = `${base}.${text(methodNode)}`;
    } else {
      calleeText = text(methodNode);
    }
    const parts = calleeText.split('.');
    const prop = parts.length > 1 ? (parts[parts.length - 1] ?? null) : null;
    const root = parts.length > 1 ? parts.slice(0, -1).join('.') : calleeText;
    const argNodes = this.argumentsOf(node);
    const args: RefSet[] = [];
    for (const arg of argNodes) args.push(this.collectRefs(arg));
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
      source: isSourceCall('rb', calleeText) || undefined,
      // `send(params[:action], x)` calls whatever the value names, so the site
      // is recorded as a call through a value: no edge, and no absence either.
      dynamic:
        DYNAMIC_DISPATCH.has(calleeText) &&
        argNodes[0] !== undefined &&
        !isLiteralNode(argNodes[0]),
    };
    this.out.calls.push(rec);

    const block =
      node.childForFieldName('block') ?? node.childForFieldName('body');
    const blockNode =
      block && (block.type === 'block' || block.type === 'do_block')
        ? block
        : (node.namedChildren.find(
            (child) => child.type === 'block' || child.type === 'do_block',
          ) ?? null);
    const handlerId = blockNode ? this.recordClosure(blockNode) : undefined;

    this.recordRoute(node, calleeText, root, prop, argNodes, handlerId);
    this.recordSourceCall(calleeText, line(node));

    this.recordRequire(calleeText, argNodes, line(node));
    const matched = this.matcher(calleeText, root, prop);
    const sink = matched ? this.refineSink(matched, argNodes) : null;
    if (!sink) return rec;
    const merged: RefSet = { refs: [], calls: [], built: false };
    for (const arg of args) {
      merged.refs.push(...arg.refs);
      merged.calls.push(...arg.calls);
      if (arg.built) merged.built = true;
    }
    this.out.sinks.push({
      id: `sink:${id}`,
      file: this.rel,
      func: rec.caller,
      line: rec.line,
      kind: sink.kind,
      cwe: sink.cwe,
      text: calleeText,
      args: merged,
      dynamic: argNodes.some((arg) => !isLiteralNode(arg)),
    });
    return rec;
  }

  private recordSourceCall(calleeText: string, at: number): void {
    // `ARGV` and stdin are the process boundary first: a task that reads them is
    // a CLI entry point, and recording it as a request read instead left every
    // Ruby script without an entry.
    if (isProcessSource('rb', calleeText)) {
      this.recordSource(calleeText, 'cli', at);
      return;
    }
    if (isSourceCall('rb', calleeText)) this.recordSource(calleeText, 'http', at);
  }

  /**
   * A route registration is a route, not an ordinary call.
   *
   * `get '/run' do … end`, `post '/x', to: 'users#show'` and `root to: 'x#y'`
   * all carry the path as the first argument and the handler either as the
   * block or as the `to:` pair, so the call's shape decides it.
   */
  private recordRoute(
    node: TsNode,
    calleeText: string,
    root: string,
    prop: string | null,
    args: TsNode[],
    handlerId: string | undefined,
  ): void {
    const verbName = prop ?? calleeText;
    const verb = ROUTE_VERBS[verbName];
    if (!verb) return;
    if (prop && !ROUTER_ROOT.test(root)) return;
    const pathNode = args[0];
    let path: string | null = null;
    if (pathNode && pathNode.type === 'string') path = unquote(text(pathNode));
    if (pathNode && pathNode.type === 'pair') {
      const value =
        pathNode.childForFieldName('value') ??
        pathNode.namedChildren[pathNode.namedChildren.length - 1];
      if (value?.type === 'string') path = unquote(text(value));
    }
    // `root to: 'home#index'` names no path of its own.
    if (path === null && verbName === 'root') path = '/';
    if (path === null) return;
    // A verb-named method called with something that is not a path — `get
    // 'config'` on a registry object — is a call, not a route.
    if (verbName !== 'root' && !path.startsWith('/')) return;

    const framework = this.out.imports.some((imp) => /sinatra/.test(imp.source))
      ? 'sinatra'
      : 'rails-routes';
    const base = {
      framework,
      verb,
      path,
      router: root || 'routes',
      line: line(node),
    };
    if (handlerId) {
      this.out.routes.push({ ...base, handlerId });
      return;
    }
    // Rails names its handler as `controller#action` in a `to:` pair.
    for (const arg of args) {
      const candidate =
        arg.type === 'pair'
          ? arg.childForFieldName('value')
          : arg.type === 'string'
            ? arg
            : null;
      if (!candidate || candidate.type !== 'string') continue;
      const value = unquote(text(candidate));
      if (!value.includes('#')) continue;
      this.out.routes.push({ ...base, handlerName: value });
      return;
    }
    const last = args[args.length - 1];
    if (last && (last.type === 'identifier' || last.type === 'constant')) {
      this.out.routes.push({ ...base, handlerName: text(last) });
    }
  }

  /**
   * Whether a matched call is a finding at all.
   *
   * `File.open` is the one Ruby sink whose kind depends on its arguments: the
   * mode decides read or write, and a table that ignored it would call
   * `File.open(path, 'w')` a file read.
   */
  private refineSink(sink: SinkMatch, argNodes: TsNode[]): SinkMatch {
    if (sink.kind !== 'fs_read') return sink;
    const modes = argNodes
      .slice(1)
      .filter((arg) => arg.type === 'string')
      .map((arg) => text(arg))
      .join(' ');
    if (!/[''][wa+]/.test(modes)) return sink;
    return { kind: 'fs_write', cwe: SINK_CWE.fs_write };
  }

  /**
   * `require_relative 'orders'` and `require 'app/orders'` are the only import
   * a Ruby file has.
   *
   * The source is kept as written, including the `./` that Ruby's own
   * `require_relative` implies, because the resolver needs to tell a path
   * beside this file (`require_relative`) from one under a load path
   * (`require`), and the call names which it is.
   */
  private recordRequire(
    calleeText: string,
    argNodes: TsNode[],
    at: number,
  ): void {
    const local =
      calleeText === 'require_relative' ||
      calleeText === 'load' ||
      calleeText === 'autoload';
    if (!local && calleeText !== 'require') return;
    const first = argNodes[0];
    if (
      !first ||
      first.type !== 'string' ||
      first.namedChildren.some((child) => child.type === 'interpolation')
    )
      return;
    const spec = unquote(text(first));
    const source = calleeText === 'require_relative' ? `./${spec}` : spec;
    if (this.out.imports.some((imp) => imp.source === source)) return;
    const rec: ImportRec = { source, names: [], line: at };
    if (calleeText === 'autoload' && argNodes[1]?.type === 'string') {
      rec.names = [{ imported: '*', local: unquote(text(argNodes[1])) }];
    }
    this.out.imports.push(rec);
    this.matcherFn = null;
  }
}

export async function parseRubyFile(
  rel: string,
  source: string,
): Promise<ParsedFile> {
  const extractor = new RubyExtractor(rel, source);
  return extractor.parse();
}
