/**
 * Swift extractor.
 *
 * Same contract as the other extractors: one pass over a tree-sitter AST
 * producing functions, calls with the symbol references in their arguments,
 * assignments, returns and sinks. The grammar is upstream
 * (`tree-sitter-swift`, MIT, the grammar the Swift tooling and editors use) and
 * is vendored as a dependency; everything below is the part that is ours.
 *
 * Six things are Swift's own, and each one is a place the analysis could lose
 * an edge and answer `unreachable` on a sink something reaches:
 *
 * - **A module is not a file.** Swift has no import between the files of one
 *   module: `configure(app)` in `AppDelegate.swift` is the function declared in
 *   `Server.swift`, and neither file names the other. The extractor records the
 *   name as written and the resolver joins them.
 * - **An argument carries a label.** `Data(contentsOf:)` reads a file and
 *   `Data(count:)` allocates one. The label is part of what the sink table
 *   reads, so a matcher that only saw the callee name would call both a read.
 * - **A process is launched by assignment.** `Process()` then
 *   `task.launchPath` then `task.arguments = [...]` is the command; there is no
 *   call that carries the string. The assignment is recorded as the sink.
 * - **`@main` and an app delegate are the process starts**, and a library has
 *   neither. Its `public` functions are the entries, because the program that
 *   calls them is not in the tree.
 * - **A closure is a function.** It is recorded as one with its own id, so a
 *   sink inside a `map` or a Vapor route handler has an owner and the route has
 *   something to name.
 * - **Interpolation builds a string.** `"SELECT \(id)"` is a built value, not a
 *   literal, and reading it as a constant is how an injected query reads clean.
 *
 * Nothing here decides a finding's state. The extractor produces structure; the
 * tracer walks it, and the contract caps a graph path at `reachable`.
 */

import { createSinkMatcher, SINK_CWE, type SinkMatch } from '../sinks.js';
import { getParser, hasErrorDeep, type TsNode } from '../languages.js';
import { isSourceCall } from '../sources.js';
import type {
  AssignRec,
  CallRec,
  ClassRec,
  ConsoleEntryRec,
  FuncRec,
  ImportRec,
  ParamRec,
  ParsedFile,
  RefSet,
  RouteRec,
  SinkRec,
} from '../types.js';

/** The verbs a Vapor router registers. */
const VAPOR_VERBS = new Set(['get', 'post', 'put', 'patch', 'delete', 'on']);

interface Scope {
  funcId: string;
  locals: Set<string>;
}

interface ClassContext {
  name: string;
  fields: Set<string>;
}

function line(node: TsNode): number {
  return node.startPosition.row + 1;
}

function text(node: TsNode): string {
  return node.text;
}

function unquote(raw: string): string {
  return raw.replace(/^"|"$/g, '');
}

/** The `simple_identifier` children of a node, in order. */
function identifiers(node: TsNode): TsNode[] {
  return node.namedChildren.filter((child) => child.type === 'simple_identifier');
}

/** The name a declaration writes: `type_identifier` for a type, `user_type` for an extension. */
function declaredName(node: TsNode): string | null {
  for (const child of node.namedChildren) {
    if (child.type === 'type_identifier') return text(child);
    if (child.type === 'user_type') {
      const inner = child.namedChildren.find((grandchild) => grandchild.type === 'type_identifier');
      return inner ? text(inner) : text(child);
    }
  }
  return null;
}

/** A declaration's text up to its body, which is where `async` and `throws` live. */
function signatureOf(node: TsNode): string {
  const brace = text(node).indexOf('{');
  return brace === -1 ? text(node) : text(node).slice(0, brace);
}

/** The attribute names a declaration carries: `main`, `objc`, `UIApplicationMain`. */
function attributeNames(node: TsNode): string[] {
  const modifiers = node.namedChildren.find((child) => child.type === 'modifiers');
  if (!modifiers) return [];
  const out: string[] = [];
  for (const attribute of modifiers.namedChildren) {
    if (attribute.type !== 'attribute') continue;
    const named = attribute.namedChildren.find((child) => child.type === 'user_type' || child.type === 'type_identifier');
    if (named) {
      const inner = named.type === 'user_type' ? named.namedChildren.find((c) => c.type === 'type_identifier') : named;
      out.push(inner ? text(inner) : text(named));
    }
  }
  return out;
}

function visibility(node: TsNode): 'public' | 'internal' | 'private' {
  const modifiers = node.namedChildren.find((child) => child.type === 'modifiers');
  if (!modifiers) return 'internal';
  for (const modifier of modifiers.namedChildren) {
    const raw = text(modifier);
    if (raw.startsWith('public') || raw.startsWith('open')) return 'public';
    if (raw.startsWith('private') || raw.startsWith('fileprivate')) return 'private';
  }
  return 'internal';
}

export class SwiftExtractor {
  private readonly out: ParsedFile;
  private readonly scopes: Scope[] = [];
  private readonly classStack: ClassContext[] = [];
  private matcherFn: ((callee: string, root: string, prop: string | null, labels?: readonly string[]) => SinkMatch | null) | null = null;
  /**
   * Variables that hold a `Process` or an `NSTask`, keyed by the function that
   * declared them.
   *
   * The command a Swift program runs is assembled by assignment, so the sink is
   * the assignment and the receiver has to be known before the line is read.
   * The key is `<functionId>::<name>`: a bare name would make one `let task =
   * Process()` anywhere in the file turn every `task.arguments` in it into a
   * command sink, including a struct's own field of that name.
   */
  private readonly processVars = new Set<string>();

  constructor(
    private readonly rel: string,
    private readonly source: string,
  ) {
    this.out = {
      path: rel,
      lang: 'swift',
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

  private matcher(callee: string, root: string, prop: string | null, labels?: readonly string[]): SinkMatch | null {
    this.matcherFn ??= createSinkMatcher({ lang: 'swift', imports: this.out.imports });
    return this.matcherFn(callee, root, prop, labels);
  }

  async parse(): Promise<ParsedFile> {
    const parser = await getParser('swift');
    const tree = parser.parse(this.source);
    const root = tree.rootNode;
    const moduleId = this.moduleFunction(root);
    this.scopes.push({ funcId: moduleId, locals: this.moduleLocals(root) });
    this.recordTopLevelStart(moduleId);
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
      exported: false,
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

  private currentClass(): ClassContext | null {
    return this.classStack[this.classStack.length - 1] ?? null;
  }

  /**
   * A Swift command-line tool's start.
   *
   * Top-level code is legal only in `main.swift`, and that file is the whole
   * program: the module runs when the binary starts, with `CommandLine`
   * arguments as its input. Without this a tool written that way has no entry
   * at all, and every sink in it answers `unknown`.
   */
  private recordTopLevelStart(moduleId: string): void {
    if (this.rel.split('/').pop() !== 'main.swift') return;
    this.out.console.push({
      line: 1,
      kind: 'script',
      handlerId: moduleId,
      handlerName: '__module',
      detail: 'main.swift top-level code',
    });
  }

  private callTypeName(node: TsNode): string | null {
    let current = node;
    while (current.type === 'try_expression' || current.type === 'await_expression' || current.type === 'parenthesized_expression') {
      const inner = current.namedChildren[current.namedChildren.length - 1];
      if (!inner) return null;
      current = inner;
    }
    if (current.type !== 'call_expression') return null;
    const fn = current.namedChildren[0];
    if (!fn || fn.type !== 'simple_identifier') return null;
    const name = text(fn);
    return /^[A-Z]/.test(name) ? name : null;
  }

  /** Every name the file declares at module scope, so a shadow is not a field. */
  private moduleLocals(root: TsNode): Set<string> {
    const locals = new Set<string>();
    for (const child of root.namedChildren) {
      if (child.type !== 'property_declaration') continue;
      const pattern = child.namedChildren.find((grandchild) => grandchild.type === 'pattern');
      const name = pattern?.namedChildren.find((grandchild) => grandchild.type === 'simple_identifier');
      if (name) locals.add(text(name));
    }
    return locals;
  }

  private collectLocals(body: TsNode): Set<string> {
    const locals = new Set<string>();
    const visit = (node: TsNode): void => {
      switch (node.type) {
        case 'property_declaration':
        case 'for_statement': {
          const pattern = node.namedChildren.find((child) => child.type === 'pattern' || child.type === 'value_binding_pattern');
          const name = pattern?.namedChildren.find((child) => child.type === 'simple_identifier') ?? (pattern?.type === 'simple_identifier' ? pattern : undefined);
          if (name) locals.add(text(name));
          break;
        }
        case 'parameter': {
          const names = identifiers(node);
          const last = names[names.length - 1];
          if (last) locals.add(text(last));
          break;
        }
        case 'if_statement':
        case 'guard_statement': {
          // `if let value = ...` binds a local for the branch, not a field.
          for (const child of node.namedChildren) {
            if (child.type === 'simple_identifier') locals.add(text(child));
          }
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

  /** `self.cmd` belongs to the class, so a write in one method reaches a read in another. */
  private keyOwner(chain: string): string {
    const rootName = chain.split(/[.[]/)[0] ?? chain;
    const klass = this.currentClass();
    if (rootName === 'self' && klass) return `${this.rel}#${klass.name}`;
    if (klass && klass.fields.has(rootName) && !this.locallyBound(rootName)) return `${this.rel}#${klass.name}`;
    for (let i = this.scopes.length - 1; i >= 0; i--) {
      const candidate = this.scopes[i];
      if (candidate && candidate.locals.has(rootName)) return candidate.funcId;
    }
    return this.currentFunc();
  }

  private locallyBound(name: string): boolean {
    const scope = this.scopes[this.scopes.length - 1];
    return scope !== undefined && scope.locals.has(name);
  }

  private walk(node: TsNode): void {
    switch (node.type) {
      case 'comment':
        return;
      case 'import_declaration': {
        this.recordImport(node);
        return;
      }
      case 'class_declaration':
      case 'protocol_declaration': {
        this.recordType(node);
        return;
      }
      case 'function_declaration': {
        this.recordFunction(node);
        return;
      }
      case 'init_declaration': {
        this.recordInit(node);
        return;
      }
      case 'property_declaration': {
        this.recordProperty(node);
        return;
      }
      case 'assignment': {
        this.recordAssignment(node);
        return;
      }
      case 'control_transfer_statement': {
        this.recordReturn(node);
        return;
      }
      case 'call_expression': {
        if (this.isSubscript(node)) {
          for (const child of node.namedChildren) this.walk(child);
          return;
        }
        this.recordCallTree(node);
        return;
      }
      case 'lambda_literal': {
        this.recordLambda(node);
        return;
      }
      default:
        for (const child of node.namedChildren) this.walk(child);
    }
  }

  private recordImport(node: TsNode): void {
    const identifier = node.namedChildren.find((child) => child.type === 'identifier' || child.type === 'simple_identifier');
    if (!identifier) return;
    const source = text(identifier);
    const rec: ImportRec = { source, names: [], line: line(node) };
    this.out.imports.push(rec);
  }

  private recordType(node: TsNode): void {
    const name = declaredName(node);
    if (!name) return;
    // The keyword is an unnamed token, so it is read from the node's own
    // children rather than from the first one that carries a name.
    const isExtension = node.children.some((child) => child.type === 'extension');
    const isProtocol = node.type === 'protocol_declaration';
    if (!isExtension && !isProtocol) {
      const bases: string[] = [];
      for (const child of node.namedChildren) {
        if (child.type !== 'inheritance_specifier') continue;
        const base = child.namedChildren.find((grandchild) => grandchild.type === 'user_type');
        if (base) bases.push(text(base));
      }
      const rec: ClassRec = {
        name,
        file: this.rel,
        startLine: line(node),
        endLine: node.endPosition.row + 1,
        bases,
      };
      this.out.classes.push(rec);
      this.recordAppStart(node, name, bases);
    }

    const body = node.namedChildren.find(
      (child) => child.type === 'class_body' || child.type === 'protocol_body' || child.type === 'enum_class_body',
    );
    if (!body) return;
    const fields = new Set<string>();
    if (!isProtocol) {
      for (const child of body.namedChildren) {
        if (child.type !== 'property_declaration') continue;
        const pattern = child.namedChildren.find((grandchild) => grandchild.type === 'pattern');
        const field = pattern?.namedChildren.find((grandchild) => grandchild.type === 'simple_identifier');
        if (field) fields.add(text(field));
      }
    }
    this.classStack.push({ name, fields });
    for (const child of body.namedChildren) this.walk(child);
    this.classStack.pop();
  }

  /**
   * The starts a Swift program has and a Swift library does not.
   *
   * `@main` on a type with a `static func main` is the entry the Swift runtime
   * calls. An app delegate is called by the platform: `application(_:didFinish
   * LaunchingWithOptions:)` is the first thing that runs in a UIKit app, and a
   * `@UIApplicationMain` attribute names the type the runtime instantiates.
   * Neither is attacker data — the delegate's arguments come from the OS — so
   * these entries are reachability only and the tracer never seeds their
   * parameters.
   */
  private recordAppStart(node: TsNode, name: string, bases: string[]): void {
    const attributes = attributeNames(node);
    const body = node.namedChildren.find((child) => child.type === 'class_body');
    const methods = body ? body.namedChildren.filter((child) => child.type === 'function_declaration') : [];
    const methodNames = new Set(methods.map((method) => identifiers(method)[0]).filter(Boolean).map((id) => text(id as TsNode)));

    const isMainType = attributes.includes('main');
    const isAppDelegate = bases.some((base) => base === 'UIApplicationDelegate' || base === 'NSApplicationDelegate' || base.endsWith('AppDelegate'));
    const isUiMain = attributes.includes('UIApplicationMain') || attributes.includes('NSApplicationMain');

    if (isMainType && methodNames.has('main')) {
      const target = methods.find((method) => text(identifiers(method)[0] ?? method) === 'main');
      this.pushConsole(node, 'script', `@main ${name}.main`, target ? this.functionId(name, 'main', line(target)) : undefined, 'main');
      return;
    }
    if (isAppDelegate || isUiMain) {
      const start = methods.find((candidate) => text(identifiers(candidate)[0] ?? candidate) === 'application');
      if (!start) return;
      const attribute = isUiMain ? '@UIApplicationMain' : `${bases.includes('NSApplicationDelegate') ? 'NSApplicationDelegate' : 'UIApplicationDelegate'}`;
      this.pushConsole(
        node,
        'script',
        `app delegate ${name}.application (${attribute})`,
        this.functionId(name, 'application', line(start)),
        'application',
      );
    }
  }

  private pushConsole(node: TsNode, kind: ConsoleEntryRec['kind'], detail: string, handlerId: string | undefined, handlerName: string): void {
    this.out.console.push({
      line: line(node),
      kind,
      handlerName,
      handlerId,
      detail,
    });
  }

  private functionId(className: string, name: string, at: number): string {
    return `${this.rel}:${className}.${name}:${at}`;
  }

  private paramsOf(node: TsNode): ParamRec[] {
    const params: ParamRec[] = [];
    for (const child of node.namedChildren) {
      if (child.type !== 'parameter') continue;
      const names = identifiers(child);
      // `_ name: T` writes two identifiers and `name: T` writes one; the local
      // name is always the last.
      const local = names[names.length - 1];
      if (!local) continue;
      params.push({ name: text(local), index: params.length, line: line(child) });
    }
    return params;
  }

  private recordFunction(node: TsNode): void {
    const nameNode = identifiers(node)[0];
    if (!nameNode) return;
    const name = text(nameNode);
    const klass = this.currentClass();
    const qname = klass ? `${klass.name}.${name}` : name;
    const at = line(node);
    const id = `${this.rel}:${qname}:${at}`;
    const rec: FuncRec = {
      id,
      file: this.rel,
      qname,
      name,
      kind: klass ? 'method' : 'function',
      startLine: at,
      endLine: node.endPosition.row + 1,
      params: this.paramsOf(node),
      exported: visibility(node) === 'public',
      async: /\basync\b/.test(signatureOf(node)),
      decorators: attributeNames(node),
      ...(klass ? { className: klass.name } : {}),
    };
    this.out.functions.push(rec);
    this.recordParamTypes(node, id);
    const body = node.namedChildren.find((child) => child.type === 'function_body');
    if (!body) return;
    this.scopes.push({ funcId: id, locals: this.collectLocals(body) });
    for (const child of body.namedChildren) this.walk(child);
    this.scopes.pop();
  }

  private recordInit(node: TsNode): void {
    const klass = this.currentClass();
    if (!klass) return;
    const at = line(node);
    const id = `${this.rel}:${klass.name}.init:${at}`;
    this.out.functions.push({
      id,
      file: this.rel,
      qname: `${klass.name}.init`,
      name: 'init',
      kind: 'constructor',
      className: klass.name,
      startLine: at,
      endLine: node.endPosition.row + 1,
      params: this.paramsOf(node),
      exported: visibility(node) === 'public',
      async: false,
      decorators: attributeNames(node),
    });
    this.recordParamTypes(node, id);
    const body = node.namedChildren.find((child) => child.type === 'function_body');
    if (!body) return;
    this.scopes.push({ funcId: id, locals: this.collectLocals(body) });
    for (const child of body.namedChildren) this.walk(child);
    this.scopes.pop();
  }

  /**
   * A parameter whose type the file names is a variable of that type.
   *
   * `svc: Service` then `svc.handle(x)` is the ordinary Swift service shape,
   * and the resolver binds a method through the constructor map. A parameter has
   * no assignment of its own, so the type is recorded as one; without it the
   * call binds nowhere and the sink behind it reads `unreachable` from an edge
   * the graph never had.
   */
  private recordParamTypes(node: TsNode, funcId: string): void {
    for (const param of node.namedChildren) {
      if (param.type !== 'parameter') continue;
      const names = identifiers(param);
      const local = names[names.length - 1];
      const type = param.namedChildren.find((child) => child.type === 'user_type');
      if (!local || !type) continue;
      const typeName = text(type).split('.').pop() ?? text(type);
      this.out.assigns.push({
        func: funcId,
        target: text(local),
        value: { refs: [], calls: [] },
        ctor: typeName,
        line: line(param),
      });
      if (typeName === 'Process' || typeName === 'NSTask') this.processVars.add(`${funcId}::${text(local)}`);
    }
  }

  private recordProperty(node: TsNode): void {
    const pattern = node.namedChildren.find((child) => child.type === 'pattern');
    const nameNode = pattern?.namedChildren.find((child) => child.type === 'simple_identifier');
    if (!nameNode) return;
    const name = text(nameNode);
    const valueNode = node.namedChildren[node.namedChildren.length - 1];
    const hasValue = valueNode !== undefined && valueNode !== pattern && valueNode.type !== 'type_annotation' && valueNode.type !== 'value_binding_pattern';
    if (!hasValue) return;
    if (valueNode.type === 'lambda_literal') {
      this.recordLambda(valueNode);
      return;
    }
    const value = this.collectRefs(valueNode);
    const ctor = this.callTypeName(valueNode);
    const rec: AssignRec = {
      func: this.currentFunc(),
      target: name,
      value,
      line: line(node),
      ...(ctor ? { ctor } : {}),
    };
    this.out.assigns.push(rec);
    if (ctor === 'Process' || ctor === 'NSTask') {
      this.processVars.add(`${this.currentFunc()}::${name}`);
      // A property declared in a class body belongs to the class: a method
      // reaching it through `self` is a different function.
      const klass = this.currentClass();
      if (klass) this.processVars.add(`${this.rel}#${klass.name}::${name}`);
    }
    this.recordSinkForWrite(name, value, node);
  }

  private recordAssignment(node: TsNode): void {
    const target = node.namedChildren.find((child) => child.type === 'directly_assignable_expression');
    const valueNode = node.namedChildren[node.namedChildren.length - 1];
    if (!target || !valueNode || target === valueNode) return;
    const name = this.chainText(target);
    if (name === null) return;
    const value = this.collectRefs(valueNode);
    const rec: AssignRec = {
      func: this.currentFunc(),
      target: name,
      value,
      line: line(node),
    };
    this.out.assigns.push(rec);
    const ctor = this.callTypeName(valueNode);
    if ((ctor === 'Process' || ctor === 'NSTask') && !name.includes('.')) {
      this.processVars.add(`${this.currentFunc()}::${name}`);
    }
    this.recordSinkForWrite(name, value, node);
  }

  /**
   * A member write that is the sink rather than the argument.
   *
   * `task.arguments = ["-c", cmd]` is the command a `Process` will run, and
   * `task.launchPath = "/bin/sh"` is the program. There is no call carrying the
   * value, so the tracer would otherwise see a function that stores a string
   * and never packages a command.
   */
  private recordSinkForWrite(name: string, value: RefSet, whole: TsNode): void {
    const write = /^(?:self\.)?([A-Za-z_][\w]*)\.(launchPath|arguments|executableURL)$/.exec(name);
    if (write) {
      const receiver = write[1] ?? '';
      const klass = this.currentClass();
      const owned =
        this.processVars.has(`${this.currentFunc()}::${receiver}`) ||
        (klass !== null && this.processVars.has(`${this.rel}#${klass.name}::${receiver}`));
      // A literal program or a literal argument list runs nothing the caller
      // chose, so it is not a sink: reporting `launchPath = "/bin/sh"` on its
      // own would flag every process a program launches.
      if (owned && !this.isLiteralOnly(value)) {
        this.pushSink('command_exec', SINK_CWE.command_exec, `process.${write[2] ?? ''}`, value, whole);
        return;
      }
    }
  }

  private pushSink(kind: SinkRec['kind'], cwe: string, sinkText: string, args: RefSet, node: TsNode): void {
    this.out.sinks.push({
      id: `${this.rel}:${this.currentFunc()}:${line(node)}:${kind}`,
      file: this.rel,
      func: this.currentFunc(),
      line: line(node),
      kind,
      cwe,
      text: sinkText,
      args,
      dynamic: !this.isLiteralOnly(args),
    });
  }

  private isLiteralOnly(args: RefSet): boolean {
    return args.refs.length === 0 && args.calls.length === 0;
  }

  private recordReturn(node: TsNode): void {
    if (!/^return\b/.test(text(node))) return;
    const valueNode = node.namedChildren[0];
    const value = valueNode ? this.collectRefs(valueNode) : { refs: [], calls: [] };
    this.out.returns.push({ func: this.currentFunc(), value, line: line(node) });
  }

  /** A closure is a function: it has an owner, a body, and possibly a sink. */
  private recordLambda(node: TsNode): string {
    const at = line(node);
    const id = `${this.rel}:<anon@L${at}>:${at}`;
    const body = node.namedChildren.find((child) => child.type === 'statements');
    const params: ParamRec[] = [];
    const signature = node.namedChildren.find((child) => child.type === 'lambda_function_type');
    if (signature) {
      for (const child of signature.namedChildren) {
        if (child.type !== 'lambda_function_type_parameters') continue;
        for (const param of child.namedChildren) {
          if (param.type !== 'lambda_parameter') continue;
          const nameNode = param.namedChildren.find((grandchild) => grandchild.type === 'simple_identifier');
          if (nameNode) params.push({ name: text(nameNode), index: params.length, line: line(param) });
        }
      }
    }
    this.out.functions.push({
      id,
      file: this.rel,
      qname: `<anon@L${at}>`,
      name: `<anon@L${at}>`,
      kind: 'function',
      startLine: at,
      endLine: node.endPosition.row + 1,
      params,
      exported: false,
      async: false,
      decorators: [],
    });
    this.out.callbacks.push({ caller: this.currentFunc(), callee: id, line: at });
    this.scopes.push({ funcId: id, locals: body ? this.collectLocals(body) : new Set() });
    if (body) for (const child of body.namedChildren) this.walk(child);
    // A closure with no braces around its body — `{ shell(x) }` — has its
    // statements as direct children.
    for (const child of node.namedChildren) {
      if (child === body || child === signature) continue;
      if (child.type === 'statements') continue;
      this.walk(child);
    }
    this.scopes.pop();
    return id;
  }

  /** Calls in a chain: `URL(string: x)!.dataTask(...).resume()` holds three. */
  private recordCallTree(node: TsNode): void {
    const fn = node.namedChildren[0];
    const outer = this.recordCall(node);
    if (fn && fn.type !== 'simple_identifier') {
      this.recordCallsIn(fn);
    }
    const suffix = node.namedChildren.find((child) => child.type === 'call_suffix');
    if (suffix) {
      // A trailing closure is a direct child of the call suffix, not an
      // argument: `items.forEach { item in … }` writes no argument list at all.
      for (const child of suffix.namedChildren) {
        if (child.type === 'lambda_literal') this.recordLambda(child);
      }
    }
    for (const arg of this.argumentNodes(node)) {
      for (const lambda of arg.namedChildren) {
        if (lambda.type === 'lambda_literal') this.recordLambda(lambda);
      }
    }
    void outer;
  }

  private recordCallsIn(node: TsNode): void {
    for (const child of node.namedChildren) {
      if (child.type === 'call_expression' && !this.isSubscript(child)) {
        this.recordCall(child);
        this.recordCallsIn(child);
        continue;
      }
      this.recordCallsIn(child);
    }
  }

  /** `dict["k"]` is a subscript read, not a call: the bracket is the suffix. */
  private isSubscript(node: TsNode): boolean {
    const suffix = node.namedChildren.find((child) => child.type === 'call_suffix');
    if (!suffix) return false;
    return text(suffix).trimStart().startsWith('[');
  }

  private argumentNodes(node: TsNode): TsNode[] {
    const suffix = node.namedChildren.find((child) => child.type === 'call_suffix');
    if (!suffix) return [];
    const args = suffix.namedChildren.find((child) => child.type === 'value_arguments');
    if (!args) return [];
    return args.namedChildren.filter((child) => child.type === 'value_argument');
  }

  /**
   * A process input read as a value rather than a call.
   *
   * `CommandLine.arguments[1]` is a subscript, so it is not a call and the
   * call-shaped source table never sees it. It is still the boundary the
   * program's input crosses, so the read is recorded as a source and its
   * function becomes an entry.
   */
  private recordProcessRead(chain: string, at: number): void {
    if (!chain.startsWith('CommandLine.')) return;
    const func = this.currentFunc();
    if (this.out.sources.some((source) => source.func === func && source.root === 'CommandLine')) return;
    this.out.sources.push({ func, kind: 'cli', root: 'CommandLine', line: at });
  }

  /** The labels a call site wrote: `Data(contentsOf: x)` yields `['contentsOf']`. */
  private labelsOf(argNodes: TsNode[]): string[] {
    const labels: string[] = [];
    for (const argument of argNodes) {
      const label = argument.namedChildren.find((child) => child.type === 'value_argument_label');
      if (!label) continue;
      const name = label.namedChildren.find((child) => child.type === 'simple_identifier');
      if (name) labels.push(text(name));
    }
    return labels;
  }

  private recordCall(node: TsNode): CallRec | null {
    const fn = node.namedChildren[0];
    if (!fn) return null;
    let calleeText: string;
    let root = '';
    let prop: string | null = null;

    if (fn.type === 'simple_identifier') {
      calleeText = text(fn);
    } else {
      const chain = this.chainText(fn);
      if (chain === null) return null;
      calleeText = chain;
      const dot = chain.lastIndexOf('.');
      if (dot > 0) {
        root = chain.slice(0, dot);
        prop = chain.slice(dot + 1);
      }
    }

    const argNodes = this.argumentNodes(node);
    const labels = this.labelsOf(argNodes);
    const args = argNodes.map((argument) => {
      const value = argument.namedChildren.find((child) => child.type !== 'value_argument_label');
      return value ? this.collectRefs(value) : { refs: [], calls: [] };
    });
    const rec: CallRec = {
      id: `${this.rel}:${this.currentFunc()}:${line(node)}:${calleeText}:${this.out.calls.length}`,
      caller: this.currentFunc(),
      calleeText,
      root,
      prop,
      file: this.rel,
      line: line(node),
      args,
    };
    if (isSourceCall('swift', calleeText)) {
      rec.source = true;
      this.out.sources.push({
        func: this.currentFunc(),
        kind: calleeText.startsWith('CommandLine') || calleeText === 'readLine' ? 'cli' : 'http',
        root: calleeText,
        line: line(node),
      });
    }
    this.recordRoute(node, rec, argNodes);
    const match = this.matcher(calleeText, root, prop, labels);
    if (match) {
      const chosen = match.valueArgs ? match.valueArgs.map((index) => args[index]).filter((arg): arg is RefSet => arg !== undefined) : args;
      const merged: RefSet = {
        refs: [...new Set(chosen.flatMap((arg) => arg.refs))],
        calls: chosen.flatMap((arg) => arg.calls),
      };
      if (chosen.some((arg) => arg.built)) merged.built = true;
      this.out.sinks.push({
        id: `${this.rel}:${this.currentFunc()}:${line(node)}:${match.kind}`,
        file: this.rel,
        func: this.currentFunc(),
        line: line(node),
        kind: match.kind,
        cwe: match.cwe,
        text: calleeText,
        args: merged,
        dynamic: !this.isLiteralOnly(merged),
      });
    }
    this.out.calls.push(rec);
    return rec;
  }

  /**
   * A Vapor route registration: `routes.get("items", ":id", use: show)`.
   *
   * The verb and the path are the first literal arguments. The handler is the
   * value of the `use:` label, or the trailing closure the call was given.
   */
  private recordRoute(node: TsNode, call: CallRec, argNodes: TsNode[]): void {
    if (!call.prop || !VAPOR_VERBS.has(call.prop)) return;
    if (!/^(app|routes|router|r|grouped)$/i.test(call.root)) return;
    const literals = argNodes
      .map((argument) => {
        const value = argument.namedChildren.find((child) => child.type !== 'value_argument_label');
        return value && (value.type === 'line_string_literal' || value.type === 'multi_line_string_literal') ? unquote(text(value)) : null;
      })
      .filter((value): value is string => value !== null);
    if (literals.length === 0) return;
    const handlerName = this.handlerLabel(argNodes);
    const route: RouteRec = {
      framework: 'vapor',
      verb: call.prop === 'on' ? literals.shift()?.toUpperCase() ?? 'GET' : call.prop.toUpperCase(),
      path: `/${literals.map((part) => part.replace(/^\/|\/$/g, '')).filter(Boolean).join('/')}`,
      router: call.root,
      line: call.line,
    };
    // The registering class is what makes the handler name unambiguous: two
    // controllers in one file may each declare a `show`.
    const klass = this.currentClass();
    if (klass) route.handlerClass = klass.name;
    // Vapor's documented spelling is the trailing closure — `app.get("items")
    // { req in … }` — and the closure is the handler. Its id is the one
    // `recordLambda` gives it, which is derived from the line it starts on, so
    // the route can name it before the closure is walked.
    const trailing = this.trailingRouteClosure(node);
    if (trailing) route.handlerId = `${this.rel}:<anon@L${line(trailing)}>:${line(trailing)}`;
    if (handlerName) route.handlerName = handlerName;
    this.out.routes.push(route);
  }

  /** The closure a route registration ends with, when it has one. */
  private trailingRouteClosure(node: TsNode): TsNode | null {
    const suffix = node.namedChildren.find((child) => child.type === 'call_suffix');
    if (!suffix) return null;
    const direct = suffix.namedChildren.find((child) => child.type === 'lambda_literal');
    if (direct) return direct;
    for (const argument of this.argumentNodes(node)) {
      const inner = argument.namedChildren.find((child) => child.type === 'lambda_literal');
      if (inner) return inner;
    }
    return null;
  }

  private handlerLabel(argNodes: TsNode[]): string | null {
    for (const argument of argNodes) {
      const label = argument.namedChildren.find((child) => child.type === 'value_argument_label');
      if (!label || text(label).replace(':', '').trim() !== 'use') continue;
      const value = argument.namedChildren.find((child) => child.type !== 'value_argument_label');
      if (value && value.type === 'simple_identifier') return text(value);
      if (value && value.type === 'navigation_expression') return this.chainText(value);
    }
    return null;
  }

  private chainText(node: TsNode): string | null {
    switch (node.type) {
      case 'simple_identifier':
        return text(node);
      case 'self':
      case 'self_expression':
        return 'self';
      case 'navigation_expression': {
        const base = node.namedChildren[0];
        const suffix = node.namedChildren.find((child) => child.type === 'navigation_suffix');
        if (!base || !suffix) return null;
        const field = suffix.namedChildren.find((child) => child.type === 'simple_identifier');
        const left = this.chainText(base);
        if (!field) return left;
        // A chain with no readable head has no receiver to name: `/srv/" + req`
        // is not a receiver for `.parameters.get`, and returning the suffix
        // alone records `parameters.get`, which matches nothing and loses both
        // the binding and the parameter seed. Null makes the caller walk the
        // children, where `req` is a chain of its own.
        if (left === null) return null;
        return `${left}.${text(field)}`;
      }
      case 'call_expression': {
        if (this.isSubscript(node)) {
          const base = node.namedChildren[0] ? this.chainText(node.namedChildren[0] as TsNode) : null;
          return base === null ? null : `${base}[...]`;
        }
        const fn = node.namedChildren[0];
        return fn ? this.chainText(fn) : null;
      }
      case 'directly_assignable_expression': {
        const inner = node.namedChildren[0];
        return inner ? this.chainText(inner) : null;
      }
      case 'parenthesized_expression': {
        const inner = node.namedChildren[0];
        return inner ? this.chainText(inner) : null;
      }
      case 'try_expression':
      case 'await_expression': {
        const inner = node.namedChildren[node.namedChildren.length - 1];
        return inner ? this.chainText(inner) : null;
      }
      default:
        return null;
    }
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
        case 'simple_identifier':
          push(text(current));
          return;
        case 'self':
          push('self');
          return;
        case 'navigation_expression':
        case 'directly_assignable_expression': {
          const chain = this.chainText(current);
          if (chain !== null) {
            push(chain);
            this.recordProcessRead(chain, line(current));
            return;
          }
          for (const child of current.namedChildren) visit(child);
          return;
        }
        case 'call_expression': {
          if (this.isSubscript(current)) {
            const chain = this.chainText(current);
            if (chain !== null) {
              push(chain);
              return;
            }
          }
          const rec = this.recordCall(current);
          if (rec) {
            calls.push(rec.id);
            for (const arg of rec.args) calls.push(...arg.calls);
          }
          const fn = current.namedChildren[0];
          if (fn) {
            const chain = this.chainText(fn);
            // A capitalised callee is a type being constructed (`URL(...)`,
            // `Data(...)`), not a value the expression reads. The receiver is:
            // `req.parameters.get(…)` carries `req.parameters`.
            if (chain !== null && !/^[A-Z]/.test(chain)) push(chain);
            else if (chain === null) visit(fn);
          }
          return;
        }
        case 'line_string_literal':
        case 'multi_line_string_literal':
        case 'raw_string_literal': {
          // An interpolated string is built from its parts: `"SELECT \(id)"`
          // is not a constant.
          for (const child of current.namedChildren) {
            if (child.type !== 'interpolated_expression') continue;
            built = true;
            visit(child);
          }
          return;
        }
        case 'integer_literal':
        case 'hex_literal':
        case 'oct_literal':
        case 'bin_literal':
        case 'real_literal':
        case 'boolean_literal':
        case 'comment':
        case 'nil':
          return;
        case 'additive_expression': {
          if (text(current).includes('+') && current.namedChildren.some((child) => child.type.includes('string'))) built = true;
          for (const child of current.namedChildren) {
            if (child.type === 'comment') continue;
            visit(child);
          }
          return;
        }
        case 'lambda_literal':
          // The body is walked as its own function, so its calls are recorded
          // there once rather than twice under this one.
          return;
        default:
          for (const child of current.namedChildren) visit(child);
      }
    };

    visit(node);
    const set: RefSet = { refs: [...refs], calls };
    if (built || text(node).includes('+')) set.built = true;
    return set;
  }
}

export async function parseSwiftFile(rel: string, source: string): Promise<ParsedFile> {
  return new SwiftExtractor(rel, source).parse();
}
