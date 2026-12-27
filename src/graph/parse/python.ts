/**
 * Python extractor.
 *
 * Same contract as the TypeScript one: one pass over the tree-sitter AST
 * producing functions, calls with their argument symbols, assignments,
 * returns, sinks and framework registrations (Flask/FastAPI decorators,
 * Django view functions and `urls.py` routes).
 */

import { createSinkMatcher, pythonOpenSink, type SinkMatch } from '../sinks.js';
import { isProcessSource, isSourceCall } from '../sources.js';
import { containsNodeType, getParser, hasErrorDeep, type TsNode } from '../languages.js';
import type {
  AssignRec,
  KwargRec,
  CallRec,
  ClassRec,
  ControlRec,
  FuncKind,
  FuncRec,
  ImportRec,
  ParamRec,
  ParsedFile,
  RefSet,
  ReturnRec,
  RouteRec,
  SourceRec,
} from '../types.js';

const HTTP_VERBS = new Set(['get', 'post', 'put', 'patch', 'delete', 'route', 'websocket', 'options', 'head', 'api_route']);
const FRAMEWORK_GLOBALS = ['request.args', 'request.form', 'request.json', 'request.data', 'request.values', 'request.GET', 'request.POST', 'request.body', 'request.query_params', 'request.get_json', 'flask.request'];
const GLOBAL_SOURCES = ['sys.argv', 'sys.stdin', 'os.environ', ...FRAMEWORK_GLOBALS];

/** `asyncio.run(main())` and its equivalents: the coroutine is the entry. */
const LOOP_RUNNERS = new Set(['asyncio.run', 'anyio.run', 'uvloop.run', 'trio.run']);

/** Server starts that run an application object rather than a named function. */
const ASGI_SERVERS = new Set([
  'uvicorn.run',
  'uvicorn.main.run',
  'hypercorn.asyncio.serve',
  'gunicorn.run',
  'daphne.cli.CommandLineInterface.run',
  'waitress.serve',
]);

/**
 * Decorators that register a function with a worker rather than wrap it.
 * Anchored on the decorator's final name so `@app.task` and `@celery.task` both
 * match without treating an arbitrary `@cache.decorator` as an entry.
 */
const WORKER_DECORATOR =
  /@\s*[A-Za-z_][\w.]*\.\s*(task|actor|job|register|receiver|subscriber|consumer|handler|worker|scheduled_job|periodic_task|cron)\b/;

/** The function a start names: `main`, `main()`, `svc.main`. */
function namedHandler(node: TsNode | undefined): { name: string } | null {
  if (!node) return null;
  const target = node.type === 'call' ? node.childForFieldName('function') ?? node : node;
  if (!['identifier', 'attribute', 'dotted_name'].includes(target.type)) return null;
  const raw = text(target).trim();
  if (!/^[A-Za-z_][\w.]*$/.test(raw)) return null;
  return { name: raw };
}

/** True when a `__main__` block's body is only `main(...)`-shaped calls. */
function onlyNamesHandler(body: TsNode): boolean {
  const statements = body.namedChildren.filter((child) => child.type !== 'comment');
  if (statements.length === 0) return true;
  return statements.every((statement) => statement.type === 'expression_statement' && /^[A-Za-z_][\w.]*\s*\(/.test(text(statement).trim()));
}

interface Scope {
  funcId: string;
  locals: Set<string>;
}

function line(node: TsNode): number {
  return node.startPosition.row + 1;
}

/** Node types that build a function value in Python. */
const LAMBDA_NODES: ReadonlySet<string> = new Set(['lambda']);

function text(node: TsNode): string {
  return node.text;
}

/**
 * The keyword arguments of one call, by name.
 *
 * Python's parser hands a keyword over as a `keyword_argument` node with the
 * name and the value in separate fields, so a walk that only collects
 * references from the arguments keeps the value and loses the name. The name is
 * half the call: it is what says which of `yaml.load`'s two behaviours a call
 * asks for.
 */
function keywordArguments(nodes: TsNode[], chainOf: (node: TsNode) => string | null): KwargRec[] {
  const out: KwargRec[] = [];
  for (const node of nodes) {
    if (node.type !== 'keyword_argument') continue;
    const nameNode = node.childForFieldName('name');
    const valueNode = node.childForFieldName('value');
    if (!nameNode) continue;
    out.push({
      name: text(nameNode),
      value: valueNode ? chainOf(valueNode) : null,
      literal: valueNode
        ? ['string', 'integer', 'float', 'true', 'false', 'none'].includes(valueNode.type)
        : false,
    });
  }
  return out;
}

/** The loaders that parse YAML without building arbitrary objects. */
const SAFE_YAML_LOADERS = new Set(['SafeLoader', 'CSafeLoader', 'BaseLoader', 'CBaseLoader']);

/**
 * Whether the call named a loader that cannot build an arbitrary object.
 *
 * A keyword this rule does not recognise is *not* safe: an unread `Loader` is an
 * unknown, and unknown is not a clean verdict.
 */
function safeLoaderNamed(kwargs: KwargRec[]): boolean {
  const loader = kwargs.find((entry) => entry.name === 'Loader');
  if (!loader || loader.value === null) return false;
  const last = loader.value.split('.').pop() ?? loader.value;
  return SAFE_YAML_LOADERS.has(last);
}

function unquote(raw: string): string {
  return raw.replace(/^[rbfuRBFU]*['"]{1,3}|['"]{1,3}$/g, '');
}

export class PyExtractor {
  private readonly out: ParsedFile;
  private readonly scopes: Scope[] = [];
  private matcherFn: ((callee: string, root: string, prop: string | null) => SinkMatch | null) | null = null;
  private readonly funcIds = new Set<string>();
  private anonCounter = 0;

  constructor(
    private readonly rel: string,
    private readonly source: string,
  ) {
    this.out = {
      path: rel,
      lang: 'py',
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
    this.matcherFn ??= createSinkMatcher({ lang: 'py', imports: this.out.imports });
    return this.matcherFn(callee, root, prop);
  }

  async parse(): Promise<ParsedFile> {
    const parser = await getParser('py');
    const tree = parser.parse(this.source);
    const root = tree.rootNode;
    const moduleId = this.moduleFunction(root);
    this.scopes.push({ funcId: moduleId, locals: this.collectLocals(root) });
    this.walk(root);
    this.scopes.pop();
    if (hasErrorDeep(root)) this.out.parseError = 'syntax errors present';
    this.detectDjangoUrls(root);
    this.detectMainBlock(root);
    return this.out;
  }

  private moduleFunction(root: TsNode): string {
    const id = `${this.rel}:__module:1`;
    this.funcIds.add(id);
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

  private classScope(): string | null {
    const scope = this.scopes[this.scopes.length - 1];
    if (!scope) return null;
    const fn = this.out.functions.find((f) => f.id === scope.funcId);
    if (!fn?.className) return null;
    return `${this.rel}#${fn.className}`;
  }

  /** `self.cmd` belongs to the class, so a write in one method reaches a read in another. */
  private keyOwner(chain: string): string {
    const rootName = chain.split(/[.[]/)[0] ?? chain;
    if (rootName === 'self') {
      const cls = this.classScope();
      if (cls) return cls;
    }
    return this.ownerOf(rootName);
  }

  private ownerOf(rootName: string): string {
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
        case 'assignment': {
          const left = node.childForFieldName('left');
          if (left) this.addBindingNames(left, locals);
          return;
        }
        case 'augmented_assignment': {
          const left = node.childForFieldName('left');
          if (left) this.addBindingNames(left, locals);
          return;
        }
        case 'for_statement': {
          const left = node.childForFieldName('left');
          if (left) this.addBindingNames(left, locals);
          break;
        }
        case 'with_item': {
          const alias = node.childForFieldName('alias');
          if (alias) this.addBindingNames(alias, locals);
          break;
        }
        case 'function_definition':
        case 'class_definition': {
          const nameNode = node.childForFieldName('name');
          if (nameNode) locals.add(text(nameNode));
          return;
        }
        case 'import_statement':
        case 'import_from_statement': {
          const imported = this.importBindings(node);
          for (const name of imported) locals.add(name);
          return;
        }
        default:
          break;
      }
      for (const child of node.namedChildren) visit(child);
    };
    visit(body);
    return locals;
  }

  private addBindingNames(node: TsNode, into: Set<string>): void {
    if (node.type === 'identifier') {
      into.add(text(node));
      return;
    }
    for (const child of node.namedChildren) this.addBindingNames(child, into);
  }

  private importBindings(node: TsNode): string[] {
    const names: string[] = [];
    for (const child of node.namedChildren) {
      if (child.type === 'aliased_import') {
        const alias = child.childForFieldName('alias');
        if (alias) names.push(text(alias));
      } else if (child.type === 'dotted_name' || child.type === 'identifier') {
        const raw = text(child);
        names.push(raw.split('.')[0] ?? raw);
      }
    }
    return names;
  }

  private walk(node: TsNode): void {
    switch (node.type) {
      case 'import_statement':
      case 'import_from_statement':
        this.recordImport(node);
        return;
      case 'decorated_definition': {
        const definition = node.namedChildren.find((n) => n.type === 'function_definition' || n.type === 'class_definition');
        const decorators = node.namedChildren.filter((n) => n.type === 'decorator').map(text);
        if (!definition) return;
        if (definition.type === 'function_definition') this.processFunction(definition, { decorators });
        else this.processClass(definition, decorators);
        return;
      }
      case 'function_definition':
        this.processFunction(node, {});
        return;
      case 'class_definition':
        this.processClass(node, []);
        return;
      case 'expression_statement': {
        const inner = node.namedChildren[0];
        if (inner) this.walkExpression(inner);
        return;
      }
      case 'block': {
        this.recordSequence(node);
        for (const child of node.namedChildren) this.walk(child);
        return;
      }
      case 'if_statement':
      case 'for_statement':
      case 'while_statement':
      case 'try_statement':
      case 'with_statement':
        this.recordBranch(node);
        for (const child of node.namedChildren) this.walk(child);
        return;
      case 'call': {
        this.recordCall(node);
        return;
      }
      case 'return_statement': {
        const valueNode = node.namedChildren[0];
        const value = valueNode ? this.collectRefs(valueNode) : { refs: [], calls: [] };
        const rec: ReturnRec = { func: this.currentFunc(), value, line: line(node) };
        this.out.returns.push(rec);
        return;
      }
      case 'assignment':
      case 'augmented_assignment': {
        const left = node.childForFieldName('left');
        const right = node.childForFieldName('right');
        if (left && right) this.pushAssignment(left, right, node);
        return;
      }
      default:
        for (const child of node.namedChildren) this.walk(child);
    }
  }

  private walkExpression(node: TsNode): void {
    if (node.type === 'assignment' || node.type === 'augmented_assignment') {
      const left = node.childForFieldName('left');
      const right = node.childForFieldName('right');
      if (left && right) this.pushAssignment(left, right, node);
      return;
    }
    if (node.type === 'call') {
      this.recordCall(node);
      return;
    }
    this.collectRefs(node);
  }

  private pushAssignment(left: TsNode, right: TsNode, node: TsNode): void {
    const value = this.collectRefs(right);
    const chain = this.chainText(left);
    const closure = right.type === 'lambda' ? this.processFunction(right, {}) : null;
    const holdsClosure = closure !== null || containsNodeType(right, LAMBDA_NODES);
    if (chain === null && ['pattern_list', 'tuple_pattern', 'list_pattern', 'expression_list'].includes(left.type)) {
      const names = new Set<string>();
      this.addBindingNames(left, names);
      for (const name of names) {
        this.out.assigns.push({
          func: this.currentFunc(),
          target: name,
          value,
          line: line(node),
          ...(holdsClosure ? { holdsClosure: true } : {}),
        });
      }
      return;
    }
    const owner = chain ? this.keyOwner(chain) : this.currentFunc();
    const rec: AssignRec = {
      func: owner,
      target: chain ?? text(left),
      value,
      line: line(node),
      ...(closure ? { closureId: closure.id } : {}),
      ...(holdsClosure ? { holdsClosure: true } : {}),
    };
    this.out.assigns.push(rec);
    if (right.type === 'call') {
      // `processor = difference_detection_processor(...)` — a bare call whose
      // name matches a class binds the variable to that class's methods.
      const fnNode = right.childForFieldName('function');
      const name = fnNode ? this.chainText(fnNode) : null;
      if (name && !name.includes('.')) rec.ctor = name;
    }
  }

  private recordImport(node: TsNode): void {
    if (node.type === 'import_statement') {
      for (const child of node.namedChildren) {
        if (child.type === 'dotted_name') {
          const raw = text(child);
          this.out.imports.push({
            source: raw,
            namespace: raw.split('.')[0] ?? raw,
            names: [{ imported: raw.split('.').pop() ?? raw, local: raw.split('.')[0] ?? raw }],
            line: line(node),
          });
        } else if (child.type === 'aliased_import') {
          const nameNode = child.childForFieldName('name');
          const aliasNode = child.childForFieldName('alias');
          const source = nameNode ? text(nameNode) : '';
          this.out.imports.push({
            source,
            namespace: aliasNode ? text(aliasNode) : (source.split('.')[0] ?? source),
            names: [{ imported: source.split('.').pop() ?? source, local: aliasNode ? text(aliasNode) : (source.split('.')[0] ?? source) }],
            line: line(node),
          });
        }
      }
      this.matcherFn = null;
      return;
    }
    // `from .pkg.mod import x` puts the whole module path inside a
    // `relative_import` node (the dots and the dotted name), not in the
    // `module_name` field an absolute import uses. Reading only the field left
    // `source` empty, so `from .update_router import install_from_ref` resolved
    // to the package `__init__.py` — one level up and one file wrong — and every
    // such call went unbound, which downstream read as "nothing reaches it".
    const moduleNode = node.childForFieldName('module_name');
    const relativeNode = node.namedChildren.find((c) => c.type === 'relative_import') ?? null;
    const sourceText = relativeNode ? text(relativeNode) : moduleNode ? text(moduleNode) : '';
    const rec: ImportRec = { source: sourceText, names: [], line: line(node) };
    for (const child of node.namedChildren) {
      if (child.type === 'dotted_name' && child.id !== moduleNode?.id) {
        rec.names.push({ imported: text(child), local: text(child) });
      } else if (child.type === 'aliased_import') {
        const nameNode = child.childForFieldName('name');
        const aliasNode = child.childForFieldName('alias');
        if (nameNode) {
          rec.names.push({
            imported: text(nameNode),
            local: aliasNode ? text(aliasNode) : text(nameNode),
          });
        }
      } else if (child.type === 'wildcard_import') {
        rec.names.push({ imported: '*', local: '*' });
      }
    }
    this.out.imports.push(rec);
    this.matcherFn = null;
  }

  private processClass(node: TsNode, decorators: string[]): void {
    const nameNode = node.childForFieldName('name');
    const name = nameNode ? text(nameNode) : `<class@L${line(node)}>`;
    const bases: string[] = [];
    const supers = node.childForFieldName('superclasses');
    if (supers) for (const child of supers.namedChildren) bases.push(text(child));
    const rec: ClassRec = {
      name,
      file: this.rel,
      startLine: line(node),
      endLine: node.endPosition.row + 1,
      bases,
    };
    this.out.classes.push(rec);
    void decorators;
    const body = node.childForFieldName('body');
    if (!body) return;
    for (const member of body.namedChildren) {
      if (member.type === 'function_definition') {
        this.processFunction(member, { className: name, kind: 'method' });
      } else if (member.type === 'decorated_definition') {
        const definition = member.namedChildren.find((n) => n.type === 'function_definition');
        const memberDecorators = member.namedChildren.filter((n) => n.type === 'decorator').map(text);
        if (definition) this.processFunction(definition, { className: name, kind: 'method', decorators: memberDecorators });
      } else if (member.type === 'expression_statement') {
        const inner = member.namedChildren[0];
        if (inner && (inner.type === 'assignment' || inner.type === 'augmented_assignment')) this.walk(member);
      }
    }
  }

  private processFunction(node: TsNode, options: { className?: string; kind?: FuncKind; decorators?: string[] }): FuncRec | null {
    const nameNode = node.childForFieldName('name');
    let name: string;
    if (nameNode) name = text(nameNode);
    else {
      this.anonCounter += 1;
      name = `<anon@L${line(node)}>`;
    }
    const parentQname = options.className ? undefined : this.enclosingQname();
    const qname = options.className ? `${options.className}.${name}` : parentQname ? `${parentQname}.${name}` : name;
    const id = `${this.rel}:${qname}:${line(node)}`;
    if (this.funcIds.has(id)) return this.out.functions.find((f) => f.id === id) ?? null;
    this.funcIds.add(id);

    const params = this.extractParams(node);
    const decorators = options.decorators ?? this.decoratorsOf(node);
    const rec: FuncRec = {
      id,
      file: this.rel,
      qname,
      name,
      kind: options.kind ?? 'function',
      className: options.className,
      startLine: line(node),
      endLine: node.endPosition.row + 1,
      params,
      exported: !name.startsWith('_'),
      async: node.children.some((c) => c.type === 'async'),
      decorators,
    };
    this.out.functions.push(rec);

    const parentType = node.parent?.type;
    if (parentType === 'argument_list' || parentType === 'list' || parentType === 'dictionary' || parentType === 'keyword_argument') {
      const caller = this.currentFunc();
      if (caller && caller !== id) this.out.callbacks.push({ caller, callee: id, line: line(node) });
    }

    const body = node.childForFieldName('body');
    const locals = body ? this.collectLocals(body) : new Set<string>();
    for (const p of params) locals.add(p.name);
    this.scopes.push({ funcId: id, locals });
    if (body) {
      // A lambda's body is an expression: it is the implicit return value.
      if (body.type === 'block') this.walk(body);
      else {
        if (body.type === 'assignment') {
          const left = body.childForFieldName('left');
          const right = body.childForFieldName('right');
          if (left && right) this.pushAssignment(left, right, body);
        }
        const value = this.collectRefs(body);
        this.out.returns.push({ func: id, value, line: line(body) });
      }
    }
    this.scopes.pop();
    this.recordRoute(rec, params);
    return rec;
  }

  private enclosingQname(): string | undefined {
    const scope = this.scopes[this.scopes.length - 1];
    if (!scope) return undefined;
    const fn = this.out.functions.find((f) => f.id === scope.funcId);
    if (!fn || fn.kind === 'module') return undefined;
    return fn.qname;
  }

  private decoratorsOf(node: TsNode): string[] {
    const parent = node.parent;
    if (!parent || parent.type !== 'decorated_definition') return [];
    return parent.namedChildren.filter((n) => n.type === 'decorator').map(text);
  }

  /**
   * Records a start that only exists when the program is run: an event loop
   * handed a coroutine, an ASGI server handed an app, a dispatcher handed the
   * function to run, a script body under `__main__`.
   *
   * Without these a service is a library: every finding inside a function that
   * `asyncio.run(main())` reaches was reported unreachable, because the graph
   * knew no way for control to arrive.
   */
  private recordConsoleStart(call: CallRec, argNodes: TsNode[]): void {
    const callee = call.calleeText;
    if (ASGI_SERVERS.has(callee)) {
      // The server runs the app object; the app's own routes are entries on
      // their own, so what this adds is the module body that starts it.
      this.out.console.push({
        line: call.line,
        handlerId: call.caller,
        kind: 'server',
        detail: `${callee.replace(/\.run$|\.serve$/, '')} app`,
      });
      return;
    }
    if (LOOP_RUNNERS.has(callee)) {
      const handler = namedHandler(argNodes[0]);
      if (!handler) return;
      const local = this.out.functions.find((f) => f.name === handler.name || f.qname === handler.name);
      this.out.console.push({
        line: call.line,
        handlerName: local ? undefined : handler.name,
        handlerId: local?.id,
        kind: 'script',
        detail: `${callee} ${handler.name}`,
      });
      return;
    }
    if (/\.set_defaults$/.test(callee)) {
      // `parser.set_defaults(func=feed)` is how an argparse dispatcher names the
      // command it will run; the name is the entry, not the parser setup.
      const funcArg = argNodes.find((arg) => arg.type === 'keyword_argument' && text(arg).startsWith('func'));
      if (!funcArg) return;
      const value = funcArg.childForFieldName('value');
      const named = value ? namedHandler(value) : null;
      if (!named) return;
      const local = this.out.functions.find((f) => f.name === named.name || f.qname === named.name);
      this.out.console.push({
        line: call.line,
        handlerName: local ? undefined : named.name,
        handlerId: local?.id,
        kind: 'argv',
        detail: `argparse func=${named.name}`,
      });
    }
  }

  /** `if __name__ == "__main__":` — the body runs when the file is the program. */
  private detectMainBlock(root: TsNode): void {
    const visit = (node: TsNode): void => {
      if (node.type === 'if_statement') {
        const condition = node.childForFieldName('condition');
        const body = node.childForFieldName('consequence') ?? node.childForFieldName('body');
        const test = condition ? text(condition) : '';
        const isMain = test.includes('__name__') && /__main__/.test(test);
        // A block of nothing but a `main()` call adds no start the call itself
        // does not already record.
        if (isMain && body && !onlyNamesHandler(body)) {
          this.out.console.push({
            line: line(node),
            handlerId: `${this.rel}:__module:1`,
            kind: 'script',
            detail: '__main__ block',
          });
        }
      }
      for (const child of node.namedChildren) visit(child);
    };
    visit(root);
  }

  private recordRoute(fn: FuncRec, params: ParamRec[]): void {
    for (const decorator of fn.decorators) {
      const m = /^@\s*([A-Za-z_][\w]*)\s*\.\s*([A-Za-z_][\w]*)\s*\(([\s\S]*)\)\s*$/.exec(decorator.replace(/\s+/g, ' '));
      if (!m) continue;
      const receiver = m[1] ?? '';
      const verb = m[2] ?? '';
      if (!HTTP_VERBS.has(verb)) continue;
      const args = m[3] ?? '';
      const pathMatch = /['"]([^'"]*)['"]/.exec(args);
      const framework = this.frameworkOf(receiver);
      const route: RouteRec = {
        framework,
        verb: verb.toUpperCase(),
        path: pathMatch?.[1] ?? '',
        handlerId: fn.id,
        router: receiver,
        line: fn.startLine,
      };
      this.out.routes.push(route);
    }
    const workerDecorator = fn.decorators.find((d) => WORKER_DECORATOR.test(d));
    if (workerDecorator) {
      // `@app.task`, `@celery.task`, `@worker.actor`, `@jobs.register`: the
      // decorator is the registration, so the function runs when the worker
      // starts even though nothing in the tree calls it.
      this.out.console.push({
        line: fn.startLine,
        handlerId: fn.id,
        kind: 'worker',
        detail: workerDecorator.replace(/^@\s*/, '@').replace(/\s+/g, ''),
      });
    }
    if (fn.decorators.some((d) => /@(click\.command|click\.group|typer\.command)/.test(d))) {
      this.out.routes.push({
        framework: 'click',
        verb: 'CLI',
        path: fn.name,
        handlerId: fn.id,
        router: 'click',
        line: fn.startLine,
      });
    }
    const first = params[0];
    if (first && (first.name === 'request' || first.name === 'req')) {
      if (this.out.path.endsWith('views.py') || /view/i.test(fn.name) || this.out.path.includes('/views/')) {
        this.out.routes.push({
          framework: 'django',
          verb: 'VIEW',
          path: fn.name,
          handlerId: fn.id,
          router: 'django',
          line: fn.startLine,
        });
      }
    }
  }

  private frameworkOf(receiver: string): string {
    const sources = this.out.imports.map((i) => i.source);
    if (sources.some((s) => s.startsWith('fastapi'))) return 'fastapi';
    if (sources.some((s) => s.startsWith('flask'))) return 'flask';
    if (sources.some((s) => s.startsWith('django'))) return 'django';
    void receiver;
    return 'web';
  }

  private detectDjangoUrls(root: TsNode): void {
    if (!this.out.path.endsWith('urls.py')) return;
    const visit = (node: TsNode): void => {
      if (node.type === 'call') {
        const fnNode = node.childForFieldName('function');
        const callee = fnNode ? text(fnNode) : '';
        if (/^(path|re_path|url)$/.test(callee)) {
          const args = node.childForFieldName('arguments');
          const argNodes = args ? args.namedChildren.slice(1) : [];
          const viewNode = argNodes[0];
          if (viewNode) {
            const view = text(viewNode);
            const local = view.split('.')[0] ?? view;
            const inFile = this.out.functions.find((f) => f.name === local || f.qname === view);
            this.out.routes.push({
              framework: 'django',
              verb: 'VIEW',
              path: node.namedChildren[1] ? unquote(text(node.namedChildren[1])) : '',
              handlerId: inFile?.id,
              handlerName: inFile ? undefined : view,
              router: 'django.urls',
              line: line(node),
            });
          }
        }
      }
      for (const child of node.namedChildren) visit(child);
    };
    visit(root);
  }

  private extractParams(node: TsNode): ParamRec[] {
    const params: ParamRec[] = [];
    const list = node.childForFieldName('parameters');
    if (!list) return params;
    let index = 0;
    for (const param of list.namedChildren) {
      const name = this.bindingParamName(param);
      if (!name) continue;
      params.push({ name, index, line: line(param) });
      index += 1;
    }
    return params;
  }

  private bindingParamName(param: TsNode): string | null {
    if (param.type === 'identifier') return text(param);
    if (param.type === 'typed_parameter' || param.type === 'default_parameter' || param.type === 'typed_default_parameter') {
      const nameNode = param.childForFieldName('name');
      if (nameNode) return text(nameNode);
      const first = param.namedChildren.find((n) => n.type === 'identifier');
      return first ? text(first) : null;
    }
    if (param.type === 'list_splat_pattern' || param.type === 'dictionary_splat_pattern') {
      const first = param.namedChildren.find((n) => n.type === 'identifier');
      return first ? text(first) : null;
    }
    return null;
  }

  private chainText(node: TsNode): string | null {
    if (node.type === 'identifier') return text(node);
    if (node.type === 'attribute') {
      const obj = node.childForFieldName('object');
      const attr = node.childForFieldName('attribute');
      if (!obj || !attr) return null;
      const base = this.chainText(obj);
      if (base === null) return null;
      return `${base}.${text(attr)}`;
    }
    if (node.type === 'subscript') {
      const obj = node.childForFieldName('value') ?? node.childForFieldName('object');
      if (!obj) return null;
      const base = this.chainText(obj);
      if (base === null) return null;
      return `${base}[...]`;
    }
    if (node.type === 'call') {
      // A call's result in a chain: `open(path).read`, `dict(**kw).items`.
      // The arguments are elided so the chain names the calls, not their text,
      // and the resolver can tell a library head from a repository one.
      const fn = node.childForFieldName('function');
      if (!fn) return null;
      const base = this.chainText(fn);
      if (base === null) return null;
      return `${base}(…)`;
    }
    return null;
  }

  private recordSequence(block: TsNode): void {
    const statements = block.namedChildren;
    for (let i = 0; i + 1 < statements.length; i++) {
      const from = statements[i];
      const to = statements[i + 1];
      if (!from || !to) continue;
      const rec: ControlRec = { func: this.currentFunc(), fromLine: line(from), toLine: line(to), kind: 'seq' };
      this.out.control.push(rec);
    }
  }

  private recordBranch(node: TsNode): void {
    const kind: ControlRec['kind'] =
      node.type === 'try_statement' ? 'try' : node.type === 'if_statement' ? 'branch' : 'loop';
    const head = line(node);
    for (const child of node.namedChildren) {
      if (child.type !== 'block') continue;
      const first = child.namedChildren[0];
      this.out.control.push({ func: this.currentFunc(), fromLine: head, toLine: first ? line(first) : head, kind });
    }
  }

  collectRefs(node: TsNode): RefSet {
    const refs = new Set<string>();
    const calls: string[] = [];
    let built = false;

    const push = (chain: string): void => {
      const owner = this.keyOwner(chain);
      refs.add(`${owner}::${chain}`);
      for (const src of GLOBAL_SOURCES) {
        if (chain.startsWith(src)) {
          const kind = src.startsWith('sys.argv') ? 'cli' : src.includes('stdin') ? 'stdin' : src.includes('environ') ? 'env' : 'http';
          const rec: SourceRec = { func: owner, kind, root: src, line: line(node) };
          this.out.sources.push(rec);
        }
      }
    };

    const visit = (cur: TsNode): void => {
      switch (cur.type) {
        case 'identifier':
          push(text(cur));
          return;
        case 'attribute':
        case 'subscript': {
          const chain = this.chainText(cur);
          if (chain !== null) {
            push(chain);
            return;
          }
          for (const child of cur.namedChildren) visit(child);
          return;
        }
        case 'call': {
          const rec = this.recordCall(cur);
          if (rec) calls.push(rec.id);
          return;
        }
        case 'string': {
          for (const child of cur.namedChildren) {
            if (child.type === 'interpolation') {
              built = true;
              for (const inner of child.namedChildren) visit(inner);
            }
          }
          return;
        }
        case 'binary_operator': {
          const op = cur.childForFieldName('operator');
          if (op && text(op) === '%') built = true;
          const right = cur.childForFieldName('right');
          const left = cur.childForFieldName('left');
          if (left) visit(left);
          if (right) visit(right);
          return;
        }
        case 'lambda': {
          this.processFunction(cur, {});
          return;
        }
        case 'integer':
        case 'float':
        case 'true':
        case 'false':
        case 'none':
        case 'comment':
          return;
        default:
          for (const child of cur.namedChildren) visit(child);
      }
    };

    visit(node);
    const set: RefSet = { refs: [...refs], calls };
    if (built) set.built = true;
    return set;
  }

  private recordCall(node: TsNode): CallRec | null {
    const fnNode = node.childForFieldName('function');
    if (!fnNode) return null;
    const calleeText = this.chainText(fnNode) ?? text(fnNode).slice(0, 60);
    const parts = calleeText.split('.');
    const prop = parts.length > 1 ? (parts[parts.length - 1] ?? null) : null;
    const root = parts.length > 1 ? parts.slice(0, -1).join('.') : calleeText;
    const argsNode = node.childForFieldName('arguments');
    const argNodes = argsNode ? argsNode.namedChildren.filter((n) => !['comment'].includes(n.type)) : [];
    const args: RefSet[] = [];
    for (const arg of argNodes) args.push(this.collectRefs(arg));
    const kwargs = keywordArguments(argNodes, this.chainText.bind(this));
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
      ...(kwargs.length > 0 ? { kwargs } : {}),
      source: isSourceCall('py', calleeText) || undefined,
    };
    this.out.calls.push(rec);

    this.recordConsoleStart(rec, argNodes);

    if (isProcessSource('py', calleeText)) {
      this.out.sources.push({
        func: rec.caller,
        kind: calleeText.includes('stdin') ? 'stdin' : 'cli',
        root: calleeText.split('.')[0] ?? calleeText,
        line: rec.line,
      });
    }

    let sink: SinkMatch | null = this.matcher(calleeText, root, prop);
    // A keyword can decide whether the call is a weakness at all. `yaml.load`
    // with a safe loader parses untrusted YAML safely, and naming it a
    // deserialisation sink because the function is called `load` is the
    // false-sink class this graph exists to avoid.
    if (sink && sink.kind === 'deserialization' && safeLoaderNamed(kwargs)) sink = null;
    if (!sink && calleeText === 'open') {
      const modeArg = argNodes[1];
      sink = pythonOpenSink(modeArg ? unquote(text(modeArg)) : null);
    }
    if (sink) {
      const merged: RefSet = { refs: [], calls: [], built: false };
      for (const arg of args) {
        merged.refs.push(...arg.refs);
        merged.calls.push(...arg.calls);
        if (arg.built) merged.built = true;
      }
      const dynamic = argNodes.some((a) => !['string', 'integer', 'float', 'true', 'false', 'none'].includes(a.type));
      this.out.sinks.push({
        id: `sink:${id}`,
        file: this.rel,
        func: rec.caller,
        line: rec.line,
        kind: sink.kind,
        cwe: sink.cwe,
        text: calleeText,
        args: merged,
        dynamic,
      });
    }
    return rec;
  }
}

export async function parsePyFile(rel: string, source: string): Promise<ParsedFile> {
  const extractor = new PyExtractor(rel, source);
  return extractor.parse();
}
