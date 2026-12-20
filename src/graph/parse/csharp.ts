/**
 * C# extractor.
 *
 * Same contract as the Python, TypeScript, Java, Go, Ruby and PHP extractors:
 * one pass over the tree-sitter AST producing functions, calls with their
 * argument symbols, assignments, returns, sinks, and the registrations that make
 * a function an entry point. The grammar is `tree-sitter/tree-sitter-c-sharp`
 * (MIT), used unmodified from the npm package.
 *
 * Five things are C#'s own and worth naming:
 *
 * - **An attribute is the route.** ASP.NET Core registers a controller action by
 *   `[HttpGet("{id}")]` on the method, and a minimal-API endpoint by
 *   `app.MapGet("/x", handler)`. Both become `RouteRec`s and the graph's route
 *   machinery turns them into entry points. That is the whole of the framework
 *   modelling, stated once.
 * - **A method's receiver is typed by its field.** `private readonly
 *   IOrderService _svc;` and `_svc.Handle(x)` are the normal shape of a C#
 *   service, so the field's declared type is what the resolver follows. Without
 *   it every call in a C# codebase is a call through a value.
 * - **Dependency injection decides the class.** `services.AddScoped<IOrderService,
 *   OrderService>()` is the repository's own statement of which type serves an
 *   interface. A registration is recorded as data; a type with two implementations
 *   and no single registration is not bound at all.
 * - **A request is a property chain, not a handler argument.** `Request.Query["q"]`
 *   is recorded as a source at the read, and the handler's own parameters are also
 *   seeded because ASP.NET binds them from the request.
 * - **`Main(string[] args)` is the process start**, as Java's `main` is, and a
 *   top-level-statement file is one too, because the compiler builds a `Main` out
 *   of it.
 *
 * Nothing here decides a finding's state. The extractor produces structure; the
 * tracer walks it, and the contract caps a graph path at `reachable` because a
 * path is not an executed check.
 */

import { createSinkMatcher, SINK_CWE, type SinkMatch } from '../sinks.js';
import { isProcessSource, isSourceCall } from '../sources.js';
import { getParser, hasErrorDeep, type TsNode } from '../languages.js';
import type {
  AssignRec,
  CallRec,
  ClassRec,
  ControlRec,
  DiRec,
  FieldRec,
  FuncKind,
  FuncRec,
  ParamRec,
  ParsedFile,
  RefSet,
} from '../types.js';

/** ASP.NET attributes that register an action, and the verb each one implies. */
const ROUTE_ATTRIBUTES: Record<string, string> = {
  HttpGet: 'GET',
  HttpPost: 'POST',
  HttpPut: 'PUT',
  HttpPatch: 'PATCH',
  HttpDelete: 'DELETE',
  HttpHead: 'HEAD',
  HttpOptions: 'OPTIONS',
  HttpTrace: 'TRACE',
  Route: 'ANY',
};

/** Minimal-API endpoint methods, and the verb each one implies. */
const MAP_VERBS: Record<string, string> = {
  MapGet: 'GET',
  MapPost: 'POST',
  MapPut: 'PUT',
  MapPatch: 'PATCH',
  MapDelete: 'DELETE',
  MapMethods: 'ANY',
};

/**
 * The properties of a `ProcessStartInfo` or a command object that hold the value
 * that is executed. Everything else on the object is configuration.
 */
const COMMAND_PROPERTIES = new Set(['FileName', 'Arguments', 'CommandText']);

/**
 * Types that hold a function rather than an object.
 *
 * A call through one of these fields runs whatever was assigned to it, and the
 * site names no function the graph can follow, so it is recorded as a call
 * through a value.
 */
const DELEGATE_TYPE = /^(Action|Func|Predicate|Comparison|Converter|EventHandler|MulticastDelegate)(<.*>)?$/;

/** Dependency-injection registrations. The generic type pair is the evidence. */
const DI_METHODS = new Set([
  'AddScoped',
  'AddTransient',
  'AddSingleton',
  'AddKeyedScoped',
  'AddKeyedTransient',
  'AddKeyedSingleton',
  'TryAddScoped',
  'TryAddTransient',
  'TryAddSingleton',
]);

const LITERALS = new Set([
  'string_literal',
  'verbatim_string_literal',
  'integer_literal',
  'real_literal',
  'true',
  'false',
  'null_literal',
  'character_literal',
]);

/** Types whose lifetime is a scope rather than a value: not repo classes. */
const BUILTIN_TYPES = new Set([
  'int',
  'long',
  'short',
  'byte',
  'string',
  'bool',
  'decimal',
  'double',
  'float',
  'char',
  'object',
  'void',
  'dynamic',
  'var',
  'Task',
  'ValueTask',
]);

interface Scope {
  funcId: string;
  locals: Set<string>;
}

interface ClassScope {
  name: string;
  fields: Set<string>;
  /** Field and property types by name, so a delegate-typed receiver is known. */
  types: Map<string, string>;
}

function line(node: TsNode): number {
  return node.startPosition.row + 1;
}

function text(node: TsNode): string {
  return node.text;
}

/** `Deserialize<Foo>` is the method `Deserialize` when a call graph asks. */
function stripGenerics(name: string): string {
  const at = name.indexOf('<');
  return at === -1 ? name : name.slice(0, at);
}

function unquote(raw: string): string {
  return raw.replace(/^@?"|"$/g, '');
}

/** A type name without its namespace, generics or nullability: `IFoo?` → `IFoo`. */
function simpleType(type: string): string {
  return stripGenerics(type.replace(/\?$/, '')).split('.').pop() ?? type;
}

export class CSharpExtractor {
  private readonly out: ParsedFile;
  private readonly scopes: Scope[] = [];
  private matcherFn: ((callee: string, root: string, prop: string | null) => SinkMatch | null) | null = null;
  private readonly funcIds = new Set<string>();
  /**
   * Every call recorded, by the AST node it came from.
   *
   * A nested call is reached twice: once when its enclosing call reads its own
   * arguments, and once when the walk visits them. Without this the record and
   * its edge are written twice, which inflates the call count the tracer prints
   * as its denominator.
   */
  private readonly callByNode = new Map<number, CallRec>();
  private readonly classStack: ClassScope[] = [];
  private readonly classNames: string[] = [];
  /** The `[Route]` prefix a controller class declares, applied to its actions. */
  private classPrefix: string | null = null;

  constructor(
    private readonly rel: string,
    private readonly source: string,
  ) {
    this.out = {
      path: rel,
      lang: 'cs',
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
      fields: [],
      diRegistrations: [],
    };
  }

  private matcher(callee: string, root: string, prop: string | null): SinkMatch | null {
    this.matcherFn ??= createSinkMatcher({ lang: 'cs', imports: this.out.imports });
    return this.matcherFn(callee, root, prop);
  }

  async parse(): Promise<ParsedFile> {
    const parser = await getParser('cs');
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

  private currentClass(): string | null {
    return this.classNames[this.classNames.length - 1] ?? null;
  }

  /** `this.cmd` and a bare `_svc` both belong to the class, so both key to it. */
  private keyOwner(chain: string): string {
    const rootName = chain.split(/[.[?]/)[0] ?? chain;
    const klass = this.currentClass();
    if (rootName === 'this' || rootName === 'base') {
      if (klass) return `${this.rel}#${klass}`;
    }
    const scope = this.classStack[this.classStack.length - 1];
    if (klass && scope && scope.fields.has(rootName) && !this.locallyBound(rootName)) {
      return `${this.rel}#${klass}`;
    }
    for (let i = this.scopes.length - 1; i >= 0; i--) {
      const entry = this.scopes[i];
      if (entry && entry.locals.has(rootName)) return entry.funcId;
    }
    return this.currentFunc();
  }

  private locallyBound(name: string): boolean {
    const scope = this.scopes[this.scopes.length - 1];
    return scope !== undefined && scope.locals.has(name);
  }

  /**
   * Names a function declares: locals, parameters, `foreach` variables, `using`
   * declarations, `catch` variables and lambdas' parameters.
   */
  private collectLocals(body: TsNode): Set<string> {
    const locals = new Set<string>();
    const visit = (node: TsNode): void => {
      switch (node.type) {
        case 'variable_declaration': {
          for (const child of node.namedChildren) {
            if (child.type !== 'variable_declarator') continue;
            const name = child.childForFieldName('name');
            if (name) locals.add(text(name));
          }
          return;
        }
        case 'parameter': {
          const name = node.childForFieldName('name');
          if (name) locals.add(text(name));
          return;
        }
        case 'implicit_parameter': {
          for (const child of node.namedChildren) {
            if (child.type === 'identifier') locals.add(text(child));
          }
          return;
        }
        case 'foreach_statement': {
          const left = node.childForFieldName('left');
          if (left) {
            if (left.type === 'identifier') locals.add(text(left));
            else for (const child of left.namedChildren) if (child.type === 'identifier') locals.add(text(child));
          }
          break;
        }
        case 'catch_declaration': {
          const name = node.childForFieldName('name');
          if (name) locals.add(text(name));
          return;
        }
        case 'declaration_expression': {
          const name = node.childForFieldName('name');
          if (name) locals.add(text(name));
          return;
        }
        case 'method_declaration':
        case 'constructor_declaration':
        case 'class_declaration':
        case 'local_function_statement': {
          // A nested declaration's names are not this scope's, and a nested
          // body is walked through its own scope.
          const name = node.childForFieldName('name');
          if (name) locals.add(text(name));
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

  private walk(node: TsNode): void {
    switch (node.type) {
      case 'using_directive':
        this.recordUsing(node);
        return;
      case 'namespace_declaration':
      case 'file_scoped_namespace_declaration':
        this.processNamespace(node);
        return;
      case 'class_declaration':
      case 'interface_declaration':
      case 'struct_declaration':
      case 'record_declaration':
      case 'record_struct_declaration':
        this.processClass(node);
        return;
      case 'method_declaration':
        this.processMethod(node, { kind: 'method' });
        return;
      case 'constructor_declaration':
        this.processMethod(node, { kind: 'constructor' });
        return;
      case 'local_function_statement':
        this.processMethod(node, { kind: 'function' });
        return;
      case 'block': {
        this.recordSequence(node);
        for (const child of node.namedChildren) this.walk(child);
        return;
      }
      case 'compilation_unit': {
        this.recordSequence(node);
        for (const child of node.namedChildren) this.walk(child);
        this.recordTopLevelStart(node);
        return;
      }
      case 'if_statement':
      case 'else_clause':
      case 'for_statement':
      case 'foreach_statement':
      case 'while_statement':
      case 'do_statement':
      case 'try_statement':
      case 'catch_clause':
      case 'finally_clause':
      case 'switch_statement':
      case 'switch_expression':
      case 'using_statement':
      case 'lock_statement':
        this.recordBranch(node);
        for (const child of node.namedChildren) this.walk(child);
        return;
      case 'local_declaration_statement': {
        const declaration = node.namedChildren.find(
          (child) => child.type === 'variable_declaration' || child.type === 'declaration_expression',
        );
        if (declaration?.type === 'variable_declaration') {
          for (const child of declaration.namedChildren) {
            if (child.type === 'variable_declarator') this.pushDeclarator(child);
          }
        }
        for (const child of node.namedChildren) {
          if (child !== declaration) this.walk(child);
        }
        return;
      }
      case 'assignment_expression': {
        this.pushAssignment(node);
        return;
      }
      case 'return_statement': {
        const valueNode = node.namedChildren[0];
        const value = valueNode ? this.collectRefs(valueNode) : { refs: [], calls: [] };
        this.out.returns.push({ func: this.currentFunc(), value, line: line(node) });
        return;
      }
      case 'expression_statement': {
        const inner = node.namedChildren[0];
        if (inner) this.walkExpression(inner);
        return;
      }
      case 'field_declaration':
        this.processField(node);
        return;
      case 'property_declaration':
        this.processProperty(node);
        return;
      case 'attribute_list':
        return;
      case 'invocation_expression':
      case 'object_creation_expression':
        this.collectRefs(node);
        return;
      default:
        for (const child of node.namedChildren) this.walk(child);
    }
  }

  private walkExpression(node: TsNode): void {
    if (node.type === 'invocation_expression' || node.type === 'object_creation_expression') {
      // `collectRefs` records this call and walks the receiver's own calls,
      // which is what catches `MD5.Create().ComputeHash(x)`: the sink is the
      // inner launch, not the chained method around it.
      this.collectRefs(node);
      return;
    }
    if (node.type === 'assignment_expression') {
      this.pushAssignment(node);
      return;
    }
    this.collectRefs(node);
  }

  private processNamespace(node: TsNode): void {
    const name = node.childForFieldName('name');
    if (name) this.out.pkg = stripGenerics(text(name));
    // A block namespace holds its declarations in a `body`. A file-scoped one
    // (`namespace App.Http;`) has no body field: since tree-sitter-c-sharp
    // 0.25 the declarations after it are its own named children, and before
    // 0.25 they were siblings at the compilation unit, which walks them anyway.
    // Walking the node itself covers both grammars without visiting the name.
    const body = node.childForFieldName('body');
    const scope = body ?? node;
    for (const child of scope.namedChildren) {
      if (child === name) continue;
      this.walk(child);
    }
  }

  /**
   * `using App.Services;`, `using App.Services.Runner;` and
   * `using R = App.Services.Runner;`.
   *
   * The resolver needs both spellings: a namespace narrows where a bare type
   * name is looked up, and an alias names one type directly.
   */
  private recordUsing(node: TsNode): void {
    const alias = node.childForFieldName('name');
    const body = node.namedChildren.filter(
      (child) => child.type === 'qualified_name' || child.type === 'identifier' || child.type === 'generic_name',
    );
    const target = body[body.length - 1];
    if (!target) return;
    const full = stripGenerics(text(target)).replace(/^global::/, '');
    if (alias) {
      this.out.imports.push({
        source: full,
        names: [{ imported: full.split('.').pop() ?? full, local: text(alias) }],
        line: line(node),
      });
      this.matcherFn = null;
      return;
    }
    // `using static System.IO.File;` imports members, not a namespace, and the
    // last segment is a type rather than a namespace: recorded as a type import
    // so `ReadAllText(x)` still resolves to `File`.
    const isStatic = /\bstatic\b/.test(text(node));
    this.out.imports.push({
      source: isStatic ? (full.split('.').slice(0, -1).join('.') || full) : full,
      names: isStatic ? [{ imported: full.split('.').pop() ?? full, local: full.split('.').pop() ?? full }] : [],
      ...(isStatic ? {} : { namespace: full }),
      line: line(node),
    });
    this.matcherFn = null;
  }

  private processClass(node: TsNode): void {
    const nameNode = node.childForFieldName('name');
    const name = nameNode ? text(nameNode) : `<class@L${line(node)}>`;
    const bases: string[] = [];
    const baseList = node.namedChildren.find((child) => child.type === 'base_list');
    for (const child of baseList?.namedChildren ?? []) {
      if (child.type === 'identifier' || child.type === 'qualified_name' || child.type === 'generic_name') {
        bases.push(simpleType(text(child)));
      }
    }
    const outer = this.currentClass() ?? undefined;
    const rec: ClassRec = {
      name,
      ...(node.type === 'interface_declaration' ? { isInterface: true } : {}),
      ...(outer ? { outer } : {}),
      file: this.rel,
      startLine: line(node),
      endLine: node.endPosition.row + 1,
      bases,
    };
    this.out.classes.push(rec);

    const attributes = this.attributesOf(node);
    // `[Route("api/[controller]")]` on the class is the prefix its actions hang
    // off. A `[Route]` with no path names nothing and leaves the prefix alone.
    const declared = attributes.find((entry) => /^Route\b/.test(entry)) ?? null;
    const previousPrefix = this.classPrefix;
    this.classPrefix = this.routePath(declared) ?? previousPrefix;

    const body = node.childForFieldName('body');
    const fields = new Set<string>();
    const types = new Map<string, string>();
    if (body) {
      for (const member of body.namedChildren) {
        if (member.type === 'field_declaration') {
          const declaration = member.namedChildren.find((child) => child.type === 'variable_declaration');
          const typeNode = declaration?.childForFieldName('type');
          for (const child of declaration?.namedChildren ?? []) {
            if (child.type !== 'variable_declarator') continue;
            const fieldName = child.childForFieldName('name');
            if (!fieldName) continue;
            fields.add(text(fieldName));
            if (typeNode) types.set(text(fieldName), simpleType(text(typeNode)));
          }
        } else if (member.type === 'property_declaration') {
          const fieldName = member.childForFieldName('name');
          const typeNode = member.childForFieldName('type');
          if (!fieldName) continue;
          fields.add(text(fieldName));
          if (typeNode) types.set(text(fieldName), simpleType(text(typeNode)));
        }
      }
    }
    this.classStack.push({ name, fields, types });
    this.classNames.push(name);
    if (body) for (const child of body.namedChildren) this.walk(child);
    this.classNames.pop();
    this.classStack.pop();
    this.classPrefix = previousPrefix;
  }

  private processField(node: TsNode): void {
    const declaration = node.namedChildren.find((child) => child.type === 'variable_declaration');
    if (!declaration) return;
    const typeNode = declaration.childForFieldName('type');
    const type = typeNode ? text(typeNode) : null;
    const klass = this.currentClass();
    for (const child of declaration.namedChildren) {
      if (child.type !== 'variable_declarator') continue;
      const nameNode = child.childForFieldName('name');
      if (!nameNode) continue;
      const name = text(nameNode);
      if (klass && type) this.recordFieldType(klass, name, type);
      const value = child.namedChildren.find(
        (entry) => entry !== nameNode && entry.type !== 'modifier',
      );
      if (!value) continue;
      const asValue = value.type === 'equals_value_clause' ? value.namedChildren[0] : value;
      if (!asValue) continue;
      const rec: AssignRec = {
        func: klass ? `${this.rel}#${klass}` : this.currentFunc(),
        target: name,
        value: this.collectRefs(asValue),
        line: line(child),
      };
      const ctor = this.constructedType(asValue);
      if (ctor) rec.ctor = ctor;
      this.out.assigns.push(rec);
    }
  }

  /** `public string Name { get; set; }` is a field with an accessor list. */
  private processProperty(node: TsNode): void {
    const klass = this.currentClass();
    const nameNode = node.childForFieldName('name');
    const typeNode = node.childForFieldName('type');
    if (!nameNode) return;
    const name = text(nameNode);
    if (klass && typeNode) this.recordFieldType(klass, name, text(typeNode));
    const arrow = node.childForFieldName('value');
    if (arrow) {
      this.out.assigns.push({
        func: klass ? `${this.rel}#${klass}` : this.currentFunc(),
        target: name,
        value: this.collectRefs(arrow),
        line: line(node),
      });
    }
    const accessors = node.namedChildren.find((child) => child.type === 'accessor_list');
    for (const accessor of accessors?.namedChildren ?? []) {
      if (accessor.type !== 'accessor_declaration') continue;
      const body = accessor.childForFieldName('body');
      if (body) this.walk(body);
    }
  }

  private recordFieldType(className: string, name: string, type: string): void {
    // The type is kept as written, minus generics and nullability. Reducing it to
    // its last segment here loses the namespace, and the namespace is what
    // distinguishes two interfaces that share a name.
    const cleaned = type.replace(/<[^>]*>/g, '').replace(/\?$/, '').trim();
    if (!cleaned || BUILTIN_TYPES.has(cleaned)) return;
    const fields: FieldRec[] = this.out.fields ?? [];
    if (fields.some((entry) => entry.className === className && entry.name === name)) return;
    fields.push({ className, name, type: cleaned });
    this.out.fields = fields;
  }

  private processMethod(node: TsNode, options: { kind?: FuncKind }): void {
    const nameNode = node.childForFieldName('name');
    if (!nameNode) return;
    const name = text(nameNode);
    const klass = this.currentClass();
    const qname = klass ? `${klass}.${name}` : name;
    const id = `${this.rel}:${qname}:${line(node)}`;
    const params = this.paramsOf(node);
    const attributes = this.attributesOf(node);
    const modifiers = node.namedChildren.filter((child) => child.type === 'modifier').map((child) => text(child));
    const kind = options.kind ?? (klass ? 'method' : 'function');
    const rec: FuncRec = {
      id,
      file: this.rel,
      qname,
      name,
      kind,
      ...(klass ? { className: klass } : {}),
      startLine: line(node),
      endLine: node.endPosition.row + 1,
      params,
      exported: modifiers.includes('public'),
      async: modifiers.includes('async'),
      decorators: attributes,
    };
    this.funcIds.add(id);
    this.out.functions.push(rec);

    const body = node.childForFieldName('body');
    const scope: Scope = {
      funcId: id,
      locals: body ? this.collectLocals(body) : new Set(),
    };
    for (const param of params) scope.locals.add(param.name);
    this.scopes.push(scope);
    if (body) {
      if (body.type === 'block') {
        this.recordSequence(body);
        for (const child of body.namedChildren) this.walk(child);
      } else {
        this.walkExpression(body);
      }
    }
    this.scopes.pop();

    this.recordRoute(rec);
    this.recordMain(rec, node);
  }

  private paramsOf(node: TsNode): ParamRec[] {
    const params: ParamRec[] = [];
    const list = node.childForFieldName('parameters');
    if (!list) return params;
    let index = 0;
    for (const entry of list.namedChildren) {
      if (entry.type !== 'parameter' && entry.type !== 'implicit_parameter') continue;
      const nameNode = entry.type === 'implicit_parameter'
        ? entry.namedChildren.find((child) => child.type === 'identifier')
        : entry.childForFieldName('name');
      if (!nameNode) continue;
      params.push({ name: text(nameNode), index, line: line(entry) });
      index += 1;
    }
    return params;
  }

  /**
   * A controller action is an entry point when ASP.NET says so.
   *
   * The method's own attribute decides the verb and its path, and the class's
   * `[Route]` supplies the prefix. `[controller]` and `[action]` are the
   * framework's own tokens, so expanding them is reading a documented
   * convention rather than guessing: `[controller]` is the class name without
   * its `Controller` suffix, and `[action]` is the method name.
   */
  private recordRoute(fn: FuncRec): void {
    const klass = fn.className;
    for (const attribute of fn.decorators) {
      const name = /^@?\[?([A-Za-z_][\w.]*)/.exec(attribute)?.[1]?.split('.').pop() ?? '';
      const baseName = name.replace(/Attribute$/, '');
      const verb = ROUTE_ATTRIBUTES[baseName];
      if (!verb) continue;
      // `[Route]` on a non-action member is a prefix for the class, not a route.
      if (baseName === 'Route' && !klass) continue;
      const path = this.routePath(attribute);
      if (baseName === 'Route' && path === null) continue;
      const prefix = this.classPrefix ?? (klass ? `/${klass.replace(/Controller$/, '')}` : '');
      const full = this.joinRoute(prefix, path ?? '', klass, fn.name);
      this.out.routes.push({
        framework: 'aspnet',
        verb,
        path: full,
        handlerId: fn.id,
        router: klass ?? 'aspnet',
        line: fn.startLine,
      });
    }
  }

  /** The quoted path an attribute names, when it names one. */
  private routePath(attribute: string | null): string | null {
    if (!attribute) return null;
    const quoted = /"([^"]*)"/.exec(attribute);
    return quoted?.[1] ?? null;
  }

  private joinRoute(prefix: string, path: string, klass: string | null | undefined, action: string): string {
    const controller = (klass ?? '').replace(/Controller$/, '');
    const expanded = (value: string): string =>
      value.replace(/\[controller\]/gi, controller).replace(/\[action\]/gi, action);
    const left = expanded(prefix).replace(/^\/+|\/+$/g, '');
    const right = expanded(path).replace(/^\/+|\/+$/g, '');
    const joined = [left, right].filter((part) => part !== '').join('/');
    return `/${joined}`;
  }

  /**
   * `static void Main(string[] args)` — C#'s process start.
   *
   * Recorded as a `cli` source, which is how the tracer seeds a program's
   * arguments in every other language.
   */
  private recordMain(fn: FuncRec, node: TsNode): void {
    if (fn.name !== 'Main') return;
    const modifiers = node.namedChildren.filter((child) => child.type === 'modifier').map((child) => text(child));
    if (!modifiers.includes('static')) return;
    const returns = node.childForFieldName('returns');
    const returnType = returns ? text(returns) : '';
    if (!/^(void|int|Task|Task<int>)$/.test(returnType.replace(/\s+/g, ''))) return;
    if (this.out.sources.some((entry) => entry.root === 'Main(string[] args)')) return;
    this.out.sources.push({
      func: fn.id,
      kind: 'cli',
      root: 'Main(string[] args)',
      line: fn.startLine,
    });
  }

  /** A file whose statements are top-level is a `Main` the compiler writes. */
  private recordTopLevelStart(root: TsNode): void {
    const statements = root.namedChildren.filter((child) => child.type === 'global_statement');
    if (statements.length === 0) return;
    const module = this.out.functions.find((fn) => fn.kind === 'module');
    if (!module) return;
    this.out.console.push({
      line: line(statements[0] as TsNode),
      kind: 'script',
      handlerId: module.id,
      detail: 'csharp top-level program',
    });
  }

  private attributesOf(node: TsNode): string[] {
    const out: string[] = [];
    for (const child of node.namedChildren) {
      if (child.type !== 'attribute_list') continue;
      for (const attribute of child.namedChildren) {
        if (attribute.type !== 'attribute') continue;
        out.push(text(attribute).replace(/\s+/g, ' '));
      }
    }
    return out;
  }

  private pushDeclarator(node: TsNode): void {
    const name = node.childForFieldName('name');
    if (!name) return;
    const value = node.namedChildren.find(
      (child) => child !== name && child.type !== 'modifier',
    );
    const refs = value ? this.collectRefs(value) : { refs: [], calls: [] };
    const rec: AssignRec = {
      func: this.currentFunc(),
      target: text(name),
      value: refs,
      line: line(node),
    };
    const ctor = value ? this.constructedType(value) : null;
    if (ctor) rec.ctor = ctor;
    this.out.assigns.push(rec);
  }

  private pushAssignment(node: TsNode): void {
    const left = node.childForFieldName('left');
    const right = node.childForFieldName('right');
    if (!left || !right) return;
    const chain = this.chainText(left);
    const value = this.collectRefs(right);
    const owner = chain ? this.keyOwner(chain) : this.currentFunc();
    const target = chain === null
      ? text(left).slice(0, 60)
      : chain.replace(/^this\./, '');
    const rec: AssignRec = { func: owner, target, value, line: line(node) };
    const ctor = this.constructedType(right);
    if (ctor) rec.ctor = ctor;
    this.out.assigns.push(rec);
  }

  /** `new Runner(...)` is the one place a C# variable's class is written down. */
  private constructedType(node: TsNode): string | null {
    if (node.type !== 'object_creation_expression') return null;
    const typeNode = node.childForFieldName('type');
    return typeNode ? simpleType(text(typeNode)) : null;
  }

  private recordSequence(body: TsNode): void {
    const statements = body.namedChildren.filter((child) => child.type !== 'comment');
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
      node.type === 'try_statement'
        ? 'try'
        : node.type === 'if_statement' || node.type === 'switch_statement' || node.type === 'switch_expression'
          ? 'branch'
          : 'loop';
    const head = line(node);
    for (const child of node.namedChildren) {
      if (child.type !== 'block') continue;
      const first = child.namedChildren[0];
      this.out.control.push({
        func: this.currentFunc(),
        fromLine: head,
        toLine: first ? line(first) : head,
        kind,
      });
    }
  }

  private chainText(node: TsNode): string | null {
    switch (node.type) {
      case 'identifier':
        return text(node);
      case 'predefined_type':
        return text(node);
      case 'this':
        return 'this';
      case 'base_expression':
      case 'base':
        return 'base';
      case 'member_access_expression': {
        const object = node.childForFieldName('expression');
        const name = node.childForFieldName('name');
        if (!object || !name) return null;
        const base = this.chainText(object);
        return base === null ? stripGenerics(text(name)) : `${base}.${stripGenerics(text(name))}`;
      }
      case 'conditional_access_expression': {
        // `db?.Query` is the condition plus a member binding, so the chain is
        // the condition's chain and the bound name.
        const condition = node.childForFieldName('condition');
        const binding = node.namedChildren.find(
          (child) =>
            child.type === 'member_binding_expression' ||
            child.type === 'element_binding_expression',
        );
        if (!binding) return condition ? this.chainText(condition) : null;
        const base = condition ? this.chainText(condition) : null;
        if (binding.type === 'element_binding_expression') {
          return base === null ? null : `${base}[...]`;
        }
        const name = binding.childForFieldName('name');
        if (!name) return base;
        return base === null ? stripGenerics(text(name)) : `${base}.${stripGenerics(text(name))}`;
      }
      case 'member_binding_expression': {
        const name = node.childForFieldName('name');
        return name ? stripGenerics(text(name)) : null;
      }
      case 'element_access_expression': {
        const base = node.childForFieldName('expression') ?? node.namedChildren[0];
        const chain = base ? this.chainText(base) : null;
        return chain === null ? null : `${chain}[...]`;
      }
      case 'invocation_expression': {
        const fn = node.childForFieldName('function');
        return fn ? this.chainText(fn) : null;
      }
      case 'object_creation_expression': {
        const type = node.childForFieldName('type');
        return type ? `new ${simpleType(text(type))}` : null;
      }
      case 'qualified_name':
        return stripGenerics(text(node));
      case 'generic_name': {
        const identifier = node.namedChildren.find((child) => child.type === 'identifier');
        return identifier ? text(identifier) : null;
      }
      case 'parenthesized_expression': {
        const inner = node.namedChildren[0];
        return inner ? this.chainText(inner) : null;
      }
      case 'cast_expression': {
        const value = node.namedChildren.find(
          (child) => child.type !== 'type' && child.type !== '(' && child.type !== ')',
        );
        return value ? this.chainText(value) : null;
      }
      default:
        return null;
    }
  }

  private argumentsOf(node: TsNode): TsNode[] {
    const list = node.childForFieldName('arguments');
    if (!list) return [];
    const out: TsNode[] = [];
    for (const entry of list.namedChildren) {
      if (entry.type !== 'argument') continue;
      const value = entry.namedChildren.find((child) => child.type !== 'comment');
      if (value) out.push(value);
    }
    return out;
  }

  /** The callee as written, with its receiver split off and generics removed. */
  private calleeOf(node: TsNode): { calleeText: string; root: string; prop: string | null } | null {
    if (node.type === 'object_creation_expression') {
      const typeNode = node.childForFieldName('type');
      if (!typeNode) return null;
      const name = `new ${simpleType(text(typeNode))}`;
      return { calleeText: name, root: name, prop: null };
    }
    const fn = node.childForFieldName('function');
    if (!fn) return null;
    if (fn.type === 'member_access_expression') {
      const object = fn.childForFieldName('expression');
      const name = fn.childForFieldName('name');
      if (!object || !name) return null;
      const base = this.chainText(object);
      const prop = stripGenerics(text(name));
      if (base === null) return { calleeText: prop, root: prop, prop: null };
      return { calleeText: `${base}.${prop}`, root: base, prop };
    }
    const chain = this.chainText(fn);
    if (chain === null) return null;
    const prop = chain.includes('.') ? (chain.split('.').pop() ?? null) : null;
    return {
      calleeText: chain,
      root: prop === null ? chain : chain.slice(0, chain.length - prop.length - 1),
      prop,
    };
  }

  collectRefs(node: TsNode): RefSet {
    const refs = new Set<string>();
    const calls: string[] = [];
    let built = false;

    const push = (chain: string): void => {
      const owner = this.keyOwner(chain);
      refs.add(`${owner}::${chain.replace(/^this\./, '')}`);
    };

    const visit = (current: TsNode): void => {
      switch (current.type) {
        case 'identifier':
          push(text(current));
          return;
        case 'member_access_expression':
        case 'element_access_expression':
        case 'conditional_access_expression': {
          const chain = this.chainText(current);
          if (chain !== null) {
            push(chain);
            this.noteRequestRead(chain, line(current));
          }
          // The receiver subtree still holds calls: `Process.Start("sh")?.Id`
          // is a process launch inside a chain, and returning early here lost
          // it and every other call written behind a member access.
          const receiver =
            current.type === 'element_access_expression'
              ? current.childForFieldName('expression')
              : current.type === 'conditional_access_expression'
                ? current.childForFieldName('condition')
                : current.childForFieldName('expression');
          if (receiver && receiver.type !== 'identifier' && receiver.type !== 'this') visit(receiver);
          return;
        }
        case 'invocation_expression':
        case 'object_creation_expression': {
          const rec = this.recordCall(current);
          if (rec) calls.push(rec.id);
          const fn = current.type === 'object_creation_expression'
            ? null
            : current.childForFieldName('function');
          if (fn && fn.type === 'member_access_expression') {
            const base = fn.childForFieldName('expression');
            const chain = base ? this.chainText(base) : null;
            if (chain !== null) push(chain);
            // `Process.Start("sh")?.Id` is a launch inside a member chain: the
            // receiver is itself a call, and skipping it lost the launch.
            if (base && base.type !== 'identifier' && base.type !== 'this') visit(base);
          } else if (fn && fn.type !== 'identifier') {
            visit(fn);
          }
          for (const arg of this.argumentsOf(current)) visit(arg);
          return;
        }
        case 'interpolated_string_expression': {
          built = true;
          for (const child of current.namedChildren) {
            if (child.type === 'string_content' || child.type === 'interpolation_start') continue;
            visit(child);
          }
          return;
        }
        case 'binary_expression': {
          const operator = current.childForFieldName('operator');
          if (operator && text(operator) === '+') built = true;
          for (const child of current.namedChildren) {
            if (child.type === 'comment') continue;
            visit(child);
          }
          return;
        }
        case 'lambda_expression': {
          this.recordClosure(current);
          return;
        }
        case 'string_literal':
        case 'verbatim_string_literal':
        case 'integer_literal':
        case 'real_literal':
        case 'true':
        case 'false':
        case 'null_literal':
        case 'character_literal':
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

  /**
   * `Request.Query["q"]`, `req.Form["x"]` and `HttpContext.Request.Headers["h"]`
   * are the request, wherever the read happens.
   *
   * The root is what gets recorded, because that is the prefix the tracer
   * seeds: seeding `Request` reaches every `Request.something` in the function.
   */
  private noteRequestRead(chain: string, at: number): void {
    const normalised = chain.replace(/^this\./, '');
    const root = normalised.split(/[.[]/)[0] ?? normalised;
    const second = normalised.split(/[.[]/)[1] ?? '';
    const isRequest = /^Request$/.test(root) || (/^Request$/i.test(second) && /^(req|context|ctx|httpContext)$/i.test(root));
    if (!isRequest) return;
    this.recordSource(root === 'Request' ? 'Request' : `${root}.Request`, 'http', at);
  }

  private recordSource(root: string, kind: 'http' | 'cli' | 'stdin' | 'env', at: number): void {
    const func = this.currentFunc();
    if (this.out.sources.some((entry) => entry.func === func && entry.root === root)) return;
    this.out.sources.push({ func, kind, root, line: at });
  }

  /** A lambda is a function like any other; its body is walked, not skipped. */
  private recordClosure(node: TsNode): string {
    const at = line(node);
    const klass = this.currentClass();
    const id = `${this.rel}:${klass ? `${klass}.` : ''}<lambda@L${at}>:${at}`;
    if (this.funcIds.has(id)) return id;
    this.funcIds.add(id);
    const params = this.paramsOf(node);
    this.out.functions.push({
      id,
      file: this.rel,
      qname: `${klass ? `${klass}.` : ''}<lambda@L${at}>`,
      name: `<lambda@L${at}>`,
      kind: 'function',
      ...(klass ? { className: klass } : {}),
      startLine: at,
      endLine: node.endPosition.row + 1,
      params,
      exported: false,
      async: false,
      decorators: [],
    });
    this.out.callbacks.push({ caller: this.currentFunc(), callee: id, line: at });
    const body = node.childForFieldName('body');
    const scope: Scope = {
      funcId: id,
      locals: body ? this.collectLocals(body) : new Set(),
    };
    for (const param of params) scope.locals.add(param.name);
    this.scopes.push(scope);
    if (body) {
      if (body.type === 'block') {
        this.recordSequence(body);
        for (const child of body.namedChildren) this.walk(child);
      } else {
        this.walkExpression(body);
      }
    }
    this.scopes.pop();
    return id;
  }

  private recordCall(node: TsNode): CallRec | null {
    const existing = this.callByNode.get(node.id);
    if (existing) return existing;
    const callee = this.calleeOf(node);
    if (!callee) return null;
    const argNodes = this.argumentsOf(node);
    // `new ProcessStartInfo { FileName = "sh", Arguments = cmd }` carries the
    // command in its initialiser rather than its argument list, and a call graph
    // that read only the parentheses would see a literal-only construction and
    // lose the taint entirely.
    //
    // Only the properties that hold the command are read. Taking every property
    // made `new ProcessStartInfo { WorkingDirectory = userDir }` carry user
    // input into a command sink, which is taint the graph invented.
    const initializer = node.childForFieldName('initializer');
    const initNodes: TsNode[] = [];
    for (const assignment of initializer?.namedChildren ?? []) {
      if (assignment.type !== 'assignment_expression') continue;
      const left = assignment.childForFieldName('left');
      const right = assignment.childForFieldName('right');
      if (!left || !right) continue;
      if (!COMMAND_PROPERTIES.has(text(left))) continue;
      initNodes.push(right);
    }
    const args: RefSet[] = [];
    for (const arg of argNodes) args.push(this.collectRefs(arg));
    for (const value of initNodes) args.push(this.collectRefs(value));

    const id = `${this.rel}:${line(node)}:${callee.calleeText}:${this.out.calls.length}`;
    const rec: CallRec = {
      id,
      caller: this.currentFunc(),
      calleeText: callee.calleeText,
      root: callee.root,
      prop: callee.prop,
      file: this.rel,
      line: line(node),
      args,
      source: isSourceCall('cs', callee.calleeText) || undefined,
      // `Launch.Invoke(x)` and `launch(x)` both run whatever the field holds.
      dynamic: this.delegateInvocation(callee) || undefined,
    };
    this.out.calls.push(rec);
    this.callByNode.set(node.id, rec);

    this.recordMapRoute(node, callee, argNodes);
    this.recordDi(node, callee);
    if (isSourceCall('cs', callee.calleeText)) this.recordSource(callee.calleeText, 'http', line(node));
    if (isProcessSource('cs', callee.calleeText)) this.recordSource(callee.calleeText, 'cli', line(node));

    const matched = this.matcher(callee.calleeText, callee.root, callee.prop);
    const sink = matched ? this.refineSink(matched, argNodes, initNodes) : null;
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
      text: callee.calleeText,
      args: merged,
      dynamic: [...argNodes, ...initNodes].some((arg) => !LITERALS.has(arg.type)),
    });
    return rec;
  }

  /**
   * `app.MapGet("/x", handler)` and `app.MapPost("/x", Handlers.Save)`.
   *
   * A minimal-API route is a call whose first argument is the path, exactly as
   * Slim's is: the last argument is the handler, either a lambda whose body is
   * in this file or a method group naming one elsewhere.
   */
  private recordMapRoute(
    node: TsNode,
    callee: { calleeText: string; root: string; prop: string | null },
    args: TsNode[],
  ): void {
    const verb = callee.prop ? MAP_VERBS[callee.prop] : undefined;
    if (!verb) return;
    if (args.length < 1) return;
    const pathNode = args[0];
    if (!pathNode) return;
    const path = pathNode.type === 'string_literal' ? unquote(text(pathNode)) : null;
    if (path === null) return;
    const handler = args[args.length - 1];
    if (!handler || handler === pathNode) return;

    const base = {
      framework: 'aspnet-minimal',
      verb,
      path,
      router: callee.root,
      line: line(node),
    };
    if (handler.type === 'lambda_expression' || handler.type === 'anonymous_method_expression') {
      this.out.routes.push({ ...base, handlerId: this.recordClosure(handler) });
      return;
    }
    const name = this.chainText(handler);
    if (name !== null && /^[A-Za-z_][\w.]*$/.test(name)) {
      this.out.routes.push({ ...base, handlerName: name });
    }
  }

  /**
   * `builder.Services.AddScoped<IOrderService, OrderService>()`.
   *
   * The generic pair is the only place a C# repository says which class serves
   * an interface. It is recorded as data and the resolver refuses to choose when
   * a service has more than one registration.
   */
  private recordDi(node: TsNode, callee: { prop: string | null }): void {
    if (!callee.prop || !DI_METHODS.has(callee.prop)) return;
    const fn = node.childForFieldName('function');
    const nameNode = fn?.childForFieldName('name');
    if (!nameNode || nameNode.type !== 'generic_name') return;
    const typeArgs = nameNode.namedChildren.find((child) => child.type === 'type_argument_list');
    const types = (typeArgs?.namedChildren ?? [])
      .filter((child) => child.type === 'identifier' || child.type === 'qualified_name' || child.type === 'generic_name')
      .map((child) => text(child));
    if (types.length === 0) return;
    // Both sides keep the name the registration wrote, dots included.
    // `AddScoped<App.Alpha.IPainter, App.Alpha.Painter>()` names a namespace on
    // each, and reducing either to a simple name lets a same-named type in
    // another namespace take the binding: two interfaces called `IPainter`
    // collapse into one registration, and each controller is answered as the
    // other.
    const service = stripGenerics(types[0] as string);
    // `AddSingleton<IRepo>(sp => new Repo())` names its implementation in the
    // lambda rather than in the type list, so that is read too.
    const implementation = types[1] ? stripGenerics(types[1]) : this.factoryImplementation(node);
    const rec: DiRec = {
      service,
      implementation,
      file: this.rel,
      line: line(node),
    };
    this.out.diRegistrations = [...(this.out.diRegistrations ?? []), rec];
  }

  /**
   * True when the call runs a value a field holds rather than a method a class
   * declares.
   *
   * `Launch(x)`, `Launch.Invoke(x)`, `this._launch.Invoke(x)` and
   * `this.Launch(x)` all name one delegate field. The `this.` spellings put the
   * field name in a different part of the callee: the first segment is `this`,
   * or the root is `this` and the field is the property. Reading the first
   * segment alone missed them, and the sink behind the delegate was denied as
   * `unreachable` instead of answered `unknown`.
   */
  private delegateInvocation(callee: { root: string; prop: string | null }): boolean {
    const scope = this.classStack[this.classStack.length - 1];
    if (!scope) return false;
    const written = callee.root.startsWith('this.') ? callee.root.slice('this.'.length) : callee.root;
    const name = written === 'this' && callee.prop ? callee.prop : written.split('.')[0] ?? written;
    const type = scope.types.get(name);
    return type !== undefined && DELEGATE_TYPE.test(type);
  }

  /** `sp => new Repo()` names the implementation in its body. */
  private factoryImplementation(node: TsNode): string | null {
    for (const arg of this.argumentsOf(node)) {
      if (arg.type !== 'lambda_expression') continue;
      const body = arg.childForFieldName('body');
      if (!body) continue;
      if (body.type === 'object_creation_expression') return this.constructedType(body);
      for (const child of body.namedChildren) {
        const created = this.constructedType(child);
        if (created) return created;
      }
    }
    return null;
  }

  /**
   * Whether a matched call is a finding at all.
   *
   * Two corrections, both read from the call's own arguments: a weak-algorithm
   * sink whose name argument is a strong algorithm is the fix, and a file opened
   * with a create or append mode is a write rather than a read.
   */
  private refineSink(sink: SinkMatch, argNodes: TsNode[], initNodes: TsNode[]): SinkMatch | null {
    if (sink.kind === 'weak_crypto') {
      // `HashAlgorithm.Create("SHA256")` names the fix in its own argument, and
      // the matcher keys on the receiver alone.
      const literal = argNodes
        .filter((arg) => arg.type === 'string_literal')
        .map((arg) => unquote(text(arg)))
        .find((value) => value.length > 0);
      if (literal !== undefined && !WEAK_ALGORITHM.test(literal)) return null;
      return sink;
    }
    if (sink.kind === 'fs_read' || sink.kind === 'fs_write') {
      const created = [...argNodes, ...initNodes]
        .map((arg) => text(arg))
        .find((value) => /FileMode\.(Create|CreateNew|Append|Truncate|OpenOrCreate)/.test(value));
      if (created) return { kind: 'fs_write', cwe: SINK_CWE.fs_write };
      return sink;
    }
    return sink;
  }
}

/** Algorithm names a C# repository should not be choosing for a security decision. */
const WEAK_ALGORITHM = /(md2|md4|md5|sha-?1\b|sha1|\bdes\b|tripledes|\brc2\b|\brc4\b|ripemd)/i;


export async function parseCSharpFile(rel: string, source: string): Promise<ParsedFile> {
  const extractor = new CSharpExtractor(rel, source);
  return extractor.parse();
}
