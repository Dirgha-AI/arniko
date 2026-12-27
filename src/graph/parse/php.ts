/**
 * PHP extractor.
 *
 * Same contract as the Python, TypeScript, Java, Go and Ruby extractors: one
 * pass over the tree-sitter AST producing functions, calls with their argument
 * symbols, assignments, returns, sinks, and the registrations that make a
 * function an entry point. Four things are PHP's own and worth naming:
 *
 * - **A request is a superglobal, not a handler argument.** `$_GET['cmd']` is
 *   the input wherever it appears, so it is recorded as a source at the read
 *   rather than assumed for a function the framework registered.
 * - **A class is named by its namespace.** `use App\Services\Runner;` binds the
 *   last segment, and the file's own `namespace` line is the prefix a bare
 *   `Runner::make()` resolves against.
 * - **`$this->x` is the class's state.** A property written in the constructor
 *   and read in a method is one value, exactly as Java's `this.x` is.
 * - **The route is a call.** Laravel registers with `Route::get('/x', …)` and
 *   Slim with `$app->get('/x', …)`; both carry the verb in the method name and
 *   the path in the first argument, and the handler is either a closure or a
 *   `Controller::method` pair.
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
  ControlRec,
  FuncKind,
  ImportName,
  ImportRec,
  ParamRec,
  ParsedFile,
  RefSet,
  SourceRec,
} from '../types.js';

const LITERALS = new Set([
  'string',
  'integer',
  'float',
  'true',
  'false',
  'null',
  'class_constant_access_expression',
]);

/** Request superglobals. Every read of one is attacker input. */
const SUPERGLOBALS = new Set([
  '$_GET',
  '$_POST',
  '$_REQUEST',
  '$_COOKIE',
  '$_FILES',
  '$argv',
]);

/** Router methods that register a handler, and the verb each one implies. */
const ROUTE_VERBS: Record<string, string> = {
  get: 'GET',
  post: 'POST',
  put: 'PUT',
  patch: 'PATCH',
  delete: 'DELETE',
  options: 'OPTIONS',
  any: 'ANY',
  view: 'ANY',
  match: 'ANY',
};

/** Receivers whose verb-named method registers a route. */
const ROUTER_ROOT = /^\$?(app|router|routes|r|route)$/i;

/** Functions that read the request body, argv or stdin at the process boundary. */
const SHELL_COMMAND_TEXT = '`shell`';

/** Node types that build a function value in PHP. */
const CLOSURE_NODES: ReadonlySet<string> = new Set(['anonymous_function', 'arrow_function']);

/** Type names that are not a class: a receiver typed with one names no method. */
const BUILTIN_TYPES = new Set([
  'int',
  'float',
  'string',
  'bool',
  'array',
  'object',
  'callable',
  'iterable',
  'mixed',
  'void',
  'null',
  'false',
  'true',
  'never',
  'self',
  'static',
  'parent',
]);

const TYPE_NODES: ReadonlySet<string> = new Set([
  'named_type',
  'optional_type',
  'primitive_type',
  'union_type',
  'intersection_type',
]);

/** The class a type node names, or null for builtins and unions. */
function typeName(node: TsNode | null | undefined): string | null {
  if (!node) return null;
  if (node.type === 'optional_type') {
    return typeName(node.namedChildren.find((child) => child.type !== 'comment'));
  }
  if (node.type === 'named_type' || node.type === 'qualified_name' || node.type === 'name') {
    const raw = text(node).replace(/^\\/, '');
    const simple = raw.split('\\').pop() ?? raw;
    if (!simple || BUILTIN_TYPES.has(simple.toLowerCase())) return null;
    return simple;
  }
  return null;
}

/** The return type a docblock declares: `@return Response`. */
function docblockReturnType(docblock: string | null): string | null {
  if (!docblock) return null;
  const match = /@return\s+([\\A-Za-z_][\\\w]*)/.exec(docblock);
  if (!match?.[1]) return null;
  const raw = match[1].replace(/^\\/, '');
  const simple = raw.split('\\').pop() ?? raw;
  if (!simple || BUILTIN_TYPES.has(simple.toLowerCase())) return null;
  return simple;
}

/** The type a docblock declares: `/** @var IOInterface *\/`. */
function docblockType(docblock: string | null): string | null {
  if (!docblock) return null;
  const match = /@var\s+([\\A-Za-z_][\\\w]*)/.exec(docblock);
  if (!match?.[1]) return null;
  const raw = match[1].replace(/^\\/, '');
  const simple = raw.split('\\').pop() ?? raw;
  if (!simple || BUILTIN_TYPES.has(simple.toLowerCase())) return null;
  return simple;
}

/** Functions that call a callable the program names at run time. */
const DYNAMIC_DISPATCH = new Set(['call_user_func', 'call_user_func_array']);

interface Scope {
  funcId: string;
  locals: Set<string>;
  klass?: string;
}

function line(node: TsNode): number {
  return node.startPosition.row + 1;
}

function text(node: TsNode): string {
  return node.text;
}

/** The unquoted contents of a PHP string literal. */
function unquote(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.startsWith("'") && trimmed.endsWith("'")) return trimmed.slice(1, -1);
  if (trimmed.startsWith('"') && trimmed.endsWith('"')) return trimmed.slice(1, -1);
  return trimmed;
}

/** A PHP variable's name without the `$`: `$cmd` yields `cmd`. */
function variableName(node: TsNode): string | null {
  if (node.type !== 'variable_name') return null;
  const name = node.namedChildren.find((child) => child.type === 'name');
  return name ? text(name) : null;
}

function isLiteralNode(node: TsNode): boolean {
  if (LITERALS.has(node.type)) return true;
  if (node.type === 'encapsed_string')
    return !node.namedChildren.some((child) => !isStringContent(child));
  if (node.type === 'array_creation_expression')
    return node.namedChildren.every((child) => isLiteralNode(child));
  if (node.type === 'array_element_initializer') {
    const value = node.namedChildren[node.namedChildren.length - 1];
    return value ? isLiteralNode(value) : true;
  }
  return false;
}

/** String content nodes carry no value; anything else inside `'…'` does. */
function isStringContent(node: TsNode): boolean {
  return node.type === 'string_content' || node.type === 'escape_sequence';
}

export class PhpExtractor {
  private readonly out: ParsedFile;
  private readonly scopes: Scope[] = [];
  private matcherFn:
    | ((callee: string, root: string, prop: string | null) => SinkMatch | null)
    | null = null;
  private readonly klassStack: string[] = [];
  private pendingDocblock: string | null = null;

  constructor(
    private readonly rel: string,
    private readonly source: string,
  ) {
    this.out = {
      path: rel,
      lang: 'php',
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
      lang: 'php',
      imports: this.out.imports,
    });
    return this.matcherFn(callee, root, prop);
  }

  async parse(): Promise<ParsedFile> {
    const parser = await getParser('php');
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
    return this.klassStack[this.klassStack.length - 1];
  }

  /** `$this->field` belongs to the class, so a write in one method reaches a read in another. */
  private keyOwner(chain: string): string {
    const rootName = chain.split(/[.\-[(>]/)[0] ?? chain;
    if (rootName === 'this' || chain.startsWith('this->')) {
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
        case 'assignment_expression':
        case 'augmented_assignment_expression': {
          const left = node.childForFieldName('left');
          for (const name of left ? this.declaredNames(left) : [])
            locals.add(name);
          break;
        }
        case 'simple_parameter':
        case 'variadic_parameter': {
          const nameNode = node.namedChildren.find(
            (child) => child.type === 'variable_name',
          );
          const name = nameNode ? variableName(nameNode) : null;
          if (name) locals.add(`$${name}`);
          return;
        }
        case 'foreach_statement': {
          for (const child of node.namedChildren) {
            const name = variableName(child);
            if (name) locals.add(`$${name}`);
          }
          break;
        }
        case 'global_declaration':
        case 'function_static_declaration': {
          for (const child of node.namedChildren) {
            const name = variableName(child);
            if (name) locals.add(`$${name}`);
          }
          return;
        }
        case 'function_definition':
        case 'method_declaration':
        case 'anonymous_function':
        case 'arrow_function': {
          const nameNode = node.childForFieldName('name');
          if (nameNode) locals.add(text(nameNode));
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

  private localsWithParams(body: TsNode, params: ParamRec[]): Set<string> {
    const locals = this.collectLocals(body);
    for (const param of params) locals.add(param.name);
    return locals;
  }

  private declaredNames(node: TsNode): string[] {
    const name = variableName(node);
    if (name !== null) return [`$${name}`];
    if (
      node.type === 'list_literal' ||
      node.type === 'array_creation_expression'
    ) {
      return node.namedChildren.flatMap((child) => this.declaredNames(child));
    }
    return [];
  }

  private paramsOf(node: TsNode): ParamRec[] {
    const params: ParamRec[] = [];
    const list = node.childForFieldName('parameters');
    if (!list) return params;
    let index = 0;
    for (const entry of list.namedChildren) {
      if (
        entry.type !== 'simple_parameter' &&
        entry.type !== 'variadic_parameter' &&
        entry.type !== 'property_promotion_parameter'
      )
        continue;
      const nameNode = entry.namedChildren.find(
        (child) => child.type === 'variable_name',
      );
      const name = nameNode ? variableName(nameNode) : null;
      if (name === null) continue;
      const typeNode = entry.namedChildren.find((child) => TYPE_NODES.has(child.type));
      const type = typeName(typeNode);
      // The `$` is part of the name here: every reference the parser records
      // for the body is written `$seat`, and a parameter keyed `seat` would
      // never meet the value the caller passed.
      params.push({
        name: `$${name}`,
        index,
        line: line(entry),
        ...(type ? { type } : {}),
      });
      index += 1;
    }
    return params;
  }

  private walk(node: TsNode): void {
    switch (node.type) {
      case 'namespace_definition':
        this.processNamespace(node);
        return;
      case 'namespace_use_declaration':
        this.recordUse(node);
        return;
      case 'class_declaration':
      case 'interface_declaration':
      case 'trait_declaration':
      case 'enum_declaration':
        this.processClass(node);
        return;
      case 'function_definition':
        this.processFunction(node, { kind: 'function' });
        return;
      case 'method_declaration':
        this.processFunction(node, { kind: 'method' });
        return;
      case 'compound_statement': {
        this.recordSequence(node);
        for (const child of node.namedChildren) this.walk(child);
        return;
      }
      case 'program': {
        this.recordSequence(node);
        for (const child of node.namedChildren) this.walk(child);
        return;
      }
      case 'if_statement':
      case 'else_if_clause':
      case 'else_clause':
      case 'while_statement':
      case 'do_statement':
      case 'for_statement':
      case 'foreach_statement':
      case 'switch_statement':
      case 'try_statement':
      case 'catch_clause':
      case 'finally_clause':
      case 'match_expression':
        this.recordBranch(node);
        for (const child of node.namedChildren) this.walk(child);
        return;
      case 'expression_statement': {
        const inner = node.namedChildren[0];
        if (inner) this.walkExpression(inner);
        return;
      }
      case 'echo_statement':
      case 'print_intrinsic':
      case 'return_statement': {
        if (node.type === 'return_statement') {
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
        for (const child of node.namedChildren) this.walkExpression(child);
        return;
      }
      case 'property_declaration': {
        this.recordProperty(node);
        return;
      }
      case 'include_expression':
      case 'include_once_expression':
      case 'require_expression':
      case 'require_once_expression':
        this.recordInclude(node);
        return;
      case 'function_call_expression':
      case 'member_call_expression':
      case 'scoped_call_expression':
      case 'object_creation_expression':
      case 'shell_command_expression': {
        this.recordCall(node);
        return;
      }
      case 'assignment_expression':
      case 'augmented_assignment_expression':
        this.recordAssignment(node);
        return;
      default:
        for (const child of node.namedChildren) this.walk(child);
    }
  }

  private walkExpression(node: TsNode): void {
    switch (node.type) {
      case 'function_call_expression':
      case 'member_call_expression':
      case 'scoped_call_expression':
      case 'object_creation_expression':
      case 'shell_command_expression':
        this.recordCall(node);
        return;
      case 'assignment_expression':
      case 'augmented_assignment_expression':
        this.recordAssignment(node);
        return;
      default:
        this.collectRefs(node);
    }
  }

  private processNamespace(node: TsNode): void {
    const name = node.childForFieldName('name');
    if (name) this.out.pkg = text(name).replace(/^\\/, '');
    const body = node.childForFieldName('body');
    if (body) {
      for (const child of body.namedChildren) this.walk(child);
    }
  }

  /**
   * `use App\Services\Runner;` and `use App\Models\User as U;`.
   *
   * The source is the namespace and the name is the class, which is the pair
   * the resolver needs: PHP's namespace is part of the class's identity, and a
   * simple name alone would bind the wrong `Runner`.
   */
  private recordUse(node: TsNode): void {
    const collect = (current: TsNode): void => {
      if (current.type === 'namespace_use_clause') {
        const qualified = current.namedChildren.find(
          (child) =>
            child.type === 'qualified_name' ||
            child.type === 'name' ||
            child.type === 'namespace_name',
        );
        const alias =
          current.childForFieldName('alias') ??
          current.namedChildren.find(
            (child) => child.type === 'name' && child !== qualified,
          );
        if (!qualified) return;
        const full = text(qualified).replace(/^\\/, '');
        const segments = full.split('\\');
        const simple = segments.pop() ?? full;
        const namespace = segments.join('\\');
        const names: ImportName[] = [
          { imported: simple, local: alias ? text(alias) : simple },
        ];
        this.out.imports.push({
          source: namespace,
          names,
          line: line(current),
        });
        return;
      }
      for (const child of current.namedChildren) collect(child);
    };
    collect(node);
    this.matcherFn = null;
  }

  private processClass(node: TsNode): void {
    const nameNode = node.childForFieldName('name');
    const name = nameNode ? text(nameNode) : `<class@L${line(node)}>`;
    const bases: string[] = [];
    const baseClause = node.namedChildren.find((child) => child.type === 'base_clause');
    for (const child of baseClause?.namedChildren ?? []) {
      if (child.type === 'name' || child.type === 'qualified_name')
        bases.push(text(child).replace(/^\\/, ''));
    }
    // Interfaces a class implements are part of its type: a method the class
    // does not declare may be the interface's, and a call on the interface may
    // reach the class.
    const interfaceClause = node.namedChildren.find((child) => child.type === 'class_interface_clause');
    for (const child of interfaceClause?.namedChildren ?? []) {
      if (child.type === 'name' || child.type === 'qualified_name')
        bases.push(text(child).replace(/^\\/, ''));
    }
    const rec: ClassRec = {
      name,
      file: this.rel,
      startLine: line(node),
      endLine: node.endPosition.row + 1,
      bases,
    };
    this.out.classes.push(rec);

    this.klassStack.push(name);
    const body = node.childForFieldName('body');
    if (body) {
      let docblock: string | null = null;
      for (const child of body.namedChildren) {
        if (child.type === 'comment') {
          docblock = text(child);
          continue;
        }
        if (child.type === 'property_declaration') {
          this.recordProperty(child, docblock);
          docblock = null;
          continue;
        }
        this.pendingDocblock = docblock;
        docblock = null;
        this.walk(child);
        this.pendingDocblock = null;
      }
    }
    this.klassStack.pop();
  }

  private processFunction(node: TsNode, options: { kind?: FuncKind }): void {
    const nameNode = node.childForFieldName('name');
    if (!nameNode) return;
    const name = text(nameNode);
    const klass = this.currentClass();
    const qname = klass ? `${klass}.${name}` : name;
    const id = `${this.rel}:${qname}:${line(node)}`;
    const params = this.paramsOf(node);
    if (klass) this.recordPromotedProperties(node, klass);
    const kind = options.kind ?? (klass ? 'method' : 'function');
    const returnTypeNode = node.namedChildren.find((child) => TYPE_NODES.has(child.type));
    const returnType = typeName(returnTypeNode) ?? docblockReturnType(this.pendingDocblock);
    this.out.functions.push({
      id,
      file: this.rel,
      qname,
      name,
      kind,
      ...(klass ? { className: klass } : {}),
      startLine: line(node),
      endLine: node.endPosition.row + 1,
      params,
      ...(returnType ? { returnType } : {}),
      exported: !/^_/.test(name),
      async: false,
      decorators: [],
    });
    const body = node.childForFieldName('body');
    if (!body) return;
    const scope: Scope = {
      funcId: id,
      locals: this.localsWithParams(body, params),
    };
    if (klass) scope.klass = klass;
    this.scopes.push(scope);
    if (body.type === 'compound_statement') {
      this.recordSequence(body);
      for (const child of body.namedChildren) this.walk(child);
    } else {
      this.walkExpression(body);
    }
    this.scopes.pop();
  }

  /**
   * PHP 8 constructor property promotion: `__construct(private Worker $worker)`
   * declares the property and its type in the parameter list, not in a
   * `property_declaration`.
   */
  private recordPromotedProperties(node: TsNode, klass: string): void {
    const list = node.childForFieldName('parameters');
    if (!list) return;
    for (const entry of list.namedChildren) {
      if (entry.type !== 'property_promotion_parameter') continue;
      const nameNode = entry.namedChildren.find((child) => child.type === 'variable_name');
      const name = nameNode ? variableName(nameNode) : null;
      if (name === null) continue;
      const typeNode = entry.namedChildren.find((child) => TYPE_NODES.has(child.type));
      const type = typeName(typeNode);
      if (type) this.addFieldType(klass, name, type);
    }
  }

  /** Record a property's declared class once, from a docblock or a type hint. */
  private addFieldType(klass: string, name: string, type: string): void {
    const fields = (this.out.fields ??= []);
    if (fields.some((field) => field.className === klass && field.name === name)) return;
    fields.push({ className: klass, name, type });
  }

  /** A property initialiser is an assignment into the class key, at module scope. */
  private recordProperty(node: TsNode, docblock: string | null = null): void {
    const klass = this.currentClass();
    if (!klass) return;
    const declared = node.namedChildren.find((child) => TYPE_NODES.has(child.type));
    const type = docblockType(docblock) ?? typeName(declared);
    for (const element of node.namedChildren) {
      if (element.type !== 'property_element') continue;
      const nameNode = element.namedChildren.find(
        (child) => child.type === 'variable_name',
      );
      const name = nameNode ? variableName(nameNode) : null;
      if (name === null) continue;
      if (type) this.addFieldType(klass, name, type);
      const value = element.namedChildren[element.namedChildren.length - 1];
      const refs =
        value && value !== nameNode
          ? this.collectRefs(value)
          : { refs: [], calls: [] };
      this.out.assigns.push({
        func: `${this.rel}#${klass}`,
        target: `this->${name}`,
        value: refs,
        line: line(element),
      });
    }
  }

  private recordAssignment(node: TsNode): void {
    const left = node.childForFieldName('left');
    const right = node.childForFieldName('right');
    if (!left) return;
    const target = this.chainText(left);
    if (target === null) return;
    const value = right ? this.collectRefs(right) : { refs: [], calls: [] };
    const ctor = right ? this.constructedType(right) : null;
    const closure =
      right && (right.type === 'anonymous_function' || right.type === 'arrow_function')
        ? this.recordClosure(right)
        : null;
    const holdsClosure = right ? containsNodeType(right, CLOSURE_NODES) : false;
    this.out.assigns.push({
      func: this.keyOwner(target),
      target,
      value,
      line: line(node),
      ...(ctor ? { ctor } : {}),
      ...(closure ? { closureId: closure } : {}),
      ...(holdsClosure ? { holdsClosure: true } : {}),
    });
    // `$this->io = $io` in the constructor gives the property the parameter's
    // declared class, which is how most Composer-style classes type a field.
    const property = /^this->([A-Za-z_]\w*)$/.exec(target);
    const klass = this.currentClass();
    if (property?.[1] && klass && right?.type === 'variable_name') {
      const paramName = `$${variableName(right) ?? ''}`;
      const scope = this.scopes[this.scopes.length - 1];
      const fn = scope
        ? this.out.functions.find((candidate) => candidate.id === scope.funcId)
        : undefined;
      const param = fn?.params.find((candidate) => candidate.name === paramName);
      if (param?.type) this.addFieldType(klass, property[1], param.type);
    }
  }

  /** `new Runner(...)` is the one place a PHP variable's class is written down. */
  private constructedType(node: TsNode): string | null {
    if (node.type !== 'object_creation_expression') return null;
    const nameNode =
      node.childForFieldName('name') ??
      node.namedChildren.find(
        (child) => child.type === 'name' || child.type === 'qualified_name',
      );
    if (!nameNode) return null;
    return text(nameNode).replace(/^\\/, '').split('\\').pop() ?? null;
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
      node.type === 'try_statement'
        ? 'try'
        : node.type === 'if_statement' ||
            node.type === 'match_expression' ||
            node.type === 'switch_statement'
          ? 'branch'
          : 'loop';
    const head = line(node);
    for (const child of node.namedChildren) {
      if (child.type !== 'compound_statement') continue;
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
   * `include` and `require` are PHP's imports, and they are also a sink when the
   * path is a value: a variable path is a file chosen at run time.
   */
  private recordInclude(node: TsNode): void {
    const expr =
      node.namedChildren.find((child) => child.type !== 'comment') ?? null;
    if (!expr) return;
    const spec = this.includePath(expr);
    if (spec !== null) {
      if (!this.out.imports.some((imp) => imp.source === spec)) {
        this.out.imports.push({ source: spec, names: [], line: line(node) });
      }
      return;
    }
    // A path the parser cannot read as a constant is a path from a value.
    const args = this.collectRefs(expr);
    const id = `${this.rel}:${line(node)}:include:${this.out.calls.length}`;
    this.out.calls.push({
      id,
      caller: this.currentFunc(),
      calleeText: 'include',
      root: 'include',
      prop: null,
      file: this.rel,
      line: line(node),
      args: [args],
    });
    this.out.sinks.push({
      id: `sink:${id}`,
      file: this.rel,
      func: this.currentFunc(),
      line: line(node),
      kind: 'fs_read',
      cwe: SINK_CWE.fs_read,
      text: 'include',
      args,
      dynamic: true,
    });
  }

  /**
   * The path a static `include` names, or null when it is a value.
   *
   * `__DIR__ . '/b.php'` is kept as `__DIR__/b.php`: the resolver needs the
   * token to know the path is relative to this file, and stripping it would
   * turn a sibling file into a repo-root guess.
   */
  private includePath(node: TsNode): string | null {
    if (node.type === 'string') return unquote(text(node));
    if (node.type === 'parenthesized_expression') {
      const inner = node.namedChildren[0];
      return inner ? this.includePath(inner) : null;
    }
    if (node.type === 'binary_expression') {
      const operator = node.childForFieldName('operator');
      if (!operator || text(operator) !== '.') return null;
      const left = node.childForFieldName('left');
      const right = node.childForFieldName('right');
      const leftText = left ? text(left) : '';
      const rightText = right?.type === 'string' ? unquote(text(right)) : null;
      if (rightText === null) return null;
      if (
        leftText === '__DIR__' ||
        /dirname\s*\(\s*__FILE__\s*\)/.test(leftText)
      )
        return `__DIR__/${rightText.replace(/^\.?\//, '')}`;
      return null;
    }
    return null;
  }

  private chainText(node: TsNode): string | null {
    switch (node.type) {
      case 'variable_name': {
        const name = variableName(node);
        if (name === null) return null;
        // PHP's `$this` is Java's `this`: the resolver's own-method lookup
        // already knows the name, and normalising here keeps every key in one
        // spelling.
        return name === 'this' ? 'this' : `$${name}`;
      }
      case 'name':
        return text(node);
      case 'qualified_name':
        return text(node).replace(/^\\/, '');
      case 'relative_scope':
        return 'static';
      case 'member_access_expression': {
        const object = node.childForFieldName('object');
        const name = node.childForFieldName('name');
        const base = object ? this.chainText(object) : null;
        if (base === null || !name) return null;
        return `${base}->${text(name)}`;
      }
      case 'nullsafe_member_access_expression': {
        const object = node.childForFieldName('object');
        const name = node.childForFieldName('name');
        const base = object ? this.chainText(object) : null;
        if (base === null || !name) return null;
        return `${base}->${text(name)}`;
      }
      case 'subscript_expression': {
        const base = node.namedChildren[0];
        const index = node.namedChildren[1];
        const chain = base ? this.chainText(base) : null;
        if (chain === null) return null;
        // A literal key is kept: `$options['prevent_url_access_callable']` names
        // the key the value is read from, and the resolver decides whether the
        // repository ever writes a function into it.
        if (index?.type === 'string' && /^'[^']*'$/.test(text(index))) {
          return `${chain}[${text(index)}]`;
        }
        return `${chain}[...]`;
      }
      case 'scoped_property_access_expression': {
        const scope = node.childForFieldName('scope');
        const name = node.childForFieldName('name');
        const base = scope ? this.chainText(scope) : null;
        if (base === null || !name) return null;
        return `${base}::${text(name)}`;
      }
      case 'function_call_expression':
      case 'member_call_expression':
      case 'scoped_call_expression': {
        const callee = this.calleeOf(node);
        return callee ? callee.calleeText : null;
      }
      case 'object_creation_expression': {
        const nameNode =
          node.childForFieldName('name') ??
          node.namedChildren.find(
            (child) => child.type === 'name' || child.type === 'qualified_name',
          );
        return nameNode ? `new ${text(nameNode).replace(/^\\/, '')}` : null;
      }
      case 'parenthesized_expression': {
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
    const out: TsNode[] = [];
    for (const entry of args.namedChildren) {
      if (entry.type !== 'argument') continue;
      const value = entry.namedChildren.find(
        (child) => child.type !== 'comment',
      );
      if (value) out.push(value);
    }
    return out;
  }

  /** The callee as written, split into the receiver and the method name. */
  private calleeOf(
    node: TsNode,
  ): { calleeText: string; root: string; prop: string | null } | null {
    if (node.type === 'function_call_expression') {
      const fn = node.childForFieldName('function');
      if (!fn) return null;
      const name = this.chainText(fn);
      if (name === null) return null;
      return { calleeText: name, root: name, prop: null };
    }
    if (node.type === 'object_creation_expression') {
      const nameNode =
        node.childForFieldName('name') ??
        node.namedChildren.find(
          (child) => child.type === 'name' || child.type === 'qualified_name',
        );
      if (!nameNode) return null;
      const name = `new ${text(nameNode).replace(/^\\/, '')}`;
      return { calleeText: name, root: name, prop: null };
    }
    if (
      node.type === 'member_call_expression' ||
      node.type === 'nullsafe_member_call_expression'
    ) {
      const object = node.childForFieldName('object');
      const name = node.childForFieldName('name');
      const base = object ? this.chainText(object) : null;
      if (base === null || !name) return null;
      return {
        calleeText: `${base}->${text(name)}`,
        root: base,
        prop: text(name),
      };
    }
    // A static call: `Route::get(...)`, `Runner::make(...)`.
    const scope = node.childForFieldName('scope');
    const name = node.childForFieldName('name');
    const base = scope ? this.chainText(scope) : null;
    if (base === null || !name) return null;
    return {
      calleeText: `${base}::${text(name)}`,
      root: base,
      prop: text(name),
    };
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
        case 'variable_name': {
          const name = variableName(current);
          if (name === null) return;
          const chain = name === 'this' ? 'this' : `$${name}`;
          push(chain);
          // `$_GET` on its own is the same source as `$_GET['x']`, and `$argv`
          // is the process boundary rather than a request.
          if (chain === '$argv') this.recordSource(chain, 'cli', line(current));
          else if (name.startsWith('_') && SUPERGLOBALS.has(chain))
            this.recordSource(chain, 'http', line(current));
          return;
        }
        case 'subscript_expression':
        case 'member_access_expression':
        case 'nullsafe_member_access_expression': {
          const chain = this.chainText(current);
          if (chain !== null) {
            push(chain);
            const root = chain.split(/[[-]/)[0] ?? chain;
            if (SUPERGLOBALS.has(root))
              this.recordSource(root, root === '$argv' ? 'cli' : 'http', line(current));
            return;
          }
          for (const child of current.namedChildren) visit(child);
          return;
        }
        case 'function_call_expression':
        case 'member_call_expression':
        case 'nullsafe_member_call_expression':
        case 'scoped_call_expression':
        case 'object_creation_expression': {
          const rec = this.recordCall(current);
          if (rec) calls.push(rec.id);
          const object = current.childForFieldName('object');
          if (object) {
            const chain = this.chainText(object);
            if (chain !== null) push(chain);
          }
          for (const arg of this.argumentsOf(current)) visit(arg);
          return;
        }
        case 'shell_command_expression': {
          this.recordCall(current);
          return;
        }
        case 'encapsed_string': {
          built = true;
          for (const child of current.namedChildren) {
            if (isStringContent(child)) continue;
            visit(child);
          }
          return;
        }
        case 'binary_expression': {
          const operator = current.childForFieldName('operator');
          if (operator && text(operator) === '.') built = true;
          for (const child of current.namedChildren) {
            if (child.type === 'comment') continue;
            visit(child);
          }
          return;
        }
        case 'anonymous_function':
        case 'arrow_function': {
          this.recordClosure(current);
          return;
        }
        case 'string':
        case 'integer':
        case 'float':
        case 'true':
        case 'false':
        case 'null':
        case 'comment':
        case 'php_tag':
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
    // A file whose top-level code reads the request is a script: PHP has no
    // handler signature to register, and an `index.php` with `$_GET` in it is
    // what a web server runs. Without this the file has no entry point at all,
    // and every sink in it would read `unknown` for want of an entry that is
    // plainly there.
    const module = this.out.functions.find((entry) => entry.kind === 'module');
    if (module && func === module.id) this.recordScriptStart(kind === 'cli' ? 'cli' : 'http', at, module.id);
  }

  /** The module body runs when the file is requested or executed. */
  private recordScriptStart(kind: 'http' | 'cli', at: number, moduleId: string): void {
    const entryKind = kind === 'cli' ? 'argv' : 'script';
    if (this.out.console.some((entry) => entry.kind === entryKind)) return;
    this.out.console.push({
      line: at,
      kind: entryKind,
      handlerId: moduleId,
      detail: kind === 'cli' ? 'php script argv' : 'php script body',
    });
  }

  /** A closure is a function like any other; its body is walked, not skipped. */
  private recordClosure(node: TsNode): string {
    const at = line(node);
    const klass = this.currentClass();
    const id = `${this.rel}:${klass ? `${klass}.` : ''}<closure@L${at}>:${at}`;
    if (this.out.functions.some((entry) => entry.id === id)) return id;
    const params = this.paramsOf(node);
    this.out.functions.push({
      id,
      file: this.rel,
      qname: `${klass ? `${klass}.` : ''}<closure@L${at}>`,
      name: `<closure@L${at}>`,
      kind: 'function',
      ...(klass ? { className: klass } : {}),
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
        : new Set(params.map((param) => param.name)),
    };
    if (klass) scope.klass = klass;
    this.scopes.push(scope);
    if (body) {
      if (body.type === 'compound_statement') {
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
    if (node.type === 'shell_command_expression') return this.recordShell(node);
    const callee = this.calleeOf(node);
    if (!callee) return null;
    const argNodes = this.argumentsOf(node);
    const args: RefSet[] = [];
    for (const arg of argNodes) args.push(this.collectRefs(arg));
    const closureArgs: Array<{ index: number; id: string }> = [];
    const callableArgs: Array<{ index: number; method: string; object: string }> = [];
    const stringArgs: Array<{ index: number; value: string }> = [];
    for (let index = 0; index < argNodes.length; index++) {
      const arg = argNodes[index];
      if (!arg) continue;
      // Only an argument that is itself a closure is the closure the parameter
      // receives: `run(makeHandler(fn))` passes the call's result, not `fn`.
      const inner = arg.type === 'parenthesized_expression' ? arg.namedChildren.find((c) => c.type !== 'comment') : arg;
      if (inner && CLOSURE_NODES.has(inner.type)) {
        const from = line(inner);
        const to = inner.endPosition.row + 1;
        for (const fn of this.out.functions) {
          if (!fn.name.startsWith('<closure@')) continue;
          if (fn.startLine >= from && fn.endLine <= to) closureArgs.push({ index, id: fn.id });
        }
      }
      if (
        (arg.type === 'string' || arg.type === 'encapsed_string') &&
        !arg.namedChildren.some((child) => child.type !== 'string_content')
      ) {
        stringArgs.push({ index, value: unquote(text(arg)) });
      }
      if (arg.type !== 'array_creation_expression') continue;
      const elements = arg.namedChildren
        .filter((child) => child.type === 'array_element_initializer')
        .map((child) => child.namedChildren.find((c) => c.type !== 'comment'));
      if (elements.length !== 2) continue;
      const [object, method] = elements;
      if (!object || !method) continue;
      if (method.type !== 'string' && method.type !== 'encapsed_string') continue;
      if (method.namedChildren.some((child) => child.type !== 'string_content')) continue;
      const objectText = this.chainText(object);
      if (!objectText) continue;
      callableArgs.push({ index, method: unquote(text(method)), object: objectText });
    }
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
      ...(closureArgs.length > 0 ? { closureArgs } : {}),
      ...(callableArgs.length > 0 ? { callableArgs } : {}),
      ...(stringArgs.length > 0 ? { stringArgs } : {}),
      source: isSourceCall('php', callee.calleeText) || undefined,
      // `call_user_func($handler, $x)` runs whatever the value names; the site
      // carries no edge and no absence.
      // Two shapes name no function the graph can follow: `call_user_func($h, $x)`
      // runs whatever the value names, and `$this->service->handle($x)` runs a
      // method on a property whose class the file never writes down — a
      // constructor injects it from outside. Both are recorded as a call through
      // a value, so a sink behind them answers `unknown` rather than
      // `unreachable`.
      dynamic:
        (DYNAMIC_DISPATCH.has(callee.calleeText) &&
          argNodes[0] !== undefined &&
          !isLiteralNode(argNodes[0])) ||
        callee.root.startsWith('this->'),
    };
    this.out.calls.push(rec);

    this.recordRoute(node, callee, argNodes);
    if (isSourceCall('php', callee.calleeText))
      this.recordSource(callee.calleeText, 'http', line(node));
    if (isProcessSource('php', callee.calleeText))
      this.recordSource(callee.calleeText, 'cli', line(node));

    const matched = this.matcher(callee.calleeText, callee.root, callee.prop);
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
      text: callee.calleeText,
      args: merged,
      dynamic: argNodes.some((arg) => !isLiteralNode(arg)),
    });
    return rec;
  }

  /** A backtick command has no callee: `\`ls $x\`` records the sink itself. */
  private recordShell(node: TsNode): CallRec | null {
    const merged: RefSet = { refs: [], calls: [] };
    let dynamic = false;
    for (const child of node.namedChildren) {
      if (isStringContent(child)) continue;
      dynamic = true;
      const refs = this.collectRefs(child);
      merged.refs.push(...refs.refs);
      merged.calls.push(...refs.calls);
    }
    const id = `${this.rel}:${line(node)}:${SHELL_COMMAND_TEXT}:${this.out.calls.length}`;
    this.out.calls.push({
      id,
      caller: this.currentFunc(),
      calleeText: SHELL_COMMAND_TEXT,
      root: SHELL_COMMAND_TEXT,
      prop: null,
      file: this.rel,
      line: line(node),
      args: [merged],
    });
    this.out.sinks.push({
      id: `sink:${id}`,
      file: this.rel,
      func: this.currentFunc(),
      line: line(node),
      kind: 'command_exec',
      cwe: SINK_CWE.command_exec,
      text: SHELL_COMMAND_TEXT,
      args: merged,
      dynamic,
    });
    return this.out.calls[this.out.calls.length - 1] ?? null;
  }

  /**
   * A route registration is a route, not an ordinary call.
   *
   * Laravel writes `Route::get('/users/{id}', [UsersController::class,
   * 'show'])` and `Route::get('/x', 'UsersController@show')`; Slim writes
   * `$app->get('/x', function ($req, $res) {…})`. All three carry the path as
   * the first argument and the handler as the last.
   */
  private recordRoute(
    node: TsNode,
    callee: { calleeText: string; root: string; prop: string | null },
    args: TsNode[],
  ): void {
    const verbName = callee.prop ?? '';
    const verb = ROUTE_VERBS[verbName];
    if (!verb) return;
    if (!ROUTER_ROOT.test(callee.root)) return;
    if (args.length < 2) return;
    const pathNode = args[0];
    if (!pathNode || pathNode.type !== 'string') return;
    const path = unquote(text(pathNode));
    const handler = args[args.length - 1];
    if (!handler) return;
    const framework = /^route$/i.test(callee.root)
      ? 'laravel'
      : /^app$/i.test(callee.root)
        ? 'slim'
        : 'php-router';
    const base = {
      framework,
      verb,
      path,
      router: callee.root,
      line: line(node),
    };

    const name = this.handlerName(handler);
    if (name) {
      this.out.routes.push({ ...base, handlerName: name });
      return;
    }
    if (
      handler.type === 'anonymous_function' ||
      handler.type === 'arrow_function'
    ) {
      this.out.routes.push({ ...base, handlerId: this.recordClosure(handler) });
    }
  }

  /** `[UsersController::class, 'show']` and `'UsersController@show'` name a method. */
  private handlerName(node: TsNode): string | null {
    if (node.type === 'string') {
      const value = unquote(text(node));
      // Laravel writes `Controller@method`, Slim writes `Class:method`, and both
      // name a class and a function rather than a symbol in this file.
      return /^[\\A-Za-z_][\\\w]*(?:::|@|:)[A-Za-z_]\w*$/.test(value) ? value : null;
    }
    if (node.type !== 'array_creation_expression') {
      if (node.type === 'name' || node.type === 'qualified_name')
        return text(node).replace(/^\\/, '');
      return null;
    }
    const elements = node.namedChildren.filter(
      (child) => child.type === 'array_element_initializer',
    );
    if (elements.length !== 2) return null;
    const first = elements[0]?.namedChildren[0];
    const second = elements[1]?.namedChildren[0];
    if (!first || !second || second.type !== 'string') return null;
    // `UsersController::class` is how Laravel names the class.
    if (first.type === 'class_constant_access_expression') {
      const scope = first.childForFieldName('scope') ?? first.namedChildren[0];
      const className = scope ? text(scope).replace(/^\\/, '') : null;
      if (!className) return null;
      return `${className}::${unquote(text(second))}`;
    }
    return null;
  }

  /**
   * Whether a matched call is a finding at all.
   *
   * `fopen` and `hash` name a mode or an algorithm in their arguments, and the
   * corrected call is the safe twin: `fopen($p, 'w')` writes, `fopen($p, 'r')`
   * reads, and `hash('sha256', $v)` is not `hash('md5', $v)`.
   */
  private refineSink(sink: SinkMatch, argNodes: TsNode[]): SinkMatch | null {
    if (sink.kind === 'fs_read') {
      const mode = argNodes[1];
      if (
        mode &&
        mode.type === 'string' &&
        /w|a|\+/.test(unquote(text(mode)))
      ) {
        return { kind: 'fs_write', cwe: SINK_CWE.fs_write };
      }
      return sink;
    }
    if (sink.kind === 'weak_crypto' && sink.cwe === SINK_CWE.weak_crypto) {
      const first = argNodes[0];
      const calleeArg = argNodes.find((arg) => arg.type === 'string');
      const algorithm =
        first?.type === 'string'
          ? unquote(text(first))
          : calleeArg
            ? unquote(text(calleeArg))
            : null;
      // `hash` and `openssl_encrypt` take the algorithm first; a strong one is
      // the fix, not the bug.
      if (algorithm === null) return sink;
      if (
        !/(md2|md4|md5|sha1|sha-1|des|rc2|rc4|ecb|rot13|adler)/i.test(algorithm)
      )
        return null;
      return sink;
    }
    return sink;
  }
}

export async function parsePhpFile(
  rel: string,
  source: string,
): Promise<ParsedFile> {
  const extractor = new PhpExtractor(rel, source);
  return extractor.parse();
}
