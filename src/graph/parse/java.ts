/**
 * Java extractor.
 *
 * Same contract as the Python and TypeScript ones: one pass over the tree-sitter
 * AST producing functions, calls with their argument symbols, assignments,
 * returns, sinks, and the framework registrations that make a function an entry
 * point. Three things are Java's own and worth naming:
 *
 * - **Annotations are the routes.** Spring MVC registers a handler by
 *   `@GetMapping`/`@RequestMapping` on the method, so the method's annotations
 *   become `RouteRec`s and the graph's existing route machinery turns them into
 *   entry points. That is the whole of the framework modelling, stated once.
 * - **`main` is an entry point with no annotation.** `public static void main`
 *   is the only process-level entry Java has, and it is recorded as a `cli`
 *   source so reachability from it works the same way it does from `argv`.
 * - **`this.field` belongs to the class, not the method.** A value written into
 *   a field by one method and read by another is one path, exactly as Python's
 *   `self.x` is.
 *
 * Nothing here decides a finding's state. The extractor produces structure; the
 * tracer walks it, and the contract caps a graph path at `reachable` because a
 * path is not an executed check.
 */

import {
  JAXRS_VERBS,
  SPRING_VERBS,
  annotationRoutes,
  classPrefixOf,
  importsJaxrs,
  servletRoutes,
  unquote,
  weakAlgorithmNamed,
} from './jvm.js';
import { createSinkMatcher, type SinkMatch } from '../sinks.js';
import { isSourceCall } from '../sources.js';
import { getParser, hasErrorDeep, type TsNode } from '../languages.js';
import type {
  AssignRec,
  CallRec,
  ControlRec,
  FuncKind,
  FuncRec,
  ImportRec,
  ParamRec,
  ParsedFile,
  RefSet,
  SourceRec,
} from '../types.js';

const LITERALS = new Set([
  'string_literal',
  'decimal_integer_literal',
  'hex_integer_literal',
  'decimal_floating_point_literal',
  'true',
  'false',
  'null_literal',
  'character_literal',
]);

interface Scope {
  funcId: string;
  locals: Set<string>;
}

function line(node: TsNode): number {
  return node.startPosition.row + 1;
}

function text(node: TsNode): string {
  return node.text;
}

export class JavaExtractor {
  private readonly out: ParsedFile;
  private readonly scopes: Scope[] = [];
  private matcherFn: ((callee: string, root: string, prop: string | null) => SinkMatch | null) | null = null;
  private readonly funcIds = new Set<string>();
  /** The `@RequestMapping` prefix a class declares, applied to its handlers. */
  private classPrefix: string | null = null;
  /**
   * The enclosing class's field names.
   *
   * Java writes a field as a bare `stmt`, not as `this.stmt`, so without this a
   * write in one method and a read in another are two unrelated locals. The
   * field set is what makes `this.field` and `field` the same key.
   */
  private readonly classFields: Array<{ className: string; names: Set<string> }> = [];

  constructor(
    private readonly rel: string,
    private readonly source: string,
  ) {
    this.out = {
      path: rel,
      lang: 'java',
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
      // Java has no console-start model here: a `public static void main` is an
      // entry point through the sources above, not through a console entry.
      console: [],
      callbacks: [],
    };
  }

  private matcher(callee: string, root: string, prop: string | null): SinkMatch | null {
    this.matcherFn ??= createSinkMatcher({ lang: 'java', imports: this.out.imports });
    return this.matcherFn(callee, root, prop);
  }

  async parse(): Promise<ParsedFile> {
    const parser = await getParser('java');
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

  private classScope(): string | null {
    const scope = this.scopes[this.scopes.length - 1];
    if (!scope) return null;
    const fn = this.out.functions.find((entry) => entry.id === scope.funcId);
    if (!fn?.className) return null;
    return `${this.rel}#${fn.className}`;
  }

  /** `this.cmd` belongs to the class, so a write in one method reaches a read in another. */
  private keyOwner(chain: string): string {
    const rootName = chain.split(/[.[]/)[0] ?? chain;
    if (rootName === 'this' || rootName === 'super') {
      const cls = this.classScope();
      if (cls) return cls;
    }
    const fields = this.classFields[this.classFields.length - 1];
    if (fields && fields.names.has(rootName) && !this.locallyBound(rootName)) {
      return `${this.rel}#${fields.className}`;
    }
    return this.ownerOf(rootName);
  }

  /** True when the innermost scope declares the name, which shadows a field. */
  private locallyBound(name: string): boolean {
    const scope = this.scopes[this.scopes.length - 1];
    return scope !== undefined && scope.locals.has(name);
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
        case 'local_variable_declaration': {
          for (const child of node.namedChildren) {
            if (child.type !== 'variable_declarator') continue;
            const name = child.childForFieldName('name');
            if (name) locals.add(text(name));
          }
          return;
        }
        case 'formal_parameter':
        case 'catch_formal_parameter': {
          const name = node.childForFieldName('name');
          if (name) locals.add(text(name));
          return;
        }
        case 'enhanced_for_statement': {
          const name = node.childForFieldName('name');
          if (name) locals.add(text(name));
          break;
        }
        case 'method_declaration':
        case 'constructor_declaration':
        case 'class_declaration': {
          // A nested method's names are not this scope's.
          const name = node.childForFieldName('name');
          if (name) locals.add(text(name));
          return;
        }
        case 'import_declaration':
          return;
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
      case 'package_declaration': {
        const name = node.namedChildren.find((child) => child.type === 'scoped_identifier' || child.type === 'identifier');
        if (name) this.out.pkg = text(name);
        return;
      }
      case 'import_declaration':
        this.recordImport(node);
        return;
      case 'class_declaration':
      case 'interface_declaration':
      case 'enum_declaration':
      case 'record_declaration':
        this.processClass(node);
        return;
      case 'method_declaration':
        this.processMethod(node, {});
        return;
      case 'constructor_declaration':
        this.processMethod(node, { kind: 'constructor' });
        return;
      case 'block': {
        this.recordSequence(node);
        for (const child of node.namedChildren) this.walk(child);
        return;
      }
      case 'if_statement':
      case 'for_statement':
      case 'enhanced_for_statement':
      case 'while_statement':
      case 'do_statement':
      case 'try_statement':
      case 'switch_expression':
      case 'switch_statement':
        this.recordBranch(node);
        for (const child of node.namedChildren) this.walk(child);
        return;
      case 'local_variable_declaration': {
        for (const child of node.namedChildren) {
          if (child.type === 'variable_declarator') this.pushDeclarator(child);
        }
        return;
      }
      case 'assignment_expression': {
        const left = node.childForFieldName('left');
        const right = node.childForFieldName('right');
        if (left && right) this.pushAssignment(left, right, node);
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
      case 'method_invocation':
      case 'object_creation_expression': {
        // Reached from a condition, a loop head or a switch selector rather
        // than from an expression statement: `if (launch(cmd))` is a call, and
        // without this the helper it calls loses its only incoming edge and is
        // reported unreachable.
        this.recordCall(node);
        return;
      }
      default:
        for (const child of node.namedChildren) this.walk(child);
    }
  }

  private walkExpression(node: TsNode): void {
    if (node.type === 'method_invocation' || node.type === 'object_creation_expression') {
      this.recordCall(node);
      return;
    }
    if (node.type === 'assignment_expression') {
      const left = node.childForFieldName('left');
      const right = node.childForFieldName('right');
      if (left && right) this.pushAssignment(left, right, node);
      return;
    }
    this.collectRefs(node);
  }

  private pushDeclarator(node: TsNode): void {
    const name = node.childForFieldName('name');
    const value = node.childForFieldName('value');
    if (!name) return;
    const chain = this.chainText(name);
    const refs = value ? this.collectRefs(value) : { refs: [], calls: [] };
    const rec: AssignRec = { func: this.currentFunc(), target: chain ?? text(name), value: refs, line: line(node) };
    if (value && value.type === 'object_creation_expression') {
      const type = value.childForFieldName('type');
      if (type) rec.ctor = text(type);
    }
    this.out.assigns.push(rec);
  }

  private pushAssignment(left: TsNode, right: TsNode, node: TsNode): void {
    const chain = this.chainText(left);
    const value = this.collectRefs(right);
    const owner = chain ? this.keyOwner(chain) : this.currentFunc();
    // `this.f = x` is written to the class key that a later read looks up.
    const target = chain === null ? text(left).slice(0, 60) : chain.replace(/^this\./, '');
    const rec: AssignRec = { func: owner, target, value, line: line(node) };
    if (right.type === 'object_creation_expression') {
      const type = right.childForFieldName('type');
      if (type) rec.ctor = text(type);
    }
    this.out.assigns.push(rec);
  }

  private recordImport(node: TsNode): void {
    const parts: string[] = [];
    let wildcard = false;
    for (const child of node.namedChildren) {
      if (child.type === 'scoped_identifier') parts.push(text(child));
      else if (child.type === 'identifier') parts.push(text(child));
      else if (child.type === 'asterisk') wildcard = true;
    }
    const source = parts.join('.');
    if (source === '') return;
    const last = source.split('.').pop() ?? source;
    const rec: ImportRec = {
      source: parts.slice(0, -1).join('.') || source,
      names: wildcard ? [{ imported: '*', local: '*' }] : [{ imported: last, local: last }],
      ...(wildcard ? { namespace: parts.slice(0, -1).join('.') } : {}),
      line: line(node),
    };
    this.out.imports.push(rec);
    this.matcherFn = null;
  }

  private processClass(node: TsNode, outer?: string): void {
    const nameNode = node.childForFieldName('name');
    const name = nameNode ? text(nameNode) : `<class@L${line(node)}>`;
    const bases: string[] = [];
    const superclass = node.childForFieldName('superclass');
    if (superclass) bases.push(text(superclass));
    const interfaces = node.childForFieldName('interfaces');
    if (interfaces) for (const child of interfaces.namedChildren) bases.push(text(child));
    this.out.classes.push({ name, ...(outer ? { outer } : {}), file: this.rel, startLine: line(node), endLine: node.endPosition.row + 1, bases });

    const annotations = this.annotationsOf(node);
    const prefix = classPrefixOf(annotations);
    const previousPrefix = this.classPrefix;
    this.classPrefix = prefix ?? previousPrefix;

    const fieldNames = new Set<string>();
    const bodyNode = node.childForFieldName('body');
    if (bodyNode) {
      for (const member of bodyNode.namedChildren) {
        if (member.type !== 'field_declaration') continue;
        for (const child of member.namedChildren) {
          if (child.type !== 'variable_declarator') continue;
          const fieldName = child.childForFieldName('name');
          if (fieldName) fieldNames.add(text(fieldName));
        }
      }
    }
    this.classFields.push({ className: name, names: fieldNames });

    const methods: FuncRec[] = [];
    const body = node.childForFieldName('body');
    if (body) {
      for (const member of body.namedChildren) {
        if (member.type === 'method_declaration') {
          const rec = this.processMethod(member, { className: name, kind: 'method' });
          if (rec) methods.push(rec);
        } else if (member.type === 'constructor_declaration') {
          this.processMethod(member, { className: name, kind: 'constructor' });
        } else if (member.type === 'field_declaration') {
          this.processField(member, name);
        } else if (member.type === 'class_declaration' || member.type === 'interface_declaration' || member.type === 'enum_declaration') {
          // A nested type is not a top-level type: keying it by `<package>.<name>`
          // would let it shadow a sibling file that declares the same name.
          this.processClass(member, name);
        }
      }
    }
    this.recordServletRoutes(name, bases, methods, annotations);
    this.classFields.pop();
    this.classPrefix = previousPrefix;
  }

  /**
   * A servlet is registered by its container, not by a call.
   *
   * `class X extends HttpServlet` with a `doGet`/`doPost` override is reachable
   * from an HTTP request exactly as a Spring handler is, and the container's own
   * contract names the verbs: `doGet` is GET, `doPost` is POST. Without this the
   * whole servlet webapp the OWASP suites are built from has no entry point at
   * all, and every finding in it would be called unreachable — a claim about our
   * coverage pretending to be a claim about the code.
   */
  private recordServletRoutes(className: string, bases: string[], methods: FuncRec[], annotations: string[]): void {
    this.out.routes.push(...servletRoutes(className, bases, methods, annotations));
  }

  /** A field initialiser is an assignment into the class key, at module scope. */
  private processField(node: TsNode, className: string): void {
    for (const child of node.namedChildren) {
      if (child.type !== 'variable_declarator') continue;
      const name = child.childForFieldName('name');
      if (!name) continue;
      const value = child.childForFieldName('value');
      const rec: AssignRec = {
        func: `${this.rel}#${className}`,
        target: text(name),
        value: value ? this.collectRefs(value) : { refs: [], calls: [] },
        line: line(child),
      };
      if (value && value.type === 'object_creation_expression') {
        const type = value.childForFieldName('type');
        if (type) rec.ctor = text(type);
      }
      this.out.assigns.push(rec);
    }
  }

  private processMethod(node: TsNode, options: { className?: string; kind?: FuncKind }): FuncRec | null {
    const nameNode = node.childForFieldName('name');
    const name = nameNode ? text(nameNode) : `<anon@L${line(node)}>`;
    const qname = options.className ? `${options.className}.${name}` : name;
    const id = `${this.rel}:${qname}:${line(node)}`;
    if (this.funcIds.has(id)) return this.out.functions.find((entry) => entry.id === id) ?? null;
    this.funcIds.add(id);

    const params = this.extractParams(node);
    const decorators = this.annotationsOf(node);
    const rec: FuncRec = {
      id,
      file: this.rel,
      qname,
      name,
      kind: options.kind ?? 'method',
      className: options.className,
      startLine: line(node),
      endLine: node.endPosition.row + 1,
      params,
      exported: true,
      async: false,
      decorators,
    };
    this.out.functions.push(rec);

    const body = node.childForFieldName('body');
    const locals = body ? this.collectLocals(body) : new Set<string>();
    for (const param of params) locals.add(param.name);
    this.scopes.push({ funcId: id, locals });
    if (body) this.walk(body);
    this.scopes.pop();

    this.recordRoute(rec);
    this.recordMain(rec, node);
    this.recordLambdaCallbacks(node, id);
    return rec;
  }

  /**
   * A handler is an entry point when Spring says so. The method's own annotations
   * decide it; the class's `@RequestMapping` supplies the path prefix and a
   * `@RestController` on the class is what makes an unannotated method a
   * handler.
   */
  private recordRoute(fn: FuncRec): void {
    // `@GET` from `jakarta.ws.rs` is a route; `@GET` from anything else is not,
    // which is why the JAX-RS verbs are read only when the imports name them.
    const jaxrs = importsJaxrs(this.out.imports.map((entry) => entry.source));
    const verbs = jaxrs ? { ...SPRING_VERBS, ...JAXRS_VERBS } : SPRING_VERBS;
    this.out.routes.push(
      ...annotationRoutes(fn, { framework: this.framework(), classPrefix: this.classPrefix, verbs, jaxrs }),
    );
  }

  private framework(): string {
    const sources = this.out.imports.map((entry) => entry.source);
    if (sources.some((source) => source.startsWith('org.springframework'))) return 'spring';
    if (sources.some((source) => source.startsWith('jakarta.ws.rs') || source.startsWith('javax.ws.rs'))) return 'jaxrs';
    if (sources.some((source) => source.startsWith('jakarta.servlet') || source.startsWith('javax.servlet'))) return 'servlet';
    return 'java-web';
  }

  /**
   * `public static void main(String[] args)` — the one entry Java has without a
   * framework. Recorded as a `cli` source so the tracer treats its `args` the
   * way it treats `argv` everywhere else.
   */
  private recordMain(fn: FuncRec, node: TsNode): void {
    if (fn.name !== 'main' || fn.params.length !== 1) return;
    const modifiers = node.namedChildren.find((child) => child.type === 'modifiers');
    const modifierText = modifiers ? text(modifiers) : '';
    if (!/\bstatic\b/.test(modifierText) || !/\bpublic\b/.test(modifierText)) return;
    const type = node.childForFieldName('type');
    if (type && text(type) !== 'void') return;
    const source: SourceRec = { func: fn.id, kind: 'cli', root: 'main(String[] args)', line: fn.startLine };
    this.out.sources.push(source);
  }

  /** A lambda passed as an argument runs when its callee runs. */
  private recordLambdaCallbacks(node: TsNode, owner: string): void {
    const visit = (current: TsNode): void => {
      if (current.type === 'lambda_expression') {
        const id = this.processLambda(current);
        if (id) this.out.callbacks.push({ caller: owner, callee: id, line: line(current) });
      }
      for (const child of current.namedChildren) visit(child);
    };
    const body = node.childForFieldName('body');
    if (body) visit(body);
  }

  private processLambda(node: TsNode): string | null {
    const start = line(node);
    const id = `${this.rel}:${this.enclosingQname() ?? '__lambda'}.<lambda@L${start}>:${start}`;
    if (this.funcIds.has(id)) return id;
    this.funcIds.add(id);
    const paramsNode = node.childForFieldName('parameters');
    const params: ParamRec[] = [];
    if (paramsNode) {
      let index = 0;
      for (const param of paramsNode.namedChildren) {
        const nameNode = param.type === 'identifier' ? param : param.childForFieldName('name');
        if (!nameNode) continue;
        params.push({ name: text(nameNode), index, line: line(param) });
        index += 1;
      }
    }
    this.out.functions.push({
      id,
      file: this.rel,
      qname: `${this.enclosingQname() ?? '__lambda'}.<lambda@L${start}>`,
      name: `<lambda@L${start}>`,
      kind: 'function',
      className: undefined,
      startLine: start,
      endLine: node.endPosition.row + 1,
      params,
      exported: false,
      async: false,
      decorators: [],
    });
    const body = node.childForFieldName('body');
    const locals = body ? this.collectLocals(body) : new Set<string>();
    for (const param of params) locals.add(param.name);
    this.scopes.push({ funcId: id, locals });
    if (body) {
      if (body.type === 'block') this.walk(body);
      else this.walkExpression(body);
    }
    this.scopes.pop();
    return id;
  }

  private enclosingQname(): string | undefined {
    const scope = this.scopes[this.scopes.length - 1];
    if (!scope) return undefined;
    const fn = this.out.functions.find((entry) => entry.id === scope.funcId);
    if (!fn || fn.kind === 'module') return undefined;
    return fn.qname;
  }

  private annotationsOf(node: TsNode): string[] {
    const modifiers = node.namedChildren.find((child) => child.type === 'modifiers');
    if (!modifiers) return [];
    return modifiers.namedChildren
      .filter((child) => child.type === 'annotation' || child.type === 'marker_annotation')
      .map((child) => text(child).replace(/\s+/g, ' '));
  }

  private extractParams(node: TsNode): ParamRec[] {
    const params: ParamRec[] = [];
    const list = node.childForFieldName('parameters');
    if (!list) return params;
    let index = 0;
    for (const param of list.namedChildren) {
      if (param.type === 'receiver_parameter') continue;
      if (param.type !== 'formal_parameter' && param.type !== 'spread_parameter') continue;
      const nameNode = param.childForFieldName('name') ?? param.namedChildren.find((child) => child.type === 'identifier');
      if (!nameNode) continue;
      params.push({ name: text(nameNode), index, line: line(param) });
      index += 1;
    }
    return params;
  }

  private chainText(node: TsNode): string | null {
    switch (node.type) {
      case 'identifier':
        return text(node);
      case 'field_access': {
        const object = node.childForFieldName('object');
        const field = node.childForFieldName('field');
        if (!object || !field) return null;
        const base = this.chainText(object);
        return base === null ? text(field) : `${base}.${text(field)}`;
      }
      case 'array_access': {
        const array = node.childForFieldName('array');
        const base = array ? this.chainText(array) : null;
        return base === null ? null : `${base}[...]`;
      }
      case 'method_invocation': {
        const object = node.childForFieldName('object');
        const name = node.childForFieldName('name');
        if (!name) return null;
        const base = object ? this.chainText(object) : null;
        return base === null ? text(name) : `${base}.${text(name)}`;
      }
      case 'object_creation_expression': {
        const type = node.childForFieldName('type');
        return type ? `new ${text(type)}` : null;
      }
      case 'this':
        return 'this';
      case 'parenthesized_expression': {
        const inner = node.namedChildren[0];
        return inner ? this.chainText(inner) : null;
      }
      case 'cast_expression': {
        const value = node.childForFieldName('value');
        return value ? this.chainText(value) : null;
      }
      default:
        return null;
    }
  }

  private recordSequence(block: TsNode): void {
    const statements = block.namedChildren;
    for (let i = 0; i + 1 < statements.length; i++) {
      const from = statements[i];
      const to = statements[i + 1];
      if (!from || !to) continue;
      this.out.control.push({ func: this.currentFunc(), fromLine: line(from), toLine: line(to), kind: 'seq' });
    }
  }

  private recordBranch(node: TsNode): void {
    const kind: ControlRec['kind'] = node.type === 'try_statement' ? 'try' : node.type === 'if_statement' ? 'branch' : 'loop';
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
      refs.add(`${owner}::${chain.replace(/^this\./, '')}`);
    };

    const visit = (current: TsNode): void => {
      switch (current.type) {
        case 'identifier':
          push(text(current));
          return;
        case 'field_access':
        case 'array_access': {
          const chain = this.chainText(current);
          if (chain !== null) {
            push(chain);
            return;
          }
          for (const child of current.namedChildren) visit(child);
          return;
        }
        case 'method_invocation':
        case 'object_creation_expression': {
          const rec = this.recordCall(current);
          if (rec) calls.push(rec.id);
          // The receiver of a call is still a reference: `request.getParameter(x)`
          // reads `request`, and a field read after a call is still a read.
          const object = current.childForFieldName('object') ?? current.childForFieldName('type');
          if (!object) return;
          // `new ProcessBuilder(cmd).start()` carries the sink's arguments in
          // its constructor; `recordCall` reads them from there rather than
          // recording the constructor twice.
          if (object.type === 'object_creation_expression') return;
          if (object.type === 'identifier' || object.type === 'field_access' || object.type === 'this') {
            const chain = this.chainText(object);
            if (chain !== null) push(chain);
            return;
          }
          visit(object);
          return;
        }
        case 'string_literal':
        case 'text_block':
          return;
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
          this.processLambda(current);
          return;
        }
        case 'decimal_integer_literal':
        case 'hex_integer_literal':
        case 'decimal_floating_point_literal':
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

  private recordCall(node: TsNode): CallRec | null {
    const isCreation = node.type === 'object_creation_expression';
    const nameNode = isCreation ? node.childForFieldName('type') : node.childForFieldName('name');
    if (!nameNode) return null;
    const objectNode = isCreation ? null : node.childForFieldName('object');
    const nameText = text(nameNode);

    // `new Worker(cmd).run()` runs two things: Worker's constructor, then run.
    // The constructor used to disappear into the chain text `new Worker.run`,
    // which named no function, so a sink inside the constructor was answered
    // `not_analysed` while the route plainly executed it. Record the creation as
    // its own call, and let the outer call name the receiver's type so `run`
    // binds as well.
    let receiverType: string | null = null;
    if (objectNode?.type === 'object_creation_expression') {
      this.recordCall(objectNode);
      const typeNode = objectNode.childForFieldName('type');
      receiverType = typeNode ? text(typeNode) : null;
    }

    const calleeText = isCreation
      ? `new ${nameText}`
      : receiverType
        ? `${receiverType}.${nameText}`
        : (() => {
            const base = objectNode ? this.chainText(objectNode) : null;
            return base === null ? nameText : `${base}.${nameText}`;
          })();
    const parts = calleeText.split('.');
    const prop = isCreation ? null : (parts.length > 1 ? (parts[parts.length - 1] ?? null) : null);
    const root = isCreation ? calleeText : (parts.length > 1 ? parts.slice(0, -1).join('.') : calleeText);
    const argsNode = node.childForFieldName('arguments');
    let argNodes = argsNode ? argsNode.namedChildren.filter((child) => child.type !== 'comment') : [];
    // `new ProcessBuilder(cmd).start()`: the value that reaches the process is
    // the constructor's, not the empty argument list of `.start()`.
    if (!isCreation && argNodes.length === 0) {
      const object = node.childForFieldName('object');
      if (object && object.type === 'object_creation_expression') {
        const inner = object.childForFieldName('arguments');
        if (inner) argNodes = inner.namedChildren.filter((child) => child.type !== 'comment');
      }
    }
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
      source: isSourceCall('java', calleeText) || undefined,
    };
    this.out.calls.push(rec);

    const sink = this.matcher(calleeText, root, prop);
    if (!sink || !this.sinkApplies(sink, argNodes)) return rec;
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
      dynamic: argNodes.some((arg) => !LITERALS.has(arg.type)),
    });
    return rec;
  }

  /**
   * Whether a matched call is a finding at all.
   *
   * One rule, and only one: a weak-algorithm sink whose algorithm is a literal
   * that is *not* weak is the fix, not the bug. `MessageDigest.getInstance("SHA-512")`
   * is the safe twin of `MessageDigest.getInstance("MD5")` in the same suite, and
   * a table that ignored the argument would call both a sink.
   */
  private sinkApplies(sink: SinkMatch, argNodes: TsNode[]): boolean {
    if (sink.kind !== 'weak_crypto') return true;
    const algorithm = argNodes[0];
    const literal = algorithm?.type === 'string_literal' ? unquote(text(algorithm)) : null;
    return weakAlgorithmNamed(literal);
  }
}

export async function parseJavaFile(rel: string, source: string): Promise<ParsedFile> {
  const extractor = new JavaExtractor(rel, source);
  return extractor.parse();
}
