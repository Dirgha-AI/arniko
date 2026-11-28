/**
 * Kotlin extractor.
 *
 * Same contract as the Java, Go and PHP ones: one pass over the tree-sitter AST
 * producing functions, calls with their argument symbols, assignments, returns,
 * sinks, and the registrations that make a function an entry point. The JVM
 * model it fills in — package-qualified types, Spring annotations, servlet
 * overrides, a class-owned `this.field` — comes from `./jvm.ts`, which Java
 * uses too. What is Kotlin's own is here:
 *
 * - **`fun main(args: Array<String>)` is a top-level function**, not a static
 *   method on a class, and it is the process entry. Recorded as a `cli` source.
 * - **A constructor is a call with no `new`.** `ProcessBuilder(cmd)` is the same
 *   call as Java's `new ProcessBuilder(cmd)`, and the sink table keys on the type
 *   name, so an upper-case callee is recorded as `new X` for exactly that reason.
 * - **`"$cmd"` is a concatenation.** String interpolation is how Kotlin builds a
 *   query, so a template carrying an expression is marked `built` the way Java's
 *   `+` is. Without that, `"SELECT … '$name'"` would read as a constant.
 * - **An `object` is a singleton, and `companion object` is reached through the
 *   class.** `Svc.Companion.hello()` is written `Svc.hello()`, so a companion's
 *   members are recorded under the enclosing class's name.
 *
 * Nothing here decides a finding's state. The extractor produces structure; the
 * tracer walks it, and the contract caps a graph path at `reachable` because a
 * path is not an executed check.
 */

import { createSinkMatcher, type SinkMatch } from '../sinks.js';
import { isSourceCall } from '../sources.js';
import { getParser, hasErrorDeep, type TsNode } from '../languages.js';
import {
  JAXRS_VERBS,
  SPRING_VERBS,
  annotationRoutes,
  classPrefixOf,
  importsJaxrs,
  looksLikeTypeName,
  playRoutes,
  servletRoutes,
  unquote,
  weakAlgorithmNamed,
} from './jvm.js';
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

/** Node types whose text is a constant, whatever expression holds them. */
const LITERALS = new Set([
  'string_literal',
  'number_literal',
  'character_literal',
  'null',
  'true',
  'false',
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

/** `true` and `false` parse as identifiers in this grammar; Kotlin has no such variable names. */
function isBooleanLiteral(node: TsNode): boolean {
  return node.type === 'identifier' && (node.text === 'true' || node.text === 'false');
}

export class KotlinExtractor {
  private readonly out: ParsedFile;
  private readonly scopes: Scope[] = [];
  private matcherFn: ((callee: string, root: string, prop: string | null) => SinkMatch | null) | null = null;
  private readonly funcIds = new Set<string>();
  /**
   * Calls already recorded, by tree-sitter node id.
   *
   * A call can be reached from two directions — as a statement, and as the
   * receiver of the call it is chained onto — and both have to see it, because
   * `FileOutputStream(x).use { … }` is how Kotlin writes a file and the
   * constructor is the sink. Recording it twice would inflate the call count and
   * give one site two ids, so the site is recorded once and handed back.
   */
  private readonly callAt = new Map<number, CallRec>();
  /** The `@RequestMapping` prefix a class declares, applied to its handlers. */
  private classPrefix: string | null = null;
  /**
   * The enclosing class's property names.
   *
   * Kotlin writes a property as a bare `stmt` inside its class, and the same name
   * inside a method is that property unless the method shadows it. Without this
   * the field set a write in one method and the read in another are two locals.
   */
  private readonly classFields: Array<{ className: string; names: Set<string> }> = [];
  /**
   * What each enclosing declaration is: a class, an `object`, or a `companion`.
   *
   * The three differ for `main`. A top-level `main` is the entry. So is an
   * `object`'s: Kotlin generates a static one on the object's own class. A
   * companion's is static only when it is annotated `@JvmStatic`, and a class's
   * never is.
   */
  private readonly typeScope: Array<'class' | 'object' | 'companion'> = [];

  constructor(
    private readonly rel: string,
    private readonly source: string,
  ) {
    this.out = {
      path: rel,
      lang: 'kt',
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
    this.matcherFn ??= createSinkMatcher({ lang: 'kt', imports: this.out.imports });
    return this.matcherFn(callee, root, prop);
  }

  async parse(): Promise<ParsedFile> {
    const parser = await getParser('kt');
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

  /** True when the innermost scope declares the name, which shadows a property. */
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
        case 'property_declaration': {
          const declarator = node.namedChildren.find((child) => child.type === 'variable_declaration');
          const name = declarator?.namedChildren.find((child) => child.type === 'identifier');
          if (name) locals.add(text(name));
          const value = node.namedChildren.find((child) => child.type !== 'variable_declaration' && child.type !== 'modifiers');
          if (value) visit(value);
          return;
        }
        case 'parameter':
        case 'class_parameter': {
          const name = node.namedChildren.find((child) => child.type === 'identifier');
          if (name) locals.add(text(name));
          return;
        }
        case 'lambda_parameters': {
          for (const child of node.namedChildren) {
            if (child.type === 'variable_declaration') {
              const name = child.namedChildren.find((entry) => entry.type === 'identifier');
              if (name) locals.add(text(name));
            }
          }
          return;
        }
        case 'for_statement': {
          const declarator = node.namedChildren.find((child) => child.type === 'variable_declaration');
          const name = declarator?.namedChildren.find((child) => child.type === 'identifier');
          if (name) locals.add(text(name));
          break;
        }
        case 'catch_block': {
          const name = node.namedChildren.find((child) => child.type === 'identifier');
          if (name) locals.add(text(name));
          break;
        }
        case 'function_declaration':
        case 'class_declaration':
        case 'object_declaration': {
          // A nested declaration's names are not this scope's.
          const name = node.childForFieldName('name');
          if (name) locals.add(text(name));
          return;
        }
        case 'import':
        case 'package_header':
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
      case 'package_header': {
        const name = node.namedChildren.find((child) => child.type === 'qualified_identifier' || child.type === 'identifier');
        if (name) this.out.pkg = text(name);
        return;
      }
      case 'import':
        this.recordImport(node);
        return;
      case 'class_declaration':
      case 'object_declaration':
        this.processClass(node, undefined);
        return;
      case 'function_declaration':
        this.processFunction(node, {});
        return;
      case 'block': {
        this.recordSequence(node);
        for (const child of node.namedChildren) this.walk(child);
        return;
      }
      case 'if_expression':
      case 'when_expression':
      case 'for_statement':
      case 'while_statement':
      case 'do_while_statement':
      case 'try_expression': {
        this.recordBranch(node);
        for (const child of node.namedChildren) this.walk(child);
        return;
      }
      case 'property_declaration': {
        this.pushProperty(node);
        return;
      }
      case 'assignment': {
        const left = node.childForFieldName('left');
        const right = node.childForFieldName('right');
        if (left && right) this.pushAssignment(left, right, node);
        return;
      }
      case 'return_expression': {
        const valueNode = node.namedChildren.find((child) => !child.type.includes('return'));
        const value = valueNode ? this.collectRefs(valueNode) : { refs: [], calls: [] };
        this.out.returns.push({ func: this.currentFunc(), value, line: line(node) });
        return;
      }
      case 'call_expression': {
        // Reached from a condition, a loop head or a when branch rather than from
        // a statement position: `if (launch(cmd))` is a call, and without this the
        // helper it calls loses its only incoming edge and reads as unreachable.
        this.recordCall(node);
        return;
      }
      default:
        for (const child of node.namedChildren) this.walk(child);
    }
  }


  private pushProperty(node: TsNode): void {
    const declarator = node.namedChildren.find((child) => child.type === 'variable_declaration');
    const name = declarator?.namedChildren.find((child) => child.type === 'identifier');
    if (!name) return;
    const value = node.namedChildren.find(
      (child) => child.type !== 'variable_declaration' && child.type !== 'modifiers' && child.type !== 'getter' && child.type !== 'setter',
    );
    const refs = value ? this.collectRefs(value) : { refs: [], calls: [] };
    const rec: AssignRec = { func: this.currentFunc(), target: text(name), value: refs, line: line(node) };
    if (value) this.noteConstructor(value, rec);
    this.out.assigns.push(rec);
  }

  private pushAssignment(left: TsNode, right: TsNode, node: TsNode): void {
    const chain = this.chainText(left);
    const value = this.collectRefs(right);
    const owner = chain ? this.keyOwner(chain) : this.currentFunc();
    // `this.f = x` is written to the class key that a later read looks up.
    const target = chain === null ? text(left).slice(0, 60) : chain.replace(/^this\./, '');
    const rec: AssignRec = { func: owner, target, value, line: line(node) };
    this.noteConstructor(right, rec);
    this.out.assigns.push(rec);
  }

  /** `val f = ProcessBuilder(cmd)` records the constructed type, so a later `f.start()` binds. */
  private noteConstructor(value: TsNode, rec: AssignRec): void {
    if (value.type !== 'call_expression') return;
    const callee = this.calleeOf(value);
    if (!callee || callee.type !== 'identifier') return;
    const name = text(callee);
    if (looksLikeTypeName(name)) rec.ctor = name;
  }

  private recordImport(node: TsNode): void {
    const dotted = node.namedChildren.find((child) => child.type === 'qualified_identifier' || child.type === 'identifier');
    if (!dotted) return;
    const source = text(dotted);
    // The `*` of `import a.b.*` is an anonymous token, so it is not among the
    // named children. Scanning the typed children is what tells a package import
    // from a member import: read the other way, `import play.mvc.*` became the
    // package `play` with a member called `mvc`, and every framework test that
    // reads an import saw the wrong name.
    const wildcard = node.children.some((child) => !child.isNamed && text(child) === '*');
    const aliasIndex = node.namedChildren.findIndex((child) => text(child) === 'as');
    const alias = aliasIndex >= 0 ? node.namedChildren[aliasIndex + 1] : undefined;
    const last = source.split('.').pop() ?? source;
    const local = alias ? text(alias) : last;
    // The graph's package convention, the same one Java's extractor writes: the
    // `source` is the package and the name is the member inside it.
    const rec: ImportRec = {
      source: wildcard ? source : source.split('.').slice(0, -1).join('.'),
      names: wildcard ? [{ imported: '*', local: '*' }] : [{ imported: last, local }],
      ...(wildcard ? { namespace: source } : {}),
      line: line(node),
    };
    this.out.imports.push(rec);
    this.matcherFn = null;
  }

  private processClass(node: TsNode, enclosing?: string): void {
    const nameNode = node.childForFieldName('name');
    const name = nameNode ? text(nameNode) : `<type@L${line(node)}>`;
    const bases: string[] = [];
    for (const specifiers of node.namedChildren.filter((child) => child.type === 'delegation_specifiers')) {
      for (const specifier of specifiers.namedChildren) {
        const base = this.baseName(specifier);
        if (base) bases.push(base);
      }
    }
    this.out.classes.push({
      name,
      ...(enclosing ? { outer: enclosing } : {}),
      file: this.rel,
      startLine: line(node),
      endLine: node.endPosition.row + 1,
      bases,
    });

    const annotations = this.annotationsOf(node);
    const prefix = classPrefixOf(annotations);
    const previousPrefix = this.classPrefix;
    this.classPrefix = prefix ?? previousPrefix;

    const body = node.namedChildren.find((child) => child.type === 'class_body' || child.type === 'enum_class_body');
    const fieldNames = new Set<string>();
    if (body) {
      for (const member of body.namedChildren) {
        if (member.type !== 'property_declaration') continue;
        const declarator = member.namedChildren.find((child) => child.type === 'variable_declaration');
        const fieldName = declarator?.namedChildren.find((child) => child.type === 'identifier');
        if (fieldName) fieldNames.add(text(fieldName));
      }
      // A property declared in the primary constructor is a field too.
      const constructorParameters = node.namedChildren.find((child) => child.type === 'primary_constructor');
      for (const parameter of constructorParameters?.namedChildren ?? []) {
        if (parameter.type !== 'class_parameters') continue;
        for (const entry of parameter.namedChildren) {
          if (entry.type !== 'class_parameter') continue;
          const isProperty = entry.namedChildren.some((child) => text(child) === 'val' || text(child) === 'var');
          const fieldName = entry.namedChildren.find((child) => child.type === 'identifier');
          if (isProperty && fieldName) fieldNames.add(text(fieldName));
        }
      }
    }
    this.classFields.push({ className: name, names: fieldNames });
    this.typeScope.push(node.type === 'object_declaration' ? 'object' : 'class');

    const methods: FuncRec[] = [];
    const privateNames = new Set<string>();
    if (body) {
      for (const member of body.namedChildren) {
        if (member.type === 'function_declaration') {
          const rec = this.processFunction(member, { className: name, kind: 'method' });
          if (rec) methods.push(rec);
          if (/\bprivate\b/.test(this.modifierText(member))) privateNames.add(rec?.name ?? '');
        } else if (member.type === 'property_declaration') {
          this.processField(member, name);
        } else if (member.type === 'class_declaration' || member.type === 'object_declaration') {
          // A nested type is not a top-level type: keying it by `<package>.<name>`
          // would let it shadow a sibling file that declares the same name.
          this.processClass(member, name);
        } else if (member.type === 'companion_object') {
          // `Svc.Companion.hello()` is written `Svc.hello()`: the compiler reaches a
          // companion's member through the class that holds it, so the member is
          // recorded under the class name.
          this.processClassBody(member, name, methods);
        } else if (member.type === 'anonymous_initializer' || member.type === 'secondary_constructor') {
          // `init { … }` runs when the object is constructed, and a dropped one
          // leaves its sinks unrecorded, which the tracer then explains as "no
          // sink kind for this weakness" — a reason that is not true.
          this.processInitializer(member, name, fieldNames);
        }
      }
    }
    this.out.routes.push(...servletRoutes(name, bases, methods, annotations));
    if (this.framework() === 'play') this.out.routes.push(...playRoutes(name, bases, methods, privateNames));
    this.typeScope.pop();
    this.classFields.pop();
    this.classPrefix = previousPrefix;
  }

  /**
   * An `init` block or a secondary constructor, recorded as the class's constructor.
   *
   * Java records a constructor as `Worker.Worker`, and this is the same record for
   * the same reason: the sink is inside code that runs when the class is built, so
   * it is neither "no sink kind for this weakness" nor "unreachable because
   * nothing calls it".
   */
  private processInitializer(node: TsNode, className: string, fields: Set<string>): void {
    const qname = `${className}.${className}`;
    const id = `${this.rel}:${qname}:${line(node)}`;
    if (this.funcIds.has(id)) return;
    this.funcIds.add(id);
    const params = node.type === 'secondary_constructor' ? this.extractParams(node) : [];
    this.out.functions.push({
      id,
      file: this.rel,
      qname,
      name: className,
      kind: 'constructor',
      className,
      startLine: line(node),
      endLine: node.endPosition.row + 1,
      params,
      exported: true,
      async: false,
      decorators: [],
    });
    const block = node.namedChildren.find((child) => child.type === 'block');
    const locals = block ? this.collectLocals(block) : new Set<string>();
    for (const field of fields) locals.add(field);
    for (const param of params) locals.add(param.name);
    this.scopes.push({ funcId: id, locals });
    if (block) this.walk(block);
    this.scopes.pop();
  }

  /** The modifiers of a declaration, as written. */
  private modifierText(node: TsNode): string {
    const modifiers = node.namedChildren.find((child) => child.type === 'modifiers');
    return modifiers ? text(modifiers) : '';
  }

  /** A companion object's body, recorded under the class that holds it. */
  private processClassBody(node: TsNode, className: string, methods: FuncRec[]): void {
    const body = node.namedChildren.find((child) => child.type === 'class_body');
    if (!body) return;
    // A companion is not the object the JVM enters: its `main` needs `@JvmStatic`.
    this.typeScope.push('companion');
    for (const member of body.namedChildren) {
      if (member.type === 'function_declaration') {
        const rec = this.processFunction(member, { className, kind: 'method' });
        if (rec) methods.push(rec);
      } else if (member.type === 'property_declaration') {
        this.processField(member, className);
      } else if (member.type === 'class_declaration' || member.type === 'object_declaration') {
        this.processClass(member, className);
      }
    }
    this.typeScope.pop();
  }

  /** The type a `: Base()` specifier names, as written. */
  private baseName(specifier: TsNode): string | null {
    const invocation = specifier.namedChildren.find((child) => child.type === 'constructor_invocation');
    const target = invocation ?? specifier;
    const type = target.namedChildren.find((child) => child.type === 'user_type');
    if (type) return text(type);
    const navigation = target.namedChildren.find((child) => child.type === 'navigation_expression');
    return navigation ? this.chainText(navigation) : null;
  }

  /** A property initialiser is an assignment into the class key, at class scope. */
  private processField(node: TsNode, className: string): void {
    const declarator = node.namedChildren.find((child) => child.type === 'variable_declaration');
    const name = declarator?.namedChildren.find((child) => child.type === 'identifier');
    if (!name) return;
    const value = node.namedChildren.find(
      (child) => child.type !== 'variable_declaration' && child.type !== 'modifiers' && child.type !== 'getter' && child.type !== 'setter',
    );
    const rec: AssignRec = {
      func: `${this.rel}#${className}`,
      target: text(name),
      value: value ? this.collectRefs(value) : { refs: [], calls: [] },
      line: line(node),
    };
    if (value) this.noteConstructor(value, rec);
    this.out.assigns.push(rec);
  }

  private processFunction(node: TsNode, options: { className?: string; kind?: FuncKind }): FuncRec | null {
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
      kind: options.kind ?? 'function',
      className: options.className,
      startLine: line(node),
      endLine: node.endPosition.row + 1,
      params,
      exported: true,
      async: decorators.some((entry) => /^@Suspend\b/.test(entry)),
      decorators,
    };
    this.out.functions.push(rec);

    const body = node.namedChildren.find((child) => child.type === 'function_body');
    const locals = body ? this.collectLocals(body) : new Set<string>();
    for (const param of params) locals.add(param.name);
    this.scopes.push({ funcId: id, locals });
    if (body) {
      const block = body.namedChildren.find((child) => child.type === 'block');
      if (block) this.walk(block);
      else {
        // An expression body carries its calls the way a return does, including
        // the receiver of a chain: `= MessageDigest.getInstance("MD5").toString()`
        // has to record the inner call, which is the sink.
        const expression = body.namedChildren.find((child) => text(child) !== '=');
        if (expression) this.collectRefs(expression);
      }
    }
    this.recordLambdaCallbacks(node, id);
    this.scopes.pop();

    this.recordRoute(rec);
    this.recordMain(rec, this.firstParameterType(node));
    return rec;
  }

  /**
   * A handler is an entry point when a mapping annotation says so. The method's
   * own annotations decide it; the class's `@RequestMapping` supplies the prefix.
   */
  private recordRoute(fn: FuncRec): void {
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
    // `play.api` is Play's Scala API and `play.mvc` its Java API, which Kotlin uses.
    if (sources.some((source) => source.startsWith('play.api') || source.startsWith('play.mvc'))) return 'play';
    return 'java-web';
  }

  /**
   * `fun main(args: Array<String>)` and `fun main()` — the JVM entry with no framework.
   *
   * The argument-taking form is recorded as a `cli` source so the tracer treats
   * its `args` the way it treats `argv` everywhere else. The no-argument form is
   * recorded as a script start instead: at the top level the compiler generates
   * the JVM's static `main(args)` to call it, so the function is what runs first,
   * while the JVM passes nothing to it and there is no parameter to treat as
   * input. Dropping it made the process entry of a program written that way
   * invisible, and every sink inside it answered `unreachable` as soon as the
   * repository had any other entry.
   */
  private recordMain(fn: FuncRec, parameterType: string | null): void {
    if (fn.name !== 'main' || fn.params.length > 1) return;
    // A method named `main` on a class is an ordinary method: the JVM starts only
    // a top-level `main` or one on an `object`, and only when it takes the
    // argument array. Without these checks a class method nothing calls becomes an
    // entry point with attacker-controlled parameters.
    const scope = this.typeScope[this.typeScope.length - 1];
    if (fn.className !== undefined && scope === 'class') return;
    // A companion's `main` is static only when it is annotated; without
    // `@JvmStatic` the JVM has no entry to call. An `object`'s own `main` needs no
    // annotation: Kotlin generates the static one on the object's class.
    if (scope === 'companion' && !fn.decorators.some((entry) => /^@JvmStatic\b/.test(entry))) return;
    if (fn.params.length === 0) {
      // The no-argument form is the process entry at the top level only. For a
      // top-level `main` the compiler emits a `main(String[])` that calls it; for
      // one on an `object` it emits `main()` with no argument array, and
      // `java demo.Boot` answers "Main method not found".
      if (fn.className !== undefined) return;
      this.out.console.push({ line: fn.startLine, kind: 'script', handlerId: fn.id, detail: 'kotlin main()' });
      return;
    }
    if (!parameterType || !/^vararg\s+String$|^Array\s*</.test(parameterType)) return;
    const source: SourceRec = { func: fn.id, kind: 'cli', root: 'main(args: Array<String>)', line: fn.startLine };
    this.out.sources.push(source);
  }

  /** A lambda passed as an argument runs when its callee runs. */
  private recordLambdaCallbacks(node: TsNode, owner: string): void {
    const visit = (current: TsNode): void => {
      if (current.type === 'lambda_literal') {
        const id = this.processLambda(current);
        if (id) this.out.callbacks.push({ caller: owner, callee: id, line: line(current) });
      }
      for (const child of current.namedChildren) visit(child);
    };
    for (const child of node.namedChildren) visit(child);
  }

  private processLambda(node: TsNode): string | null {
    const start = line(node);
    const id = `${this.rel}:${this.enclosingQname() ?? '__lambda'}.<lambda@L${start}>:${start}`;
    if (this.funcIds.has(id)) return id;
    this.funcIds.add(id);
    const params: ParamRec[] = [];
    const parameters = node.namedChildren.find((child) => child.type === 'lambda_parameters');
    if (parameters) {
      let index = 0;
      for (const param of parameters.namedChildren) {
        const nameNode = param.type === 'variable_declaration' ? param.namedChildren.find((child) => child.type === 'identifier') : param;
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
      startLine: start,
      endLine: node.endPosition.row + 1,
      params,
      exported: false,
      async: false,
      decorators: [],
    });
    const locals = this.collectLocals(node);
    for (const param of params) locals.add(param.name);
    // A lambda with no declared parameters still receives one: `{ it }`.
    if (params.length === 0) locals.add('it');
    this.scopes.push({ funcId: id, locals });
    for (const child of node.namedChildren) {
      if (child.type === 'lambda_parameters') continue;
      this.walk(child);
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
      .filter((child) => child.type === 'annotation')
      .map((child) => text(child).replace(/\s+/g, ' '));
  }

  /** The first parameter's type as written, which is how `main`'s argument array is recognised. */
  private firstParameterType(node: TsNode): string | null {
    const list = node.namedChildren.find((child) => child.type === 'function_value_parameters');
    const parameter = list?.namedChildren.find((child) => child.type === 'parameter');
    if (!parameter) return null;
    // `fun main(vararg args: String)` writes the modifier on the parameter list, not
    // on the parameter, so looking at the parameter alone read a `vararg` main as a
    // one-string function and dropped the entry.
    const vararg = list?.namedChildren.some((child) => child.type === 'parameter_modifiers' && /\bvararg\b/.test(text(child)))
      || parameter.namedChildren.some((child) => child.type === 'parameter_modifiers' && /\bvararg\b/.test(text(child)));
    const type = parameter.namedChildren.find((child) => child.type === 'user_type' || child.type === 'nullable_type');
    const written = type ? text(type).replace(/\s+/g, '') : '';
    return vararg ? `vararg ${written}` : written;
  }

  private extractParams(node: TsNode): ParamRec[] {
    const params: ParamRec[] = [];
    const list = node.namedChildren.find((child) => child.type === 'function_value_parameters');
    if (!list) return params;
    let index = 0;
    for (const param of list.namedChildren) {
      if (param.type !== 'parameter') continue;
      const nameNode = param.namedChildren.find((child) => child.type === 'identifier');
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
      case 'this_expression':
        return 'this';
      case 'super_expression':
        return 'super';
      case 'navigation_expression': {
        const object = node.namedChildren[0];
        const name = node.namedChildren[node.namedChildren.length - 1];
        if (!object || !name || object === name) return null;
        const base = this.chainText(object);
        return base === null ? text(name) : `${base}.${text(name)}`;
      }
      case 'call_expression': {
        const callee = this.calleeOf(node);
        return callee ? this.chainText(callee) : null;
      }
      case 'index_expression': {
        const base = node.namedChildren[0];
        if (!base) return null;
        const chain = this.chainText(base);
        return chain === null ? null : `${chain}[...]`;
      }
      case 'parenthesized_expression': {
        const inner = node.namedChildren[0];
        return inner ? this.chainText(inner) : null;
      }
      case 'as_expression': {
        const value = node.childForFieldName('left') ?? node.namedChildren[0];
        return value ? this.chainText(value) : null;
      }
      case 'unary_expression': {
        const argument = node.childForFieldName('argument');
        return argument ? this.chainText(argument) : null;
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
    const kind: ControlRec['kind'] = node.type === 'try_expression' ? 'try' : node.type === 'if_expression' ? 'branch' : 'loop';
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
          if (isBooleanLiteral(current)) return;
          push(text(current));
          return;
        case 'navigation_expression':
        case 'index_expression': {
          const chain = this.chainText(current);
          if (chain !== null) {
            push(chain);
            return;
          }
          for (const child of current.namedChildren) visit(child);
          return;
        }
        case 'call_expression': {
          const rec = this.recordCall(current);
          if (rec) calls.push(rec.id);
          // The receiver of a call is still a reference: `request.getParameter(x)`
          // reads `request`, and a field read after a call is still a read.
          const callee = this.calleeOf(current);
          if (!callee) return;
          if (callee.type === 'identifier' || callee.type === 'this_expression') {
            const chain = this.chainText(callee);
            if (chain !== null && !(callee.type === 'identifier' && looksLikeTypeName(chain))) push(chain);
            return;
          }
          if (callee.type === 'navigation_expression') {
            const object = callee.namedChildren[0];
            // `MessageDigest.getInstance("MD5").toString()`: the inner call is the
            // one the sink table reads, so the receiver is walked rather than
            // reduced to a name.
            if (object?.type === 'call_expression') {
              visit(object);
              return;
            }
            const chain = object ? this.chainText(object) : null;
            if (chain === null) return;
            push(chain);
            return;
          }
          visit(callee);
          return;
        }
        case 'string_literal':
        case 'multiline_string_literal': {
          // `"$cmd"` is a concatenation of the literal and the expression.
          for (const child of current.namedChildren) {
            if (child.type !== 'interpolation') continue;
            built = true;
            for (const inner of child.namedChildren) visit(inner);
          }
          // The grammar reads `${expr}` as an interpolation node and drops a bare
          // `$name` into adjacent text tokens, so the simple form is recovered
          // from the literal's own text. A `$` that is not escaped and not
          // followed by `{` starts an interpolation in Kotlin — an unescaped `$`
          // anywhere else is a compile error — so this reads the name the grammar
          // left behind rather than guessing at one.
          const bare = /(^|[^\\])\$([A-Za-z_][A-Za-z0-9_]*)/g;
          for (const match of text(current).matchAll(bare)) {
            const name = match[2];
            if (!name) continue;
            built = true;
            push(name);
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
        case 'lambda_literal': {
          this.processLambda(current);
          return;
        }
        case 'number_literal':
        case 'character_literal':
        case 'string_content':
        case 'escape_sequence':
        case 'null':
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

  /** The callee of a call: the first child that is not its argument list or a lambda. */
  private calleeOf(node: TsNode): TsNode | null {
    for (const child of node.namedChildren) {
      if (child.type === 'value_arguments' || child.type === 'annotated_lambda' || child.type === 'type_arguments') continue;
      return child;
    }
    return null;
  }

  private argumentNodes(node: TsNode): TsNode[] {
    const list = node.namedChildren.find((child) => child.type === 'value_arguments');
    const out: TsNode[] = [];
    if (list) {
      for (const argument of list.namedChildren) {
        if (argument.type === 'value_argument') {
          const inner = argument.namedChildren.find((child) => child.type !== 'comment');
          if (inner) out.push(inner);
        }
      }
    }
    const trailing = node.namedChildren.find((child) => child.type === 'annotated_lambda' || child.type === 'lambda_literal');
    if (trailing) {
      const lambda = trailing.type === 'lambda_literal' ? trailing : trailing.namedChildren.find((child) => child.type === 'lambda_literal');
      if (lambda) out.push(lambda);
    }
    return out;
  }

  private recordCall(node: TsNode): CallRec | null {
    const already = this.callAt.get(node.id);
    if (already) return already;
    const calleeNode = this.calleeOf(node);
    if (!calleeNode) return null;
    const base = this.chainText(calleeNode);
    if (base === null) return null;
    // Kotlin has no `new`: `ProcessBuilder(cmd)` is a constructor call, and the
    // sink table keys on the type name, so it is recorded the way Java records
    // `new ProcessBuilder(cmd)`.
    const constructor = calleeNode.type === 'identifier' && looksLikeTypeName(base);
    const calleeText = constructor ? `new ${base}` : base;
    const parts = calleeText.split('.');
    const prop = constructor ? null : parts.length > 1 ? (parts[parts.length - 1] ?? null) : null;
    const root = constructor ? calleeText : parts.length > 1 ? parts.slice(0, -1).join('.') : calleeText;
    let argNodes = this.argumentNodes(node);
    if (!constructor && calleeNode.type === 'navigation_expression') {
      const receiver = calleeNode.namedChildren[0];
      if (receiver?.type === 'call_expression') {
        // The receiver is a call of its own. `FileOutputStream(x).use { … }` puts
        // the sink in the receiver, and `new ProcessBuilder(cmd).start()` puts
        // the value there, so it is recorded and its arguments are inherited when
        // this call has none.
        this.recordCall(receiver);
        if (argNodes.length === 0) argNodes = this.argumentNodes(receiver);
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
      source: isSourceCall('kt', calleeText) || undefined,
    };
    this.out.calls.push(rec);
    this.callAt.set(node.id, rec);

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
      dynamic: argNodes.some((arg) => this.isDynamicArg(arg)),
    });
    return rec;
  }

  /**
   * Whether an argument could carry a value from outside.
   *
   * A string template is a literal node and a concatenation at the same time:
   * `"SELECT … '$name'"` is not a constant, and treating it as one is how a
   * written injection reads as a fixed query. The `$` test is the same one the
   * reference collector uses.
   */
  private isDynamicArg(node: TsNode): boolean {
    if (isBooleanLiteral(node)) return false;
    if (!LITERALS.has(node.type)) return true;
    if (node.type === 'string_literal' || node.type === 'multiline_string_literal') {
      return /(^|[^\\])\$/.test(text(node));
    }
    return false;
  }

  /**
   * A weak-algorithm sink whose algorithm is a literal that is not weak is the
   * fix, not the bug; the rule itself is shared with Java and Scala.
   */
  private sinkApplies(sink: SinkMatch, argNodes: TsNode[]): boolean {
    if (sink.kind !== 'weak_crypto') return true;
    const algorithm = argNodes[0];
    const literal = algorithm?.type === 'string_literal' ? unquote(text(algorithm)) : null;
    return weakAlgorithmNamed(literal);
  }
}

export async function parseKotlinFile(rel: string, source: string): Promise<ParsedFile> {
  const extractor = new KotlinExtractor(rel, source);
  return extractor.parse();
}
