/**
 * Scala extractor.
 *
 * Same contract as the Java, Kotlin, Go and PHP ones, and the same JVM model
 * behind it: package-qualified types, Spring and Jakarta annotations, servlet
 * and Play controller bases, a class-owned `this.field`, the shared weak-crypto
 * literal rule. `./jvm.ts` holds those decisions because all three JVM languages
 * need the same answers.
 *
 * What is Scala's own, and therefore here:
 *
 * - **An `object` is a type with static members.** `object Boot { def main }` and
 *   `class Svc` are both declarations whose members are named `Type.member`, so
 *   both go through the same class walk.
 * - **`def` ends with `=`, not with a body in braces.** Scala 3 allows
 *   significant indentation, so the grammar gives an `indented_block` where
 *   Scala 2 gives a `block`; both are walked as a statement sequence.
 * - **`s"…$name"` is a concatenation.** An interpolated string carrying an
 *   expression is marked `built`, the way Java's `+` is. Reading it as a constant
 *   would clear a SQL injection that the source plainly builds.
 * - **`case class` and `case object` declare types too**, and a `case` clause is a
 *   branch, so a sink under a `match` is not behind a straight line.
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
  ImportName,
  ParamRec,
  ParsedFile,
  RefSet,
  SourceRec,
} from '../types.js';

const LITERALS = new Set(['string', 'integer_literal', 'floating_point_literal', 'character_literal', 'boolean_literal', 'null']);

const TYPE_DEFINITIONS = new Set(['class_definition', 'object_definition', 'trait_definition', 'enum_definition']);

/** The node types that name a type in a `new` expression, bare or qualified. */
const TYPE_REFERENCES = new Set(['type_identifier', 'generic_type', 'stable_type_identifier']);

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

export class ScalaExtractor {
  private readonly out: ParsedFile;
  private readonly scopes: Scope[] = [];
  private matcherFn: ((callee: string, root: string, prop: string | null) => SinkMatch | null) | null = null;
  private readonly funcIds = new Set<string>();
  /** Calls already recorded, by tree-sitter node id: one site, one record. */
  private readonly callAt = new Map<number, CallRec>();
  private classPrefix: string | null = null;
  private readonly classFields: Array<{ className: string; names: Set<string> }> = [];
  /** True for each enclosing `object` definition: only an object's `main` is a JVM entry. */
  private readonly objectScope: boolean[] = [];

  constructor(
    private readonly rel: string,
    private readonly source: string,
  ) {
    this.out = {
      path: rel,
      lang: 'scala',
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
    this.matcherFn ??= createSinkMatcher({ lang: 'scala', imports: this.out.imports });
    return this.matcherFn(callee, root, prop);
  }

  async parse(): Promise<ParsedFile> {
    const parser = await getParser('scala');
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
        case 'val_definition':
        case 'var_definition': {
          const pattern = node.childForFieldName('pattern');
          if (pattern) {
            if (pattern.type === 'identifier') locals.add(text(pattern));
            for (const child of pattern.namedChildren) {
              if (child.type === 'identifier') locals.add(text(child));
            }
          }
          const value = node.childForFieldName('value');
          if (value) visit(value);
          return;
        }
        case 'parameter': {
          const name = node.childForFieldName('name');
          if (name) locals.add(text(name));
          return;
        }
        case 'class_parameter': {
          const name = node.childForFieldName('name');
          if (name) locals.add(text(name));
          return;
        }
        case 'function_definition':
        case 'function_declaration': {
          // A nested definition's names are not this scope's.
          const name = node.childForFieldName('name');
          if (name) locals.add(text(name));
          return;
        }
        case 'import_declaration':
        case 'package_clause':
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
      case 'package_clause': {
        const name = node.childForFieldName('name');
        if (name) this.out.pkg = text(name);
        return;
      }
      case 'import_declaration':
        this.recordImport(node);
        return;
      case 'class_definition':
      case 'object_definition':
      case 'trait_definition':
      case 'enum_definition':
        this.processType(node, undefined);
        return;
      case 'function_definition':
        this.processFunction(node, {});
        return;
      case 'function_declaration':
        // A trait's abstract member: a name the resolver may bind a call to, with
        // no body to walk.
        this.processFunction(node, {});
        return;
      case 'extension_definition':
        for (const child of node.namedChildren) this.walk(child);
        return;
      case 'given_definition': {
        const body = node.childForFieldName('body');
        if (body) this.collectRefs(body);
        return;
      }
      case 'block':
      case 'indented_block': {
        this.recordSequence(node);
        for (const child of node.namedChildren) this.walk(child);
        return;
      }
      case 'if_expression':
      case 'for_expression':
      case 'while_expression':
      case 'try_expression':
      case 'match_expression': {
        this.recordBranch(node);
        for (const child of node.namedChildren) this.walk(child);
        return;
      }
      case 'val_definition':
      case 'var_definition': {
        this.pushDefinition(node);
        return;
      }
      case 'assignment': {
        const left = node.childForFieldName('left');
        const right = node.childForFieldName('right');
        if (left && right) this.pushAssignment(left, right, node);
        return;
      }
      case 'return_expression': {
        const valueNode = node.namedChildren.find((child) => text(child) !== 'return');
        const value = valueNode ? this.collectRefs(valueNode) : { refs: [], calls: [] };
        this.out.returns.push({ func: this.currentFunc(), value, line: line(node) });
        return;
      }
      case 'call_expression':
      case 'instance_expression': {
        // Reached from a condition, a match guard or an argument position rather
        // than from a statement: `if (launch(cmd))` is a call.
        this.recordCall(node);
        return;
      }
      default:
        for (const child of node.namedChildren) this.walk(child);
    }
  }


  private pushDefinition(node: TsNode): void {
    const pattern = node.childForFieldName('pattern');
    if (!pattern) return;
    const value = node.childForFieldName('value');
    const refs = value ? this.collectRefs(value) : { refs: [], calls: [] };
    const names = pattern.type === 'identifier' ? [text(pattern)] : pattern.namedChildren.filter((child) => child.type === 'identifier').map(text);
    for (const name of names) {
      const rec: AssignRec = { func: this.currentFunc(), target: name, value: refs, line: line(node) };
      if (value) this.noteConstructor(value, rec);
      this.out.assigns.push(rec);
    }
  }

  private pushAssignment(left: TsNode, right: TsNode, node: TsNode): void {
    const chain = this.chainText(left);
    const value = this.collectRefs(right);
    const owner = chain ? this.keyOwner(chain) : this.currentFunc();
    const target = chain === null ? text(left).slice(0, 60) : chain.replace(/^this\./, '');
    const rec: AssignRec = { func: owner, target, value, line: line(node) };
    this.noteConstructor(right, rec);
    this.out.assigns.push(rec);
  }

  private noteConstructor(value: TsNode, rec: AssignRec): void {
    if (value.type !== 'instance_expression') return;
    const type = value.namedChildren.find((child) => child.type === 'type_identifier' || child.type === 'generic_type');
    if (type) rec.ctor = text(type).replace(/\[.*$/, '');
  }

  private recordImport(node: TsNode): void {
    // The anonymous `.` tokens carry the same `path` field as the names, so only
    // the named children join the dotted name.
    const named = new Set(node.namedChildren.map((child) => child.id));
    const path: string[] = [];
    for (let i = 0; i < node.childCount; i++) {
      const child = node.children[i];
      if (!child || !named.has(child.id)) continue;
      if (node.fieldNameForChild(i) !== 'path') continue;
      path.push(text(child));
    }
    const base = path.join('.');
    if (base === '') return;
    const names: ImportName[] = [];
    let namespace: string | undefined;
    const selectors = node.namedChildren.find((child) => child.type === 'namespace_selectors');
    const wildcard = node.namedChildren.find((child) => child.type === 'namespace_wildcard');
    if (wildcard) {
      names.push({ imported: '*', local: '*' });
      namespace = base;
    } else if (selectors) {
      for (const selector of selectors.namedChildren) {
        if (selector.type === 'identifier') names.push({ imported: text(selector), local: text(selector) });
        else if (selector.type === 'arrow_renamed_identifier') {
          const name = selector.childForFieldName('name');
          const alias = selector.childForFieldName('alias');
          if (name) names.push({ imported: text(name), local: alias ? text(alias) : text(name) });
        } else if (selector.type === 'namespace_wildcard') {
          names.push({ imported: '*', local: '*' });
          namespace = base;
        }
      }
    } else {
      const last = base.split('.').pop() ?? base;
      names.push({ imported: last, local: last });
    }
    if (names.length === 0) return;
    // Scala writes the imported member as part of the path; the graph's package
    // convention is the same one Java uses, so a class import keeps its package
    // as `source` and its simple name as the name.
    const isMember = !wildcard && !selectors;
    this.out.imports.push({
      source: isMember ? base.split('.').slice(0, -1).join('.') : base,
      names,
      ...(namespace ? { namespace } : {}),
      line: line(node),
    });
    this.matcherFn = null;
  }

  private processType(node: TsNode, enclosing?: string): void {
    const nameNode = node.childForFieldName('name');
    const name = nameNode ? text(nameNode) : `<type@L${line(node)}>`;
    const bases: string[] = [];
    const extend = node.namedChildren.find((child) => child.type === 'extends_clause');
    for (const type of extend?.namedChildren ?? []) {
      if (type.type === 'type_identifier' || type.type === 'generic_type') bases.push(text(type).replace(/\[.*$/, ''));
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

    const body = node.childForFieldName('body') ?? node.namedChildren.find((child) => child.type === 'template_body');
    const fieldNames = new Set<string>();
    for (const member of body?.namedChildren ?? []) {
      if (member.type !== 'val_definition' && member.type !== 'var_definition') continue;
      const pattern = member.childForFieldName('pattern');
      if (!pattern) continue;
      for (const child of pattern.type === 'identifier' ? [pattern] : pattern.namedChildren) {
        if (child.type === 'identifier') fieldNames.add(text(child));
      }
    }
    const parameters = node.namedChildren.find((child) => child.type === 'class_parameters');
    for (const entry of parameters?.namedChildren ?? []) {
      if (entry.type !== 'class_parameter') continue;
      const entryName = entry.childForFieldName('name');
      if (entryName) fieldNames.add(text(entryName));
    }
    this.classFields.push({ className: name, names: fieldNames });

    const methods: FuncRec[] = [];
    const privateNames = new Set<string>();
    const statements: TsNode[] = [];
    this.objectScope.push(node.type === 'object_definition');
    for (const member of body?.namedChildren ?? []) {
      if (member.type === 'function_definition' || member.type === 'function_declaration') {
        const rec = this.processFunction(member, { className: name, kind: 'method' });
        if (rec) methods.push(rec);
        if (/\bprivate\b/.test(this.modifierText(member))) privateNames.add(rec?.name ?? '');
      } else if (member.type === 'val_definition' || member.type === 'var_definition') {
        this.processField(member, name);
      } else if (TYPE_DEFINITIONS.has(member.type)) {
        this.processType(member, name);
      } else if (member.type !== 'annotation' && member.type !== 'comment') {
        // A bare statement in a template body is the primary constructor's body in
        // Scala. Dropping it leaves its sinks unrecorded, and the tracer then
        // explains the line as "no sink kind for this weakness", which is not true.
        statements.push(member);
      }
    }
    if (statements.length > 0) this.processConstructorBody(statements, name, fieldNames);
    this.out.routes.push(...servletRoutes(name, bases, methods, annotations));
    if (this.framework() === 'play') this.out.routes.push(...playRoutes(name, bases, methods, privateNames));
    this.objectScope.pop();
    this.classFields.pop();
    this.classPrefix = previousPrefix;
  }

  /**
   * Statements in a template body, recorded as the class's constructor.
   *
   * Java records a constructor as `Worker.Worker`; this is the same record, so a
   * sink in code that runs at construction is reported by reachability instead of
   * being invisible.
   */
  private processConstructorBody(statements: TsNode[], className: string, fields: Set<string>): void {
    const qname = `${className}.${className}`;
    const first = statements[0];
    if (!first) return;
    const id = `${this.rel}:${qname}:${line(first)}`;
    if (this.funcIds.has(id)) return;
    this.funcIds.add(id);
    this.out.functions.push({
      id,
      file: this.rel,
      qname,
      name: className,
      kind: 'constructor',
      className,
      startLine: line(first),
      endLine: statements[statements.length - 1]?.endPosition.row ? (statements[statements.length - 1]?.endPosition.row ?? 0) + 1 : line(first),
      params: [],
      exported: true,
      async: false,
      decorators: [],
    });
    const locals = new Set<string>(fields);
    for (const statement of statements) {
      for (const name of this.collectLocals(statement)) locals.add(name);
    }
    this.scopes.push({ funcId: id, locals });
    for (const statement of statements) this.walk(statement);
    this.scopes.pop();
  }

  /** The modifiers of a declaration, as written. */
  private modifierText(node: TsNode): string {
    const modifiers = node.namedChildren.find((child) => child.type === 'modifiers');
    return modifiers ? text(modifiers) : '';
  }

  private processField(node: TsNode, className: string): void {
    const pattern = node.childForFieldName('pattern');
    const value = node.childForFieldName('value');
    if (!pattern) return;
    const refs = value ? this.collectRefs(value) : { refs: [], calls: [] };
    const names = pattern.type === 'identifier' ? [text(pattern)] : pattern.namedChildren.filter((child) => child.type === 'identifier').map(text);
    for (const name of names) {
      const rec: AssignRec = { func: `${this.rel}#${className}`, target: name, value: refs, line: line(node) };
      if (value) this.noteConstructor(value, rec);
      this.out.assigns.push(rec);
    }
  }

  private processFunction(node: TsNode, options: { className?: string; kind?: FuncKind }): FuncRec | null {
    const nameNode = node.childForFieldName('name');
    const name = nameNode ? text(nameNode) : `<anon@L${line(node)}>`;
    const qname = options.className ? `${options.className}.${name}` : name;
    const id = `${this.rel}:${qname}:${line(node)}`;
    if (this.funcIds.has(id)) return this.out.functions.find((entry) => entry.id === id) ?? null;
    this.funcIds.add(id);

    const params = this.extractParams(node);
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
      async: false,
      decorators: this.annotationsOf(node),
    };
    this.out.functions.push(rec);

    const body = node.childForFieldName('body');
    const locals = body ? this.collectLocals(body) : new Set<string>();
    for (const param of params) locals.add(param.name);
    // An extension method's receiver is a parameter of the extension, not of the
    // `def`, and it carries the value the body reads.
    if (node.parent?.type === 'extension_definition') {
      const receiver = node.parent.namedChildren.find((child) => child.type === 'parameters');
      for (const entry of receiver?.namedChildren ?? []) {
        const entryName = entry.childForFieldName('name');
        if (entryName) locals.add(text(entryName));
      }
    }
    this.scopes.push({ funcId: id, locals });
    if (body) {
      if (body.type === 'block' || body.type === 'indented_block') this.walk(body);
      // An expression body carries its calls the way a return does, including the
      // receiver of a chain: `= MessageDigest.getInstance("MD5").toString()` has
      // to record the inner call, which is the sink.
      else this.collectRefs(body);
    }
    this.recordLambdaCallbacks(node, id);
    this.scopes.pop();

    this.recordRoute(rec);
    this.recordMain(rec, this.firstParameterType(node));
    return rec;
  }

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
    if (sources.some((source) => source.startsWith('play.api') || source.startsWith('play.mvc'))) return 'play';
    return 'java-web';
  }

  /**
   * `def main(args: Array[String]): Unit` and Scala 3's `@main def run(...)` — the
   * JVM entry with no framework.
   *
   * Both are recorded as a `cli` source so the tracer treats their parameters the
   * way it treats `argv` everywhere else: the annotation is how Scala 3 replaces
   * the `main` method, and the class the compiler generates parses the command
   * line into the method's own parameters. The annotation is legal at the top
   * level and in a statically accessible object, which is the same placement the
   * `def main` form takes. Reading only `def main` left the entry
   * of a program written either way invisible, and every sink inside it answered
   * `unreachable` as soon as the repository had another entry to compare against.
   */
  private recordMain(fn: FuncRec, parameterType: string | null): void {
    const inObject = this.objectScope[this.objectScope.length - 1] === true;
    // `@main` can have any name, so it is checked before the name and arity of
    // the `def main` form. It is legal at the top level and inside a statically
    // accessible object, and not on a class or trait member.
    if (fn.decorators.some((entry) => /^@main\b/.test(entry))) {
      if (fn.className !== undefined && !inObject) return;
      const annotated: SourceRec = { func: fn.id, kind: 'cli', root: `@main def ${fn.name}`, line: fn.startLine };
      this.out.sources.push(annotated);
      return;
    }
    if (fn.name !== 'main' || fn.params.length !== 1) return;
    // The JVM starts only a `main` on an `object` (or a top-level one in Scala 3)
    // that takes the argument array. A method named `main` on a class is an
    // ordinary method, and treating it as an entry makes its parameter attacker
    // input.
    if (fn.className !== undefined && !inObject) return;
    if (!parameterType || !/^vararg\s+String$|^Array\[|^Array$/.test(parameterType)) return;
    const source: SourceRec = { func: fn.id, kind: 'cli', root: 'main(args: Array[String])', line: fn.startLine };
    this.out.sources.push(source);
  }

  private recordLambdaCallbacks(node: TsNode, owner: string): void {
    const visit = (current: TsNode): void => {
      if (current.type === 'lambda_expression') {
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
    const parameters = node.childForFieldName('parameters');
    if (parameters) {
      let index = 0;
      const entries = parameters.type === 'identifier' ? [parameters] : parameters.namedChildren;
      for (const entry of entries) {
        const nameNode = entry.type === 'identifier' ? entry : entry.childForFieldName('name');
        if (!nameNode) continue;
        params.push({ name: text(nameNode), index, line: line(entry) });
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
    // A lambda written `{ x => … }` or `x => …` binds its own name; one written
    // with `_` per argument binds none.
    if (params.length === 0) locals.add('_');
    this.scopes.push({ funcId: id, locals });
    for (const child of node.namedChildren) {
      if (child.type === 'identifier' || child.type === 'parameters') continue;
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
    const out: string[] = [];
    for (const child of node.namedChildren) {
      if (child.type === 'annotation') out.push(text(child).replace(/\s+/g, ' '));
    }
    return out;
  }

  /** The first parameter's type as written, which is how `main`'s argument array is recognised. */
  private firstParameterType(node: TsNode): string | null {
    const list = node.childForFieldName('parameters');
    const parameter = list?.namedChildren.find((child) => child.type === 'parameter');
    if (!parameter) return null;
    const type = parameter.childForFieldName('type') ?? parameter.namedChildren.find((child) => child.type === 'generic_type' || child.type === 'type_identifier');
    return type ? text(type).replace(/\s+/g, '') : null;
  }

  private extractParams(node: TsNode): ParamRec[] {
    const params: ParamRec[] = [];
    const list = node.childForFieldName('parameters');
    if (!list) return params;
    let index = 0;
    for (const param of list.namedChildren) {
      if (param.type !== 'parameter') continue;
      const nameNode = param.childForFieldName('name');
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
      case 'this':
        return 'this';
      case 'super':
        return 'super';
      case 'field_expression': {
        const value = node.childForFieldName('value');
        const field = node.childForFieldName('field');
        if (!value || !field) return null;
        const base = this.chainText(value);
        return base === null ? text(field) : `${base}.${text(field)}`;
      }
      case 'call_expression': {
        const fn = node.childForFieldName('function');
        return fn ? this.chainText(fn) : null;
      }
      case 'instance_expression': {
        const type = this.constructedType(node);
        return type ? `new ${type}` : null;
      }
      case 'parenthesized_expression': {
        const inner = node.namedChildren[0];
        return inner ? this.chainText(inner) : null;
      }
      case 'ascription_expression': {
        const value = node.childForFieldName('value') ?? node.namedChildren[0];
        return value ? this.chainText(value) : null;
      }
      default:
        return null;
    }
  }

  /**
   * The simple name of the type `new X(...)` constructs.
   *
   * The sink table keys on the type's own name, and Scala writes a JVM type
   * either bare or fully qualified — `new java.io.FileOutputStream(target)` is
   * the same call as `new FileOutputStream(target)`.
   */
  private constructedType(node: TsNode): string | null {
    const type = node.namedChildren.find((child) => TYPE_REFERENCES.has(child.type));
    if (!type) return null;
    const name = text(type).replace(/\[.*$/, '');
    return name.split('.').pop() ?? name;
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
      if (child.type !== 'block' && child.type !== 'indented_block') continue;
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
        case 'field_expression': {
          // `MessageDigest.getInstance("MD5").toString` is a field read on a
          // call: the call is the sink, so it is recorded before the chain is
          // pushed as a reference.
          const receiver = current.childForFieldName('value');
          if (receiver?.type === 'call_expression' || receiver?.type === 'instance_expression') visit(receiver);
          const chain = this.chainText(current);
          if (chain !== null) {
            push(chain);
            return;
          }
          for (const child of current.namedChildren) visit(child);
          return;
        }
        case 'call_expression':
        case 'instance_expression': {
          const rec = this.recordCall(current);
          if (rec) calls.push(rec.id);
          const fn = current.type === 'instance_expression' ? null : current.childForFieldName('function');
          if (!fn) return;
          if (fn.type === 'identifier') {
            // `Array("sh", "-c", x)` is a constructor call, not a read of a value
            // named `Array`: pushing it would taint the call from whatever local
            // happens to share the spelling.
            if (!looksLikeTypeName(text(fn))) push(text(fn));
            return;
          }
          if (fn.type === 'field_expression') {
            const receiver = fn.childForFieldName('value');
            if (!receiver || receiver.type === 'call_expression' || receiver.type === 'instance_expression') return;
            const chain = this.chainText(receiver);
            if (chain !== null) push(chain);
            return;
          }
          visit(fn);
          return;
        }
        case 'string':
          return;
        case 'interpolated_string_expression': {
          // `s"…${expr}…"` is a concatenation, and `$name` is read the same way:
          // both reach the string through an `interpolation` node. A plain `s"`
          // with no interpolation at all is a constant, but it still arrives as
          // this node type, so only the presence of one marks the value `built`.
          const hasInterpolation = current.text.includes('$');
          if (hasInterpolation) built = true;
          for (const child of current.namedChildren) {
            // The `s` of `s"…"` is a child with the `interpolator` field. It names
            // a method on StringContext, so reading it as a reference to a local
            // called `s` would hand this string a taint it does not have.
            if (child.type === 'identifier') continue;
            visit(child);
          }
          return;
        }
        case 'infix_expression': {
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
        case 'integer_literal':
        case 'floating_point_literal':
        case 'character_literal':
        case 'boolean_literal':
        case 'null':
        case 'comment':
        case 'type_identifier':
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

  private argumentNodes(node: TsNode): TsNode[] {
    const list = node.childForFieldName('arguments') ?? node.namedChildren.find((child) => child.type === 'arguments');
    if (!list) return [];
    return list.namedChildren.filter((child) => child.type !== 'comment');
  }

  private recordCall(node: TsNode): CallRec | null {
    const already = this.callAt.get(node.id);
    if (already) return already;
    const isNew = node.type === 'instance_expression';
    const fn = isNew ? null : node.childForFieldName('function');
    const base = isNew
      ? (() => {
          const type = this.constructedType(node);
          return type ? `new ${type}` : null;
        })()
      : fn
        ? this.chainText(fn)
        : null;
    if (base === null) return null;
    let calleeText = base;
    let argNodes = this.argumentNodes(node);
    if (!isNew && fn?.type === 'field_expression') {
      const receiver = fn.childForFieldName('value');
      if (receiver?.type === 'instance_expression' || receiver?.type === 'call_expression') {
        // The receiver is a call of its own, and the sink may be there rather than
        // here: `new FileOutputStream(x).use { … }` is written the same way in
        // Scala as in Kotlin.
        this.recordCall(receiver);
        if (argNodes.length === 0) argNodes = this.argumentNodes(receiver);
        if (receiver.type === 'instance_expression') {
          // `new Worker(cmd).run()` chains a method on a value the repository
          // constructs. Naming the call `new Worker.run` leaves the resolver a
          // receiver it cannot find; the type the creation names is the same
          // evidence, in the shape the method lookup already reads.
          const type = this.constructedType(receiver);
          const method = base.split('.').pop() ?? null;
          if (type && method) calleeText = `${type}.${method}`;
        }
      }
    }
    const parts = calleeText.split('.');
    const prop = isNew ? null : parts.length > 1 ? (parts[parts.length - 1] ?? null) : null;
    const root = isNew ? calleeText : parts.length > 1 ? parts.slice(0, -1).join('.') : calleeText;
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
      source: isSourceCall('scala', calleeText) || undefined,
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
      dynamic: argNodes.some((arg) => !LITERALS.has(arg.type)),
    });
    return rec;
  }

  private sinkApplies(sink: SinkMatch, argNodes: TsNode[]): boolean {
    if (sink.kind !== 'weak_crypto') return true;
    const algorithm = argNodes[0];
    const literal = algorithm?.type === 'string' ? unquote(text(algorithm)) : null;
    return weakAlgorithmNamed(literal);
  }
}

export async function parseScalaFile(rel: string, source: string): Promise<ParsedFile> {
  const extractor = new ScalaExtractor(rel, source);
  return extractor.parse();
}
