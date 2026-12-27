/**
 * TypeScript / JavaScript extractor.
 *
 * One pass over the tree-sitter AST produces the per-file record the rest of
 * the graph consumes: functions with their parameters, calls with the symbols
 * in each argument, assignments, returns, sinks, and framework route
 * registrations. Symbol references are frozen to a fully qualified key
 * (`<functionId>::req.query.cmd`) here, so nothing downstream needs to think
 * about scope again.
 */

import { createSinkMatcher, type SinkMatch } from '../sinks.js';
import { isProcessSource, isSourceCall } from '../sources.js';
import { containsNodeType, getParser, hasErrorDeep, type TsNode } from '../languages.js';
import type {
  AssignRec,
  CallRec,
  ClassRec,
  ControlRec,
  FuncKind,
  FuncRec,
  ImportRec,
  Lang,
  ParamRec,
  ParsedFile,
  RefSet,
  ReturnRec,
  RouteRec,
  SinkRec,
} from '../types.js';

/** Node types that build a function value in TypeScript and JavaScript. */
const CLOSURE_NODES: ReadonlySet<string> = new Set(['arrow_function', 'function_expression', 'function']);

const VERBS = new Set(['get', 'post', 'put', 'patch', 'delete', 'del', 'all', 'use', 'options', 'head', 'any', 'route', 'on']);
const ROUTERISH = new Set(['app', 'router', 'routes', 'api', 'server', 'fastify', 'hono', 'route', 'appApi']);
const GLOBAL_SOURCE_ROOTS = ['process.argv', 'process.stdin', 'process.env'];

interface Scope {
  funcId: string;
  locals: Set<string>;
}

interface FunctionOptions {
  name?: string;
  className?: string;
  parentQname?: string;
  exported?: boolean;
  kind?: FuncKind;
}

function line(node: TsNode): number {
  return node.startPosition.row + 1;
}

function text(node: TsNode): string {
  return node.text;
}

function unquote(raw: string): string {
  return raw.replace(/^['"`]|['"`]$/g, '');
}

export class TsExtractor {
  private readonly out: ParsedFile;
  private readonly scopes: Scope[] = [];
  private matcherFn: ((callee: string, root: string, prop: string | null) => SinkMatch | null) | null = null;
  private readonly routerVars = new Set<string>();
  private readonly funcIds = new Set<string>();
  /** Null until something needs it; invalidated whenever an import arrives. */
  private frameworkCache: string | null = null;
  private anonCounter = 0;

  constructor(
    private readonly rel: string,
    private readonly source: string,
    private readonly lang: Lang,
  ) {
    this.out = {
      path: rel,
      lang,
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

  /**
   * Framework detection reads the file's imports, which arrive during the walk,
   * so it is computed on demand and invalidated by `recordImport`. Computing it
   * in the constructor left `nestjs` permanently undetected.
   */
  private framework(): string {
    this.frameworkCache ??= this.detectFramework();
    return this.frameworkCache;
  }

  private detectFramework(): string {
    for (const imp of this.out.imports) {
      if (imp.source === 'express') return 'express';
      if (imp.source === 'fastify') return 'fastify';
      if (imp.source === 'hono' || imp.source.endsWith('/hono')) return 'hono';
      if (imp.source === 'koa' || imp.source.startsWith('@koa/')) return 'koa';
      if (imp.source.startsWith('@nestjs/common') || imp.source.startsWith('@nestjs/core')) return 'nestjs';
    }
    // Imports are recorded lazily during the walk, so fall back to the source
    // text: route registration is unmistakable even without the import line.
    if (/\bfrom\s+['"]express['"]|\brequire\(['"]express['"]\)/.test(this.source)) return 'express';
    if (/\bfrom\s+['"]fastify['"]|\brequire\(['"]fastify['"]\)/.test(this.source)) return 'fastify';
    if (/\bfrom\s+['"]hono['"]/.test(this.source)) return 'hono';
    return 'unknown';
  }

  /** Rebuilt after every import so sink matching sees the file's own bindings. */
  private matcher(callee: string, root: string, prop: string | null): SinkMatch | null {
    this.matcherFn ??= createSinkMatcher({ lang: this.lang, imports: this.out.imports });
    return this.matcherFn(callee, root, prop);
  }

  private noteRouterVars(): void {
    const re = /\b([A-Za-z_$][\w$]*)\s*=\s*(?:new\s+)?(?:express|Router|Fastify|fastify|Hono|Koa)\s*\(/g;
    for (const match of this.source.matchAll(re)) {
      const name = match[1];
      if (name) this.routerVars.add(name);
    }
    for (const match of this.source.matchAll(/express\.Router\s*\(/g)) {
      void match;
    }
  }

  async parse(): Promise<ParsedFile> {
    this.noteRouterVars();
    const parser = await getParser(this.lang);
    const tree = parser.parse(this.source);
    const root = tree.rootNode;
    const moduleId = this.moduleFunction();
    this.scopes.push({ funcId: moduleId, locals: this.collectModuleLocals(root) });
    this.walk(root);
    this.scopes.pop();
    if (hasErrorDeep(root)) this.out.parseError = 'syntax errors present';
    return this.out;
  }

  private moduleFunction(): string {
    const id = `${this.rel}:__module:1`;
    const rec: FuncRec = {
      id,
      file: this.rel,
      qname: '__module',
      name: '__module',
      kind: 'module',
      startLine: 1,
      endLine: this.out.lines,
      params: [],
      exported: true,
      async: false,
      decorators: [],
    };
    this.out.functions.push(rec);
    return id;
  }

  private currentFunc(): string {
    const scope = this.scopes[this.scopes.length - 1];
    if (!scope) throw new Error('no scope');
    return scope.funcId;
  }

  /**
   * `this.cmd` is a field of the class, not of the one method that touched it:
   * keying it to the class lets a write in a setter reach a read in another
   * method.
   */
  private keyOwner(chain: string): string {
    const rootName = chain.split(/[.[]/)[0] ?? chain;
    if (rootName === 'this') {
      const cls = this.classScope();
      if (cls) return cls;
    }
    return this.ownerOf(rootName);
  }

  /** Owner key for `this.<field>`: the class, so fields cross method boundaries. */
  private classScope(): string | null {
    const scope = this.scopes[this.scopes.length - 1];
    if (!scope) return null;
    const fn = this.out.functions.find((f) => f.id === scope.funcId);
    if (!fn?.className) return null;
    return `${this.rel}#${fn.className}`;
  }

  private ownerOf(rootName: string): string {
    for (let i = this.scopes.length - 1; i >= 0; i--) {
      const scope = this.scopes[i];
      if (scope && scope.locals.has(rootName)) return scope.funcId;
    }
    return this.currentFunc();
  }

  private collectModuleLocals(root: TsNode): Set<string> {
    const locals = new Set<string>();
    for (const child of root.namedChildren) {
      if (child.type === 'import_statement') {
        const clause = child.namedChildren.find((n) => n.type === 'import_clause');
        if (!clause) continue;
        for (const part of clause.namedChildren) {
          if (part.type === 'identifier') locals.add(text(part));
          if (part.type === 'namespace_import') {
            const id = part.namedChildren.find((n) => n.type === 'identifier');
            if (id) locals.add(text(id));
          }
        }
      }
    }
    for (const name of this.collectLocals(root)) locals.add(name);
    return locals;
  }

  private collectLocals(body: TsNode): Set<string> {
    const locals = new Set<string>();
    const visit = (node: TsNode): void => {
      switch (node.type) {
        case 'variable_declarator': {
          const nameNode = node.childForFieldName('name');
          if (nameNode) this.addBindingNames(nameNode, locals);
          const valueNode = node.childForFieldName('value');
          if (valueNode) visit(valueNode);
          return;
        }
        case 'assignment_expression':
        case 'augmented_assignment_expression': {
          const left = node.childForFieldName('left');
          if (left?.type === 'identifier') locals.add(text(left));
          const right = node.childForFieldName('right');
          if (right) visit(right);
          return;
        }
        case 'for_in_statement':
        case 'for_of_statement': {
          const left = node.childForFieldName('left');
          if (left?.type === 'identifier') locals.add(text(left));
          break;
        }
        case 'catch_clause': {
          const param = node.childForFieldName('parameter');
          if (param?.type === 'identifier') locals.add(text(param));
          break;
        }
        case 'function_declaration':
        case 'generator_function_declaration':
        case 'class_declaration': {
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

  private addBindingNames(node: TsNode, into: Set<string>): void {
    if (node.type === 'identifier' || node.type === 'property_identifier' || node.type === 'shorthand_property_identifier_pattern') {
      into.add(text(node));
      return;
    }
    if (node.type === 'pair_pattern') {
      const value = node.childForFieldName('value');
      if (value) this.addBindingNames(value, into);
      return;
    }
    for (const child of node.namedChildren) this.addBindingNames(child, into);
  }

  private walk(node: TsNode): void {
    switch (node.type) {
      case 'import_statement':
        this.recordImport(node);
        return;
      case 'function_declaration':
      case 'generator_function_declaration':
        this.processFunction(node, { exported: this.isExported(node) });
        return;
      case 'class_declaration':
      case 'abstract_class_declaration':
        this.processClass(node);
        return;
      case 'lexical_declaration':
      case 'variable_declaration':
        for (const decl of node.namedChildren) {
          if (decl.type === 'variable_declarator') this.processDeclarator(decl);
        }
        return;
      case 'export_statement': {
        const isDefault = node.children.some((c) => c.type === 'default');
        const before = this.out.functions.length;
        for (const child of node.namedChildren) {
          if (this.isFunctionNode(child)) this.processFunction(child, { exported: true });
          else this.walk(child);
        }
        if (isDefault) {
          for (const fn of this.out.functions.slice(before)) fn.defaultExport = true;
        }
        return;
      }
      case 'expression_statement':
        for (const child of node.namedChildren) this.walkExpression(child);
        return;
      case 'statement_block':
        this.recordSequence(node);
        for (const child of node.namedChildren) this.walk(child);
        return;
      case 'if_statement':
      case 'for_statement':
      case 'for_in_statement':
      case 'for_of_statement':
      case 'while_statement':
      case 'do_statement':
      case 'switch_statement':
      case 'try_statement':
        this.recordBranch(node);
        for (const child of node.namedChildren) this.walk(child);
        return;
      case 'return_statement':
        this.recordReturn(node);
        return;
      default:
        for (const child of node.namedChildren) this.walk(child);
    }
  }

  /** Expressions we meet at statement level, plus anything nested in them. */
  private walkExpression(node: TsNode): void {
    if (node.type === 'assignment_expression' || node.type === 'augmented_assignment_expression') {
      this.recordAssign(node, node.childForFieldName('left'), node.childForFieldName('right'));
      return;
    }
    const inner = node.namedChildren[0];
    if (inner && (node.type === 'await_expression' || node.type === 'parenthesized_expression')) {
      this.walkExpression(inner);
      return;
    }
    if (this.isFunctionNode(node)) {
      this.processFunction(node, {});
      return;
    }
    this.collectRefs(node);
  }

  private isFunctionNode(node: TsNode): boolean {
    return node.type === 'arrow_function' || node.type === 'function_expression' || node.type === 'function';
  }

  private isExported(node: TsNode): boolean {
    let cur = node.parent;
    while (cur) {
      if (cur.type === 'export_statement') return true;
      if (cur.type === 'program') return false;
      cur = cur.parent;
    }
    return false;
  }

  private recordImport(node: TsNode): void {
    const sourceNode = node.childForFieldName('source');
    if (!sourceNode) return;
    const source = unquote(text(sourceNode));
    const rec: ImportRec = { source, names: [], line: line(node) };
    const clause = node.namedChildren.find((n) => n.type === 'import_clause');
    if (clause) {
      for (const part of clause.namedChildren) {
        if (part.type === 'identifier') {
          rec.names.push({ imported: 'default', local: text(part) });
        } else if (part.type === 'namespace_import') {
          const id = part.namedChildren.find((n) => n.type === 'identifier');
          if (id) rec.namespace = text(id);
        } else if (part.type === 'named_imports') {
          for (const spec of part.namedChildren) {
            if (spec.type !== 'import_specifier') continue;
            const nameNode = spec.childForFieldName('name');
            const aliasNode = spec.childForFieldName('alias');
            if (!nameNode) continue;
            rec.names.push({ imported: text(nameNode), local: aliasNode ? text(aliasNode) : text(nameNode) });
          }
        }
      }
    }
    this.out.imports.push(rec);
    this.matcherFn = null;
    this.frameworkCache = null;
  }

  private processDeclarator(node: TsNode): void {
    const nameNode = node.childForFieldName('name');
    const valueNode = node.childForFieldName('value');
    if (!nameNode) return;
    if (valueNode && this.isFunctionNode(valueNode)) {
      this.processFunction(valueNode, { name: nameNode.text, exported: this.isExported(node), kind: 'function' });
      return;
    }
    if (valueNode && valueNode.type === 'call_expression') {
      const fnNode = valueNode.childForFieldName('function');
      if (fnNode && text(fnNode) === 'require') {
        const arg = valueNode.childForFieldName('arguments')?.namedChildren[0];
        if (arg && arg.type === 'string') {
          this.out.imports.push({
            source: unquote(text(arg)),
            names: [{ imported: 'default', local: nameNode.text }],
            line: line(node),
          });
        }
      }
    }
    if (valueNode) {
      this.recordAssign(node, nameNode, valueNode);
      if (valueNode.type === 'new_expression') {
        const ctor = valueNode.childForFieldName('constructor');
        const last = this.out.assigns[this.out.assigns.length - 1];
        if (ctor && last && last.target === nameNode.text) last.ctor = text(ctor);
      } else if (valueNode.type === 'call_expression') {
        // `const svc = makeService()` binds only if `makeService` turns out to
        // be a class; the resolver checks that before using the hint.
        const fnNode = valueNode.childForFieldName('function');
        const name = fnNode ? this.chainText(fnNode) : null;
        const last = this.out.assigns[this.out.assigns.length - 1];
        if (name && !name.includes('.') && last && last.target === nameNode.text) last.ctor = name;
      }
    }
  }

  private recordAssign(node: TsNode, left: TsNode | null, right: TsNode | null): void {
    if (!left || !right) return;
    const value = this.collectRefs(right);
    const chain = this.chainText(left);
    if (chain === null && (left.type === 'object_pattern' || left.type === 'array_pattern')) {
      // `const { cmd } = req.body` binds each name to the same tainted value.
      const names = new Set<string>();
      this.addBindingNames(left, names);
      for (const name of names) {
        this.out.assigns.push({ func: this.currentFunc(), target: name, value, line: line(node) });
      }
      return;
    }
    const target = chain ?? text(left);
    const owner = chain ? this.keyOwner(chain) : this.currentFunc();
    const closure =
      right.type === 'arrow_function' || right.type === 'function_expression' || right.type === 'function'
        ? this.processFunction(right, {})
        : null;
    const holdsClosure = closure !== null || containsNodeType(right, CLOSURE_NODES);
    const rec: AssignRec = {
      func: owner,
      target,
      value,
      line: line(node),
      ...(closure ? { closureId: closure.id } : {}),
      ...(holdsClosure ? { holdsClosure: true } : {}),
    };
    this.out.assigns.push(rec);
  }

  private recordReturn(node: TsNode): void {
    const valueNode = node.namedChildren[0];
    const value = valueNode ? this.collectRefs(valueNode) : { refs: [], calls: [] };
    const rec: ReturnRec = { func: this.currentFunc(), value, line: line(node) };
    this.out.returns.push(rec);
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
      node.type === 'try_statement' ? 'try' : node.type === 'if_statement' || node.type === 'switch_statement' ? 'branch' : 'loop';
    const head = line(node);
    for (const child of node.namedChildren) {
      if (child.type === 'statement_block' || child.type === 'expression_statement') {
        const first = child.namedChildren[0];
        this.out.control.push({
          func: this.currentFunc(),
          fromLine: head,
          toLine: first ? line(first) : head,
          kind,
        });
      }
    }
  }

  private processClass(node: TsNode): void {
    const nameNode = node.childForFieldName('name');
    const name = nameNode ? text(nameNode) : `<class@L${line(node)}>`;
    const bases: string[] = [];
    for (const child of node.namedChildren) {
      if (child.type === 'class_heritage') {
        for (const inner of child.namedChildren) bases.push(text(inner));
      }
    }
    const rec: ClassRec = {
      name,
      file: this.rel,
      startLine: line(node),
      endLine: node.endPosition.row + 1,
      bases,
    };
    this.out.classes.push(rec);
    const body = node.childForFieldName('body') ?? node.namedChildren.find((n) => n.type === 'class_body');
    if (!body) return;
    for (const member of body.namedChildren) {
      if (member.type === 'method_definition') {
        const memberName = member.childForFieldName('name');
        const kind: FuncKind = memberName && text(memberName) === 'constructor' ? 'constructor' : 'method';
        this.processFunction(member, { className: name, kind, exported: this.isExported(node) });
      } else if (member.type === 'public_field_definition' || member.type === 'property_declaration') {
        const memberName = member.childForFieldName('name');
        const valueNode = member.childForFieldName('value');
        if (memberName && valueNode && this.isFunctionNode(valueNode)) {
          this.processFunction(valueNode, { name: text(memberName), className: name, kind: 'method' });
        } else if (valueNode) {
          this.processFunctionlessExpression(valueNode);
        }
      }
    }
  }

  private processFunctionlessExpression(node: TsNode): void {
    this.collectRefs(node);
  }

  private processFunction(node: TsNode, options: FunctionOptions): FuncRec | null {
    const parentQname = options.parentQname ?? (options.className ? undefined : this.enclosingQname());
    const nameFromNode = node.childForFieldName('name');
    const assignedName = options.name;
    let name: string;
    if (nameFromNode) name = text(nameFromNode);
    else if (assignedName) name = assignedName;
    else {
      this.anonCounter += 1;
      name = `<anon@L${line(node)}>`;
    }
    const qname = options.className ? `${options.className}.${name}` : parentQname ? `${parentQname}.${name}` : name;
    const id = `${this.rel}:${qname}:${line(node)}`;
    if (this.funcIds.has(id)) return this.out.functions.find((f) => f.id === id) ?? null;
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
      exported: options.exported ?? false,
      async: node.children.some((c) => c.type === 'async'),
      decorators: this.decoratorsOf(node),
    };
    this.out.functions.push(rec);

    // `return (req, res) => {...}`: the literal is what its enclosing function
    // returns, which is how a route handler factory hands Express its handler.
    // `() => (req, res) => {...}` returns it too, as the arrow's expression body.
    let returned: TsNode = node;
    let returnParent = node.parent;
    while (returnParent && returnParent.type === 'parenthesized_expression') {
      returned = returnParent;
      returnParent = returnParent.parent;
    }
    const arrowBodyNode = returnParent?.type === 'arrow_function' ? returnParent.childForFieldName('body') : null;
    const arrowBody =
      !!arrowBodyNode &&
      arrowBodyNode.startPosition.row === returned.startPosition.row &&
      arrowBodyNode.startPosition.column === returned.startPosition.column;
    if (returnParent?.type === 'return_statement' || arrowBody) {
      const enclosing = this.currentFunc();
      if (enclosing && enclosing !== id) rec.returnedBy = enclosing;
    }

    const parentType = node.parent?.type;
    if (parentType === 'arguments' || parentType === 'object' || parentType === 'pair') {
      const caller = this.currentFunc();
      if (caller && caller !== id) this.out.callbacks.push({ caller, callee: id, line: line(node) });
    }

    const body = node.childForFieldName('body');
    const locals = body ? this.collectLocals(body) : new Set<string>();
    for (const p of params) locals.add(p.name);
    this.scopes.push({ funcId: id, locals });
    if (body) {
      if (body.type === 'statement_block') this.walk(body);
      else {
        // `(x) => x` returns its body expression; without this the value never
        // reaches the function's `$ret` and a passthrough arrow breaks the path.
        // An assignment body is also a write, so it keeps its assign edge.
        let expr = body;
        while (expr.type === 'parenthesized_expression' && expr.namedChildren[0]) expr = expr.namedChildren[0];
        if (expr.type === 'assignment_expression' || expr.type === 'augmented_assignment_expression') {
          this.recordAssign(expr, expr.childForFieldName('left'), expr.childForFieldName('right'));
        }
        const value = this.collectRefs(body);
        this.out.returns.push({ func: id, value, line: line(body) });
      }
    }
    this.scopes.pop();
    this.recordNestJS(node, rec);
    return rec;
  }

  private enclosingQname(): string | undefined {
    const scope = this.scopes[this.scopes.length - 1];
    if (!scope) return undefined;
    const fn = this.out.functions.find((f) => f.id === scope.funcId);
    if (!fn || fn.kind === 'module') return undefined;
    return fn.qname;
  }

  /**
   * tree-sitter-typescript attaches decorators to the enclosing declaration as
   * siblings preceding the thing they decorate, so they are read from there.
   */
  private decoratorsOf(node: TsNode): string[] {
    const out: string[] = [];
    for (const child of node.children) {
      if (child.type === 'decorator') out.push(text(child));
    }
    const parent = node.parent;
    if (!parent) return out;
    const index = parent.namedChildren.findIndex((c) => c.id === node.id);
    for (let i = index - 1; i >= 0; i--) {
      const sibling = parent.namedChildren[i];
      if (!sibling || sibling.type !== 'decorator') break;
      out.unshift(text(sibling));
    }
    return out;
  }

  /** NestJS controllers: `@Controller('x')` class, `@Get(':id')` method. */
  private recordNestJS(node: TsNode, fn: FuncRec): void {
    if (this.framework() !== 'nestjs') return;
    const controllerDecorator = this.findClassDecorator(node);
    if (!controllerDecorator) return;
    const verbDecorator = fn.decorators.find((d) => /^@(Get|Post|Put|Patch|Delete|All)\b/.test(d));
    if (!verbDecorator) return;
    const verb = /\w+/.exec(verbDecorator.replace('@', ''))?.[0]?.toLowerCase() ?? 'get';
    this.out.routes.push({
      framework: 'nestjs',
      verb,
      path: controllerDecorator,
      handlerId: fn.id,
      router: 'nestjs',
      line: fn.startLine,
    });
  }

  private findClassDecorator(node: TsNode): string | null {
    let cur: TsNode | null = node.parent;
    while (cur) {
      if (cur.type === 'class_declaration' || cur.type === 'class' || cur.type === 'abstract_class_declaration') {
        // `@Controller() export class X` puts the decorator on the wrapping
        // export_statement rather than on the class itself.
        for (const holder of [cur, cur.parent]) {
          if (!holder) continue;
          for (const child of holder.children) {
            if (child.type === 'decorator' && /^@Controller\b/.test(text(child))) {
              const m = /['"`]([^'"`]*)['"`]/.exec(text(child));
              return m?.[1] ?? '';
            }
          }
        }
        return null;
      }
      cur = cur.parent;
    }
    return null;
  }

  private extractParams(node: TsNode): ParamRec[] {
    const params: ParamRec[] = [];
    const list = node.childForFieldName('parameters') ?? node.childForFieldName('parameter');
    if (!list) return params;
    if (list.type === 'identifier') {
      params.push({ name: text(list), index: 0, line: line(list) });
      return params;
    }
    // A destructured parameter, `({ body }, res, next)`, binds no single name,
    // but it still takes its argument's position. It is kept under a name no
    // reference can spell, so the parameters after it keep theirs: skipping it
    // handed `run(req.query, 'ls')`'s first argument to `cmd` in
    // `run({ verbose }, cmd)`, a value path that does not exist (D-040).
    let index = 0;
    for (const param of list.namedChildren) {
      if (param.type === 'comment') continue;
      const name = this.bindingParamName(param) ?? `<pattern@${index}>`;
      params.push({ name, index, line: line(param) });
      index += 1;
    }
    return params;
  }

  private bindingParamName(param: TsNode): string | null {
    if (param.type === 'identifier') return text(param);
    const pattern = param.childForFieldName('pattern');
    if (pattern?.type === 'identifier') return text(pattern);
    const first = param.namedChildren.find((n) => n.type === 'identifier');
    return first ? text(first) : null;
  }

  private chainText(node: TsNode): string | null {
    if (node.type === 'identifier' || node.type === 'this' || node.type === 'property_identifier') return text(node);
    if (node.type === 'member_expression') {
      const obj = node.childForFieldName('object');
      const prop = node.childForFieldName('property');
      if (!obj || !prop) return null;
      const base = this.chainText(obj);
      if (base === null) return null;
      return `${base}.${text(prop)}`;
    }
    if (node.type === 'subscript_expression') {
      const obj = node.childForFieldName('object');
      const idx = node.childForFieldName('index');
      if (!obj || !idx) return null;
      const base = this.chainText(obj);
      if (base === null) return null;
      if (idx.type === 'string') return `${base}.${unquote(text(idx))}`;
      return `${base}[...]`;
    }
    // tree-sitter-typescript attaches `await` to the callee: `await axios.get(x)`
    // parses with the await_expression as the call's function field.
    if (node.type === 'await_expression') {
      const inner = node.namedChildren[0];
      return inner ? this.chainText(inner) : null;
    }
    if (node.type === 'non_null_expression' || node.type === 'parenthesized_expression' || node.type === 'as_expression') {
      const inner = node.namedChildren[0];
      return inner ? this.chainText(inner) : null;
    }
    return null;
  }

  /** Walks an expression, collecting symbol keys and recording nested calls. */
  collectRefs(node: TsNode): RefSet {
    const refs = new Set<string>();
    const calls: string[] = [];
    let built = false;

    const push = (chain: string): void => {
      const owner = this.keyOwner(chain);
      refs.add(`${owner}::${chain}`);
      for (const src of GLOBAL_SOURCE_ROOTS) {
        if (chain.startsWith(src)) {
          this.out.sources.push({ func: owner, kind: src.includes('stdin') ? 'stdin' : src.includes('env') ? 'env' : 'cli', root: src, line: line(node) });
        }
      }
    };

    const visit = (cur: TsNode): void => {
      switch (cur.type) {
        case 'identifier': {
          if (cur.parent?.type === 'pair' && cur.parent.childForFieldName('key')?.id === cur.id) return;
          push(text(cur));
          return;
        }
        case 'this':
          push('this');
          return;
        case 'member_expression':
        case 'subscript_expression': {
          const chain = this.chainText(cur);
          if (chain !== null) {
            push(chain);
            return;
          }
          const obj = cur.childForFieldName('object');
          if (obj) visit(obj);
          return;
        }
        case 'call_expression': {
          const rec = this.recordCall(cur);
          if (rec) calls.push(rec.id);
          // `db.query(sql).then(cb)`: the call above is `.then`, and the call it
          // is made on is a call too. Walk into that receiver, or the query is
          // never recorded and the line has no sink. Only a call receiver is
          // walked: `obj.method()` must not start reading `obj` as a value.
          const receiver = this.chainedReceiver(cur);
          if (receiver) visit(receiver);
          // `'admin@' + config.get<string>('d')`: tree-sitter hands the call the
          // whole concatenation as its function. The operands before the real
          // callee are values like any other, and may hold calls of their own.
          for (const operand of this.typedCallSplit(cur)?.operands ?? []) visit(operand);
          return;
        }
        case 'new_expression': {
          const ctor = cur.childForFieldName('constructor');
          const args = cur.childForFieldName('arguments');
          const ctorText = ctor ? `new ${text(ctor)}` : 'new <expr>';
          if (ctorText === 'new Function' || ctorText === 'new AsyncFunction') {
            const rec = this.recordCall(cur, ctorText);
            if (rec) calls.push(rec.id);
            return;
          }
          if (args) for (const arg of args.namedChildren) visit(arg);
          return;
        }
        case 'template_string': {
          for (const child of cur.namedChildren) {
            if (child.type === 'template_substitution') {
              built = true;
              for (const inner of child.namedChildren) visit(inner);
            }
          }
          return;
        }
        case 'binary_expression': {
          const op = cur.childForFieldName('operator');
          if (op && ['+', '%', '||', '??'].includes(text(op))) {
            if (text(op) === '+') built = true;
            for (const inner of cur.namedChildren) visit(inner);
            return;
          }
          for (const inner of cur.namedChildren) visit(inner);
          return;
        }
        case 'arrow_function':
        case 'function_expression':
        case 'function': {
          this.processFunction(cur, {});
          return;
        }
        case 'string':
        case 'number':
        case 'true':
        case 'false':
        case 'null':
        case 'undefined':
        case 'comment':
          return;
        case 'await_expression':
        case 'parenthesized_expression':
        case 'as_expression':
        case 'satisfies_expression':
        case 'non_null_expression':
        case 'spread_element':
        case 'ternary_expression':
        case 'array':
        case 'object':
        case 'arguments':
        case 'sequence_expression':
        case 'optional_chain':
        case 'unary_expression':
          for (const inner of cur.namedChildren) visit(inner);
          return;
        default:
          for (const inner of cur.namedChildren) visit(inner);
      }
    };

    visit(node);
    const set: RefSet = { refs: [...refs], calls };
    if (built) set.built = true;
    return set;
  }

  private recordCall(node: TsNode, overrideText?: string): CallRec | null {
    const fnNode =
      this.typedCallSplit(node)?.callee ?? node.childForFieldName('function') ?? node.childForFieldName('constructor');
    if (!fnNode && !overrideText) return null;
    const calleeText = overrideText ?? this.calleeText(fnNode);
    const { root, prop } = this.splitCallee(calleeText);
    const argsNode = node.childForFieldName('arguments');
    const argNodes = argsNode ? argsNode.namedChildren : [];
    const args: RefSet[] = [];
    // A name passed as an argument may be a function the callee runs:
    // `rows.then(processRow)`, `items.forEach(this.check)`. A function literal
    // in that place is recorded as a callback where it is defined; a name is
    // recorded here, and the graph decides whether it names a function.
    const fnArgs: Array<{ index: number; name: string }> = [];
    argNodes.forEach((arg, index) => {
      args.push(this.collectRefs(arg));
      if (arg.type !== 'identifier' && arg.type !== 'member_expression') return;
      const name = this.chainText(arg);
      if (name && name !== 'undefined') fnArgs.push({ index, name });
    });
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
      source: isSourceCall(this.lang, calleeText) || undefined,
      ...(fnArgs.length > 0 ? { fnArgs } : {}),
    };
    this.out.calls.push(rec);

    if (isProcessSource(this.lang, calleeText)) {
      this.out.sources.push({
        func: rec.caller,
        kind: calleeText.includes('stdin') ? 'stdin' : 'cli',
        root: calleeText.split('.')[0] ?? calleeText,
        line: rec.line,
      });
    }

    const sink = this.matcher(calleeText, root, prop);
    if (sink) {
      const merged: RefSet = { refs: [], calls: [], built: false };
      for (const arg of args) {
        merged.refs.push(...arg.refs);
        merged.calls.push(...arg.calls);
        if (arg.built) merged.built = true;
      }
      const dynamic = argNodes.some((a) => !this.isLiteral(a));
      const rec2: SinkRec = {
        id: `sink:${id}`,
        file: this.rel,
        func: rec.caller,
        line: rec.line,
        kind: sink.kind,
        cwe: sink.cwe,
        text: calleeText,
        args: merged,
        dynamic,
      };
      this.out.sinks.push(rec2);
    }
    this.recordRoute(node, prop, argNodes);
    return rec;
  }

  private isLiteral(node: TsNode): boolean {
    if (node.type === 'string' || node.type === 'number' || node.type === 'template_string') {
      if (node.type === 'template_string') {
        return !node.namedChildren.some((c) => c.type === 'template_substitution');
      }
      return true;
    }
    return false;
  }

  private calleeText(fnNode: TsNode | null): string {
    if (!fnNode) return '<expr>';
    const chain = this.chainText(fnNode);
    if (chain) return chain;
    // `readFile(p).then` is a method named on a call's result, and
    // `[...xs].sort` one on an array literal. Written with the arguments and
    // elements elided, `readFile(…).then` and `[…].sort`, each splits into a
    // receiver and a method name like any other member call; the source text
    // was neither, and the call read as one through a value.
    if (fnNode.type === 'member_expression') {
      const through = this.callChainText(fnNode);
      if (through) return through;
    }
    if (fnNode.type === 'call_expression') {
      const inner = fnNode.childForFieldName('function');
      return `(${inner ? text(inner) : '<expr>'})()`;
    }
    const raw = text(fnNode);
    return raw.length > 60 ? `${raw.slice(0, 60)}…` : raw;
  }

  /**
   * A member chain with calls in it, each call's arguments written `(…)`:
   * `a.b(x).c` is `a.b(…).c`. An array literal is `[…]` and a computed index
   * `[...]`, so `[...xs].sort` is `[…].sort` and `rows()[0].id` is
   * `rows(…)[...].id`, and `new Date()` is `new Date(…)`. Null when any link
   * is something else (a string, an
   * operator), so only text this method builds carries `(…)` or `[…]`.
   */
  private callChainText(node: TsNode): string | null {
    let cur: TsNode | null = node;
    while (
      cur &&
      (cur.type === 'await_expression' ||
        cur.type === 'parenthesized_expression' ||
        cur.type === 'non_null_expression' ||
        cur.type === 'as_expression')
    ) {
      cur = cur.namedChildren[0] ?? null;
    }
    if (!cur) return null;
    if (cur.type === 'array') return '[…]';
    if (cur.type === 'new_expression') {
      const ctor = cur.childForFieldName('constructor');
      const name = ctor ? this.chainText(ctor) : null;
      return name ? `new ${name}(…)` : null;
    }
    if (cur.type === 'subscript_expression') {
      const obj = cur.childForFieldName('object');
      if (!obj) return null;
      const base = this.chainText(obj) ?? this.callChainText(obj);
      return base ? `${base}[...]` : null;
    }
    if (cur.type === 'call_expression') {
      const fn = cur.childForFieldName('function');
      if (!fn) return null;
      const callee = this.chainText(fn) ?? this.callChainText(fn);
      return callee ? `${callee}(…)` : null;
    }
    if (cur.type === 'member_expression') {
      const obj = cur.childForFieldName('object');
      const prop = cur.childForFieldName('property');
      if (!obj || !prop) return null;
      const base = this.chainText(obj) ?? this.callChainText(obj);
      return base ? `${base}.${text(prop)}` : null;
    }
    return null;
  }

  /**
   * The call a method call is made on, when there is one: the `db.query(sql)` in
   * `db.query(sql).then(cb)`, or the `new Array(n)` in `new Array(n).fill(0)`,
   * whose arguments are read like a call's. Looks through `await`, parentheses, `!` and `as`,
   * which wrap a receiver without changing what was called. Null for a receiver
   * that is a name or a property chain.
   */
  private chainedReceiver(call: TsNode): TsNode | null {
    const fnNode = this.typedCallSplit(call)?.callee ?? call.childForFieldName('function');
    if (!fnNode || fnNode.type !== 'member_expression') return null;
    let obj = fnNode.childForFieldName('object');
    while (
      obj &&
      (obj.type === 'await_expression' ||
        obj.type === 'parenthesized_expression' ||
        obj.type === 'non_null_expression' ||
        obj.type === 'as_expression')
    ) {
      obj = obj.namedChildren[0] ?? null;
    }
    return obj && (obj.type === 'call_expression' || obj.type === 'new_expression') ? obj : null;
  }

  /**
   * tree-sitter-typescript parses `'admin@' + config.get<string>('d')` as a
   * call whose function is the whole `'admin@' + config.get`: the type
   * arguments bind the operator into the callee. The call is the right-most
   * operand; the ones before it are values. Null for any other call.
   */
  private typedCallSplit(call: TsNode): { callee: TsNode; operands: TsNode[] } | null {
    const fn = call.childForFieldName('function');
    if (!fn || fn.type !== 'binary_expression' || !call.childForFieldName('type_arguments')) return null;
    const operands: TsNode[] = [];
    let cur: TsNode = fn;
    while (cur.type === 'binary_expression') {
      const left = cur.childForFieldName('left');
      const right = cur.childForFieldName('right');
      if (!right) return null;
      if (left) operands.push(left);
      cur = right;
    }
    return { callee: cur, operands };
  }

  private splitCallee(calleeText: string): { root: string; prop: string | null } {
    const parts = calleeText.split('.');
    if (parts.length === 1) return { root: calleeText, prop: null };
    const prop = parts[parts.length - 1] ?? null;
    return { root: parts.slice(0, -1).join('.'), prop };
  }

  /**
   * `router.post('/', asyncHandler(async (req, res) => { ... }))` — the handler
   * is the function inside the wrapper, not the wrapper call.
   */
  private unwrapHandler(node: TsNode): TsNode {
    let current = node;
    for (let depth = 0; depth < 4; depth++) {
      if (this.isFunctionNode(current) || current.type === 'identifier') return current;
      if (current.type !== 'call_expression') break;
      const args = current.childForFieldName('arguments')?.namedChildren ?? [];
      // A function or a name is the handler; a factory call is only one when the
      // wrapper holds neither. `validate(rules(), handleRun)` wraps `handleRun`,
      // and `rules()` builds an argument for the wrapper.
      const inner =
        args.find((c) => this.isFunctionNode(c) || c.type === 'identifier') ??
        args.find((c) => this.factoryName(c) !== null);
      if (!inner) break;
      current = inner;
    }
    return current;
  }

  /**
   * The name a handler factory is called by: `login` in `login()`. Only a call
   * by a bare name with no function among its arguments, so a wrapper such as
   * `asyncHandler(fn)` is not mistaken for one and a method call such as
   * `upload.single('file')`, which the graph cannot place, is left alone.
   */
  private factoryName(node: TsNode): string | null {
    if (node.type !== 'call_expression') return null;
    const fnNode = node.childForFieldName('function');
    if (!fnNode) return null;
    // `login()` or `security.isAuthorized()`: a name or a property chain. A
    // library factory, `express.json()`, resolves to nothing and gives no entry.
    const name = fnNode.type === 'identifier' ? text(fnNode) : fnNode.type === 'member_expression' ? this.chainText(fnNode) : null;
    if (!name) return null;
    const args = node.childForFieldName('arguments')?.namedChildren ?? [];
    if (args.some((a) => this.isFunctionNode(a))) return null;
    return name;
  }

  /**
   * The `route(path)` call a verb chain hangs from: `app.route('/item')` in
   * `app.route('/item').get(show).put(update)`. Null when the receiver is not
   * such a chain.
   */
  private routeChain(node: TsNode): { router: string; path: string } | null {
    let cur: TsNode | null = node;
    for (let depth = 0; cur && cur.type === 'call_expression' && depth < 16; depth++) {
      const fn = cur.childForFieldName('function');
      if (!fn || fn.type !== 'member_expression') return null;
      const property = fn.childForFieldName('property');
      const object = fn.childForFieldName('object');
      const name = property ? text(property) : '';
      if (name === 'route') {
        const router = object ? this.chainText(object) : null;
        const arg = cur.childForFieldName('arguments')?.namedChildren[0];
        if (!router || !arg || arg.type !== 'string') return null;
        return { router, path: unquote(text(arg)) };
      }
      if (!VERBS.has(name)) return null;
      cur = object;
    }
    return null;
  }

  private recordRoute(node: TsNode, prop: string | null, argNodes: TsNode[]): void {
    if (!prop || !VERBS.has(prop)) return;
    const rootNode = node.childForFieldName('function')?.childForFieldName('object');
    // `app.route('/item').get(show).put(update)`: the receiver is a call, and
    // the router and the path are on the `route(...)` call at its foot.
    const routed = rootNode ? this.routeChain(rootNode) : null;
    const rootName = routed?.router ?? (rootNode ? (this.chainText(rootNode) ?? '') : '');
    if (!rootName) return;
    const isRouter = this.routerVars.has(rootName) || ROUTERISH.has(rootName.split('.').pop() ?? '');
    if (!isRouter) return;
    const first = argNodes[0];
    const pathNode = !routed && first && first.type === 'string' ? first : null;
    const pathText = routed ? routed.path : pathNode ? unquote(text(pathNode)) : '';
    // Express handlers are commonly `router.post(path, asyncHandler(fn), respond)`
    // — the first function-shaped argument after the path is the handler.
    const candidates = pathNode ? argNodes.slice(1) : argNodes;
    const unwrapped = candidates.map((c) => this.unwrapHandler(c));
    // `app.post('/login', login())` and `app.use(security.isAuthorized())`: a
    // call by name is a handler factory, and what it returns runs on the
    // request. Each one is its own route record, so a middleware factory in
    // front of the handler does not displace it, with a path or without one.
    for (const candidate of unwrapped) {
      const factory = this.factoryName(candidate);
      if (!factory) continue;
      this.out.routes.push({
        framework: this.framework(),
        verb: prop === 'use' ? 'use' : prop.toUpperCase(),
        path: pathText,
        handlerFactory: factory,
        router: rootName,
        line: line(node),
      });
    }
    // Every handler of the registration runs: `app.get('/x', check, respond)`
    // reaches `respond` when `check` calls `next()`, and Express is what calls
    // it. Taking the first alone left the rest with no entry (decision 0028).
    for (const handler of unwrapped) {
      let handlerId: string | undefined;
      let handlerName: string | undefined;
      if (handler.type === 'arrow_function' || handler.type === 'function_expression') {
        const fn = this.processFunction(handler, {});
        handlerId = fn?.id;
        if (fn && fn.name.startsWith('<anon')) {
          fn.routeLabel = `${prop === 'use' ? 'use' : prop.toUpperCase()} ${pathText || '/'}`.trim();
        }
      } else if (this.isFunctionNode(handler) && pathNode) {
        handlerId = this.processFunction(handler, {})?.id;
      } else if (handler.type === 'identifier') {
        handlerName = text(handler);
      } else if (handler.type === 'member_expression') {
        // `app.get('/users', users.list)`: a function named through a module.
        handlerName = this.chainText(handler) ?? undefined;
      }
      if (!handlerId && !handlerName) continue;
      this.out.routes.push({
        framework: this.framework(),
        verb: prop === 'use' ? 'use' : prop.toUpperCase(),
        path: pathText,
        handlerId,
        handlerName,
        router: rootName,
        line: line(node),
      });
    }
  }
}

export async function parseTsFile(rel: string, source: string, lang: Lang): Promise<ParsedFile> {
  const extractor = new TsExtractor(rel, source, lang);
  return extractor.parse();
}
