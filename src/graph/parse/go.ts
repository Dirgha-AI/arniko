/**
 * Go extractor.
 *
 * Same contract as the Python, TypeScript and Java extractors: one pass over the
 * tree-sitter AST producing functions, calls with their argument symbols,
 * assignments, returns, sinks, and the registrations that make a function an
 * entry point. Four things are Go's own and worth naming:
 *
 * - **A package is a directory, not a file.** `helper()` in `a.go` may be
 *   defined in `b.go`; nothing in either file says so. The extractor records the
 *   package name, and the resolver joins files by directory and package, which
 *   is the only reading Go's compiler uses.
 * - **`func main` is the process entry.** It is recorded as a console start with
 *   kind `argv`, so `os.Args` reaching a sink from it is a route from outside.
 * - **`http.HandleFunc` and the router idioms are the routes.** `net/http`,
 *   gin, chi and echo all register a handler by passing it to a method on a
 *   router, so the call itself carries the verb and the path.
 * - **The receiver is the class.** A method's receiver variable names the type,
 *   so `s.field` written in one method and read in another is one path, the same
 *   way Java's `this.field` is.
 *
 * Nothing here decides a finding's state. The extractor produces structure; the
 * tracer walks it, and the contract caps a graph path at `reachable` because a
 * path is not an executed check.
 */

import { createSinkMatcher, SINK_CWE, type SinkMatch } from '../sinks.js';
import { isSourceCall } from '../sources.js';
import { getParser, hasErrorDeep, type TsNode } from '../languages.js';
import type {
  AssignRec,
  CallRec,
  ControlRec,
  FuncKind,
  ImportName,
  ImportRec,
  ParamRec,
  ParsedFile,
  RefSet,
} from '../types.js';

const LITERALS = new Set([
  'interpreted_string_literal',
  'raw_string_literal',
  'int_literal',
  'float_literal',
  'imaginary_literal',
  'rune_literal',
  'true',
  'false',
  'nil',
  'iota',
]);

/**
 * True when an expression carries no value from anywhere else.
 *
 * Go writes a literal through a conversion (`[]byte("x")`) and a constant
 * through a composite literal (`Options{Debug: true}`), and both are as fixed as
 * the literal inside. Reading them as dynamic turns a hard-coded argument into a
 * finding.
 */
function isLiteralNode(node: TsNode): boolean {
  if (LITERALS.has(node.type)) return true;
  switch (node.type) {
    case 'type_conversion_expression': {
      const operand = node.childForFieldName('operand');
      return operand ? isLiteralNode(operand) : false;
    }
    case 'call_expression': {
      const fn = node.childForFieldName('function');
      // `T(x)` where T names a type is a conversion written as a call.
      if (!fn || !/^[A-Z*[]/.test(text(fn))) return false;
      const args = node.childForFieldName('arguments')?.namedChildren ?? [];
      return args.length > 0 && args.every((child) => isLiteralNode(child));
    }
    case 'unary_expression': {
      const operand = node.childForFieldName('operand');
      return operand ? isLiteralNode(operand) : false;
    }
    case 'composite_literal': {
      const body = node.childForFieldName('body');
      return body === null || body.namedChildren.every((child) => isLiteralNode(child));
    }
    case 'keyed_element':
      return node.namedChildren.every((child) => isLiteralNode(child));
    case 'literal_element':
      return node.namedChildren.every((child) => isLiteralNode(child));
    case 'literal_value':
    case 'expression_list':
      return node.namedChildren.every((child) => isLiteralNode(child));
    default:
      return false;
  }
}

/** Router methods that register a handler, and the verb each one implies. */
const ROUTER_VERBS: Record<string, string> = {
  GET: 'GET',
  Get: 'GET',
  POST: 'POST',
  Post: 'POST',
  PUT: 'PUT',
  Put: 'PUT',
  PATCH: 'PATCH',
  Patch: 'PATCH',
  DELETE: 'DELETE',
  Delete: 'DELETE',
  HEAD: 'HEAD',
  OPTIONS: 'OPTIONS',
  Handle: 'ANY',
  HandleFunc: 'ANY',
  Any: 'ANY',
  Group: 'ANY',
};

/** Router receivers whose method names are verbs rather than ordinary methods. */
const ROUTER_ROOT = /^(r|router|mux|e|app|srv|g|engine|api|root|v1|group|grp|rg)$/i;

interface Scope {
  funcId: string;
  locals: Set<string>;
  /** The receiver variable and type of a method body: `s` and `Server`. */
  receiver?: { name: string; type: string };
}

function line(node: TsNode): number {
  return node.startPosition.row + 1;
}

function text(node: TsNode): string {
  return node.text;
}

function unquote(raw: string): string {
  return raw.replace(/^[`"]|[`"]$/g, '');
}

export class GoExtractor {
  private readonly out: ParsedFile;
  private readonly scopes: Scope[] = [];
  private matcherFn: ((callee: string, root: string, prop: string | null) => SinkMatch | null) | null = null;

  constructor(
    private readonly rel: string,
    private readonly source: string,
  ) {
    this.out = {
      path: rel,
      lang: 'go',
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
    this.matcherFn ??= createSinkMatcher({ lang: 'go', imports: this.out.imports });
    return this.matcherFn(callee, root, prop);
  }

  async parse(): Promise<ParsedFile> {
    const parser = await getParser('go');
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

  /**
   * Where a chain's value lives.
   *
   * A write to `s.field` inside a method of `Server` and a read of `s.field` in
   * another method of `Server` are one value, so the receiver's field is keyed by
   * the type rather than by the method. Everything else belongs to the function
   * that names it.
   */
  private keyOwner(chain: string): string {
    const rootName = chain.split(/[.[]/)[0] ?? chain;
    const scope = this.scopes[this.scopes.length - 1];
    if (scope?.receiver && rootName === scope.receiver.name) {
      return `${this.rel}#${scope.receiver.type}`;
    }
    for (let i = this.scopes.length - 1; i >= 0; i--) {
      const candidate = this.scopes[i];
      if (candidate && candidate.locals.has(rootName)) return candidate.funcId;
    }
    return this.currentFunc();
  }

  private collectLocals(body: TsNode): Set<string> {
    const locals = new Set<string>();
    const visit = (node: TsNode): void => {
      switch (node.type) {
        case 'short_var_declaration':
        case 'assignment_statement': {
          const left = node.childForFieldName('left');
          for (const child of left?.namedChildren ?? []) {
            for (const name of this.declaredNames(child)) locals.add(name);
          }
          break;
        }
        case 'var_spec':
        case 'const_spec': {
          const name = node.childForFieldName('name');
          if (name) locals.add(text(name));
          const names = node.namedChildren.filter((child) => child.type === 'identifier');
          for (const entry of names) locals.add(text(entry));
          break;
        }
        case 'range_clause': {
          const left = node.childForFieldName('left');
          for (const child of left?.namedChildren ?? []) {
            for (const name of this.declaredNames(child)) locals.add(name);
          }
          break;
        }
        case 'function_declaration':
        case 'method_declaration':
        case 'func_literal': {
          // A function's own names belong to its body, which is scanned with
          // its parameters already in scope. Harvesting them here would hand an
          // outer scope every parameter name in the file, and a parameter read
          // would then be keyed to the file instead of to its function.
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

  private localsWithParams(body: TsNode, params: ParamRec[]): Set<string> {
    const locals = this.collectLocals(body);
    for (const param of params) locals.add(param.name);
    return locals;
  }

  /** The names a declaration on the left of `:=` or `=` binds. */
  private declaredNames(node: TsNode): string[] {
    switch (node.type) {
      case 'identifier':
        return [text(node)];
      case 'expression_list':
        return node.namedChildren.flatMap((child) => this.declaredNames(child));
      default:
        return [];
    }
  }

  private paramsOf(node: TsNode): ParamRec[] {
    const params: ParamRec[] = [];
    const list = node.childForFieldName('parameters');
    if (!list) return params;
    let index = 0;
    for (const declaration of list.namedChildren) {
      if (declaration.type !== 'parameter_declaration') {
        if (declaration.type === 'variadic_parameter_declaration') {
          const name = declaration.namedChildren.find((child) => child.type === 'identifier');
          if (name) {
            params.push({ name: text(name), index, line: line(declaration) });
            index += 1;
          }
        }
        continue;
      }
      const names = declaration.namedChildren.filter((child) => child.type === 'identifier');
      for (const name of names) {
        params.push({ name: text(name), index, line: line(declaration) });
        index += 1;
      }
    }
    return params;
  }

  private walk(node: TsNode): void {
    switch (node.type) {
      case 'package_clause': {
        const name = node.namedChildren.find((child) => child.type === 'package_identifier');
        if (name) this.out.pkg = text(name);
        return;
      }
      case 'import_declaration':
        this.recordImport(node);
        return;
      case 'type_declaration': {
        for (const spec of node.namedChildren) {
          if (spec.type !== 'type_spec') continue;
          const name = spec.childForFieldName('name');
          const type = spec.childForFieldName('type');
          if (!name) continue;
          if (type?.type === 'struct_type') {
            this.out.classes.push({
              name: text(name),
              file: this.rel,
              startLine: line(spec),
              endLine: spec.endPosition.row + 1,
              bases: [],
            });
          }
        }
        return;
      }
      case 'function_declaration':
        this.processFunction(node, {});
        return;
      case 'method_declaration':
        this.processMethod(node);
        return;
      case 'block': {
        this.recordSequence(node);
        for (const child of node.namedChildren) this.walk(child);
        return;
      }
      case 'if_statement':
      case 'for_statement':
      case 'expression_switch_statement':
      case 'type_switch_statement':
      case 'select_statement':
        this.recordBranch(node);
        for (const child of node.namedChildren) this.walk(child);
        return;
      case 'short_var_declaration':
      case 'assignment_statement':
        this.recordAssignment(node);
        return;
      case 'var_declaration':
      case 'const_declaration': {
        for (const spec of node.namedChildren) {
          if (spec.type !== 'var_spec' && spec.type !== 'const_spec') continue;
          const name = spec.childForFieldName('name');
          const value = spec.childForFieldName('value');
          if (!name) continue;
          if (value) {
            this.pushAssignment(name, value, spec);
            continue;
          }
          // `var store Store` declares the type and nothing else. The type is
          // what binds `store.lookup()` to `Store.lookup`.
          const type = spec.childForFieldName('type');
          if (!type) continue;
          this.out.assigns.push({
            func: this.currentFunc(),
            target: text(name),
            value: { refs: [], calls: [] },
            line: line(spec),
            ctor: this.typeName(type),
          });
        }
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
      case 'go_statement':
      case 'defer_statement': {
        const inner = node.namedChildren[0];
        if (inner) this.walkExpression(inner);
        return;
      }
      case 'const_spec':
        return;
      default:
        for (const child of node.namedChildren) this.walk(child);
    }
  }

  private walkExpression(node: TsNode): void {
    if (node.type === 'call_expression') {
      // `recordCall` collects its own arguments, and `collectRefs` records a call
      // it meets. Walking the arguments again here recorded each nested call
      // twice: three edges for two call sites in `f(g())`.
      this.recordCall(node);
      return;
    }
    this.collectRefs(node);
  }

  private recordImport(node: TsNode): void {
    const specs: TsNode[] = [];
    const collect = (current: TsNode): void => {
      if (current.type === 'import_spec') {
        specs.push(current);
        return;
      }
      for (const child of current.namedChildren) collect(child);
    };
    collect(node);
    for (const spec of specs) {
      const pathNode = spec.childForFieldName('path');
      if (!pathNode) continue;
      const source = unquote(text(pathNode));
      const nameNode = spec.childForFieldName('name');
      const alias = nameNode ? text(nameNode) : undefined;
      // Go's default binding is the last path segment, and the package's own
      // declared name otherwise; the resolver matches either, so the alias is
      // recorded as the namespace and the segment stays available.
      const segment = source.split('/').pop() ?? source;
      const names: ImportName[] = [];
      const namespace = alias === '_' || alias === '.' ? undefined : (alias ?? segment);
      if (alias && alias !== '_' && alias !== '.') names.push({ imported: segment, local: alias });
      const rec: ImportRec = { source, names, line: line(spec) };
      if (namespace) rec.namespace = namespace;
      this.out.imports.push(rec);
    }
  }

  private processFunction(node: TsNode, options: { kind?: FuncKind; name?: string }): void {
    const nameNode = node.childForFieldName('name');
    if (!nameNode) return;
    const name = text(nameNode);
    const id = `${this.rel}:${name}:${line(node)}`;
    const params = this.paramsOf(node);
    this.out.functions.push({
      id,
      file: this.rel,
      qname: name,
      name,
      kind: options.kind ?? 'function',
      startLine: line(node),
      endLine: node.endPosition.row + 1,
      params,
      exported: /^[A-Z]/.test(name),
      async: false,
      decorators: [],
    });
    // `func main` is the one process-level entry Go has.
    if (name === 'main') {
      this.out.console.push({ line: line(node), kind: 'argv', handlerName: name, detail: 'go main' });
    }
    const body = node.childForFieldName('body');
    if (!body) return;
    this.scopes.push({ funcId: id, locals: this.localsWithParams(body, params) });
    this.walk(body);
    this.scopes.pop();
  }

  private processMethod(node: TsNode): void {
    const nameNode = node.childForFieldName('name');
    const receiver = node.childForFieldName('receiver');
    if (!nameNode) return;
    const name = text(nameNode);
    const receiverName = receiver ? this.receiverOf(receiver) : null;
    const className = receiverName?.type;
    const id = `${this.rel}:${className ? `${className}.` : ''}${name}:${line(node)}`;
    this.out.functions.push({
      id,
      file: this.rel,
      qname: className ? `${className}.${name}` : name,
      name,
      kind: 'method',
      ...(className ? { className } : {}),
      startLine: line(node),
      endLine: node.endPosition.row + 1,
      params: this.paramsOf(node),
      exported: /^[A-Z]/.test(name),
      async: false,
      decorators: [],
      ...(receiverName ? { receiver: receiverName.name } : {}),
    });
    const body = node.childForFieldName('body');
    if (!body) return;
    const scope: Scope = { funcId: id, locals: this.localsWithParams(body, this.paramsOf(node)) };
    if (receiverName) scope.receiver = receiverName;
    this.scopes.push(scope);
    this.walk(body);
    this.scopes.pop();
  }

  /** The receiver variable and its type: `(s *Server)` yields `{ s, Server }`. */
  private receiverOf(receiver: TsNode): { name: string; type: string } | null {
    for (const declaration of receiver.namedChildren) {
      if (declaration.type !== 'parameter_declaration') continue;
      const nameNode = declaration.namedChildren.find((child) => child.type === 'identifier');
      const typeNode = declaration.namedChildren.find((child) => child.type !== 'identifier');
      if (!nameNode || !typeNode) return null;
      return { name: text(nameNode), type: this.typeName(typeNode) };
    }
    return null;
  }

  private typeName(node: TsNode): string {
    if (node.type === 'pointer_type') {
      const inner = node.namedChildren[0];
      return inner ? this.typeName(inner) : '';
    }
    if (node.type === 'type_identifier' || node.type === 'qualified_type') return text(node).split('.').pop() ?? text(node);
    return text(node);
  }

  private chainText(node: TsNode): string | null {
    switch (node.type) {
      case 'identifier':
      case 'field_identifier':
      case 'package_identifier':
        return text(node);
      case 'selector_expression': {
        const operand = node.childForFieldName('operand');
        const field = node.childForFieldName('field');
        if (!operand || !field) return null;
        const base = this.chainText(operand);
        return base === null ? text(field) : `${base}.${text(field)}`;
      }
      case 'index_expression': {
        const operand = node.childForFieldName('operand');
        const base = operand ? this.chainText(operand) : null;
        return base === null ? null : `${base}[...]`;
      }
      case 'call_expression': {
        const fn = node.childForFieldName('function');
        return fn ? this.chainText(fn) : null;
      }
      case 'parenthesized_expression': {
        const inner = node.namedChildren[0];
        return inner ? this.chainText(inner) : null;
      }
      case 'unary_expression': {
        const operand = node.childForFieldName('operand');
        return operand ? this.chainText(operand) : null;
      }
      case 'type_conversion_expression': {
        const type = node.childForFieldName('type');
        return type ? `(${text(type)})` : null;
      }
      case 'pointer_type': {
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

  private recordAssignment(node: TsNode): void {
    const left = node.childForFieldName('left');
    const right = node.childForFieldName('right');
    if (!left || !right) return;
    const targets = left.namedChildren;
    const values = right.namedChildren;
    if (targets.length === 1 && values.length > 1) {
      // `a, b := f()` binds every name to the same call's result.
      const merged = this.collectRefs(right);
      for (const target of targets) this.pushAssignment(target, null, node, merged);
      return;
    }
    // A `+=` on a string builds a new one from the old value.
    const operator = node.childForFieldName('operator');
    const compound = operator !== null && text(operator) !== '=' && text(operator) !== ':=';
    for (let i = 0; i < targets.length; i++) {
      const target = targets[i];
      if (!target) continue;
      const valueNode = values[i] ?? null;
      if (compound) {
        const value = this.collectRefs(valueNode ?? right);
        const previous = this.collectRefs(target);
        const merged: RefSet = {
          refs: [...new Set([...previous.refs, ...value.refs])],
          calls: [...previous.calls, ...value.calls],
        };
        if (value.built || operator !== null) merged.built = true;
        this.pushAssignment(target, null, node, merged);
        continue;
      }
      this.pushAssignment(target, valueNode, node);
    }
  }

  private pushAssignment(target: TsNode, valueNode: TsNode | null, at: TsNode, preset?: RefSet): void {
    const name = this.chainText(target);
    if (name === null) return;
    const value = preset ?? (valueNode ? this.collectRefs(valueNode) : { refs: [], calls: [] });
    const ctor = valueNode ? this.constructedType(valueNode) : null;
    const rec: AssignRec = {
      func: this.currentFunc(),
      target: name,
      value,
      line: line(at),
      ...(ctor ? { ctor } : {}),
    };
    this.out.assigns.push(rec);
  }

  /** `&Server{...}`, `Server{...}`, `new(Server)`: the type a variable holds. */
  private constructedType(node: TsNode): string | null {
    switch (node.type) {
      case 'unary_expression': {
        const operand = node.childForFieldName('operand');
        return operand ? this.constructedType(operand) : null;
      }
      case 'composite_literal': {
        const type = node.childForFieldName('type');
        return type ? this.typeName(type) : null;
      }
      case 'call_expression': {
        const fn = node.childForFieldName('function');
        if (!fn || text(fn) !== 'new') return null;
        const args = this.argumentsOf(node);
        return args[0] ? this.typeName(args[0]) : null;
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
    const kind: ControlRec['kind'] = node.type === 'if_statement' ? 'branch' : 'loop';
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
      refs.add(`${this.keyOwner(chain)}::${chain}`);
    };

    const visit = (current: TsNode): void => {
      switch (current.type) {
        case 'identifier':
        case 'field_identifier':
          push(text(current));
          return;
        case 'selector_expression':
        case 'index_expression':
        case 'slice_expression': {
          const chain = this.chainText(current);
          if (chain !== null) {
            push(chain);
            if (chain.startsWith('os.Args')) this.noteSource('os.Args', line(current));
            return;
          }
          for (const child of current.namedChildren) visit(child);
          return;
        }
        case 'call_expression': {
          const rec = this.recordCall(current);
          if (rec) {
            calls.push(rec.id);
            // `recordCall` already collected the arguments, and collecting them
            // here as well recorded every nested call twice: `f(g())` produced
            // three edges for two call sites.
            for (const arg of rec.args) calls.push(...arg.calls);
          }
          const fn = current.childForFieldName('function');
          if (fn) {
            // The callee's receiver is still a value: `db.Query(sql)` reads `db`
            // and `r.URL.Query().Get(x)` reads `r`.
            const chain = this.chainText(fn);
            if (chain !== null && !this.matcher(chain, rec?.root ?? chain, rec?.prop ?? null)) push(chain);
          }
          return;
        }
        case 'interpreted_string_literal':
        case 'raw_string_literal':
        case 'comment':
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
        case 'func_literal': {
          this.recordClosure(current);
          return;
        }
        case 'int_literal':
        case 'float_literal':
        case 'imaginary_literal':
        case 'rune_literal':
        case 'true':
        case 'false':
        case 'nil':
        case 'iota':
        case 'type_conversion_expression':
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

  private noteSource(root: string, at: number): void {
    const func = this.currentFunc();
    if (this.out.sources.some((entry) => entry.func === func && entry.root === root)) return;
    this.out.sources.push({ func, kind: 'cli', root, line: at });
  }

  /** A closure is a function like any other; its body is walked, not skipped. */
  private recordClosure(node: TsNode): string {
    const at = line(node);
    const id = `${this.rel}:<anon@L${at}>:${at}`;
    if (this.out.functions.some((entry) => entry.id === id)) return id;
    this.out.functions.push({
      id,
      file: this.rel,
      qname: `<anon@L${at}>`,
      name: `<anon@L${at}>`,
      kind: 'function',
      startLine: at,
      endLine: node.endPosition.row + 1,
      params: this.paramsOf(node),
      exported: false,
      async: false,
      decorators: [],
    });
    this.out.callbacks.push({ caller: this.currentFunc(), callee: id, line: at });
    const body = node.childForFieldName('body');
    if (body) {
      this.scopes.push({ funcId: id, locals: this.localsWithParams(body, this.paramsOf(node)) });
      this.walk(body);
      this.scopes.pop();
    }
    return id;
  }

  private recordCall(node: TsNode): CallRec | null {
    const fn = node.childForFieldName('function');
    if (!fn) return null;
    // `exec.Command(...).Output()` is two calls. The inner one builds the
    // process and holds the value that reaches it; the outer one reads the
    // result. Recording only the outer call loses the sink and with it the
    // argument the sink was handed.
    if (fn.type === 'selector_expression') {
      const operand = fn.childForFieldName('operand');
      if (operand?.type === 'call_expression') this.recordCall(operand);
    }
    let calleeText: string;
    if (fn.type === 'func_literal') {
      calleeText = `<closure@L${line(fn)}>`;
      this.recordClosure(fn);
    } else if (fn.type === 'parenthesized_expression') {
      const inner = fn.namedChildren[0];
      const chain = inner ? this.chainText(inner) : null;
      if (chain === null) return null;
      calleeText = chain;
    } else {
      const chain = this.chainText(fn);
      if (chain === null) return null;
      calleeText = chain;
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
      source: isSourceCall('go', calleeText) || undefined,
    };
    this.out.calls.push(rec);

    this.recordRoute(node, root, prop, argNodes);
    this.recordSourceCall(calleeText, line(node));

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

  /** `os.Args`, `flag.Arg` and the request accessors are taint sources. */
  private recordSourceCall(calleeText: string, at: number): void {
    if (!isSourceCall('go', calleeText)) return;
    const func = this.currentFunc();
    if (this.out.sources.some((entry) => entry.func === func && entry.root === calleeText)) return;
    const kind = calleeText.startsWith('os.Args') || calleeText.startsWith('flag.') ? 'cli' : 'http';
    this.out.sources.push({ func, kind, root: calleeText, line: at });
  }

  /**
   * A router registration is a route, not an ordinary call.
   *
   * `http.HandleFunc("/run", helper)`, `r.GET("/run", handler)` and
   * `e.POST("/run", handler)` all pass the handler as the last argument, so the
   * registration is recognised by the callee's shape: a `Handle`/`HandleFunc`
   * anywhere, or a verb-named method on something called like a router.
   */
  private recordRoute(node: TsNode, root: string, prop: string | null, args: TsNode[]): void {
    const verb = prop ? ROUTER_VERBS[prop] : undefined;
    if (!verb || args.length < 2) return;
    const isHandle = prop === 'Handle' || prop === 'HandleFunc';
    if (!isHandle && !ROUTER_ROOT.test(root)) return;
    const pathNode = args[0];
    if (!pathNode || pathNode.type !== 'interpreted_string_literal') return;
    const handler = args[args.length - 1];
    if (!handler) return;
    const route = {
      framework: isHandle ? (root === 'http' ? 'net/http' : `${root}.HandleFunc`) : `${root}.${prop}`,
      verb,
      path: unquote(text(pathNode)),
      router: root,
      line: line(node),
    };
    if (handler.type === 'identifier' || handler.type === 'selector_expression') {
      const name = this.chainText(handler);
      if (name === null) return;
      this.out.routes.push({ ...route, handlerName: name });
      return;
    }
    if (handler.type === 'func_literal') {
      const id = this.recordClosure(handler);
      this.out.routes.push({ ...route, handlerId: id });
    }
  }

  /**
   * Whether a matched call is a finding at all.
   *
   * `os.OpenFile` is the one Go sink whose kind depends on its arguments: the
   * flag word decides read or write, and a table that ignored it would call
   * `os.O_RDONLY` a file write.
   */
  private refineSink(sink: SinkMatch, argNodes: TsNode[]): SinkMatch {
    if (sink.kind !== 'fs_read') return sink;
    const flags = argNodes
      .slice(1)
      .map((arg) => text(arg))
      .join(' ');
    if (!/O_WRONLY|O_RDWR|O_CREATE|O_APPEND|O_TRUNC/.test(flags)) return sink;
    // The table matched a read from the callee's name; the flag word says the
    // file is opened for writing, so the kind is corrected rather than dropped.
    return { kind: 'fs_write', cwe: SINK_CWE.fs_write };
  }
}

export async function parseGoFile(rel: string, source: string): Promise<ParsedFile> {
  const extractor = new GoExtractor(rel, source);
  return extractor.parse();
}
