/**
 * C and C++ extractor.
 *
 * Same contract as the other extractors: one pass over a tree-sitter AST
 * producing functions, calls with the symbol references in their arguments,
 * assignments, returns and sinks. The grammars are upstream (`tree-sitter-c`
 * and `tree-sitter-cpp`, both MIT) and vendored as dependencies; everything
 * below is the part that is ours.
 *
 * Six things are C's own, and each one is a place the analysis could lose an
 * edge and answer `unreachable` on a sink something reaches:
 *
 * - **There is one global namespace.** A free function is visible by name to
 *   every translation unit the linker joins, so a call binds to the one
 *   definition in the repository with that name. A `static` function has
 *   internal linkage and binds only inside its own file.
 * - **A struct holds its "methods" as function pointers.** `ops->read(...)`
 *   names a field. Where the file assigned that field a function the graph can
 *   see, the call binds to it; where it did not, the site is a call through a
 *   value, because it can reach anything.
 * - **`main` is the process entry**, and `argv` is the attacker's string.
 * - **A library has no `main`.** Its exported symbols are then the entries,
 *   because the program that calls them is not in the tree.
 * - **A buffer sink is dangerous through one argument.** `strcpy(dst, src)`
 *   overflows from `src`, and a format string is dangerous through the format
 *   argument alone. Which argument is read from the sink table, not guessed.
 * - **A C++ method needs its receiver's type.** `parser->run()` binds only when
 *   `parser` was declared `Parser*`, so declarations and parameter types are
 *   recorded as the variable's class, the field `new X()` already fills.
 *
 * Nothing here decides a finding's state. The extractor produces structure; the
 * tracer walks it, and the contract caps a graph path at `reachable`.
 */

import { createSinkMatcher, SINK_CWE, unboundedScanFormat, type SinkMatch } from '../sinks.js';
import { getParser, hasErrorDeep, type TsNode } from '../languages.js';
import { isSourceCall } from '../sources.js';
import type {
  AssignRec,
  CallRec,
  ClassRec,
  FuncKind,
  FuncRec,
  ImportRec,
  ParamRec,
  ParsedFile,
  RefSet,
  SinkRec,
} from '../types.js';

const LITERALS = new Set([
  'string_literal',
  'raw_string_literal',
  'char_literal',
  'number_literal',
  'true',
  'false',
  'null',
  'nullptr',
  'concatenated_string',
  'sizeof_expression',
]);

/** The `scanf` family, whose format decides whether a read is bounded. */
const SCANF_FAMILY = new Set(['scanf', 'fscanf', 'sscanf', 'vscanf', 'vsscanf', 'vfscanf']);

interface Scope {
  funcId: string;
  locals: Set<string>;
  /** The class whose method body this is, so a member belongs to the class. */
  klass?: string;
  /** The namespace this body sits in, joined by `::`. */
  ns: string;
}

function line(node: TsNode): number {
  return node.startPosition.row + 1;
}

function text(node: TsNode): string {
  return node.text;
}

function unquote(raw: string): string {
  return raw.replace(/^["']|["']$/g, '');
}

/**
 * True when an expression carries no value from anywhere else.
 *
 * `sizeof(buf)` is a constant and a concatenation of literals is a literal.
 * Everything else — including a macro name, which the grammar cannot expand —
 * may carry a value.
 */
function isLiteralNode(node: TsNode): boolean {
  if (LITERALS.has(node.type)) return true;
  switch (node.type) {
    case 'cast_expression': {
      const value = node.childForFieldName('value');
      return value ? isLiteralNode(value) : false;
    }
    case 'parenthesized_expression': {
      const inner = node.namedChildren[0];
      return inner ? isLiteralNode(inner) : false;
    }
    case 'unary_expression': {
      const argument = node.childForFieldName('argument');
      return argument ? isLiteralNode(argument) : false;
    }
    case 'binary_expression':
      return node.namedChildren.every((child) => isLiteralNode(child));
    default:
      return false;
  }
}

/** The literal text of an argument, or null when it is not a literal. */
function literalText(node: TsNode | undefined): string | null {
  if (!node || !isLiteralNode(node)) return null;
  if (node.type === 'concatenated_string') {
    return node.namedChildren.map((child) => unquote(text(child))).join('');
  }
  return unquote(text(node));
}

/** The innermost name of a declarator chain: `char *(*fp)[4]` yields `fp`. */
function declaratorName(node: TsNode): string | null {
  if (node.type === 'identifier' || node.type === 'field_identifier' || node.type === 'type_identifier') {
    return text(node);
  }
  if (node.type === 'qualified_identifier' || node.type === 'destructor_name' || node.type === 'operator_name') {
    return text(node);
  }
  const declarator = node.childForFieldName('declarator');
  if (declarator) return declaratorName(declarator);
  const last = node.namedChildren[node.namedChildren.length - 1];
  return last ? declaratorName(last) : null;
}

/**
 * The declarator that makes a declaration a function.
 *
 * `char *f(void)` holds a `function_declarator` under a pointer declarator, and
 * a prototype holds one directly, so the chain is walked rather than matched on
 * the first node.
 */
function functionDeclaratorOf(node: TsNode): TsNode | null {
  let current: TsNode | null = node;
  const seen = new Set<number>();
  while (current && !seen.has(current.id)) {
    seen.add(current.id);
    if (current.type === 'function_declarator') return current;
    current = current.childForFieldName('declarator');
  }
  return null;
}

/** True when a declarator describes a pointer to a function, not a function. */
function isFunctionPointerDeclarator(node: TsNode): boolean {
  if (node.type !== 'function_declarator') return false;
  const inner = node.childForFieldName('declarator');
  if (!inner) return false;
  return inner.type === 'parenthesized_declarator' || inner.type === 'pointer_declarator';
}

/**
 * The type a declaration names, when the repository could declare it:
 * `Parser`, `struct ctx`, `app::Parser`. A primitive type is dropped, because
 * `int x` is not an object whose methods exist.
 */
function userTypeName(node: TsNode | null): string | null {
  if (!node) return null;
  switch (node.type) {
    case 'type_identifier':
      return text(node);
    case 'struct_specifier':
    case 'class_specifier':
    case 'union_specifier': {
      const name = node.childForFieldName('name');
      return name ? text(name) : null;
    }
    case 'qualified_identifier':
      // `a::P parser;` is a `P` in `a`, and there may be a `P` in `b`. The
      // namespace is part of the type, so the method lookup can tell them apart.
      return text(node);
    case 'template_type': {
      const name = node.childForFieldName('name');
      return name ? userTypeName(name) : null;
    }
    case 'type_descriptor': {
      const inner = node.childForFieldName('type');
      return userTypeName(inner);
    }
    default:
      return null;
  }
}

/** The declarator nodes a declaration introduces, without their initializers. */
function declaratorsOf(declaration: TsNode): TsNode[] {
  const out: TsNode[] = [];
  for (const child of declaration.namedChildren) {
    if (child.type === 'init_declarator') {
      const declarator = child.childForFieldName('declarator');
      if (declarator) out.push(declarator);
      continue;
    }
    if (
      child.type === 'identifier' ||
      // A class member is spelled `field_identifier`, and its declared type is
      // what binds a call on it from another function of the same class.
      child.type === 'field_identifier' ||
      child.type === 'pointer_declarator' ||
      child.type === 'array_declarator' ||
      child.type === 'function_declarator' ||
      child.type === 'parenthesized_declarator' ||
      child.type === 'reference_declarator' ||
      child.type === 'attributed_declarator'
    ) {
      out.push(child);
    }
  }
  return out;
}

export class CExtractor {
  private readonly out: ParsedFile;
  private readonly scopes: Scope[] = [];
  private readonly matcherFn: (callee: string, root: string, prop: string | null) => SinkMatch | null;
  private readonly classStack: string[] = [];
  /** Every class and struct name the file declares, from a pre-pass. */
  private readonly classNames = new Set<string>();
  /** File-scope variables declared as function pointers, by name. */
  private readonly fileFunctionPointers = new Set<string>();
  /** Set while a class body is walked, so a member's type is keyed by its class. */
  private memberOwner: string | null = null;
  /** Class → the fields it declares as function pointers. */
  private readonly pointerFields = new Map<string, Set<string>>();

  constructor(
    private readonly rel: string,
    private readonly source: string,
    private readonly lang: 'c' | 'cpp',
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
    this.matcherFn = createSinkMatcher({ lang, imports: [] });
  }

  async parse(): Promise<ParsedFile> {
    const parser = await getParser(this.lang);
    const tree = parser.parse(this.source);
    const root = tree.rootNode;
    this.prescan(root);
    const moduleId = this.moduleFunction(root);
    this.scopes.push({ funcId: moduleId, locals: new Set(), ns: '' });
    this.walk(root);
    this.scopes.pop();
    if (hasErrorDeep(root)) this.out.parseError = 'syntax errors present';
    return this.out;
  }

  /**
   * A pass that only records names: the types the file declares, which of their
   * fields are function pointers, and which file-scope variables hold one.
   *
   * A member call is a call through a value when its field is a pointer, and
   * that has to be known before the call is recorded.
   */
  private prescan(node: TsNode, atFileScope = true): void {
    switch (node.type) {
      case 'class_specifier':
      case 'struct_specifier':
      case 'union_specifier': {
        const name = node.childForFieldName('name');
        const label = name ? (text(name).split('::').pop() ?? null) : null;
        if (label) this.classNames.add(label);
        const body = node.childForFieldName('body');
        if (label && body) {
          const fields = new Set<string>();
          for (const child of body.namedChildren) {
            if (child.type !== 'field_declaration' && child.type !== 'declaration') continue;
            for (const declarator of declaratorsOf(child)) {
              const fn = functionDeclaratorOf(declarator);
              if (!fn || !isFunctionPointerDeclarator(fn)) continue;
              const field = declaratorName(fn);
              if (field) fields.add(field);
            }
          }
          if (fields.size > 0) this.pointerFields.set(label, fields);
        }
        for (const child of node.namedChildren) this.prescan(child, false);
        return;
      }
      case 'declaration': {
        if (atFileScope) {
          for (const declarator of declaratorsOf(node)) {
            const fn = functionDeclaratorOf(declarator);
            if (!fn || !isFunctionPointerDeclarator(fn)) continue;
            const name = declaratorName(fn);
            if (name) this.fileFunctionPointers.add(name);
          }
        }
        for (const child of node.namedChildren) this.prescan(child, false);
        return;
      }
      case 'function_definition':
        for (const child of node.namedChildren) this.prescan(child, false);
        return;
      default:
        for (const child of node.namedChildren) this.prescan(child, atFileScope);
    }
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

  private scope(): Scope {
    const scope = this.scopes[this.scopes.length - 1];
    if (!scope) throw new Error('no scope');
    return scope;
  }

  private currentFunc(): string {
    return this.scope().funcId;
  }

  /** A member write and a member read of the same field are one value. */
  private keyOwner(chain: string): string {
    const rootName = chain.split(/[.[\]]/)[0] ?? chain;
    const klass = this.classStack[this.classStack.length - 1] ?? this.scope().klass;
    if (rootName === 'this' && klass) return `${this.rel}#${klass}`;
    for (let i = this.scopes.length - 1; i >= 0; i--) {
      const candidate = this.scopes[i];
      if (candidate && candidate.locals.has(rootName)) return candidate.funcId;
    }
    return this.currentFunc();
  }

  private walk(node: TsNode): void {
    switch (node.type) {
      case 'preproc_include':
        this.recordInclude(node);
        return;
      case 'preproc_def':
      case 'preproc_function_def':
      case 'comment':
        // A macro body is not walked: the grammar does not expand it, so a call
        // written inside one is not a call site the compiled program makes.
        return;
      case 'preproc_ifdef':
      case 'preproc_if':
      case 'preproc_else':
      case 'preproc_elif': {
        for (const child of node.namedChildren) {
          if (child.type === 'preproc_arg' || child.type === 'comment') continue;
          this.walk(child);
        }
        return;
      }
      case 'namespace_definition': {
        const name = node.childForFieldName('name');
        const label = name ? text(name) : '';
        const body = node.childForFieldName('body');
        if (!body) return;
        const outer = this.scope();
        const ns = label ? (outer.ns ? `${outer.ns}::${label}` : label) : outer.ns;
        this.scopes.push({ funcId: outer.funcId, locals: outer.locals, ns });
        for (const child of body.namedChildren) this.walk(child);
        this.scopes.pop();
        return;
      }
      case 'linkage_specification': {
        // `extern "C" { ... }` gives its contents C linkage, which is the
        // widest the repository has, and is not a namespace.
        for (const child of node.namedChildren) this.walk(child);
        return;
      }
      case 'template_declaration': {
        for (const child of node.namedChildren) {
          if (child.type === 'template_parameter_list' || child.type === 'comment') continue;
          this.walk(child);
        }
        return;
      }
      case 'class_specifier':
      case 'struct_specifier':
      case 'union_specifier': {
        const body = node.childForFieldName('body');
        if (!body) {
          for (const child of node.namedChildren) this.walk(child);
          return;
        }
        const name = node.childForFieldName('name');
        const label = name ? (text(name).split('::').pop() ?? text(name)) : `<anon@L${line(node)}>`;
        this.recordClass(label, node, body);
        this.classStack.push(label);
        const outerOwner = this.memberOwner;
        this.memberOwner = `${this.rel}#${label}`;
        for (const child of body.namedChildren) {
          if (child.type === 'function_definition') this.processFunction(child, { inClass: true });
          else if (child.type === 'declaration' || child.type === 'field_declaration') this.recordDeclaration(child);
          else if (child.type === 'class_specifier' || child.type === 'struct_specifier') this.walk(child);
        }
        this.memberOwner = outerOwner;
        this.classStack.pop();
        return;
      }
      case 'function_definition':
        this.processFunction(node, {});
        return;
      case 'declaration':
        this.recordDeclaration(node);
        return;
      case 'expression_statement': {
        const inner = node.namedChildren[0];
        if (inner) this.walkExpression(inner);
        return;
      }
      case 'return_statement': {
        const valueNode = node.namedChildren[0];
        const value = valueNode ? this.collectRefs(valueNode) : { refs: [], calls: [] };
        this.out.returns.push({ func: this.currentFunc(), value, line: line(node) });
        return;
      }
      default:
        for (const child of node.namedChildren) this.walk(child);
    }
  }

  private walkExpression(node: TsNode): void {
    if (node.type === 'call_expression') {
      // `recordCall` reads its own arguments, so walking them again would
      // record every nested call twice.
      this.recordCall(node);
      return;
    }
    if (node.type === 'assignment_expression') {
      this.recordAssignment(node);
      return;
    }
    this.collectRefs(node);
  }

  /**
   * `#include "parser.h"` is the only dependency a C file declares.
   *
   * The quoted form is relative to the including file and the angled form names
   * a system header. Both are recorded; the resolver reads the quoted ones to
   * find a header in this repository, and the indexer re-derives an includer
   * when the header changes.
   */
  private recordInclude(node: TsNode): void {
    const pathNode = node.childForFieldName('path');
    if (!pathNode) return;
    const raw = text(pathNode);
    const source = unquote(raw);
    if (!source) return;
    const rec: ImportRec = { source, names: [], line: line(node) };
    if (raw.startsWith('"')) rec.namespace = 'local';
    this.out.imports.push(rec);
  }

  private recordClass(label: string, node: TsNode, body: TsNode): void {
    if (this.out.classes.some((entry) => entry.name === label)) return;
    const bases: string[] = [];
    for (const child of node.namedChildren) {
      if (child.type !== 'base_class_clause') continue;
      for (const base of child.namedChildren) {
        if (base.type === 'access_specifier' || base.type === 'virtual') continue;
        bases.push(text(base));
      }
    }
    const rec: ClassRec = {
      name: label,
      file: this.rel,
      startLine: line(node),
      endLine: body.endPosition.row + 1,
      bases,
    };
    this.out.classes.push(rec);
  }

  /**
   * A declaration binds a name, and its type is what later binds a call.
   *
   * `Parser p;` is not an assignment, but `p.run()` is the same edge
   * `Parser *p = new Parser(); p->run()` produces, so the declared type is
   * recorded in the field the resolver already reads for a constructed object.
   */
  private recordDeclaration(declaration: TsNode): void {
    const type = userTypeName(declaration.childForFieldName('type'));
    // The declarators an initializer already handled, so the plain loop below
    // does not record their construction a second time.
    const initialized = new Set<number>();
    for (const child of declaration.namedChildren) {
      if (child.type !== 'init_declarator') continue;
      const inner = child.childForFieldName('declarator');
      if (inner) initialized.add(inner.id);
    }
    for (const child of declaration.namedChildren) {
      if (child.type !== 'init_declarator') continue;
      const declarator = child.childForFieldName('declarator');
      const value = child.childForFieldName('value');
      if (!declarator || !value) continue;
      const name = declaratorName(declarator);
      if (!name) continue;
      const fn = functionDeclaratorOf(declarator);
      if (fn && isFunctionPointerDeclarator(fn)) {
        this.recordAlias(name, value, child);
        continue;
      }
      if (value.type === 'initializer_list') {
        this.recordInitializerList(name, value);
        const elements = value.namedChildren.filter((entry) => entry.type !== 'comment');
        // A braced list with no designators is the constructor's argument
        // list, so `Reader r{argv[1]}` builds an object the way `Reader(argv[1])`
        // does. An aggregate initializer (`.read = my_read`) is not a call.
        const positional = elements.every((entry) => entry.type !== 'initializer_pair');
        if (type && positional && !this.memberOwner) this.recordConstruction(type, child, elements);
        else this.collectRefs(value);
        continue;
      }
      if (type && value.type === 'new_expression') {
        // `new Reader(x)` builds the object and passes x to the constructor.
        // The call record carries both the edge and the argument, so the
        // assignment below takes its value from the same collection.
        const args = this.recordConstruction(type, child, this.newArguments(value));
        this.out.assigns.push({
          func: this.currentFunc(),
          target: name,
          value: this.mergeRefs(args),
          line: line(child),
          ctor: type,
        });
        continue;
      }
      this.pushAssignment(name, value, child, type ? { ctor: type } : undefined);
    }
    if (!type) return;
    for (const declarator of declaratorsOf(declaration)) {
      // A prototype declares a function, not a variable of this type.
      if (functionDeclaratorOf(declarator)) continue;
      const name = declaratorName(declarator);
      if (!name) continue;
      this.out.assigns.push({
        func: this.memberOwner ?? this.currentFunc(),
        target: name,
        value: { refs: [], calls: [] },
        line: line(declaration),
        ctor: type,
      });
      // `Reader r;` builds a Reader here. A pointer or a reference names an
      // object built elsewhere, and a member is built by its class's
      // constructor, whose body this pass does not join to the declaration.
      if (
        !initialized.has(declarator.id) &&
        !this.memberOwner &&
        declarator.type !== 'pointer_declarator' &&
        declarator.type !== 'reference_declarator'
      ) {
        this.recordConstruction(type, declaration);
      }
    }
  }

  /** The argument nodes of a `new T(...)` expression. */
  private newArguments(node: TsNode): TsNode[] {
    const args = node.namedChildren.find((child) => child.type === 'argument_list');
    return args ? args.namedChildren.filter((child) => child.type !== 'comment') : [];
  }

  /** One value from the parts a construction was given. */
  private mergeRefs(parts: RefSet[]): RefSet {
    const merged: RefSet = { refs: [], calls: [], built: false };
    for (const part of parts) {
      merged.refs.push(...part.refs);
      merged.calls.push(...part.calls);
      if (part.built) merged.built = true;
    }
    return merged;
  }

  /**
   * The construction a declaration or a `new` performs, as a call.
   *
   * A constructor runs when an object is built, but the grammar writes that as
   * a declaration (`Reader r;`) or an operator (`new Reader(x)`), not as a
   * call. Without this record the constructor's body has no caller, and a sink
   * inside it answers `unreachable` however plainly the program builds the
   * object. The record is named by the type, which is what the resolver's
   * constructor lookup reads, and it carries the arguments so the value path
   * into the constructor's parameters is the same one a written call gives.
   */
  private recordConstruction(type: string, at: TsNode, argNodes: TsNode[] = []): RefSet[] {
    const segments = type.split('::');
    const className = segments[segments.length - 1] ?? type;
    // The constructor's own name, `Reader::Reader`, not the type's: a call
    // named only `Reader` could bind a free function of that name, and a
    // declaration does not call one. The qualified name is what the resolver's
    // constructor lookup reads.
    const ctor = `${type}::${className}`;
    const args = argNodes.map((arg) => this.collectRefs(arg));
    this.out.calls.push({
      id: `${this.rel}:${line(at)}:${ctor}:${this.out.calls.length}`,
      caller: this.currentFunc(),
      calleeText: ctor,
      root: type,
      prop: className,
      file: this.rel,
      line: line(at),
      args,
    });
    return args;
  }

  /** `struct ops o = { .read = my_read };` — the C vtable, field by field. */
  private recordInitializerList(base: string, list: TsNode): void {
    for (const child of list.namedChildren) {
      if (child.type !== 'initializer_pair') continue;
      const designator = child.childForFieldName('designator');
      const value = child.childForFieldName('value');
      if (!designator || !value) continue;
      const field = text(designator).replace(/^\./, '');
      if (value.type === 'initializer_list') {
        this.recordInitializerList(`${base}.${field}`, value);
        continue;
      }
      this.recordAlias(`${base}.${field}`, value, child);
    }
  }

  /**
   * `cb = handle` and `ops->read = my_read` name a function.
   *
   * The name is kept in `alias` rather than in `value.refs`: a function is not
   * a value a taint path can carry, and recording it as one made every function
   * name look like an input source.
   */
  private recordAlias(target: string, value: TsNode, at: TsNode): void {
    const alias = value.type === 'identifier' ? text(value) : null;
    this.out.assigns.push({
      func: this.currentFunc(),
      target,
      value: { refs: [], calls: [] },
      line: line(at),
      ...(alias ? { alias } : {}),
    });
  }

  private recordAssignment(node: TsNode): void {
    const left = node.childForFieldName('left');
    const right = node.childForFieldName('right');
    if (!left || !right) return;
    const target = this.chainText(left);
    if (target === null) {
      this.collectRefs(right);
      return;
    }
    if (right.type === 'identifier') this.recordAlias(target, right, node);
    const ctor = this.constructedType(right);
    const value =
      ctor && right.type === 'new_expression'
        ? this.mergeRefs(this.recordConstruction(ctor, node, this.newArguments(right)))
        : this.collectRefs(right);
    const operator = node.childForFieldName('operator');
    const compound = operator !== null && text(operator) !== '=';
    if (compound) {
      const previous = this.collectRefs(left);
      value.refs = [...new Set([...previous.refs, ...value.refs])];
      value.calls = [...previous.calls, ...value.calls];
      value.built = true;
    }
    this.out.assigns.push({
      func: this.currentFunc(),
      target,
      value,
      line: line(node),
      ...(ctor ? { ctor } : {}),
    });
  }

  /** The type a variable is built from: `new Parser()`, `(Parser)x`. */
  private constructedType(node: TsNode): string | null {
    if (node.type === 'new_expression' || node.type === 'compound_literal_expression') {
      return userTypeName(node.childForFieldName('type'));
    }
    if (node.type === 'cast_expression') return userTypeName(node.childForFieldName('type'));
    return null;
  }

  private pushAssignment(
    name: string,
    valueNode: TsNode,
    at: TsNode,
    preset?: Pick<AssignRec, 'ctor'>,
  ): void {
    const value = this.collectRefs(valueNode);
    const ctor = preset?.ctor ?? this.constructedType(valueNode);
    this.out.assigns.push({
      func: this.currentFunc(),
      target: name,
      value,
      line: line(at),
      ...(ctor ? { ctor } : {}),
    });
  }

  /**
   * A parameter's declared type binds a member call made on it, so it is
   * recorded the way a local declaration is.
   */
  private paramsOf(declarator: TsNode, funcId: string): ParamRec[] {
    const params: ParamRec[] = [];
    const list = declarator.childForFieldName('parameters');
    if (!list) return params;
    let index = 0;
    for (const declaration of list.namedChildren) {
      if (declaration.type === 'comment') continue;
      if (declaration.type === 'variadic_parameter') break;
      if (declaration.type !== 'parameter_declaration') continue;
      const nameNode = declaration.childForFieldName('declarator');
      const name = nameNode ? (declaratorName(nameNode) ?? `$arg${index}`) : `$arg${index}`;
      params.push({ name, index, line: line(declaration) });
      index += 1;
      const type = userTypeName(declaration.childForFieldName('type'));
      if (!type) continue;
      this.out.assigns.push({
        func: funcId,
        target: name,
        value: { refs: [], calls: [] },
        line: line(declaration),
        ctor: type,
      });
    }
    return params;
  }

  private processFunction(node: TsNode, options: { inClass?: boolean }): void {
    const declarator = functionDeclaratorOf(node);
    if (!declarator || isFunctionPointerDeclarator(declarator)) return;
    const nameNode = declarator.childForFieldName('declarator');
    if (!nameNode) return;
    const name = this.functionName(nameNode);
    if (!name) return;
    // Everything before the name, as the definition spells it, prefixed by the
    // namespace it sits in. `int app::Util::copy(...)` written at global scope
    // keeps `app::Util`; the same body inside `namespace app { }` keeps it too,
    // because the two are the same function and both must be findable by the
    // call that names it.
    const parts = text(nameNode).split('::');
    const writtenName = parts.pop() ?? name;
    const explicitScope = parts.join('::');
    const enclosing = this.scope().ns;
    const namespaceOf = [enclosing, explicitScope].filter(Boolean).join('::');
    const lastScope = parts[parts.length - 1] ?? '';
    // A constructor or destructor written outside its class spells the class as
    // the scope before its own name: `Reader::Reader` and `Reader::~Reader` are
    // members of `Reader` even when this file never declares the class. The name
    // alone proves it, and the class index cannot: a `.cpp` that includes its
    // header does not parse it here.
    const memberName = lastScope !== '' && (name === lastScope || name.startsWith('~'));
    const className = options.inClass
      ? this.classStack[this.classStack.length - 1]
      : lastScope && (this.classNames.has(lastScope) || memberName)
        ? lastScope
        : undefined;
    const qname = options.inClass
      ? `${namespaceOf ? `${namespaceOf}::` : ''}${className}.${name}`
      : namespaceOf
        ? `${namespaceOf}::${name}`
        : name;
    void writtenName;
    const id = `${this.rel}:${qname}:${line(node)}`;
    const storage = node.namedChildren
      .filter((child) => child.type === 'storage_class_specifier')
      .map((child) => text(child));
    const params = this.paramsOf(declarator, id);
    this.out.functions.push({
      id,
      file: this.rel,
      qname,
      name,
      kind: (options.inClass || memberName ? 'method' : 'function') as FuncKind,
      ...(className ? { className } : {}),
      startLine: line(node),
      endLine: node.endPosition.row + 1,
      params,
      exported: this.isExported(node, storage, className),
      async: false,
      decorators: [],
    });
    if (!className && (name === 'main' || name === 'wmain' || name === 'WinMain')) {
      this.out.console.push({
        line: line(node),
        kind: 'argv',
        handlerName: name,
        handlerId: id,
        detail: `${name}(${params.map((param) => param.name).join(', ')})`,
      });
    }
    const body = node.childForFieldName('body');
    if (!body) return;
    const locals = new Set(params.map((param) => param.name));
    for (const local of this.declaredLocals(body)) locals.add(local);
    const scope: Scope = { funcId: id, locals, ns: namespaceOf };
    if (className) scope.klass = className;
    this.scopes.push(scope);
    this.walk(body);
    this.scopes.pop();
  }

  private functionName(node: TsNode): string | null {
    switch (node.type) {
      case 'identifier':
      case 'field_identifier':
      case 'operator_name':
      case 'destructor_name':
        return text(node);
      case 'qualified_identifier': {
        // `int app::Parser::parse(...)`: the declared name is the last segment.
        // The grammar nests the field, so its own `name` is `Parser::parse`.
        const name = node.childForFieldName('name');
        const written = name ? text(name) : text(node);
        return written.split('::').pop() ?? written;
      }
      case 'template_function': {
        const name = node.childForFieldName('name');
        return name ? text(name) : null;
      }
      case 'parenthesized_declarator':
      case 'pointer_declarator':
      case 'reference_declarator': {
        const inner = node.childForFieldName('declarator');
        return inner ? this.functionName(inner) : null;
      }
      default:
        return null;
    }
  }

  /**
   * Whether a symbol has external linkage, which is what makes it a library's
   * API. `static` removes it, and so does an anonymous namespace in C++.
   */
  private isExported(node: TsNode, storage: string[], className?: string): boolean {
    if (storage.includes('static')) return false;
    let cursor: TsNode | null = node.parent;
    while (cursor) {
      if (cursor.type === 'namespace_definition' && !cursor.childForFieldName('name')) return false;
      cursor = cursor.parent;
    }
    if (className) return this.isPublicMember(node);
    return true;
  }

  /**
   * A private method is not an entry however exported its class is, and the
   * default visibility of a `class` body is private while a `struct`'s is
   * public. The specifiers are read rather than assumed.
   */
  private isPublicMember(node: TsNode): boolean {
    let cursor: TsNode | null = node.parent;
    while (cursor) {
      if (
        cursor.type === 'class_specifier' ||
        cursor.type === 'struct_specifier' ||
        cursor.type === 'union_specifier'
      ) {
        let visibility = cursor.type === 'class_specifier' ? 'private' : 'public';
        const body = cursor.childForFieldName('body');
        for (const child of body?.namedChildren ?? []) {
          const before =
            child.startPosition.row < node.startPosition.row ||
            (child.startPosition.row === node.startPosition.row &&
              child.startPosition.column < node.startPosition.column);
          if (!before) break;
          if (child.type === 'access_specifier') visibility = text(child).replace(':', '');
        }
        return visibility === 'public';
      }
      cursor = cursor.parent;
    }
    // A method defined outside its class body carries no visibility of its own;
    // its declaration does, and this pass does not read declarations.
    return true;
  }

  /** Every name a body declares as a local, so a call through one is a value. */
  private declaredLocals(body: TsNode): Set<string> {
    const locals = new Set<string>();
    const visit = (node: TsNode): void => {
      switch (node.type) {
        case 'declaration': {
          for (const declarator of declaratorsOf(node)) {
            const name = declaratorName(declarator);
            if (name) locals.add(name);
          }
          for (const child of node.namedChildren) visit(child);
          return;
        }
        case 'for_range_loop': {
          const declarator = node.childForFieldName('declarator');
          const name = declarator ? declaratorName(declarator) : null;
          if (name) locals.add(name);
          for (const child of node.namedChildren) visit(child);
          return;
        }
        case 'function_definition':
        case 'class_specifier':
        case 'struct_specifier':
        case 'lambda_expression':
          return;
        default:
          for (const child of node.namedChildren) visit(child);
      }
    };
    visit(body);
    return locals;
  }

  private chainText(node: TsNode): string | null {
    switch (node.type) {
      case 'identifier':
      case 'field_identifier':
      case 'type_identifier':
        return text(node);
      case 'this':
        return 'this';
      case 'field_expression': {
        const argument = node.childForFieldName('argument');
        const field = node.childForFieldName('field');
        if (!argument || !field) return null;
        const base = this.chainText(argument);
        return base === null ? text(field) : `${base}.${text(field)}`;
      }
      case 'subscript_expression': {
        const argument = node.childForFieldName('argument');
        const base = argument ? this.chainText(argument) : null;
        return base === null ? null : `${base}[...]`;
      }
      case 'pointer_expression': {
        const argument = node.childForFieldName('argument');
        return argument ? this.chainText(argument) : null;
      }
      case 'parenthesized_expression': {
        const inner = node.namedChildren[0];
        return inner ? this.chainText(inner) : null;
      }
      case 'qualified_identifier':
        return text(node).split('::').join('.');
      case 'template_function': {
        const name = node.childForFieldName('name');
        return name ? this.chainText(name) : null;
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
        case 'this':
          push('this');
          return;
        case 'field_expression':
        case 'subscript_expression': {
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
          if (rec) {
            calls.push(rec.id);
            for (const arg of rec.args) calls.push(...arg.calls);
          }
          const fn = current.childForFieldName('function');
          if (fn) {
            // The receiver of a call is still a value the expression reads.
            const chain = this.chainText(fn);
            if (chain !== null) push(chain);
          }
          return;
        }
        case 'new_expression': {
          // `take(new Reader(x))` builds an object in the argument. The
          // construction is a call wherever it is written, and its arguments
          // are collected once, by the record.
          const type = this.constructedType(current);
          if (type) {
            this.recordConstruction(type, current, this.newArguments(current));
            return;
          }
          for (const child of current.namedChildren) visit(child);
          return;
        }
        case 'string_literal':
        case 'raw_string_literal':
        case 'char_literal':
        case 'number_literal':
        case 'comment':
        case 'true':
        case 'false':
        case 'null':
        case 'nullptr':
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
        case 'init_declarator': {
          const value = current.childForFieldName('value');
          if (value) visit(value);
          return;
        }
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
    const fn = node.childForFieldName('function');
    if (!fn) return null;
    let calleeText: string;
    let root = '';
    let prop: string | null = null;
    let dynamic = false;

    switch (fn.type) {
      case 'identifier':
      case 'qualified_identifier':
      case 'template_function': {
        calleeText = text(fn);
        const segments = calleeText.split('::');
        if (segments.length > 1) {
          root = segments.slice(0, -1).join('::');
          // `R::run<int>` names `run`: the template arguments specialize the
          // function the repository defines, they are not part of its name.
          prop = (segments[segments.length - 1] ?? null)?.replace(/<.*$/, '') ?? null;
        }
        break;
      }
      case 'field_expression': {
        const argument = fn.childForFieldName('argument');
        const field = fn.childForFieldName('field');
        if (!argument || !field) return null;
        const base = this.chainText(argument) ?? text(argument);
        const separator = text(fn).includes('->') ? '->' : '.';
        calleeText = `${base}${separator}${text(field)}`;
        root = base;
        // `r.run<int>(x)` calls `run`; the instantiation is written at the
        // call site, and the method lookup is by the name the class declares.
        prop = text(field).replace(/<.*$/, '');
        // C has no methods, so a member call is a function pointer there. In
        // C++ it is a method unless the class declares the field as a pointer.
        dynamic = this.lang === 'c' || this.classFieldIsPointer(prop);
        break;
      }
      case 'parenthesized_expression':
      case 'pointer_expression':
      case 'subscript_expression': {
        // `(*fp)(x)`, `(cb)(x)` and `handlers[0](x)`: the callee is a value,
        // whatever it is named. Dropping one of these lost the call entirely,
        // and a sink behind it then read `unreachable` on nothing at all.
        calleeText = text(fn).replace(/\s+/g, '');
        dynamic = true;
        break;
      }
      default:
        return null;
    }

    // A call to a file-scope function pointer or to a local is a call through a
    // value even though it is written as a bare name.
    if (!prop && (this.fileFunctionPointers.has(calleeText) || this.scope().locals.has(calleeText))) {
      dynamic = true;
    }

    const argNodes = this.argumentsOf(node);
    const args = argNodes.map((arg) => this.collectRefs(arg));
    const fnArgs = this.functionArguments(argNodes);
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
      ...(dynamic ? { dynamic: true } : {}),
      ...(fnArgs.length > 0 ? { fnArgs } : {}),
    };
    this.out.calls.push(rec);
    this.recordSourceCall(calleeText, line(node));

    const matched = this.matcherFn(calleeText, root, prop);
    const sink = matched ? this.refineSink(calleeText, matched, argNodes) : null;
    if (sink) this.out.sinks.push(this.sinkRecord(rec, sink, args, argNodes));
    return rec;
  }

  /**
   * Arguments written as the name of a function: `qsort(v, n, sizeof *v, cmp)`.
   *
   * A bare name is a function here only when it is not one of this function's
   * own locals, because a local of the same name would be a pointer the graph
   * cannot resolve. Whether the name is a function at all is the resolver's
   * question, and it answers it against the repository's own definitions.
   */
  private functionArguments(argNodes: TsNode[]): Array<{ index: number; name: string }> {
    const out: Array<{ index: number; name: string }> = [];
    const named = new Set(this.scope().locals);
    argNodes.forEach((node, index) => {
      const target =
        node.type === 'identifier'
          ? node
          : node.type === 'pointer_expression'
            ? node.childForFieldName('argument')
            : null;
      if (!target || target.type !== 'identifier') return;
      const name = text(target);
      if (named.has(name)) return;
      out.push({ index, name });
    });
    return out;
  }

  private classFieldIsPointer(field: string): boolean {
    const owners = [...this.classStack, ...this.classNames];
    return owners.some((owner) => this.pointerFields.get(owner)?.has(field) === true);
  }

  /**
   * The sink, with the argument that carries its danger.
   *
   * Three rulings happen here and nowhere else, because all three need the
   * argument nodes rather than the callee's name:
   *
   * - a literal format string is not CWE-134, so `printf("%s", x)` produces no
   *   sink at all, and `sprintf(buf, "%s", x)` produces the buffer overflow it
   *   actually is;
   * - a `scanf` format with a field width is bounded, so it produces no sink;
   * - `fopen`'s mode decides read from write.
   */
  private refineSink(calleeText: string, sink: SinkMatch, argNodes: TsNode[]): SinkMatch | null {
    if (sink.whenArg) {
      const node = argNodes[sink.whenArg.index];
      if (!node || !sink.whenArg.text.test(text(node))) return null;
    }
    if (sink.kind === 'fs_read') {
      const flags = argNodes[1] ? text(argNodes[1]) : '';
      if (/["'][wa+]|O_WRONLY|O_RDWR|O_CREAT|O_APPEND|O_TRUNC/.test(flags)) {
        return { ...sink, kind: 'fs_write', cwe: SINK_CWE.fs_write };
      }
      return sink;
    }
    if (sink.kind === 'format_string') {
      const formatArg = sink.formatArg ?? 0;
      const format = literalText(argNodes[formatArg]);
      if (format !== null) {
        // A literal format cannot be chosen by an attacker. Where a fixed
        // destination exists the call is still an overflow sink, driven by the
        // values that follow the format; where there is no destination the
        // program is correct and the call is not a sink.
        if (sink.bufferDest === undefined) return null;
        return {
          kind: 'buffer_overflow',
          cwe: SINK_CWE.buffer_overflow,
          valueArgs: argNodes.slice(formatArg + 1).map((_, index) => index + formatArg + 1),
        };
      }
      return { ...sink, valueArgs: [formatArg] };
    }
    if (sink.kind === 'buffer_overflow') {
      const base = calleeText.replace(/^::/, '').replace(/^std::/, '');
      if (SCANF_FAMILY.has(base)) {
        // `scanf`'s format is its first argument; the stream or string comes
        // first in the other three.
        const formatIndex = base === 'scanf' || base === 'vscanf' ? 0 : 1;
        const format = literalText(argNodes[formatIndex]);
        if (!unboundedScanFormat(format)) return null;
      }
    }
    return sink;
  }

  private sinkRecord(rec: CallRec, sink: SinkMatch, args: RefSet[], argNodes: TsNode[]): SinkRec {
    const positions = sink.valueArgs ?? argNodes.map((_, index) => index);
    const merged: RefSet = { refs: [], calls: [], built: false };
    for (const index of positions) {
      const arg = args[index];
      if (!arg) continue;
      merged.refs.push(...arg.refs);
      merged.calls.push(...arg.calls);
      if (arg.built) merged.built = true;
    }
    const dangerous = positions
      .map((index) => argNodes[index])
      .filter((node): node is TsNode => node !== undefined);
    return {
      id: `sink:${rec.id}`,
      file: this.rel,
      func: rec.caller,
      line: rec.line,
      kind: sink.kind,
      cwe: sink.cwe,
      text: rec.calleeText,
      args: merged,
      dynamic: dangerous.some((node) => !isLiteralNode(node)),
    };
  }

  /** A read of stdin is an entry point, and its result carries outside input. */
  private recordSourceCall(calleeText: string, at: number): void {
    if (!isSourceCall(this.lang, calleeText)) return;
    const func = this.currentFunc();
    if (this.out.sources.some((entry) => entry.func === func && entry.root === calleeText)) return;
    this.out.sources.push({ func, kind: 'stdin', root: calleeText, line: at });
  }
}

export async function parseCFile(rel: string, source: string): Promise<ParsedFile> {
  return new CExtractor(rel, source, 'c').parse();
}

export async function parseCppFile(rel: string, source: string): Promise<ParsedFile> {
  return new CExtractor(rel, source, 'cpp').parse();
}

/**
 * A header may be either language, and the extension does not say which.
 *
 * The C++ grammar is tried first because it is the superset and the C grammar
 * cannot answer the question: it reads `class Reader { ... };` as a function
 * definition named `Reader` and reports no error. The C grammar is tried only
 * when the C++ one rejects the file, which is how a legacy header — K&R
 * parameter declarations, `_Generic` — is still read whole.
 */
export async function parseCHeaderFile(rel: string, source: string): Promise<ParsedFile> {
  const asCpp = await parseCppFile(rel, source);
  if (!asCpp.parseError) return asCpp;
  // The retry is for a header the C++ grammar does not read at all. One it read
  // into records, however imperfectly, keeps them: the C grammar accepts C++
  // text without an error, so re-reading would replace a partly-read C++ header
  // with a wrong tree instead of reporting the failure.
  const produced = asCpp.classes.length > 0 || asCpp.functions.some((fn) => fn.kind !== 'module');
  if (produced) return asCpp;
  const asC = await parseCFile(rel, source);
  return asC.parseError ? asCpp : asC;
}
