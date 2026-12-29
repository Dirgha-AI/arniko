/**
 * Clojure extractor.
 *
 * Same contract as the other extractors: one pass over a tree-sitter AST
 * producing functions, calls with the symbol references in their arguments,
 * assignments, returns and sinks. The grammar is upstream (`tree-sitter-wasm`
 * 2.0.5, MIT, the `clojure` WebAssembly grammar), read through
 * `web-tree-sitter` so nothing compiles at install time.
 *
 * Clojure is a Lisp-1 with no per-file namespace: `(defn run [cmd] ...)`
 * defines a var any namespace can call as `run` or `demo.core/run`, and
 * `(ns demo.core (:require [clojure.java.shell :as sh]))` gives the file the
 * alias `sh`. A list whose head is a symbol outside the special forms is a
 * call; the alias and `:refer` names are expanded against the file's own
 * `:require` forms, so `(sh/sh "bash" "-c" cmd)` is the
 * `clojure.java.shell/sh` sink. `let`, `loop`, `binding` and `with-open`
 * bindings are recorded as assignments. `defn`, `defn-`, `defmacro` and `def`
 * with a `fn` define functions; `-main` is the CLI entry.
 *
 * A destructured binding form, a protocol or type body, and a macro's own
 * syntax are not modelled: their calls are still walked, and no function is
 * invented for them.
 */

import { createSinkMatcher, type SinkMatch } from '../sinks.js';
import { isSourceCall } from '../sources.js';
import { getParser, hasErrorDeep, type TsNode } from '../languages.js';
import type { CallRec, ImportName, ImportRec, ParamRec, ParsedFile, RefSet } from '../types.js';

const DEF_FORMS = new Set(['def', 'defonce', 'defn', 'defn-', 'defmacro']);
const FN_FORMS = new Set(['fn', 'fn*']);
const BINDING_FORMS = new Set([
  'let', 'letfn', 'loop', 'binding', 'with-open', 'if-let', 'if-some',
  'when-let', 'when-some', 'when-first', 'doseq', 'dotimes', 'for',
]);
/** Heads that are syntax rather than a call; their arguments are still walked. */
const SPECIAL_FORMS = new Set([
  'recur', 'if', 'if-not', 'when', 'when-not', 'cond', 'condp', 'case', 'do', 'try', 'catch', 'finally',
  'throw', 'quote', 'var', 'ns', 'in-ns', 'require', 'use', 'import', 'refer', 'refer-clojure', 'set!',
  'and', 'or', '->', '->>', 'as->', 'some->', 'some->>', 'cond->', 'cond->>', 'doto', 'comment', 'new',
  'locking', 'assert', 'time', 'lazy-seq', 'delay', 'future', 'declare', 'defmulti', 'defmethod',
  'defprotocol', 'deftype', 'defrecord', 'reify', 'extend-type', 'extend-protocol', 'monitor-enter',
  'monitor-exit', 'with-out-str',
]);

const line = (node: TsNode): number => node.startPosition.row + 1;
const text = (node: TsNode): string => node.text;

export class ClojureExtractor {
  private readonly out: ParsedFile;
  private readonly scopes: string[] = [];
  private readonly aliases = new Map<string, string>();
  private readonly refers = new Map<string, string>();
  private matcherFn: ((callee: string, root: string, prop: string | null) => SinkMatch | null) | null = null;

  constructor(
    private readonly rel: string,
    private readonly source: string,
  ) {
    this.out = {
      path: rel, lang: 'clj', sha: '', lines: source.split('\n').length,
      imports: [], functions: [], classes: [], calls: [], assigns: [], returns: [], sinks: [],
      control: [], routes: [], sources: [], console: [], callbacks: [],
    };
  }

  private matcher(callee: string, root: string, prop: string | null): SinkMatch | null {
    this.matcherFn ??= createSinkMatcher({ lang: 'clj', imports: this.out.imports });
    return this.matcherFn(callee, root, prop);
  }

  async parse(): Promise<ParsedFile> {
    const tree = (await getParser('clj')).parse(this.source);
    const root = tree.rootNode;
    const id = `${this.rel}:__module:1`;
    this.out.functions.push({
      id, file: this.rel, qname: '__module', name: '__module', kind: 'module',
      startLine: 1, endLine: root.endPosition.row + 1, params: [], exported: true, async: false, decorators: [],
    });
    this.out.console.push({ line: 1, kind: 'argv', handlerId: id, detail: 'script body' });
    this.scopes.push(id);
    this.walk(root);
    this.scopes.pop();
    if (hasErrorDeep(root)) this.out.parseError = 'syntax errors present';
    return this.out;
  }

  private currentFunc(): string {
    return this.scopes[this.scopes.length - 1] ?? `${this.rel}:__module:1`;
  }

  private walk(node: TsNode): void {
    if (node.type !== 'list_lit') {
      for (const child of node.namedChildren) this.walk(child);
      return;
    }
    const children = node.namedChildren;
    const head = children[0];
    const headText = head?.type === 'sym_lit' ? head.text : null;
    if (headText && DEF_FORMS.has(headText)) {
      this.recordDef(node, headText);
      return;
    }
    if (headText === 'ns') {
      this.recordNs(node);
      return;
    }
    if (headText && BINDING_FORMS.has(headText)) {
      this.recordBindings(node);
      return;
    }
    if (headText && FN_FORMS.has(headText)) {
      // An anonymous `fn` is walked in the function that holds it.
      const params = children.slice(1).find((child) => child.type === 'vec_lit');
      for (const form of children.slice(params ? children.indexOf(params) + 1 : 1)) this.walk(form);
      return;
    }
    if (headText && SPECIAL_FORMS.has(headText)) {
      for (const child of children.slice(1)) this.walk(child);
      return;
    }
    if (headText) this.recordCall(node);
    else this.recordDynamicCall(node);
  }

  private paramsOf(paramsNode: TsNode | undefined): ParamRec[] {
    const params: ParamRec[] = [];
    for (const child of paramsNode?.namedChildren ?? []) {
      if (child.type !== 'sym_lit' || child.text === '&') continue;
      params.push({ name: child.text, index: params.length, line: line(child) });
    }
    return params;
  }

  private addFunction(id: string, qname: string, name: string, node: TsNode, paramsNode: TsNode | undefined, exported: boolean): void {
    this.out.functions.push({
      id, file: this.rel, qname, name, kind: 'function',
      startLine: line(node), endLine: node.endPosition.row + 1,
      params: this.paramsOf(paramsNode), exported, async: false, decorators: [],
    });
    if (name === '-main') this.out.console.push({ line: line(node), kind: 'argv', handlerId: id, detail: 'clojure -M -m entry' });
  }

  private recordDef(node: TsNode, headText: string): void {
    const children = node.namedChildren;
    const nameNode = children[1];
    if (nameNode?.type !== 'sym_lit') {
      for (const child of children.slice(1)) this.walk(child);
      return;
    }
    const qname = nameNode.text;
    const name = qname.includes('/') ? (qname.split('/').pop() ?? qname) : qname;
    const rest = children.slice(2).filter((child) => child.type !== 'str_lit' && child.type !== 'kwd_lit' && child.type !== 'comment');
    if (headText === 'def' || headText === 'defonce') {
      const expr = rest[0];
      const fnHead = expr?.type === 'list_lit' ? expr.namedChildren[0] : undefined;
      if (expr && fnHead?.type === 'sym_lit' && FN_FORMS.has(fnHead.text)) {
        const params = expr.namedChildren.slice(1).find((child) => child.type === 'vec_lit');
        const id = `${this.rel}:${qname}:${line(node)}`;
        this.addFunction(id, qname, name, node, params, true);
        this.scopes.push(id);
        for (const form of expr.namedChildren.slice(params ? expr.namedChildren.indexOf(params) + 1 : 1)) this.walk(form);
        this.scopes.pop();
        return;
      }
      if (expr) this.out.assigns.push({ func: this.currentFunc(), target: name, value: this.refsOf(expr), line: line(node) });
      return;
    }
    const body = rest.filter((child) => child.type !== 'map_lit');
    const first = body[0];
    if (!first) return;
    let paramsNode: TsNode | undefined;
    let forms: TsNode[] = body;
    if (first.type === 'vec_lit') {
      paramsNode = first;
      forms = body.slice(1);
    } else if (first.type === 'list_lit' && first.namedChildren[0]?.type === 'vec_lit') {
      const arities = body.filter((child) => child.type === 'list_lit' && child.namedChildren[0]?.type === 'vec_lit');
      paramsNode = arities[0]?.namedChildren[0];
      forms = arities.flatMap((arity) => arity.namedChildren.slice(1));
    }
    const id = `${this.rel}:${qname}:${line(node)}`;
    this.addFunction(id, qname, name, node, paramsNode, headText !== 'defn-');
    this.scopes.push(id);
    for (const form of forms) this.walk(form);
    this.scopes.pop();
  }

  private recordBindings(node: TsNode): void {
    const children = node.namedChildren;
    const vecIndex = children.findIndex((child, index) => index > 0 && child.type === 'vec_lit');
    const bindingVec = vecIndex === -1 ? undefined : children[vecIndex];
    const items = bindingVec?.namedChildren ?? [];
    for (let i = 0; i < items.length; i += 2) {
      const target = items[i];
      const init = items[i + 1];
      if (target?.type !== 'sym_lit') continue;
      const value: RefSet = init ? this.refsOf(init) : { refs: [], calls: [], built: false };
      this.out.assigns.push({ func: this.currentFunc(), target: target.text, value, line: line(target) });
    }
    for (const form of children.slice(vecIndex === -1 ? 1 : vecIndex + 1)) this.walk(form);
  }

  private recordNs(node: TsNode): void {
    const children = node.namedChildren;
    const nameNode = children[1];
    if (nameNode?.type === 'sym_lit') this.out.pkg = nameNode.text;
    for (const clause of children.slice(2)) {
      if (clause.type !== 'list_lit') continue;
      const kind = clause.namedChildren[0]?.type === 'kwd_lit' ? text(clause.namedChildren[0]) : '';
      if (kind !== ':require' && kind !== ':require-macros' && kind !== ':use') continue;
      for (const spec of clause.namedChildren.slice(1)) {
        if (spec.type === 'sym_lit') {
          this.out.imports.push({ source: spec.text, names: [], line: line(spec) });
          continue;
        }
        const sourceNode = spec.namedChildren[0];
        if (spec.type !== 'vec_lit' || sourceNode?.type !== 'sym_lit') continue;
        const source = sourceNode.text;
        const names: ImportName[] = [];
        let namespace: string | undefined;
        const parts = spec.namedChildren;
        for (let i = 1; i < parts.length; i++) {
          const key = parts[i];
          const value = parts[i + 1];
          if (key?.type !== 'kwd_lit' || !value) continue;
          const word = text(key);
          if ((word === ':as' || word === ':as-alias') && value.type === 'sym_lit') {
            namespace = value.text;
            this.aliases.set(namespace, source);
            i += 1;
          } else if ((word === ':refer' || word === ':refer-macros') && value.type === 'vec_lit') {
            for (const sym of value.namedChildren) {
              if (sym.type !== 'sym_lit') continue;
              names.push({ imported: sym.text, local: sym.text });
              this.refers.set(sym.text, `${source}/${sym.text}`);
            }
            i += 1;
          }
        }
        const rec: ImportRec = { source, names, line: line(spec) };
        if (namespace) rec.namespace = namespace;
        this.out.imports.push(rec);
      }
    }
  }

  /** A namespaced call through an alias or a `:refer` name is the namespace it names. */
  private expandAlias(callee: string): string {
    const slash = callee.indexOf('/');
    if (slash > 0) {
      const ns = this.aliases.get(callee.slice(0, slash));
      return ns ? `${ns}/${callee.slice(slash + 1)}` : callee;
    }
    return this.refers.get(callee) ?? callee;
  }

  private recordCall(node: TsNode): CallRec | null {
    const children = node.namedChildren;
    const head = children[0];
    if (head?.type !== 'sym_lit') return null;
    const calleeText = head.text;
    const slash = calleeText.indexOf('/');
    const argNodes = children.slice(1);
    const args = argNodes.map((arg) => this.refsOf(arg));
    const id = `${this.rel}:${line(node)}:${calleeText}:${this.out.calls.length}`;
    const source = isSourceCall('clj', calleeText);
    const call: CallRec = {
      id, caller: this.currentFunc(), calleeText,
      root: slash > 0 ? calleeText.slice(0, slash) : calleeText,
      prop: slash > 0 ? calleeText.slice(slash + 1) : null,
      file: this.rel, line: line(node), args, source: source || undefined,
    };
    this.out.calls.push(call);
    if (source && !this.out.sources.some((entry) => entry.func === call.caller && entry.root === calleeText)) {
      this.out.sources.push({ func: call.caller, kind: 'stdin', root: calleeText, line: call.line });
    }
    const expanded = this.expandAlias(calleeText);
    const sink = this.matcher(expanded, expanded, null);
    if (sink) {
      const positions = sink.valueArgs ?? argNodes.map((_, index) => index);
      const merged: RefSet = { refs: [], calls: [], built: false };
      for (const index of positions) {
        const arg = args[index];
        if (!arg) continue;
        merged.refs.push(...arg.refs);
        merged.calls.push(...arg.calls);
        if (arg.built) merged.built = true;
      }
      const dangerous = positions.map((index) => argNodes[index]).filter((arg): arg is TsNode => arg !== undefined);
      this.out.sinks.push({
        id: `sink:${id}`, file: this.rel, func: call.caller, line: call.line,
        kind: sink.kind, cwe: sink.cwe, text: calleeText, args: merged,
        dynamic: dangerous.some((arg) => !this.isLiteralNode(arg)),
      });
    }
    return call;
  }

  /** `((resolve name) arg)` names no function at the call site: the callee is a value. */
  private recordDynamicCall(node: TsNode): void {
    const children = node.namedChildren;
    const head = children[0];
    if (!head) return;
    const calleeText = text(head).slice(0, 80);
    this.out.calls.push({
      id: `${this.rel}:${line(node)}:${calleeText}:${this.out.calls.length}`,
      caller: this.currentFunc(), calleeText, root: calleeText, prop: null,
      file: this.rel, line: line(node),
      args: [this.refsOf(head), ...children.slice(1).map((arg) => this.refsOf(arg))],
      dynamic: true,
    });
  }

  private isLiteralNode(node: TsNode): boolean {
    return ['str_lit', 'num_lit', 'bool_lit', 'nil_lit', 'kwd_lit', 'char_lit', 'regex_lit'].includes(node.type);
  }

  private refsOf(node: TsNode): RefSet {
    const out: RefSet = { refs: [], calls: [], built: false };
    this.collectRefs(node, out);
    return out;
  }

  private collectRefs(node: TsNode, out: RefSet): void {
    if (node.type === 'sym_lit') {
      const name = text(node);
      if (name === '&') return;
      const ref = `${this.currentFunc()}::${name}`;
      if (!out.refs.includes(ref)) out.refs.push(ref);
      return;
    }
    if (node.type === 'list_lit') {
      const head = node.namedChildren[0];
      const headText = head?.type === 'sym_lit' ? head.text : null;
      const callHead =
        headText !== null &&
        !SPECIAL_FORMS.has(headText) &&
        !DEF_FORMS.has(headText) &&
        !BINDING_FORMS.has(headText) &&
        !FN_FORMS.has(headText) &&
        headText !== 'ns';
      if (callHead) {
        const call = this.recordCall(node);
        if (call && !out.calls.includes(call.id)) out.calls.push(call.id);
        return;
      }
    } else if (['str_lit', 'num_lit', 'bool_lit', 'nil_lit', 'kwd_lit', 'char_lit', 'regex_lit'].includes(node.type)) {
      return;
    }
    for (const child of node.namedChildren) this.collectRefs(child, out);
  }
}

export async function parseClojureFile(rel: string, source: string): Promise<ParsedFile> {
  const extractor = new ClojureExtractor(rel, source);
  return extractor.parse();
}
