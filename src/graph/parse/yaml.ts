/**
 * YAML extractor.
 *
 * Same contract as the other extractors: one pass over a tree-sitter AST
 * producing functions, assignments, sinks and the symbol references in their
 * values. The grammar is upstream (`@tree-sitter-grammars/tree-sitter-yaml`,
 * MIT).
 *
 * A YAML file is data, not a program, so this reads the two things the data
 * model can bind. An anchor (`&name`) assigns a value and an alias (`*name`)
 * reads it, which with the merge key (`<<: *base`) is YAML's own value flow.
 * An `env` mapping names variables whose `$NAME` (and `${NAME}`) reads in a
 * command are the same reference.
 *
 * A CI document does execute commands: `run` and `script` (and GitLab's
 * `before_script` / `after_script`) hold shell text. Each is recorded as a
 * command sink, with the `${{ … }}` expressions and `$NAME` expansions in the
 * text as its arguments, and a document that holds one is marked as a script
 * entry, because the CI runner executes it. A literal command is therefore
 * `reachable`, never `exploitable`; expression roots such as `inputs.*` and
 * `github.event.*` are recorded as references but are not seeded as sources
 * (see the gap note in the report).
 *
 * Nothing here decides a finding's state. The extractor produces structure; the
 * tracer walks it, and the contract caps a graph path at `reachable`.
 */

import { SINK_CWE } from '../sinks.js';
import { getParser, hasErrorDeep, type TsNode } from '../languages.js';
import type { AssignRec, FuncRec, ParsedFile, RefSet, SinkRec } from '../types.js';

/** Keys whose scalar value is a command a CI runner executes. */
const COMMAND_KEYS = new Set(['run', 'script', 'before_script', 'after_script']);

const EXPRESSION = /\$\{\{([\s\S]*?)\}\}/g;
const EXPRESSION_STRIP = /\$\{\{[\s\S]*?\}\}/g;
const DOTTED_CHAIN = /[A-Za-z_][A-Za-z0-9_-]*(?:\.[A-Za-z_][A-Za-z0-9_-]*)+/g;
const SHELL_VAR = /\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))/g;

interface Scope {
  funcId: string;
}

function line(node: TsNode): number {
  return node.startPosition.row + 1;
}

function emptyRefs(): RefSet {
  return { refs: [], calls: [], built: false };
}

export class YamlExtractor {
  private readonly out: ParsedFile;
  private readonly scopes: Scope[] = [];

  constructor(
    private readonly rel: string,
    private readonly source: string,
  ) {
    this.out = {
      path: rel,
      lang: 'yaml',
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

  async parse(): Promise<ParsedFile> {
    const parser = await getParser('yaml');
    const tree = parser.parse(this.source);
    const root = tree.rootNode;
    const moduleId = this.moduleFunction(root);
    this.scopes.push({ funcId: moduleId });
    this.walk(root);
    this.scopes.pop();
    // A document that holds a command is run by whatever CI executes it, so it
    // is the entry point its own sinks hang from. A data-only document makes no
    // such claim and gets no entry.
    if (this.out.sinks.length > 0) {
      this.out.console.push({ line: 1, kind: 'script', handlerId: moduleId, detail: 'yaml document' });
    }
    if (hasErrorDeep(root)) this.out.parseError = 'syntax errors present';
    return this.out;
  }

  private currentFunc(): string {
    return this.scopes[this.scopes.length - 1]?.funcId ?? `${this.rel}:__module:1`;
  }

  private moduleFunction(root: TsNode): string {
    const id = `${this.rel}:__module:1`;
    const fn: FuncRec = {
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
    };
    this.out.functions.push(fn);
    return id;
  }

  private walk(node: TsNode): void {
    switch (node.type) {
      case 'block_mapping_pair':
      case 'flow_pair':
        this.recordPair(node);
        return;
      case 'block_node':
      case 'flow_node': {
        const anchor = node.namedChildren.find((child) => child.type === 'anchor');
        if (anchor) this.recordAnchor(node, anchor);
        break;
      }
      default:
        break;
    }
    for (const child of node.namedChildren) this.walk(child);
  }

  private recordPair(node: TsNode): void {
    const keyNode = node.childForFieldName('key');
    const valueNode = node.childForFieldName('value');
    if (!keyNode) return;
    const key = this.scalarText(keyNode);
    if (key === 'env' && valueNode) this.recordEnv(valueNode);
    if (key === '<<' && valueNode) this.recordAssign(key, valueNode, line(keyNode));
    if (COMMAND_KEYS.has(key) && valueNode) this.recordCommand(key, keyNode, valueNode);
    if (valueNode) this.walk(valueNode);
  }

  /** `&name` defines the value; every `*name` in it is a read of that binding. */
  private recordAnchor(container: TsNode, anchorNode: TsNode): void {
    const name =
      anchorNode.namedChildren.find((child) => child.type === 'anchor_name')?.text ?? anchorNode.text.replace(/^&/, '');
    if (!name) return;
    const value = emptyRefs();
    for (const child of container.namedChildren) {
      if (child === anchorNode) continue;
      this.mergeRefs(value, this.valueRefs(child));
    }
    this.recordAssign(name, container, line(anchorNode), value);
  }

  /**
   * An `env` mapping names the variables a later `$NAME` reads. Each entry is an
   * assignment at the module scope, because a workflow's `env` is visible to the
   * commands in it.
   */
  private recordEnv(valueNode: TsNode): void {
    const mapping = this.unwrapMapping(valueNode);
    if (!mapping) return;
    for (const pair of mapping.namedChildren) {
      if (pair.type !== 'block_mapping_pair' && pair.type !== 'flow_pair') continue;
      const keyNode = pair.childForFieldName('key');
      const inner = pair.childForFieldName('value');
      if (!keyNode || !inner) continue;
      const target = this.scalarText(keyNode);
      if (!target || target === '<<') continue;
      this.recordAssign(target, inner, line(keyNode));
    }
  }

  private recordAssign(target: string, valueNode: TsNode, at: number, known?: RefSet): void {
    const assign: AssignRec = { func: this.currentFunc(), target, value: known ?? this.valueRefs(valueNode), line: at };
    this.out.assigns.push(assign);
  }

  /**
   * A command key holds shell text. Its arguments are the anchors, aliases,
   * `${{ … }}` expressions and `$NAME` expansions the text names.
   */
  private recordCommand(key: string, keyNode: TsNode, valueNode: TsNode): void {
    const args = this.valueRefs(valueNode);
    const sink: SinkRec = {
      id: `sink:${this.rel}:${line(keyNode)}:${key}:${this.out.sinks.length}`,
      file: this.rel,
      func: this.currentFunc(),
      line: line(keyNode),
      kind: 'command_exec',
      cwe: SINK_CWE.command_exec,
      text: key,
      args,
      dynamic: args.refs.length > 0 || args.built === true,
    };
    this.out.sinks.push(sink);
  }

  /** The references a value carries: aliases, expression chains and `$NAME` reads. */
  private valueRefs(node: TsNode): RefSet {
    const out = emptyRefs();
    this.collectValue(node, out);
    return out;
  }

  private collectValue(node: TsNode, out: RefSet): void {
    if (node.type === 'alias') {
      const name = node.namedChildren.find((child) => child.type === 'alias_name')?.text ?? node.text.replace(/^\*/, '');
      this.pushRef(out, name);
      return;
    }
    if (node.namedChildren.length === 0) {
      this.collectText(node.text, out);
      return;
    }
    for (const child of node.namedChildren) this.collectValue(child, out);
  }

  private collectText(raw: string, out: RefSet): void {
    for (const match of raw.matchAll(EXPRESSION)) {
      out.built = true;
      for (const chain of (match[1] ?? '').matchAll(DOTTED_CHAIN)) this.pushRef(out, chain[0]);
    }
    const shell = raw.replace(EXPRESSION_STRIP, ' ');
    for (const match of shell.matchAll(SHELL_VAR)) this.pushRef(out, match[1] ?? match[2] ?? '');
  }

  private pushRef(out: RefSet, name: string): void {
    if (!name) return;
    const ref = `${this.currentFunc()}::${name}`;
    if (!out.refs.includes(ref)) out.refs.push(ref);
  }

  private mergeRefs(into: RefSet, from: RefSet): void {
    for (const ref of from.refs) if (!into.refs.includes(ref)) into.refs.push(ref);
    into.calls.push(...from.calls);
    if (from.built) into.built = true;
  }

  /** The mapping under a `block_node`/`flow_node`, or null when the value is not one. */
  private unwrapMapping(node: TsNode): TsNode | null {
    let current: TsNode = node;
    for (;;) {
      if (current.type === 'block_mapping' || current.type === 'flow_mapping') return current;
      const next = current.namedChildren.find((child) => child.type !== 'anchor' && child.type !== 'comment');
      if (!next || next === current) return null;
      current = next;
    }
  }

  /** The text a key is written as, with YAML quotes removed. */
  private scalarText(node: TsNode): string {
    let current: TsNode = node;
    for (;;) {
      if (current.type === 'plain_scalar' || current.type === 'single_quote_scalar' || current.type === 'double_quote_scalar') {
        break;
      }
      const next = current.namedChildren.find((child) => child.type !== 'anchor' && child.type !== 'comment');
      if (!next || next === current) break;
      current = next;
    }
    return current.text.trim().replace(/^["']|["']$/g, '');
  }
}

export async function parseYamlFile(rel: string, source: string): Promise<ParsedFile> {
  const extractor = new YamlExtractor(rel, source);
  return extractor.parse();
}
