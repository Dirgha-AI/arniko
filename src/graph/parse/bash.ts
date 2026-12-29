/**
 * Bash extractor.
 *
 * Same contract as the other extractors: one pass over a tree-sitter AST
 * producing functions, calls with the symbol references in their arguments,
 * assignments and sinks. The grammar is upstream (`tree-sitter-bash`, MIT).
 *
 * A script's body is the entry, and its positional parameters (`$1`..`$9`,
 * `$@`, `$*`) are the command line; every function records the same positional
 * parameters and a call binds its arguments to them by position. A command word
 * is a call: `eval`, `source`/`.` and `exec` are sinks, `sh -c` and the SQL
 * clients are refined to the argument after the flag, `rm` is a file write,
 * `curl`/`wget` are outbound requests, and a shell stage reading its script
 * from a pipe (`curl … | sh`) is a command sink whose value is the upstream
 * stage's arguments. `read`, `mapfile` and `readarray` are stdin sources; a
 * command word that is an expansion (`$CMD arg`) is a dynamic call.
 *
 * Nothing here decides a finding's state. The extractor produces structure; the
 * tracer walks it, and the contract caps a graph path at `reachable`.
 */

import { createSinkMatcher, SINK_CWE, type SinkMatch } from '../sinks.js';
import { isSourceCall } from '../sources.js';
import { getParser, hasErrorDeep, type TsNode } from '../languages.js';
import type { CallRec, FuncRec, ParamRec, ParsedFile, RefSet } from '../types.js';

/** Positional parameters a script or function receives: `$1`..`$9`, `$@`, `$*`. */
const POSITIONAL = ['1', '2', '3', '4', '5', '6', '7', '8', '9', '@', '*'];

/**
 * Shell specials that carry no attacker value: `$?` exit status, `$#` count,
 * `$$` pid, `$!` last background pid, `$-` option flags and `$0` the script's
 * own name. Seeding any of them would taint a value the program itself set.
 */
const SPECIAL = new Set(['?', '#', '$', '!', '-', '0']);

/** Shells whose `-c` argument is a script, and whose bare stage reads stdin. */
const SHELLS = new Set(['sh', 'bash', 'dash', 'zsh', 'ksh']);

/** Commands that read the standard input into a variable or an array. */
const STDIN_READERS = new Set(['read', 'mapfile', 'readarray']);

/** Commands whose `-c`/`-e` argument is a SQL statement. */
const SQL_CLIENTS: Record<string, string> = { psql: '-c', mysql: '-e', mariadb: '-e' };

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

/** The positional parameters every Bash function and script body receives. */
function positionalParams(at: number): ParamRec[] {
  return POSITIONAL.map((name, index) => ({ name: `$${name}`, index, line: at }));
}

export class BashExtractor {
  private readonly out: ParsedFile;
  private readonly scopes: Scope[] = [];
  private matcherFn: ((callee: string, root: string, prop: string | null) => SinkMatch | null) | null = null;

  constructor(
    private readonly rel: string,
    private readonly source: string,
  ) {
    this.out = {
      path: rel,
      lang: 'sh',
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
    this.matcherFn ??= createSinkMatcher({ lang: 'sh', imports: this.out.imports });
    return this.matcherFn(callee, root, prop);
  }

  async parse(): Promise<ParsedFile> {
    const parser = await getParser('sh');
    const tree = parser.parse(this.source);
    const root = tree.rootNode;
    const moduleId = this.moduleFunction(root);
    this.scopes.push({ funcId: moduleId, locals: new Set() });
    this.walk(root);
    this.scopes.pop();
    if (hasErrorDeep(root)) this.out.parseError = 'syntax errors present';
    return this.out;
  }

  private currentFunc(): string {
    return this.scopes[this.scopes.length - 1]?.funcId ?? `${this.rel}:__module:1`;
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
      params: positionalParams(1),
      exported: true,
      async: false,
      decorators: [],
    });
    // Running the file executes its body with the caller's positional
    // parameters, so the module body is the script's entry point.
    this.out.console.push({
      line: 1,
      kind: 'argv',
      handlerId: id,
      detail: 'script body',
    });
    return id;
  }

  private walk(node: TsNode): void {
    switch (node.type) {
      case 'function_definition':
        this.recordFunction(node);
        return;
      case 'command':
        this.recordCommand(node);
        return;
      case 'variable_assignment':
        this.recordAssign(node);
        return;
      case 'for_statement':
        this.recordFor(node);
        return;
      case 'if_statement':
      case 'while_statement':
      case 'until_statement':
      case 'case_statement':
        this.recordControl(node);
        break;
      case 'pipeline':
        this.recordPipeline(node);
        return;
      default:
        break;
    }
    for (const child of node.namedChildren) this.walk(child);
  }

  private recordFunction(node: TsNode): void {
    const nameNode = node.namedChildren.find((child) => child.type === 'word' || child.type === 'variable_name');
    const body = node.namedChildren.find((child) => child.type === 'compound_statement');
    if (!nameNode || !body) return;
    const name = text(nameNode);
    const startLine = line(node);
    const id = `${this.rel}:${name}:${startLine}`;
    const fn: FuncRec = {
      id,
      file: this.rel,
      qname: name,
      name,
      kind: 'function',
      startLine,
      endLine: node.endPosition.row + 1,
      params: positionalParams(startLine),
      exported: true,
      async: false,
      decorators: [],
    };
    this.out.functions.push(fn);
    this.scopes.push({ funcId: id, locals: new Set() });
    for (const child of body.namedChildren) this.walk(child);
    this.scopes.pop();
  }

  private recordAssign(node: TsNode): void {
    const targetNode = node.namedChildren.find((child) => child.type === 'variable_name');
    if (!targetNode) return;
    const target = text(targetNode);
    const valueNode = node.namedChildren.filter((child) => child.type !== 'variable_name').at(-1);
    const value = valueNode ? this.refsOf(valueNode) : { refs: [], calls: [], built: false };
    this.out.assigns.push({ func: this.currentFunc(), target, value, line: line(node) });
    this.scopes[this.scopes.length - 1]?.locals.add(target);
  }

  private recordFor(node: TsNode): void {
    const varNode = node.namedChildren.find((child) => child.type === 'variable_name');
    const body = node.namedChildren.find((child) => child.type === 'do_group');
    if (varNode) {
      const value: RefSet = { refs: [], calls: [], built: false };
      for (const child of node.namedChildren) {
        if (child !== varNode && child !== body && child.type !== 'comment') this.mergeRefs(value, this.refsOf(child));
      }
      this.out.assigns.push({ func: this.currentFunc(), target: text(varNode), value, line: line(node) });
    }
    this.recordControl(node, 'loop');
    for (const child of node.namedChildren) if (child !== varNode) this.walk(child);
  }

  private recordControl(node: TsNode, kind?: 'loop' | 'branch'): void {
    this.out.control.push({
      func: this.currentFunc(),
      fromLine: line(node),
      toLine: node.endPosition.row + 1,
      kind: kind ?? (node.type === 'while_statement' || node.type === 'until_statement' ? 'loop' : 'branch'),
    });
  }

  /**
   * A pipeline runs every stage. The stage commands are recorded as calls; a
   * shell stage with no script argument reads its script from the pipe, so it
   * is a command sink whose value is what the upstream stage was handed.
   */
  private recordPipeline(node: TsNode): void {
    let upstream: RefSet = { refs: [], calls: [], built: false };
    for (const stage of node.namedChildren) {
      if (stage.type !== 'command' && stage.type !== 'redirected_statement') continue;
      const command = stage.type === 'redirected_statement'
        ? stage.namedChildren.find((child) => child.type === 'command')
        : stage;
      if (!command) continue;
      const recorded = this.recordCommand(command);
      if (recorded?.pipedShell) {
        this.out.sinks.push({
          id: `sink:${recorded.call.id}:pipe`,
          file: this.rel,
          func: recorded.call.caller,
          line: recorded.call.line,
          kind: 'command_exec',
          cwe: SINK_CWE.command_exec,
          text: `${recorded.call.calleeText} <pipeline>`,
          args: upstream,
          dynamic: upstream.refs.length > 0 || upstream.calls.length > 0 || upstream.built === true,
        });
      }
      if (recorded) {
        const merged: RefSet = { refs: [], calls: [], built: false };
        for (const arg of recorded.call.args) this.mergeRefs(merged, arg);
        upstream = merged;
      }
      if (stage.type === 'redirected_statement') {
        for (const child of stage.namedChildren) if (child !== command) this.walk(child);
      }
    }
  }

  private recordCommand(node: TsNode): { call: CallRec; pipedShell: boolean } | null {
    const nameNode = node.namedChildren.find((child) => child.type === 'command_name');
    const argNodes = node.namedChildren.filter((child) => child.type !== 'command_name' && child.type !== 'comment');
    let calleeText: string;
    let dynamic = false;
    if (!nameNode) {
      // A command with no command name is a bare assignment or redirection.
      for (const arg of argNodes) this.walk(arg);
      return null;
    }
    const word = nameNode.namedChildren[0] ?? nameNode;
    if (word.type === 'word') {
      calleeText = text(word);
    } else {
      // `$CMD arg`: the command word is a value, so the site can run anything.
      calleeText = text(nameNode).trim();
      dynamic = true;
    }
    const args: RefSet[] = [];
    for (const arg of argNodes) args.push(this.refsOf(arg));
    const id = `${this.rel}:${line(node)}:${calleeText}:${this.out.calls.length}`;
    const source = isSourceCall('sh', calleeText);
    const call: CallRec = {
      id,
      caller: this.currentFunc(),
      calleeText,
      root: calleeText,
      prop: null,
      file: this.rel,
      line: line(node),
      args,
      source: source || undefined,
      ...(dynamic ? { dynamic: true } : {}),
    };
    this.out.calls.push(call);

    if (source && !this.out.sources.some((entry) => entry.func === call.caller && entry.root === calleeText)) {
      this.out.sources.push({ func: call.caller, kind: 'stdin', root: calleeText, line: call.line });
    }

    if (STDIN_READERS.has(calleeText)) {
      const target = argNodes.map((arg) => text(arg)).filter((raw) => !raw.startsWith('-')).at(-1);
      if (target && /^[A-Za-z_][A-Za-z0-9_]*$/.test(target)) {
        this.out.assigns.push({ func: call.caller, target, value: { refs: [], calls: [id], built: false }, line: call.line });
      }
    }

    const pipedShell = SHELLS.has(calleeText) && argNodes.length === 0;
    const sink = this.sinkFor(calleeText, argNodes, args);
    if (sink) {
      const positions = sink.valueArgs ?? argNodes.map((_, index) => index);
      const merged: RefSet = { refs: [], calls: [], built: false };
      for (const index of positions) {
        const arg = args[index];
        if (arg) this.mergeRefs(merged, arg);
      }
      const dangerous = positions.map((index) => argNodes[index]).filter((arg): arg is TsNode => arg !== undefined);
      this.out.sinks.push({
        id: `sink:${id}`,
        file: this.rel,
        func: call.caller,
        line: call.line,
        kind: sink.kind,
        cwe: sink.cwe,
        text: calleeText,
        args: merged,
        dynamic: dangerous.some((arg) => !this.isLiteralNode(arg)),
      });
    }
    return { call, pipedShell };
  }

  /**
   * The sink a command is, when it is one. The table names the command; the
   * arguments decide which value is the dangerous one: `sh -c "$CMD"` and
   * `psql -c "$SQL"` through the argument after the flag, a shell handed a
   * script path through its first non-flag argument.
   */
  private sinkFor(calleeText: string, argNodes: TsNode[], args: RefSet[]): SinkMatch | null {
    const matched = this.matcher(calleeText, calleeText, null);
    if (matched) return matched;
    if (SHELLS.has(calleeText)) {
      const flag = argNodes.findIndex((arg) => text(arg) === '-c');
      const script = flag >= 0 ? flag + 1 : argNodes.findIndex((arg) => !text(arg).startsWith('-'));
      if (script >= 0 && script < args.length) return { kind: 'command_exec', cwe: SINK_CWE.command_exec, valueArgs: [script] };
      return null;
    }
    if (calleeText === 'sqlite3') {
      if (argNodes.length < 2) return null;
      return { kind: 'sql_injection', cwe: SINK_CWE.sql_injection, valueArgs: [argNodes.length - 1] };
    }
    const sqlFlag = SQL_CLIENTS[calleeText];
    if (sqlFlag) {
      const flag = argNodes.findIndex((arg) => text(arg) === sqlFlag);
      if (flag >= 0 && flag + 1 < args.length) {
        return { kind: 'sql_injection', cwe: SINK_CWE.sql_injection, valueArgs: [flag + 1] };
      }
    }
    return null;
  }

  /** True when an argument carries no value from anywhere else. */
  private isLiteralNode(node: TsNode): boolean {
    if (node.type === 'word' || node.type === 'number' || node.type === 'raw_string') return true;
    if (node.type === 'string') {
      return node.namedChildren.every(
        (child) => child.type !== 'simple_expansion' && child.type !== 'expansion' && child.type !== 'command_substitution',
      );
    }
    if (node.type === 'concatenation') return node.namedChildren.every((child) => this.isLiteralNode(child));
    return false;
  }

  private mergeRefs(into: RefSet, from: RefSet): void {
    into.refs.push(...from.refs);
    into.calls.push(...from.calls);
    if (from.built) into.built = true;
  }

  /** The value references an expression carries. */
  private refsOf(node: TsNode): RefSet {
    const out: RefSet = { refs: [], calls: [], built: false };
    this.collectRefs(node, out);
    return out;
  }

  private collectRefs(node: TsNode, out: RefSet): void {
    switch (node.type) {
      case 'simple_expansion':
      case 'expansion': {
        for (const child of node.namedChildren) {
          if (child.type === 'variable_name' || child.type === 'special_variable_name') {
            const ref = this.variableRef(text(child));
            if (ref && !out.refs.includes(ref)) out.refs.push(ref);
          } else {
            this.collectRefs(child, out);
          }
        }
        return;
      }
      case 'command_substitution': {
        const before = this.out.calls.length;
        for (const child of node.namedChildren) this.walk(child);
        for (const call of this.out.calls.slice(before)) {
          if (!out.calls.includes(call.id)) out.calls.push(call.id);
        }
        return;
      }
      case 'string':
      case 'concatenation': {
        const inner: RefSet = { refs: [], calls: [], built: false };
        for (const child of node.namedChildren) this.collectRefs(child, inner);
        this.mergeRefs(out, inner);
        if (inner.refs.length > 0 || inner.calls.length > 0) out.built = true;
        return;
      }
      default:
        for (const child of node.namedChildren) this.collectRefs(child, out);
    }
  }

  private variableRef(name: string): string | null {
    if (SPECIAL.has(name)) return null;
    const funcId = this.currentFunc();
    if (POSITIONAL.includes(name)) return `${funcId}::$${name}`;
    return `${funcId}::${name}`;
  }
}

export async function parseBashFile(rel: string, source: string): Promise<ParsedFile> {
  const extractor = new BashExtractor(rel, source);
  return extractor.parse();
}
