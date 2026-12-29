/**
 * Sink table.
 *
 * A sink is a call that turns data into an effect: a process spawn, a SQL
 * string handed to a driver, a file opened for writing, `eval`, a deserialiser,
 * an outbound request. Matching is syntactic — it never needs a type checker —
 * but it uses the file's own imports so `exec` imported from `child_process` is
 * a sink while `re.exec(s)` is not.
 *
 * CWE ids come from the vocabulary the normaliser already carries
 * (`Finding.cwe`): the bandit adapter's map, semgrep's `metadata.cwe`, and the
 * hand-written adapters in `src/scanners/`. `cweToSinkKinds` is the bridge in
 * both directions: a finding with `CWE-89` lines up with the SQL sinks, and a
 * sink found by the graph reports the same id the scanner would have used.
 */

import type { ImportRec, SinkKind, Lang } from './types.js';

export interface SinkMatch {
  kind: SinkKind;
  cwe: string;
  /**
   * Argument positions whose value is the dangerous one.
   *
   * Every other language's sink table treats the whole argument list as the
   * value path. C cannot: `strcpy(dst, src)` is dangerous through `src` and
   * harmless through `dst`, and a format string is dangerous through the format
   * argument alone. Absent means "every argument", which is what the other
   * languages record.
   */
  valueArgs?: number[];
  /** Position of the format string, when the sink's danger depends on it. */
  formatArg?: number;
  /** Position of a fixed destination a literal format can still overflow. */
  bufferDest?: number;
  /** Only a sink when this argument's text matches, for an enum-typed option. */
  whenArg?: { index: number; text: RegExp };
}

export const SINK_CWE: Record<SinkKind, string> = {
  command_exec: 'CWE-78',
  sql_injection: 'CWE-89',
  fs_write: 'CWE-73',
  fs_read: 'CWE-22',
  code_injection: 'CWE-95',
  deserialization: 'CWE-502',
  outbound_http: 'CWE-918',
  xpath_injection: 'CWE-643',
  ldap_injection: 'CWE-90',
  weak_crypto: 'CWE-327',
  weak_random: 'CWE-330',
  buffer_overflow: 'CWE-787',
  format_string: 'CWE-134',
};

/** CWE id (number, as written by every adapter) to the sink kinds it implies. */
export const CWE_TO_SINK_KINDS: Record<string, SinkKind[]> = {
  '20': ['command_exec', 'sql_injection', 'code_injection', 'outbound_http'],
  '22': ['fs_read', 'fs_write'],
  '73': ['fs_write'],
  '77': ['command_exec'],
  '78': ['command_exec'],
  '88': ['command_exec'],
  '89': ['sql_injection'],
  '94': ['code_injection'],
  '95': ['code_injection'],
  '96': ['code_injection'],
  '502': ['deserialization'],
  '611': ['deserialization'],
  '917': ['code_injection'],
  '90': ['ldap_injection'],
  '327': ['weak_crypto'],
  '328': ['weak_crypto'],
  '330': ['weak_random'],
  '643': ['xpath_injection'],
  '918': ['outbound_http'],
  // The buffer family. 120 is an unbounded copy, 121 and 122 are the same
  // defect on the stack and the heap, and 787 is the out-of-bounds write they
  // produce. One sink kind answers all four, because one argument is the
  // evidence for all four.
  '120': ['buffer_overflow'],
  '121': ['buffer_overflow'],
  '122': ['buffer_overflow'],
  '787': ['buffer_overflow'],
  '134': ['format_string'],
  '943': ['sql_injection'],
  '1336': ['sql_injection'],
};

/** Normalises any of the shapes adapters emit (`CWE-78`, `cwe-78`, `CWE-78: …`). */
export function cweNumber(cwe: unknown): string | null {
  const raw = Array.isArray(cwe) ? cwe[0] : cwe;
  if (typeof raw !== 'string') return null;
  const match = /cwe[-_: ]?(\d+)/i.exec(raw);
  if (match) return match[1] ?? null;
  return /^\d+$/.test(raw.trim()) ? raw.trim() : null;
}

export function sinkKindsForCwe(cwe: unknown): SinkKind[] {
  const n = cweNumber(cwe);
  return n ? (CWE_TO_SINK_KINDS[n] ?? []) : [];
}

const CHILD_PROCESS_FNS = new Set([
  'exec',
  'execSync',
  'execFile',
  'execFileSync',
  'spawn',
  'spawnSync',
  'fork',
  'execFileAsync',
]);

const FS_WRITE_FNS = new Set([
  'writeFile',
  'writeFileSync',
  'appendFile',
  'appendFileSync',
  'createWriteStream',
  'outputFile',
  'outputFileSync',
  'writeJson',
  'writeJsonSync',
  'mkdir',
  'mkdirSync',
  'mkdtemp',
  'mkdtempSync',
  'copyFile',
  'copyFileSync',
  'cp',
  'cpSync',
  'rename',
  'renameSync',
  'symlink',
  'symlinkSync',
  'chmod',
  'chmodSync',
  'unlink',
  'unlinkSync',
  'rm',
  'rmSync',
  'rmdir',
  'rmdirSync',
  'truncate',
  'truncateSync',
]);

const FS_READ_FNS = new Set([
  'readFile',
  'readFileSync',
  'createReadStream',
  'readJson',
  'readJsonSync',
  'readdir',
  'readdirSync',
  'stat',
  'statSync',
  'lstat',
  'lstatSync',
  'access',
  'accessSync',
  'existsSync',
  'opendir',
  'opendirSync',
]);

const HTTP_FNS = new Set(['request', 'get']);

const SQL_PROPS = new Set([
  'query',
  'execute',
  'executemany',
  'executescript',
  'exec_sql',
  'raw',
  '$queryRawUnsafe',
  '$executeRawUnsafe',
  '$queryRaw',
  '$executeRaw',
  'unsafe',
]);

const DB_ROOT_RE =
  /(^|\.)(db|database|dbclient|pool|conn|connection|client|sql|sqlite|mysql|pg|knex|sequelize|prisma|trx|tx|entityManager|manager|cursor|session|datasource)$/i;

const PY_COMMAND_ROOTS = new Set([
  'os.system',
  'os.popen',
  'os.spawnl',
  'os.spawnv',
  'os.execv',
  'os.execl',
  'os.execvp',
  'os.spawnlp',
  'subprocess.run',
  'subprocess.call',
  'subprocess.check_call',
  'subprocess.check_output',
  'subprocess.Popen',
  'subprocess.getoutput',
  'subprocess.getstatusoutput',
  'asyncio.create_subprocess_shell',
  'asyncio.create_subprocess_exec',
  'commands.getoutput',
  'commands.getstatusoutput',
  'pty.spawn',
  'sh.Command',
]);

const PY_SQL_PROPS = new Set(['execute', 'executemany', 'executescript', 'execute_sql']);

const PY_FS_WRITE = new Set([
  'os.remove',
  'os.unlink',
  'os.rename',
  'os.replace',
  'os.makedirs',
  'os.mkdir',
  'os.rmdir',
  'shutil.copy',
  'shutil.copy2',
  'shutil.copyfile',
  'shutil.copytree',
  'shutil.move',
  'shutil.rmtree',
  'zipfile.ZipFile.extractall',
  'zipfile.extractall',
  'tarfile.extractall',
  'tarfile.TarFile.extractall',
  'Path.write_text',
  'Path.write_bytes',
]);

const PY_FS_READ = new Set([
  'shutil.unpack_archive',
  'Path.read_text',
  'Path.read_bytes',
  'send_file',
  'send_from_directory',
  'FileResponse',
]);

const PY_CODE = new Set(['eval', 'exec', 'compile', '__import__', 'importlib.import_module', 'builtins.eval', 'builtins.exec']);

const PY_DESER = new Set([
  'pickle.load',
  'pickle.loads',
  'cPickle.load',
  'cPickle.loads',
  '_pickle.loads',
  'marshal.load',
  'marshal.loads',
  'dill.load',
  'dill.loads',
  'yaml.load',
  'yaml.load_all',
  'yaml.unsafe_load',
  'torch.load',
  'joblib.load',
  'jsonpickle.decode',
  'shelve.open',
  'pandas.read_pickle',
  'numpy.load',
]);

const PY_HTTP_ROOTS = new Set([
  'requests.get',
  'requests.post',
  'requests.put',
  'requests.patch',
  'requests.delete',
  'requests.request',
  'requests.head',
  'urllib.request.urlopen',
  'urllib.urlopen',
  'urlopen',
  'httpx.get',
  'httpx.post',
  'httpx.put',
  'httpx.request',
  'aiohttp.ClientSession',
  'http.client.HTTPConnection',
  'ftplib.FTP',
  'paramiko.SSHClient',
]);

function importedFrom(imports: ImportRec[], sources: string[]): string[] {
  const out: string[] = [];
  for (const imp of imports) {
    if (!sources.includes(imp.source)) continue;
    for (const name of imp.names) out.push(name.local);
  }
  return out;
}

function namespacedFrom(imports: ImportRec[], sources: string[]): string[] {
  const out: string[] = [];
  for (const imp of imports) {
    if (!sources.includes(imp.source)) continue;
    if (imp.namespace) out.push(imp.namespace);
  }
  return out;
}

const CP_SOURCES = ['child_process', 'node:child_process'];

export interface SinkContext {
  lang: Lang;
  imports: ImportRec[];
}

/**
 * Builds a matcher for one file. Returns null when the call is not a sink.
 */
export function createSinkMatcher(
  ctx: SinkContext,
): (calleeText: string, root: string, prop: string | null, labels?: readonly string[]) => SinkMatch | null {
  if (ctx.lang === 'py') return pythonMatcher(ctx.imports);
  // Kotlin and Scala call the same JVM APIs Java does, so the same table reads
  // all three. `ProcessBuilder(cmd)` arrives as `new ProcessBuilder` whichever
  // of the three wrote it.
  if (ctx.lang === 'java' || ctx.lang === 'kt' || ctx.lang === 'scala') return javaMatcher();
  if (ctx.lang === 'go') return goMatcher(ctx.imports);
  if (ctx.lang === 'rb') return rubyMatcher(ctx.imports);
  if (ctx.lang === 'php') return phpMatcher();
  if (ctx.lang === 'c' || ctx.lang === 'cpp') return cMatcher();
  if (ctx.lang === 'cs') return csharpMatcher();
  if (ctx.lang === 'swift') return swiftMatcher(ctx.imports);
  if (ctx.lang === 'rs') return rustMatcher();
  if (ctx.lang === 'sh') return shMatcher();
  if (ctx.lang === 'lua') return luaMatcher();
  if (ctx.lang === 'scm') return scmMatcher();
  if (ctx.lang === 'cairo') return cairoMatcher();
  if (ctx.lang === 'circom') return circomMatcher();
  if (ctx.lang === 'jsonnet') return jsonnetMatcher();
  if (ctx.lang === 'sol') return solidityMatcher();
  if (ctx.lang === 'jl') return juliaMatcher();
  if (ctx.lang === 'ml') return ocamlMatcher();
  // A YAML document's effects are recorded by the extractor itself: a `run`/
  // `script` key is a command and an alias is a value, neither of which is a
  // callee name. There is no name table to match here.
  if (ctx.lang === 'yaml') return () => null;
  if (ctx.lang === 'r') return rMatcher();
  if (ctx.lang === 'lisp') return lispMatcher();
  if (ctx.lang === 'clj') return cljMatcher();
  if (ctx.lang === 'dart') return dartMatcher();
  return tsMatcher(ctx.imports);
}

/**
 * Bash's effects.
 *
 * A shell command is a call, and the builtins that run a string as code or as a
 * process are the sinks: `eval` and `source`/`.` execute text, `exec` replaces
 * the shell with a process, `rm` writes (deletes) a path, and `curl`/`wget`
 * fetch a URL. The `sh -c` family and the SQL clients are refined by the
 * extractor, because which argument is dangerous depends on the flag word.
 */
const SH_SINKS: Record<string, SinkMatch> = {
  eval: { kind: 'code_injection', cwe: SINK_CWE.code_injection },
  source: { kind: 'code_injection', cwe: SINK_CWE.code_injection },
  '.': { kind: 'code_injection', cwe: SINK_CWE.code_injection },
  exec: { kind: 'command_exec', cwe: SINK_CWE.command_exec },
  rm: { kind: 'fs_write', cwe: SINK_CWE.fs_write },
  curl: { kind: 'outbound_http', cwe: SINK_CWE.outbound_http },
  wget: { kind: 'outbound_http', cwe: SINK_CWE.outbound_http },
};

function shMatcher() {
  return (calleeText: string): SinkMatch | null => {
    const rule = SH_SINKS[calleeText];
    return rule ? { ...rule } : null;
  };
}

/**
 * Lua's effects: the standard library's process, code-loading and file calls.
 * `io.open` is refined by the extractor, because its mode argument decides
 * whether it reads or writes.
 */
const LUA_SINKS: Record<string, SinkMatch> = {
  'os.execute': { kind: 'command_exec', cwe: SINK_CWE.command_exec },
  'io.popen': { kind: 'command_exec', cwe: SINK_CWE.command_exec },
  load: { kind: 'code_injection', cwe: SINK_CWE.code_injection },
  loadstring: { kind: 'code_injection', cwe: SINK_CWE.code_injection },
  dofile: { kind: 'code_injection', cwe: SINK_CWE.code_injection },
  loadfile: { kind: 'code_injection', cwe: SINK_CWE.code_injection },
  'os.remove': { kind: 'fs_write', cwe: SINK_CWE.fs_write },
  'os.rename': { kind: 'fs_write', cwe: SINK_CWE.fs_write },
  'io.open': { kind: 'fs_read', cwe: SINK_CWE.fs_read },
};

/**
 * Scheme's effects, named the way the standard libraries and the common
 * implementations spell them. `system`, `system*` and the pipe openers run a
 * process; `eval` and `load` execute code; the file openers read or write.
 */
const SCM_SINKS: Record<string, SinkMatch> = {
  system: { kind: 'command_exec', cwe: SINK_CWE.command_exec },
  'system*': { kind: 'command_exec', cwe: SINK_CWE.command_exec },
  'open-pipe': { kind: 'command_exec', cwe: SINK_CWE.command_exec },
  'open-pipe*': { kind: 'command_exec', cwe: SINK_CWE.command_exec },
  'open-input-pipe': { kind: 'command_exec', cwe: SINK_CWE.command_exec },
  'open-output-pipe': { kind: 'command_exec', cwe: SINK_CWE.command_exec },
  process: { kind: 'command_exec', cwe: SINK_CWE.command_exec },
  'process*': { kind: 'command_exec', cwe: SINK_CWE.command_exec },
  popen: { kind: 'command_exec', cwe: SINK_CWE.command_exec },
  eval: { kind: 'code_injection', cwe: SINK_CWE.code_injection },
  load: { kind: 'code_injection', cwe: SINK_CWE.code_injection },
  'open-input-file': { kind: 'fs_read', cwe: SINK_CWE.fs_read },
  'call-with-input-file': { kind: 'fs_read', cwe: SINK_CWE.fs_read },
  'with-input-from-file': { kind: 'fs_read', cwe: SINK_CWE.fs_read },
  'open-output-file': { kind: 'fs_write', cwe: SINK_CWE.fs_write },
  'call-with-output-file': { kind: 'fs_write', cwe: SINK_CWE.fs_write },
  'with-output-to-file': { kind: 'fs_write', cwe: SINK_CWE.fs_write },
  'delete-file': { kind: 'fs_write', cwe: SINK_CWE.fs_write },
};

function scmMatcher() {
  return (calleeText: string): SinkMatch | null => {
    const rule = SCM_SINKS[calleeText];
    return rule ? { ...rule } : null;
  };
}

/**
 * Cairo's effects. `library_call_syscall` runs the code of a class hash in the
 * calling contract's storage and address, so a class hash chosen by a value is
 * arbitrary code execution. An ordinary `call_contract_syscall` is a message
 * between contracts and not a sink on its own.
 */
function cairoMatcher() {
  return (calleeText: string): SinkMatch | null => {
    const member = calleeText.slice(Math.max(calleeText.lastIndexOf('.'), calleeText.lastIndexOf('::')) + 1);
    if (member === 'library_call_syscall') return { kind: 'code_injection', cwe: SINK_CWE.code_injection };
    return null;
  };
}

/**
 * Circom's one file effect: `include "path";` reads a circuit source file at
 * compile time. Circom runs no process and writes no file, so there is no
 * command or write sink here.
 */
function circomMatcher() {
  return (calleeText: string): SinkMatch | null => {
    if (calleeText === 'include') return { kind: 'fs_read', cwe: SINK_CWE.fs_read };
    return null;
  };
}

/**
 * Jsonnet's effects. The three import forms read a file, and `std.parseJson`
 * and `std.parseYaml` turn text into values. Jsonnet runs no process and writes
 * no file, so there is no command or write sink here.
 */
const JSONNET_SINKS: Record<string, SinkMatch> = {
  import: { kind: 'fs_read', cwe: SINK_CWE.fs_read },
  importstr: { kind: 'fs_read', cwe: SINK_CWE.fs_read },
  importbin: { kind: 'fs_read', cwe: SINK_CWE.fs_read },
  'std.parseJson': { kind: 'deserialization', cwe: SINK_CWE.deserialization },
  'std.parseYaml': { kind: 'deserialization', cwe: SINK_CWE.deserialization },
};

function jsonnetMatcher() {
  return (calleeText: string): SinkMatch | null => {
    const rule = JSONNET_SINKS[calleeText];
    return rule ? { ...rule } : null;
  };
}

function luaMatcher() {
  return (calleeText: string): SinkMatch | null => {
    const rule = LUA_SINKS[calleeText];
    return rule ? { ...rule } : null;
  };
}

/**
 * Dart's effects, named the way `dart:io` spells them. The process helpers are
 * exact names; the file methods are matched by the method name because a Dart
 * chain such as `File(p).writeAsString(v)` arrives as a call on the result of
 * the constructor, which the extractor marks dynamic.
 */
const DART_SINKS: Record<string, SinkMatch> = {
  'Process.run': { kind: 'command_exec', cwe: SINK_CWE.command_exec, valueArgs: [1] },
  'Process.runSync': { kind: 'command_exec', cwe: SINK_CWE.command_exec, valueArgs: [1] },
  'Process.start': { kind: 'command_exec', cwe: SINK_CWE.command_exec, valueArgs: [1] },
};

const DART_METHOD_SINKS: Record<string, SinkMatch> = {
  writeAsString: { kind: 'fs_write', cwe: SINK_CWE.fs_write, valueArgs: [0] },
  writeAsStringSync: { kind: 'fs_write', cwe: SINK_CWE.fs_write, valueArgs: [0] },
  writeAsBytes: { kind: 'fs_write', cwe: SINK_CWE.fs_write, valueArgs: [0] },
  writeAsBytesSync: { kind: 'fs_write', cwe: SINK_CWE.fs_write, valueArgs: [0] },
  openWrite: { kind: 'fs_write', cwe: SINK_CWE.fs_write },
  readAsString: { kind: 'fs_read', cwe: SINK_CWE.fs_read },
  readAsStringSync: { kind: 'fs_read', cwe: SINK_CWE.fs_read },
  readAsBytes: { kind: 'fs_read', cwe: SINK_CWE.fs_read },
  readAsBytesSync: { kind: 'fs_read', cwe: SINK_CWE.fs_read },
};

function dartMatcher() {
  return (calleeText: string, _root: string, prop: string | null): SinkMatch | null => {
    const exact = DART_SINKS[calleeText];
    if (exact) return { ...exact };
    const method = prop ? DART_METHOD_SINKS[prop] : undefined;
    return method ? { ...method } : null;
  };
}

/**
 * Clojure's effects, named the way the standard library and the widely used
 * database and HTTP libraries spell them. The extractor expands a `:require`
 * alias and a `:refer`red name before matching, so `sh/sh` arrives as
 * `clojure.java.shell/sh`; a bare `eval` or `slurp` is `clojure.core`'s.
 * `clojure.edn/read-string` is absent on purpose: EDN has no reader evaluation.
 */
const CLJ_SINKS: Record<string, SinkMatch> = {
  'clojure.java.shell/sh': { kind: 'command_exec', cwe: SINK_CWE.command_exec },
  'clojure.java.shell/start': { kind: 'command_exec', cwe: SINK_CWE.command_exec },
  'clojure.core/eval': { kind: 'code_injection', cwe: SINK_CWE.code_injection },
  'clojure.core/load-string': { kind: 'code_injection', cwe: SINK_CWE.code_injection },
  'clojure.core/load-file': { kind: 'code_injection', cwe: SINK_CWE.code_injection },
  'clojure.core/read-string': { kind: 'deserialization', cwe: SINK_CWE.deserialization },
  'clojure.core/slurp': { kind: 'fs_read', cwe: SINK_CWE.fs_read },
  'clojure.core/spit': { kind: 'fs_write', cwe: SINK_CWE.fs_write },
  'clojure.java.io/reader': { kind: 'fs_read', cwe: SINK_CWE.fs_read },
  'clojure.java.io/copy': { kind: 'fs_write', cwe: SINK_CWE.fs_write },
  'clojure.java.io/delete-file': { kind: 'fs_write', cwe: SINK_CWE.fs_write },
  'clojure.java.jdbc/query': { kind: 'sql_injection', cwe: SINK_CWE.sql_injection },
  'clojure.java.jdbc/execute!': { kind: 'sql_injection', cwe: SINK_CWE.sql_injection },
  'clojure.java.jdbc/insert!': { kind: 'sql_injection', cwe: SINK_CWE.sql_injection },
  'clojure.java.jdbc/update!': { kind: 'sql_injection', cwe: SINK_CWE.sql_injection },
  'next.jdbc/execute!': { kind: 'sql_injection', cwe: SINK_CWE.sql_injection },
  'next.jdbc/execute-one!': { kind: 'sql_injection', cwe: SINK_CWE.sql_injection },
  'next.jdbc/query': { kind: 'sql_injection', cwe: SINK_CWE.sql_injection },
  'clj-http.client/get': { kind: 'outbound_http', cwe: SINK_CWE.outbound_http },
  'clj-http.client/post': { kind: 'outbound_http', cwe: SINK_CWE.outbound_http },
  'clj-http.client/put': { kind: 'outbound_http', cwe: SINK_CWE.outbound_http },
  'clj-http.client/request': { kind: 'outbound_http', cwe: SINK_CWE.outbound_http },
};

function cljMatcher() {
  return (calleeText: string): SinkMatch | null => {
    const qualified = calleeText.includes('/') ? calleeText : `clojure.core/${calleeText}`;
    const rule = CLJ_SINKS[qualified];
    return rule ? { ...rule } : null;
  };
}

/**
 * Solidity's effects.
 *
 * `delegatecall` and `callcode` run code from the callee in the caller's
 * storage and address, so a callee chosen by a value is arbitrary code
 * execution. The matcher keys on the member name because the receiver is always
 * the value the contract holds: `target.delegatecall(data)`. A plain `call`
 * with an empty selector is an ordinary value transfer and is not a sink on its
 * own.
 */
const SOLIDITY_SINKS: Record<string, SinkMatch> = {
  delegatecall: { kind: 'code_injection', cwe: SINK_CWE.code_injection },
  callcode: { kind: 'code_injection', cwe: SINK_CWE.code_injection },
};

function solidityMatcher() {
  return (calleeText: string): SinkMatch | null => {
    const member = calleeText.slice(calleeText.lastIndexOf('.') + 1);
    const rule = SOLIDITY_SINKS[member];
    return rule ? { ...rule } : null;
  };
}

/**
 * Julia's effects.
 *
 * `run` executes a command, and `read`, `readchomp` and `open` execute a
 * command when the extractor sees a backtick command literal handed to them;
 * otherwise they read or write a file. `eval`, `include` and the `@eval` macro
 * execute code, `Downloads.download` and the `HTTP` request functions make an
 * outbound request, and the SQL clients execute a statement. `Base.` is
 * stripped so the qualified and bare spellings share one table.
 */
const JULIA_SINKS: Record<string, SinkMatch> = {
  run: { kind: 'command_exec', cwe: SINK_CWE.command_exec },
  eval: { kind: 'code_injection', cwe: SINK_CWE.code_injection },
  include: { kind: 'code_injection', cwe: SINK_CWE.code_injection },
  '@eval': { kind: 'code_injection', cwe: SINK_CWE.code_injection },
  'Downloads.download': { kind: 'outbound_http', cwe: SINK_CWE.outbound_http },
  'HTTP.get': { kind: 'outbound_http', cwe: SINK_CWE.outbound_http },
  'HTTP.post': { kind: 'outbound_http', cwe: SINK_CWE.outbound_http },
  'HTTP.request': { kind: 'outbound_http', cwe: SINK_CWE.outbound_http },
  'DBInterface.execute': { kind: 'sql_injection', cwe: SINK_CWE.sql_injection },
  'LibPQ.execute': { kind: 'sql_injection', cwe: SINK_CWE.sql_injection },
  rm: { kind: 'fs_write', cwe: SINK_CWE.fs_write },
  mv: { kind: 'fs_write', cwe: SINK_CWE.fs_write },
  cp: { kind: 'fs_write', cwe: SINK_CWE.fs_write },
  open: { kind: 'fs_read', cwe: SINK_CWE.fs_read },
  read: { kind: 'fs_read', cwe: SINK_CWE.fs_read },
  readchomp: { kind: 'fs_read', cwe: SINK_CWE.fs_read },
};

function juliaMatcher() {
  return (calleeText: string): SinkMatch | null => {
    const name = calleeText.startsWith('Base.') ? calleeText.slice(5) : calleeText;
    const rule = JULIA_SINKS[name];
    return rule ? { ...rule } : null;
  };
}

/**
 * OCaml's effects: the standard library's process, file and deserialisation
 * calls. `|>` is recorded as a call by the extractor, so `x |> Sys.command`
 * reaches the same entry as `Sys.command x`.
 */
const OCAML_SINKS: Record<string, SinkMatch> = {
  'Sys.command': { kind: 'command_exec', cwe: SINK_CWE.command_exec },
  'Unix.system': { kind: 'command_exec', cwe: SINK_CWE.command_exec },
  'Unix.open_process': { kind: 'command_exec', cwe: SINK_CWE.command_exec },
  'Unix.open_process_in': { kind: 'command_exec', cwe: SINK_CWE.command_exec },
  'Unix.open_process_out': { kind: 'command_exec', cwe: SINK_CWE.command_exec },
  'Unix.open_process_full': { kind: 'command_exec', cwe: SINK_CWE.command_exec },
  'Unix.execv': { kind: 'command_exec', cwe: SINK_CWE.command_exec },
  'Unix.execve': { kind: 'command_exec', cwe: SINK_CWE.command_exec },
  'Unix.execvp': { kind: 'command_exec', cwe: SINK_CWE.command_exec },
  'Unix.execvpe': { kind: 'command_exec', cwe: SINK_CWE.command_exec },
  'Unix.create_process': { kind: 'command_exec', cwe: SINK_CWE.command_exec },
  'Unix.create_process_env': { kind: 'command_exec', cwe: SINK_CWE.command_exec },
  'Marshal.from_string': { kind: 'deserialization', cwe: SINK_CWE.deserialization },
  'Marshal.from_channel': { kind: 'deserialization', cwe: SINK_CWE.deserialization },
  'Marshal.from_bytes': { kind: 'deserialization', cwe: SINK_CWE.deserialization },
  open_out: { kind: 'fs_write', cwe: SINK_CWE.fs_write },
  open_out_bin: { kind: 'fs_write', cwe: SINK_CWE.fs_write },
  open_out_gen: { kind: 'fs_write', cwe: SINK_CWE.fs_write },
  'Sys.remove': { kind: 'fs_write', cwe: SINK_CWE.fs_write },
  'Sys.rename': { kind: 'fs_write', cwe: SINK_CWE.fs_write },
  open_in: { kind: 'fs_read', cwe: SINK_CWE.fs_read },
  open_in_bin: { kind: 'fs_read', cwe: SINK_CWE.fs_read },
  open_in_gen: { kind: 'fs_read', cwe: SINK_CWE.fs_read },
};

function ocamlMatcher() {
  return (calleeText: string): SinkMatch | null => {
    const name = calleeText.startsWith('Stdlib.') ? calleeText.slice(7) : calleeText;
    const rule = OCAML_SINKS[name];
    return rule ? { ...rule } : null;
  };
}

/**
 * R's effects: the base process, evaluation, serialisation and file calls.
 *
 * R spells a standard-library call with or without its namespace, so
 * `base::system` and `system` are the same effect and the matcher strips a
 * known base namespace before looking the name up. `file` is refined by the
 * extractor, because its `open` argument decides whether it reads or writes.
 */
const R_SINKS: Record<string, SinkMatch> = {
  system: { kind: 'command_exec', cwe: SINK_CWE.command_exec },
  system2: { kind: 'command_exec', cwe: SINK_CWE.command_exec },
  shell: { kind: 'command_exec', cwe: SINK_CWE.command_exec },
  'shell.exec': { kind: 'command_exec', cwe: SINK_CWE.command_exec },
  eval: { kind: 'code_injection', cwe: SINK_CWE.code_injection },
  evalq: { kind: 'code_injection', cwe: SINK_CWE.code_injection },
  source: { kind: 'code_injection', cwe: SINK_CWE.code_injection },
  'sys.source': { kind: 'code_injection', cwe: SINK_CWE.code_injection },
  load: { kind: 'deserialization', cwe: SINK_CWE.deserialization },
  readRDS: { kind: 'deserialization', cwe: SINK_CWE.deserialization },
  unserialize: { kind: 'deserialization', cwe: SINK_CWE.deserialization },
  dget: { kind: 'deserialization', cwe: SINK_CWE.deserialization },
  writeLines: { kind: 'fs_write', cwe: SINK_CWE.fs_write },
  'write.csv': { kind: 'fs_write', cwe: SINK_CWE.fs_write },
  'write.table': { kind: 'fs_write', cwe: SINK_CWE.fs_write },
  saveRDS: { kind: 'fs_write', cwe: SINK_CWE.fs_write },
  save: { kind: 'fs_write', cwe: SINK_CWE.fs_write },
  'file.remove': { kind: 'fs_write', cwe: SINK_CWE.fs_write },
  'file.rename': { kind: 'fs_write', cwe: SINK_CWE.fs_write },
  'file.copy': { kind: 'fs_write', cwe: SINK_CWE.fs_write },
  unlink: { kind: 'fs_write', cwe: SINK_CWE.fs_write },
  'dir.create': { kind: 'fs_write', cwe: SINK_CWE.fs_write },
  file: { kind: 'fs_read', cwe: SINK_CWE.fs_read },
  readLines: { kind: 'fs_read', cwe: SINK_CWE.fs_read },
  'read.csv': { kind: 'fs_read', cwe: SINK_CWE.fs_read },
  'read.table': { kind: 'fs_read', cwe: SINK_CWE.fs_read },
  'download.file': { kind: 'outbound_http', cwe: SINK_CWE.outbound_http },
  url: { kind: 'outbound_http', cwe: SINK_CWE.outbound_http },
  GET: { kind: 'outbound_http', cwe: SINK_CWE.outbound_http },
  POST: { kind: 'outbound_http', cwe: SINK_CWE.outbound_http },
  dbGetQuery: { kind: 'sql_injection', cwe: SINK_CWE.sql_injection },
  dbExecute: { kind: 'sql_injection', cwe: SINK_CWE.sql_injection },
  dbSendQuery: { kind: 'sql_injection', cwe: SINK_CWE.sql_injection },
  dbSendStatement: { kind: 'sql_injection', cwe: SINK_CWE.sql_injection },
};

/** Namespaces whose standard-library name the table above names without one. */
const R_KNOWN_NAMESPACES = /^(?:base|utils|DBI|httr|curl)::/;

function rMatcher() {
  return (calleeText: string): SinkMatch | null => {
    const bare = calleeText.replace(R_KNOWN_NAMESPACES, '');
    const rule = R_SINKS[bare];
    return rule ? { ...rule } : null;
  };
}

/**
 * Common Lisp's effects, named the way the standard library and the common
 * portability layers spell them. `uiop:run-program` and `sb-ext:run-program`
 * spawn a process, `eval`/`compile`/`load` run text, the file calls read or
 * write a path, and the HTTP and SQL clients carry a value to a driver. `open`
 * is refined by the extractor, because its `:direction` decides read or write.
 */
const LISP_SINKS: Record<string, SinkMatch> = {
  'uiop:run-program': { kind: 'command_exec', cwe: SINK_CWE.command_exec },
  'uiop:launch-program': { kind: 'command_exec', cwe: SINK_CWE.command_exec },
  'uiop:run-shell-command': { kind: 'command_exec', cwe: SINK_CWE.command_exec },
  'sb-ext:run-program': { kind: 'command_exec', cwe: SINK_CWE.command_exec },
  'run-program': { kind: 'command_exec', cwe: SINK_CWE.command_exec },
  'run-shell-command': { kind: 'command_exec', cwe: SINK_CWE.command_exec },
  eval: { kind: 'code_injection', cwe: SINK_CWE.code_injection },
  'cl:eval': { kind: 'code_injection', cwe: SINK_CWE.code_injection },
  compile: { kind: 'code_injection', cwe: SINK_CWE.code_injection },
  load: { kind: 'code_injection', cwe: SINK_CWE.code_injection },
  'cl:load': { kind: 'code_injection', cwe: SINK_CWE.code_injection },
  'delete-file': { kind: 'fs_write', cwe: SINK_CWE.fs_write },
  'uiop:delete-file-if-exists': { kind: 'fs_write', cwe: SINK_CWE.fs_write },
  'rename-file': { kind: 'fs_write', cwe: SINK_CWE.fs_write },
  'uiop:rename-file-overwriting-target': { kind: 'fs_write', cwe: SINK_CWE.fs_write },
  'uiop:read-file-string': { kind: 'fs_read', cwe: SINK_CWE.fs_read },
  'uiop:read-file-lines': { kind: 'fs_read', cwe: SINK_CWE.fs_read },
  'uiop:read-file-form': { kind: 'fs_read', cwe: SINK_CWE.fs_read },
  open: { kind: 'fs_read', cwe: SINK_CWE.fs_read },
  'cl:open': { kind: 'fs_read', cwe: SINK_CWE.fs_read },
  'drakma:http-request': { kind: 'outbound_http', cwe: SINK_CWE.outbound_http },
  'dex:get': { kind: 'outbound_http', cwe: SINK_CWE.outbound_http },
  'dex:post': { kind: 'outbound_http', cwe: SINK_CWE.outbound_http },
  'dex:put': { kind: 'outbound_http', cwe: SINK_CWE.outbound_http },
  'dex:delete': { kind: 'outbound_http', cwe: SINK_CWE.outbound_http },
  'dex:request': { kind: 'outbound_http', cwe: SINK_CWE.outbound_http },
  'postmodern:query': { kind: 'sql_injection', cwe: SINK_CWE.sql_injection },
  'postmodern:execute': { kind: 'sql_injection', cwe: SINK_CWE.sql_injection },
  'clsql:execute-command': { kind: 'sql_injection', cwe: SINK_CWE.sql_injection },
  'dbi:execute': { kind: 'sql_injection', cwe: SINK_CWE.sql_injection },
  'cl-dbi:execute': { kind: 'sql_injection', cwe: SINK_CWE.sql_injection },
};

function lispMatcher() {
  return (calleeText: string): SinkMatch | null => {
    const rule = LISP_SINKS[calleeText];
    return rule ? { ...rule } : null;
  };
}

/**
 * Rust's effects, named the way the std library and the two widely used web
 * stacks spell them. `Command::new` is a process spawn whatever it is bound to;
 * `sqlx::query` and `diesel::sql_query` carry a statement to a driver; and a
 * `std::fs` call whose path came from a value is a path traversal or a write
 * outside the tree. `unsafe {}` is recorded by the extractor itself, because a
 * block is not a call and would never reach a matcher keyed on a callee name.
 */
const RUST_COMMAND = new Set(['Command::new', 'std::process::Command::new', 'process::Command::new']);
const RUST_SQL = new Set([
  'sqlx::query',
  'sqlx::query_as',
  'sqlx::query_scalar',
  'sqlx::query_as_unchecked',
  'diesel::sql_query',
  'sql_query',
]);
const RUST_SQL_METHODS = new Set(['execute', 'exec', 'query', 'query_raw', 'exec_drop']);
const RUST_FS_READ = new Set(['fs::read', 'fs::read_to_string', 'std::fs::read', 'std::fs::read_to_string']);
const RUST_FS_WRITE = new Set([
  'fs::write',
  'fs::remove_dir_all',
  'fs::remove_file',
  'fs::create_dir',
  'fs::create_dir_all',
  'fs::copy',
  'fs::rename',
  'std::fs::write',
  'std::fs::remove_dir_all',
  'std::fs::remove_file',
  'std::fs::create_dir',
  'std::fs::create_dir_all',
]);
const RUST_DB_RECEIVER = /(?:db|pool|conn|database|client|tx|transaction)$/i;

function rustMatcher() {
  return (calleeText: string, root: string, prop: string | null): SinkMatch | null => {
    const dotted = prop ? `${root}.${prop}` : calleeText;
    if (RUST_COMMAND.has(calleeText) || RUST_COMMAND.has(dotted)) {
      return { kind: 'command_exec', cwe: SINK_CWE.command_exec, valueArgs: [0] };
    }
    if (RUST_SQL.has(calleeText) || RUST_SQL.has(dotted)) {
      return { kind: 'sql_injection', cwe: SINK_CWE.sql_injection };
    }
    if (prop && RUST_SQL_METHODS.has(prop) && RUST_DB_RECEIVER.test(root)) {
      return { kind: 'sql_injection', cwe: SINK_CWE.sql_injection };
    }
    if (RUST_FS_READ.has(calleeText) || RUST_FS_READ.has(dotted)) {
      return { kind: 'fs_read', cwe: SINK_CWE.fs_read, valueArgs: [0] };
    }
    if (RUST_FS_WRITE.has(calleeText) || RUST_FS_WRITE.has(dotted)) {
      // `copy` writes to its second argument and reads the first; the other
      // calls in this set take the affected path first.
      const valueArgs = dotted.endsWith('copy') ? [1] : [0];
      return { kind: 'fs_write', cwe: SINK_CWE.fs_write, valueArgs };
    }
    return null;
  };
}

const PY_DB_IMPORTS = ['sqlite3', 'psycopg2', 'psycopg', 'pymysql', 'MySQLdb', 'sqlalchemy', 'pymongo', 'asyncpg', 'aiosqlite', 'duckdb', 'clickhouse_driver', 'django.db'];

const PY_HTTP_IMPORTS = ['requests', 'httpx', 'aiohttp', 'urllib3', 'urllib', 'http.client', 'requests_file'];
const PY_HTTP_PROPS = new Set(['get', 'post', 'put', 'patch', 'delete', 'request', 'head', 'send', 'stream']);
const SESSION_ROOT_RE = /(^|\.)(session|client|http|https|s|req|_session|session_obj)$/i;

function pythonMatcher(imports: ImportRec[]) {
  const usesDb = imports.some((imp) => PY_DB_IMPORTS.some((name) => imp.source === name || imp.source.startsWith(`${name}.`)));
  const usesHttp = imports.some((imp) => PY_HTTP_IMPORTS.some((name) => imp.source === name || imp.source.startsWith(`${name}.`)));
  const dotted = new Set<string>();
  for (const imp of imports) {
    if (imp.namespace) dotted.add(imp.namespace);
    for (const name of imp.names) {
      const imported = name.imported;
      const local = name.local;
      if (local === imported) continue;
      // `from os import system as run` resolves `run` to `os.system`.
      if (imported.includes('.')) dotted.add(imported);
    }
  }
  return (calleeText: string, root: string, prop: string | null): SinkMatch | null => {
    const dottedName = prop ? `${root}.${prop}` : calleeText;
    if (PY_COMMAND_ROOTS.has(dottedName) || PY_COMMAND_ROOTS.has(calleeText)) {
      return { kind: 'command_exec', cwe: SINK_CWE.command_exec };
    }
    if (prop && PY_SQL_PROPS.has(prop) && (DB_ROOT_RE.test(root) || root === '')) {
      return { kind: 'sql_injection', cwe: SINK_CWE.sql_injection };
    }
    // A file that imports a database driver executes SQL through whatever
    // handle it names: `cur.execute`, `session.execute`, `conn.executemany`.
    if (prop && usesDb && (PY_SQL_PROPS.has(prop) || prop === 'raw' || prop === 'extra')) {
      return { kind: 'sql_injection', cwe: SINK_CWE.sql_injection };
    }
    if (PY_FS_WRITE.has(dottedName) || PY_FS_WRITE.has(calleeText)) {
      return { kind: 'fs_write', cwe: SINK_CWE.fs_write };
    }
    if (PY_FS_READ.has(dottedName) || PY_FS_READ.has(calleeText)) {
      return { kind: 'fs_read', cwe: SINK_CWE.fs_read };
    }
    if (PY_CODE.has(calleeText) || PY_CODE.has(dottedName)) {
      return { kind: 'code_injection', cwe: SINK_CWE.code_injection };
    }
    if (PY_DESER.has(dottedName) || PY_DESER.has(calleeText)) {
      return { kind: 'deserialization', cwe: SINK_CWE.deserialization };
    }
    if (PY_HTTP_ROOTS.has(dottedName) || PY_HTTP_ROOTS.has(calleeText)) {
      return { kind: 'outbound_http', cwe: SINK_CWE.outbound_http };
    }
    // `session.request(url=...)` through a client object: only when the file
    // imports an HTTP library, so a Flask `session.get('key')` does not match.
    if (usesHttp && prop && PY_HTTP_PROPS.has(prop) && SESSION_ROOT_RE.test(root)) {
      return { kind: 'outbound_http', cwe: SINK_CWE.outbound_http };
    }
    // `open(path, 'w')` and `open(path)` are the same call to the graph; the
    // mode argument is inspected by the extractor to pick write versus read.
    return null;
  };
}

function tsMatcher(imports: ImportRec[]) {
  const usesKnex = imports.some((imp) => imp.source === 'knex' || imp.source.startsWith('knex/') || imp.source === '@directus/database');
  const cpFns = new Set([...importedFrom(imports, CP_SOURCES), ...CHILD_PROCESS_FNS]);
  const cpNs = new Set([...namespacedFrom(imports, CP_SOURCES), 'child_process', 'childProcess', 'cp']);
  const fsFnsWrite = new Set(importedFrom(imports, ['fs', 'node:fs', 'fs/promises', 'node:fs/promises']));
  const fsNs = new Set([...namespacedFrom(imports, ['fs', 'node:fs', 'fs/promises', 'node:fs/promises']), 'fs', 'fsp', 'fsPromises']);
  const httpNs = new Set([...namespacedFrom(imports, ['http', 'node:http', 'https', 'node:https']), 'http', 'https']);
  const execaFns = new Set(importedFrom(imports, ['execa']));
  const shellNs = new Set(namespacedFrom(imports, ['shelljs']));
  const httpClients = new Set([
    ...importedFrom(imports, ['axios', 'got', 'node-fetch', 'superagent', 'undici', 'request', 'phin', 'cross-fetch']),
    ...namespacedFrom(imports, ['axios', 'got', 'superagent', 'undici', 'request']),
    'axios',
    'got',
    'fetch',
  ]);

  return (calleeText: string, root: string, prop: string | null): SinkMatch | null => {
    const isCp = prop ? cpNs.has(root) && cpFns.has(prop) : cpFns.has(calleeText);
    if (isCp || execaFns.has(calleeText) || (prop && shellNs.has(root) && prop === 'exec')) {
      if (calleeText.startsWith('require(') === false || calleeText.includes('child_process')) {
        return { kind: 'command_exec', cwe: SINK_CWE.command_exec };
      }
    }
    if (calleeText.startsWith('require(') && /require\(['"]node:?child_process['"]\)/.test(calleeText)) {
      return { kind: 'command_exec', cwe: SINK_CWE.command_exec };
    }
    if (prop && fsNs.has(root)) {
      if (FS_WRITE_FNS.has(prop)) return { kind: 'fs_write', cwe: SINK_CWE.fs_write };
      if (FS_READ_FNS.has(prop)) return { kind: 'fs_read', cwe: SINK_CWE.fs_read };
    }
    if (!prop && (FS_WRITE_FNS.has(calleeText) || FS_READ_FNS.has(calleeText))) {
      if (fsFnsWrite.has(calleeText)) {
        if (FS_WRITE_FNS.has(calleeText)) return { kind: 'fs_write', cwe: SINK_CWE.fs_write };
        if (FS_READ_FNS.has(calleeText)) return { kind: 'fs_read', cwe: SINK_CWE.fs_read };
      }
      // `writeFile(x)` / `readFile(x)` with no import visible is still more
      // likely fs than coincidence; keep it but only for unambiguous names.
      if (calleeText.startsWith('write') || calleeText.startsWith('append') || calleeText.startsWith('createWrite')) {
        return { kind: 'fs_write', cwe: SINK_CWE.fs_write };
      }
    }
    if (prop && (prop === 'sendFile' || prop === 'download' || prop === 'sendfile')) {
      return { kind: 'fs_read', cwe: SINK_CWE.fs_read };
    }
    if (prop && SQL_PROPS.has(prop) && (DB_ROOT_RE.test(root) || prop.startsWith('$'))) {
      return { kind: 'sql_injection', cwe: SINK_CWE.sql_injection };
    }
    // Knex schema builders embed raw SQL fragments: `specificType(name, 'geometry(x, 4326)')`
    // goes straight into the generated DDL, which is SQL string building.
    if (prop && (prop === 'specificType' || prop === 'specifictype') && usesKnex) {
      return { kind: 'sql_injection', cwe: SINK_CWE.sql_injection };
    }
    if (calleeText === 'eval' || calleeText === 'globalThis.eval' || calleeText === 'new Function' || calleeText === 'Function') {
      return { kind: 'code_injection', cwe: SINK_CWE.code_injection };
    }
    if (prop && root === 'vm' && /^run(InNewContext|InThisContext|InContext|InNewContextCompiled)$/.test(prop)) {
      return { kind: 'code_injection', cwe: SINK_CWE.code_injection };
    }
    if (calleeText === 'import' || calleeText === 'dynamicImport') {
      return { kind: 'code_injection', cwe: SINK_CWE.code_injection };
    }
    if (calleeText === 'unserialize' || calleeText === 'deserialize' || (prop && root === 'v8' && prop === 'deserialize')) {
      return { kind: 'deserialization', cwe: SINK_CWE.deserialization };
    }
    if (calleeText === 'load' || calleeText === 'safeLoad') return null;
    if (prop && root === 'yaml' && (prop === 'load' || prop === 'loadAll')) {
      return { kind: 'deserialization', cwe: SINK_CWE.deserialization };
    }
    if (prop && httpNs.has(root) && HTTP_FNS.has(prop)) {
      return { kind: 'outbound_http', cwe: SINK_CWE.outbound_http };
    }
    if (httpClients.has(calleeText)) {
      return { kind: 'outbound_http', cwe: SINK_CWE.outbound_http };
    }
    if (prop && httpClients.has(root) && /^(get|post|put|patch|delete|request|head|fetch)$/.test(prop)) {
      return { kind: 'outbound_http', cwe: SINK_CWE.outbound_http };
    }
    if (calleeText === 'fetch' || calleeText === 'globalThis.fetch' || calleeText === 'window.fetch') {
      return { kind: 'outbound_http', cwe: SINK_CWE.outbound_http };
    }
    return null;
  };
}

/**
 * `open()` in Python is a read or a write depending on its mode argument.
 * The extractor calls this with the literal mode when it can see one.
 */
export function pythonOpenSink(mode: string | null): SinkMatch {
  if (mode && /[wax+]/.test(mode)) return { kind: 'fs_write', cwe: SINK_CWE.fs_write };
  return { kind: 'fs_read', cwe: SINK_CWE.fs_read };
}


/**
 * Swift's sinks.
 *
 * Two things are Swift's own here. An argument label is part of the callee:
 * `Data(contentsOf:)` reads a file and `Data(count:)` allocates one, so the
 * matcher is given the labels the file wrote. And a process is launched by
 * assignment rather than by a call — `Process()` then `task.arguments = ...`
 * then `task.run()` — so the extractor records that assignment as the sink and
 * this table only has to name the plain calls (`system`, `popen`).
 */
const SWIFT_COMMAND = new Set(['system', 'popen', 'posix_spawn', 'posix_spawnp', 'execl', 'execv', 'execlp', 'execvp']);

/** A file read named by its type and label: `Data(contentsOf:)`, `String(contentsOfFile:)`. */
const SWIFT_READ_CTORS: Array<{ type: string; labels: string[] }> = [
  { type: 'Data', labels: ['contentsOf'] },
  { type: 'NSData', labels: ['contentsOf', 'contentsOfFile'] },
  { type: 'NSMutableData', labels: ['contentsOf', 'contentsOfFile'] },
  { type: 'String', labels: ['contentsOf', 'contentsOfFile'] },
  { type: 'NSString', labels: ['contentsOf', 'contentsOfFile'] },
];

const SWIFT_READ_HANDLES: Array<{ type: string; labels: string[] }> = [
  { type: 'FileHandle', labels: ['forReadingAtPath', 'forReadingFrom'] },
];

const SWIFT_WRITE_HANDLES: Array<{ type: string; labels: string[] }> = [
  { type: 'FileHandle', labels: ['forWritingTo'] },
];

/** FileManager methods that take a path by label and read or write it. */
const SWIFT_FM_READ = new Set(['contents', 'contentsOfDirectory', 'fileExists', 'destinationOfSymbolicLink']);
const SWIFT_FM_WRITE = new Set(['createFile', 'removeItem', 'copyItem', 'moveItem', 'createDirectory', 'trashItem']);

/** A database handle's own method names, in the Swift libraries people use. */
const SWIFT_SQL_PROPS = new Set(['execute', 'exec', 'query', 'prepare', 'raw', 'executeUpdate', 'fetchAll']);

const SWIFT_WEAK_CRYPTO = new Set(['CC_MD2', 'CC_MD4', 'CC_MD5', 'CC_SHA1', 'Insecure.MD5', 'Insecure.SHA1', 'kCCAlgorithmDES']);

function hasLabel(labels: readonly string[] | undefined, wanted: string[]): boolean {
  if (!labels) return false;
  return wanted.some((label) => labels.includes(label));
}

function swiftMatcher(_imports: ImportRec[]) {
  return (calleeText: string, root: string, prop: string | null, labels?: readonly string[]): SinkMatch | null => {
    if (SWIFT_COMMAND.has(calleeText)) {
      return { kind: 'command_exec', cwe: SINK_CWE.command_exec };
    }
    // `sqlite3_exec(db, sql, …)` is dangerous through its statement argument,
    // not through the handle. The position is what the extractor records.
    if (calleeText === 'sqlite3_exec') {
      return { kind: 'sql_injection', cwe: SINK_CWE.sql_injection, valueArgs: [1] };
    }
    if (calleeText === 'sqlite3_prepare_v2' || calleeText === 'sqlite3_prepare' || calleeText === 'sqlite3_prepare16_v2') {
      return { kind: 'sql_injection', cwe: SINK_CWE.sql_injection, valueArgs: [1] };
    }
    for (const entry of SWIFT_READ_CTORS) {
      if (calleeText === entry.type && hasLabel(labels, entry.labels)) return { kind: 'fs_read', cwe: SINK_CWE.fs_read };
    }
    for (const entry of SWIFT_READ_HANDLES) {
      if (calleeText === entry.type && hasLabel(labels, entry.labels)) return { kind: 'fs_read', cwe: SINK_CWE.fs_read };
    }
    for (const entry of SWIFT_WRITE_HANDLES) {
      if (calleeText === entry.type && hasLabel(labels, entry.labels)) return { kind: 'fs_write', cwe: SINK_CWE.fs_write };
    }
    // The receiver is what makes these file operations: `contents`, `removeItem`
    // and `copyItem` are ordinary method names on a cache, a view model or a
    // queue, and reporting one of those as a filesystem sink is a false
    // positive in the expensive direction.
    const onFileManager = /(^|\.)(FileManager|fileManager|fm)(\.default)?$/.test(root);
    if (onFileManager && prop && SWIFT_FM_READ.has(prop) && hasLabel(labels, ['atPath', 'at'])) {
      return { kind: 'fs_read', cwe: SINK_CWE.fs_read };
    }
    if (onFileManager && prop && SWIFT_FM_WRITE.has(prop) && hasLabel(labels, ['atPath', 'at', 'destination', 'to'])) {
      return { kind: 'fs_write', cwe: SINK_CWE.fs_write };
    }
    // `data.write(to: url)` writes the file the URL names.
    if (prop === 'write' && hasLabel(labels, ['to', 'toFile'])) {
      return { kind: 'fs_write', cwe: SINK_CWE.fs_write };
    }
    if (prop && SWIFT_SQL_PROPS.has(prop) && DB_ROOT_RE.test(root)) {
      return { kind: 'sql_injection', cwe: SINK_CWE.sql_injection };
    }
    // A Core Data fetch built from a format string is predicate injection: the
    // value is parsed as part of the query language, which is CWE-943.
    if (calleeText === 'NSPredicate' && hasLabel(labels, ['format'])) {
      return { kind: 'sql_injection', cwe: 'CWE-943' };
    }
    if ((calleeText === 'NSKeyedUnarchiver' || prop === 'unarchiveObject' || prop === 'unarchiveTopLevelObjectWithData') && (prop === null || hasLabel(labels, ['with', 'withData']))) {
      return { kind: 'deserialization', cwe: SINK_CWE.deserialization };
    }
    if (prop && SWIFT_WEAK_CRYPTO.has(`Insecure.${prop}`)) {
      return { kind: 'weak_crypto', cwe: SINK_CWE.weak_crypto };
    }
    if (SWIFT_WEAK_CRYPTO.has(calleeText)) {
      return { kind: 'weak_crypto', cwe: SINK_CWE.weak_crypto };
    }
    if (prop && /^(URLSession|session|urlSession)$/.test(root) && /^(dataTask|data|download|upload)$/.test(prop)) {
      return { kind: 'outbound_http', cwe: SINK_CWE.outbound_http };
    }
    return null;
  };
}

const GO_COMMAND = new Set([
  'exec.Command',
  'exec.CommandContext',
  'syscall.Exec',
  'syscall.ForkExec',
  'syscall.StartProcess',
  'os.StartProcess',
]);

const GO_SQL_PROPS = new Set([
  'Query',
  'QueryContext',
  'QueryRow',
  'QueryRowContext',
  'Exec',
  'ExecContext',
  'Prepare',
  'PrepareContext',
  'NamedExec',
  'Raw',
  'MustExec',
]);

const GO_FS_WRITE = new Set([
  'os.Create',
  'os.CreateTemp',
  'os.WriteFile',
  'os.Remove',
  'os.RemoveAll',
  'os.Rename',
  'os.Mkdir',
  'os.MkdirAll',
  'os.MkdirTemp',
  'os.Chmod',
  'os.Chown',
  'os.Link',
  'os.Symlink',
  'os.Truncate',
  'ioutil.WriteFile',
  'ioutil.TempFile',
  'ioutil.TempDir',
  'filepath.Walk', // matched only when the walk writes; see below
]);

const GO_FS_READ = new Set([
  'os.Open',
  'os.OpenFile',
  'os.ReadFile',
  'os.ReadDir',
  'os.Stat',
  'os.Lstat',
  'ioutil.ReadFile',
  'ioutil.ReadAll',
  'ioutil.ReadDir',
]);

const GO_DESER = new Set(['gob.NewDecoder', 'gob.Decode', 'yaml.Unmarshal', 'yaml.NewDecoder', 'plugin.Open']);

const GO_HTTP = new Set([
  'http.Get',
  'http.Post',
  'http.PostForm',
  'http.Head',
  'http.NewRequest',
  'http.NewRequestWithContext',
  'http.DefaultClient.Do',
  'resty.Get',
  'resty.Post',
]);

const GO_WEAK_CRYPTO = new Set(['md5.New', 'md5.Sum', 'sha1.New', 'sha1.Sum', 'des.NewCipher', 'des.NewTripleDESCipher', 'rc4.NewCipher']);

const GO_WEAK_RANDOM = new Set([
  'rand.Int',
  'rand.Intn',
  'rand.Int31',
  'rand.Int63',
  'rand.Float32',
  'rand.Float64',
  'rand.Read',
  'rand.New',
  'rand.Perm',
  'rand.Shuffle',
]);

/**
 * The Go sink table.
 *
 * Go names its effects unambiguously: `exec.Command`, `os.Create`,
 * `sql.DB.Query`, `md5.New`. The one place the name is not enough is `rand`,
 * where `crypto/rand` and `math/rand` share a package name, so the file's own
 * imports decide, and a file that imports `crypto/rand` reports no weak random.
 */
function goMatcher(imports: ImportRec[]) {
  const cryptoRand = imports.some((imp) => imp.source === 'crypto/rand');
  const database = imports.some((imp) =>
    /^(database\/sql|github\.com\/(jmoiron\/sqlx|lib\/pq|jackc\/pgx|go-sql-driver\/mysql|mattn\/go-sqlite3)|go\.mongodb\.org|gorm\.io\/gorm)/.test(
      imp.source,
    ),
  );
  return (calleeText: string, root: string, prop: string | null): SinkMatch | null => {
    const dotted = prop ? `${root}.${prop}` : calleeText;
    if (GO_COMMAND.has(calleeText) || GO_COMMAND.has(dotted)) {
      return { kind: 'command_exec', cwe: SINK_CWE.command_exec };
    }
    if (prop && GO_SQL_PROPS.has(prop) && (DB_ROOT_RE.test(root) || database || /(^|\.)(tx|stmt|db)$/i.test(root))) {
      return { kind: 'sql_injection', cwe: SINK_CWE.sql_injection };
    }
    if (GO_FS_WRITE.has(calleeText) || GO_FS_WRITE.has(dotted)) {
      if (calleeText === 'filepath.Walk') return null;
      return { kind: 'fs_write', cwe: SINK_CWE.fs_write };
    }
    if (GO_FS_READ.has(calleeText) || GO_FS_READ.has(dotted)) {
      return { kind: 'fs_read', cwe: SINK_CWE.fs_read };
    }
    if (GO_DESER.has(calleeText) || GO_DESER.has(dotted)) {
      return { kind: 'deserialization', cwe: SINK_CWE.deserialization };
    }
    if (GO_HTTP.has(calleeText) || GO_HTTP.has(dotted)) {
      return { kind: 'outbound_http', cwe: SINK_CWE.outbound_http };
    }
    if (prop === 'Do' && /client/i.test(root)) {
      return { kind: 'outbound_http', cwe: SINK_CWE.outbound_http };
    }
    if (GO_WEAK_CRYPTO.has(calleeText) || GO_WEAK_CRYPTO.has(dotted)) {
      return { kind: 'weak_crypto', cwe: SINK_CWE.weak_crypto };
    }
    if (!cryptoRand && (GO_WEAK_RANDOM.has(calleeText) || GO_WEAK_RANDOM.has(dotted))) {
      return { kind: 'weak_random', cwe: SINK_CWE.weak_random };
    }
    return null;
  };
}

const RB_COMMAND = new Set([
  'system',
  'exec',
  'spawn',
  'IO.popen',
  'Open3.capture2',
  'Open3.capture2e',
  'Open3.capture3',
  'Open3.pipeline',
  'Open3.popen2',
  'Open3.popen3',
  'Process.spawn',
  'Kernel.system',
  'Kernel.exec',
  'PTY.spawn',
]);

const RB_SQL_PROPS = new Set([
  'query',
  'where',
  'find_by_sql',
  'execute',
  'exec_query',
  'exec_update',
  'select_all',
  'select_value',
  'select_values',
  'pluck',
  'update_all',
  'delete_all',
  'order',
  'having',
  'group',
]);

const RB_FS_WRITE = new Set([
  'File.write',
  'File.delete',
  'File.unlink',
  'File.truncate',
  'File.chmod',
  'File.rename',
  'IO.write',
  'Dir.mkdir',
  'Dir.delete',
  'Dir.rmdir',
  'FileUtils.rm',
  'FileUtils.rm_rf',
  'FileUtils.mv',
  'FileUtils.cp',
  'FileUtils.mkdir_p',
  'FileUtils.touch',
]);

const RB_FS_READ = new Set([
  'File.read',
  'File.binread',
  'File.open',
  'File.readlines',
  'File.exist?',
  'IO.read',
  'IO.readlines',
  'Dir.glob',
  'Dir.entries',
  'Dir.children',
  'CSV.read',
  'Pathname.read',
  'Pathname.open',
  // A read by default; the mode argument upgrades it to a write when it says so.
  'CSV.open',
]);

const RB_DESER = new Set([
  'Marshal.load',
  'Marshal.restore',
  'YAML.load',
  'YAML.unsafe_load',
  'Psych.load',
  'Psych.unsafe_load',
  'JSON.load',
  'Oj.load',
  'Oj.object_load',
  'YAML.load_file',
]);

const RB_HTTP = new Set([
  'Net::HTTP.get',
  'Net::HTTP.get_response',
  'Net::HTTP.post',
  'Net::HTTP.post_form',
  'Net::HTTP.start',
  'HTTParty.get',
  'HTTParty.post',
  'RestClient.get',
  'RestClient.post',
  'URI.open',
  'Faraday.get',
  'Excon.get',
]);

const RB_WEAK_CRYPTO = new Set([
  'Digest::MD5.hexdigest',
  'Digest::MD5.digest',
  'Digest::MD5.new',
  'Digest::SHA1.hexdigest',
  'Digest::SHA1.digest',
  'Digest::SHA1.new',
  'OpenSSL::Digest.new',
  'OpenSSL::Cipher.new',
  'OpenSSL::Cipher::DES.new',
]);

const RB_CODE = new Set(['eval', 'instance_eval', 'class_eval', 'module_eval', 'constantize']);

/**
 * Types whose construction or call runs a process.
 *
 * C# writes a process launch two ways, and both are here: `Process.Start(...)`
 * with a file name and an argument string, and a `ProcessStartInfo` whose
 * `FileName` and `Arguments` are filled in. The extractor reads a constructor's
 * initialiser as its arguments, so the second shape carries the command string
 * into the sink.
 */
const CS_PROCESS_TYPES = new Set(['Process', 'ProcessStartInfo']);

/** Types that own a SQL statement. The command is the constructor's argument. */
const CS_SQL_TYPES = new Set([
  'SqlCommand',
  'SqliteCommand',
  'SQLiteCommand',
  'MySqlCommand',
  'NpgsqlCommand',
  'OleDbCommand',
  'OracleCommand',
  'OdbcCommand',
  'DbCommand',
]);

/** Execution methods, matched only on a receiver named like a command. */
const CS_SQL_METHODS = new Set([
  'ExecuteReader',
  'ExecuteScalar',
  'ExecuteNonQuery',
  'ExecuteXmlReader',
  'ExecuteReaderAsync',
  'ExecuteScalarAsync',
  'ExecuteNonQueryAsync',
]);

const CS_SQL_RECEIVER = /(^|\.)(cmd|command|sqlcmd|dbcommand|query|stmt|statement|sqlcommand)$/i;

/** Entity Framework's raw-SQL entry points. */
const CS_SQL_RAW = new Set(['FromSqlRaw', 'ExecuteSqlRaw', 'SqlQueryRaw', 'FromSql']);

/** Types and calls that open a file. */
const CS_FS_READ = new Set([
  'File.ReadAllText',
  'File.ReadAllBytes',
  'File.ReadAllLines',
  'File.ReadLines',
  'File.OpenText',
  'File.OpenRead',
  'File.Open',
  'FileStream',
  'StreamReader',
  'BinaryReader',
]);

const CS_FS_WRITE = new Set([
  'File.WriteAllText',
  'File.WriteAllBytes',
  'File.WriteAllLines',
  'File.AppendAllText',
  'File.AppendAllLines',
  'File.Create',
  'File.CreateText',
  'StreamWriter',
  'BinaryWriter',
]);

/** Formatters and serialisers that rebuild a type from the input's own metadata. */
const CS_DESER_TYPES = new Set([
  'BinaryFormatter',
  'SoapFormatter',
  'NetDataContractSerializer',
  'LosFormatter',
  'ObjectStateFormatter',
]);

const CS_DESER_METHODS = new Set([
  'Deserialize',
  'DeserializeObject',
  'DeserializeAsync',
  'UnsafeDeserialize',
  'ReadObject',
]);

const CS_DESER_RECEIVER = /(^|\.)(formatter|jsonconvert|jsonserializer|serializer|deserializer|losformatter|objectstateformatter)$/i;

/** Names that compile or load code from a string. */
const CS_CODE_TYPES = new Set(['CSharpScript', 'CSharpCodeProvider', 'VBCodeProvider', 'CodeDomProvider']);
const CS_CODE_METHODS = new Set(['EvaluateAsync', 'CompileAssemblyFromSource', 'CompileAssemblyFromFile', 'Load']);

/** Weakened algorithm types. `SHA256.Create()` is not in here on purpose. */
const CS_WEAK_CRYPTO = new Set([
  'MD5',
  'MD4',
  'SHA1',
  'DES',
  'TripleDES',
  'RC2',
  'RIPEMD160',
  'MD5CryptoServiceProvider',
  'SHA1CryptoServiceProvider',
  'SHA1Managed',
  'DESCryptoServiceProvider',
  'TripleDESCryptoServiceProvider',
  'RC2CryptoServiceProvider',
]);

const CS_WEAK_CRYPTO_RECEIVER = /(^|\.)(hashalgorithm|cryptoconfig)$/i;

/**
 * The C# sink table.
 *
 * C# names most of its effects through the type of the object, so the table keys
 * on the constructed type as well as on the method: `new SqlCommand(...)`,
 * `new BinaryFormatter()`, `MD5.Create()`. The two places it must not decide
 * alone are a file opened with a mode argument, which the extractor corrects,
 * and an algorithm passed by name to a factory, which the extractor reads.
 *
 * The bias is the repository's: a wrong sink kind turns a scanner's finding into
 * a state it did not earn, so a method called `Read` or `Open` matches only when
 * the type it is called on is the evidence.
 */
function csharpMatcher() {
  return (calleeText: string, root: string, prop: string | null): SinkMatch | null => {
    const constructed = calleeText.startsWith('new ') ? simpleCSharpType(calleeText) : null;
    const typeName = constructed ?? calleeText;
    const method = prop ?? (calleeText.startsWith('new ') ? '' : (calleeText.split('.').pop() ?? ''));
    const receiverType = prop ? simpleCSharpType(root.replace(/^new\s+/, '')) : '';

    // A process: `Process.Start(...)`, `new ProcessStartInfo {…}`.
    if (CS_PROCESS_TYPES.has(constructed ?? '') && constructed !== null) {
      return { kind: 'command_exec', cwe: SINK_CWE.command_exec };
    }
    if (method === 'Start' && /(^|\.)Process$/.test(root)) {
      return { kind: 'command_exec', cwe: SINK_CWE.command_exec };
    }

    if (constructed !== null && CS_SQL_TYPES.has(constructed)) {
      return { kind: 'sql_injection', cwe: SINK_CWE.sql_injection };
    }
    if (CS_SQL_METHODS.has(method) && CS_SQL_RECEIVER.test(prop ? root : calleeText)) {
      return { kind: 'sql_injection', cwe: SINK_CWE.sql_injection };
    }
    if (CS_SQL_RAW.has(method)) {
      return { kind: 'sql_injection', cwe: SINK_CWE.sql_injection };
    }

    if (constructed !== null && CS_FS_READ.has(constructed)) {
      return { kind: 'fs_read', cwe: SINK_CWE.fs_read };
    }
    if (constructed !== null && CS_FS_WRITE.has(constructed)) {
      return { kind: 'fs_write', cwe: SINK_CWE.fs_write };
    }
    if (CS_FS_READ.has(calleeText)) return { kind: 'fs_read', cwe: SINK_CWE.fs_read };
    if (CS_FS_WRITE.has(calleeText)) return { kind: 'fs_write', cwe: SINK_CWE.fs_write };

    if (constructed !== null && CS_DESER_TYPES.has(constructed)) {
      return { kind: 'deserialization', cwe: SINK_CWE.deserialization };
    }
    if (CS_DESER_METHODS.has(method) && CS_DESER_RECEIVER.test(prop ? root : calleeText)) {
      return { kind: 'deserialization', cwe: SINK_CWE.deserialization };
    }

    if (constructed !== null && CS_CODE_TYPES.has(constructed)) {
      return { kind: 'code_injection', cwe: SINK_CWE.code_injection };
    }
    if (CS_CODE_METHODS.has(method) && CS_CODE_TYPES.has(simpleCSharpType(prop ? root : calleeText))) {
      return { kind: 'code_injection', cwe: SINK_CWE.code_injection };
    }

    if (CS_WEAK_CRYPTO.has(simpleCSharpType(prop ? root : calleeText))) {
      return { kind: 'weak_crypto', cwe: SINK_CWE.weak_crypto };
    }
    if (CS_WEAK_CRYPTO.has(constructed ?? '')) {
      return { kind: 'weak_crypto', cwe: SINK_CWE.weak_crypto };
    }
    if ((method === 'Create' || method === 'CreateFromName') && CS_WEAK_CRYPTO_RECEIVER.test(prop ? root : calleeText)) {
      return { kind: 'weak_crypto', cwe: SINK_CWE.weak_crypto };
    }

    if (method === 'GetAsync' || method === 'PostAsync' || method === 'SendAsync' || method === 'GetStringAsync') {
      if (/^(httpclient|client|http)$/i.test(receiverType)) {
        return { kind: 'outbound_http', cwe: SINK_CWE.outbound_http };
      }
    }
    if (method === 'Create' && /(^|\.)WebRequest$/.test(root)) {
      return { kind: 'outbound_http', cwe: SINK_CWE.outbound_http };
    }

    if (typeName === 'Random') return { kind: 'weak_random', cwe: SINK_CWE.weak_random };
    return null;
  };
}

/** `new System.Data.SqlClient.SqlCommand` → `SqlCommand`; `MD5` → `MD5`. */
function simpleCSharpType(text: string): string {
  const withoutNew = text.replace(/^new\s+/, '');
  return withoutNew.replace(/<[^>]*>/g, '').replace(/\?$/, '').split('.').pop() ?? withoutNew;
}

const RB_WEAK_RANDOM = new Set(['rand', 'Random.rand', 'Random.new', 'srand', 'Kernel.rand', 'Random.bytes']);

/**
 * The Ruby sink table.
 *
 * Ruby names its effects directly in the standard library (`system`,
 * `Marshal.load`, `File.read`), so the callee alone decides most rows. Two
 * places need the file's own context:
 *
 * - `File.open` is a read or a write depending on its mode argument, and the
 *   extractor corrects the kind rather than the table guessing.
 * - `rand` is weak only because `SecureRandom` exists and is not being used, so
 *   a file that requires it reports no weak random.
 */
function rubyMatcher(imports: ImportRec[]) {
  const secureRandom = imports.some((imp) => /securerandom/.test(imp.source));
  return (calleeText: string, root: string, prop: string | null): SinkMatch | null => {
    const dotted = prop ? `${root}.${prop}` : calleeText;
    if (RB_COMMAND.has(calleeText) || RB_COMMAND.has(dotted)) {
      return { kind: 'command_exec', cwe: SINK_CWE.command_exec };
    }
    if (prop && RB_SQL_PROPS.has(prop) && DB_ROOT_RE.test(root)) {
      return { kind: 'sql_injection', cwe: SINK_CWE.sql_injection };
    }
    // `Model.where(...)` and `Model.find_by_sql(...)` name no receiver the
    // table can type, and they are the two ActiveRecord calls that carry a
    // statement. They are matched on the method alone.
    if (prop === 'find_by_sql' || prop === 'select_all' || prop === 'exec_query') {
      return { kind: 'sql_injection', cwe: SINK_CWE.sql_injection };
    }
    if (RB_FS_WRITE.has(calleeText) || RB_FS_WRITE.has(dotted)) {
      return { kind: 'fs_write', cwe: SINK_CWE.fs_write };
    }
    if (RB_FS_READ.has(calleeText) || RB_FS_READ.has(dotted)) {
      return { kind: 'fs_read', cwe: SINK_CWE.fs_read };
    }
    if (RB_DESER.has(calleeText) || RB_DESER.has(dotted)) {
      return { kind: 'deserialization', cwe: SINK_CWE.deserialization };
    }
    if (RB_HTTP.has(calleeText) || RB_HTTP.has(dotted)) {
      return { kind: 'outbound_http', cwe: SINK_CWE.outbound_http };
    }
    if (RB_CODE.has(calleeText) || RB_CODE.has(dotted)) {
      return { kind: 'code_injection', cwe: SINK_CWE.code_injection };
    }
    if (RB_WEAK_CRYPTO.has(calleeText) || RB_WEAK_CRYPTO.has(dotted)) {
      return { kind: 'weak_crypto', cwe: SINK_CWE.weak_crypto };
    }
    if (!secureRandom && (RB_WEAK_RANDOM.has(calleeText) || RB_WEAK_RANDOM.has(dotted))) {
      return { kind: 'weak_random', cwe: SINK_CWE.weak_random };
    }
    return null;
  };
}

const PHP_COMMAND = new Set([
  'system',
  'exec',
  'shell_exec',
  'passthru',
  'popen',
  'proc_open',
  'pcntl_exec',
]);

/**
 * PHP's code-execution calls.
 *
 * `assert` and `preg_replace` are absent on purpose: string `assert` was
 * removed in PHP 8 and `preg_replace`'s `/e` modifier in PHP 7, so both name a
 * function that no longer runs code. Reporting them would be a finding about a
 * behaviour the language dropped.
 */
const PHP_CODE = new Set(['eval', 'create_function', 'call_user_func', 'call_user_func_array']);

const PHP_SQL_FUNCS = new Set([
  'mysqli_query',
  'mysqli_multi_query',
  'mysqli_real_query',
  'mysqli_prepare',
  'mysql_query',
  'pg_query',
  'pg_send_query',
  'pg_prepare',
  'sqlite_query',
  'sqlite_exec',
  'db2_exec',
  'mssql_query',
  'oci_parse',
]);

const PHP_SQL_PROPS = new Set(['query', 'exec', 'prepare', 'multi_query', 'real_query', 'execute', 'execQuery']);

const PHP_FS_WRITE = new Set([
  'file_put_contents',
  'unlink',
  'fwrite',
  'fputs',
  'rename',
  'copy',
  'mkdir',
  'rmdir',
  'chmod',
  'chown',
  'touch',
  'move_uploaded_file',
  'tempnam',
  'tmpfile',
  'symlink',
  'link',
]);

const PHP_FS_READ = new Set([
  'file_get_contents',
  'readfile',
  'fopen',
  'file',
  'fpassthru',
  'glob',
  'scandir',
  'opendir',
  'highlight_file',
  'show_source',
  'parse_ini_file',
  'simplexml_load_file',
  'getimagesize',
  'md5_file',
  'hash_file',
]);

const PHP_DESER = new Set([
  'unserialize',
  'yaml_parse',
  'yaml_parse_file',
  'igbinary_unserialize',
  'msgpack_unpack',
  'simplexml_load_string',
  'wddx_deserialize',
]);

const PHP_HTTP = new Set(['curl_exec', 'curl_multi_exec', 'fsockopen', 'stream_socket_client', 'soap_call']);

const PHP_WEAK_CRYPTO = new Set([
  'md5',
  'sha1',
  'md5_file',
  'sha1_file',
  'mcrypt_encrypt',
  'mcrypt_decrypt',
  'mcrypt_module_open',
  'crypt',
  'openssl_encrypt',
  'openssl_decrypt',
  'hash',
]);

const PHP_WEAK_RANDOM = new Set(['rand', 'mt_rand', 'lcg_value', 'array_rand', 'str_shuffle', 'shuffle']);

/**
 * The PHP sink table.
 *
 * PHP's callee is usually the whole name (`shell_exec`, `unserialize`,
 * `md5`), and the one ambiguity is SQL: every framework routes it through a
 * method called `query`, `exec` or `prepare` on a connection object. The table
 * reads the receiver's own name to decide, and a receiver called `db`, `pdo`,
 * `conn` or `link` is the evidence it uses.
 */
function phpMatcher() {
  return (calleeText: string, root: string, prop: string | null): SinkMatch | null => {
    if (PHP_COMMAND.has(calleeText)) return { kind: 'command_exec', cwe: SINK_CWE.command_exec };
    if (PHP_CODE.has(calleeText)) return { kind: 'code_injection', cwe: SINK_CWE.code_injection };
    // A backtick command has no callee; the extractor records it as `\`shell\``.
    if (calleeText === '`shell`') return { kind: 'command_exec', cwe: SINK_CWE.command_exec };
    if (PHP_SQL_FUNCS.has(calleeText)) return { kind: 'sql_injection', cwe: SINK_CWE.sql_injection };
    if (prop && PHP_SQL_PROPS.has(prop) && (DB_ROOT_RE.test(root) || /(db|conn|pdo|mysqli|link|dbh|database|sql|stmt)/i.test(root))) {
      return { kind: 'sql_injection', cwe: SINK_CWE.sql_injection };
    }
    if (PHP_FS_WRITE.has(calleeText)) return { kind: 'fs_write', cwe: SINK_CWE.fs_write };
    // `fopen($path, 'w')` writes; the extractor reads the mode and corrects it.
    if (PHP_FS_READ.has(calleeText)) return { kind: 'fs_read', cwe: SINK_CWE.fs_read };
    if (PHP_DESER.has(calleeText)) return { kind: 'deserialization', cwe: SINK_CWE.deserialization };
    if (PHP_HTTP.has(calleeText)) return { kind: 'outbound_http', cwe: SINK_CWE.outbound_http };
    if (PHP_WEAK_CRYPTO.has(calleeText)) return { kind: 'weak_crypto', cwe: SINK_CWE.weak_crypto };
    if (PHP_WEAK_RANDOM.has(calleeText)) return { kind: 'weak_random', cwe: SINK_CWE.weak_random };
    return null;
  };
}

/** Types whose `exec`/`start` runs a process. */
const JAVA_EXEC_TYPES = new Set(['ProcessBuilder', 'ProcessImpl', 'Runtime']);

/**
 * SQL execution entry points. These method names are specific enough to name the
 * sink on their own; a bare `execute` is not, and it is matched only when the
 * receiver is named like a statement or a connection.
 */
const JAVA_SQL_METHODS = new Set([
  'executeQuery',
  'executeUpdate',
  'executeLargeUpdate',
  'executeBatch',
  'executeLargeBatch',
  'addBatch',
  'prepareStatement',
  'prepareCall',
  'createStatement',
  'createNativeQuery',
  'createQuery',
  'nativeSQL',
]);

const JAVA_SQL_RECEIVER = /(^|\.)(stmt|statement|ps|prepstmt|preparedstatement|conn|connection|session|entitymanager|jdbc|db|database|query)\b/i;

/** Types that open a file for reading or writing. */
const JAVA_FS_READ_TYPES = new Set([
  'FileInputStream',
  'FileReader',
  'InputStreamReader',
  'BufferedReader',
  'RandomAccessFile',
  'Scanner',
  'FileChannel',
]);

const JAVA_FS_WRITE_TYPES = new Set([
  'FileOutputStream',
  'FileWriter',
  'PrintWriter',
  'FileChannel',
  'RandomAccessFile',
  'Formatter',
]);

/** `Files.readAllBytes(p)` — the type is the receiver, the method is the sink. */
const JAVA_FILES_READ = new Set(['readAllBytes', 'readAllLines', 'readString', 'newInputStream', 'lines', 'list', 'walk']);
const JAVA_FILES_WRITE = new Set(['write', 'writeString', 'newOutputStream', 'copy', 'move', 'delete', 'createFile', 'createTempFile', 'createTempDirectory']);

/** Expression and scripting engines that execute their input as code. */
const JAVA_CODE_RECEIVER = /(^|\.)(scriptengine|engine|spelexpressionparser|expressionparser|expression|shell|groovyshell|ognl|mvel|interpreter|rhino|scriptcontext)$/i;
const JAVA_CODE_TYPES = new Set(['ScriptEngine', 'SpelExpressionParser', 'ExpressionParser', 'GroovyShell', 'Ognl', 'MVEL', 'XMLDecoder']);

const JAVA_DESER_TYPES = new Set(['ObjectInputStream', 'XMLDecoder', 'XStream', 'Yaml', 'ObjectMapper', 'JsonParser']);
const JAVA_DESER_METHODS = new Set(['readObject', 'readUnshared', 'readObjectData', 'fromXML', 'unmarshal', 'readValue', 'loadAs', 'load', 'readObjectGraph']);

const JAVA_XPATH_RECEIVER = /(^|\.)(xpath|xpathexpression|xpathfactory)$/i;
const JAVA_LDAP_RECEIVER = /(^|\.)(dircontext|initialdircontext|initialldapcontext|ldapcontext|context)$/i;

const JAVA_HTTP_METHODS = new Set(['openConnection', 'openStream', 'send', 'sendAsync']);

/**
 * The Java sink table.
 *
 * Java decides most of this without a type checker: `Runtime.getRuntime().exec`,
 * `new ProcessBuilder`, `Statement.executeQuery`, `ObjectInputStream.readObject`
 * are unambiguous names. What it does *not* decide is whether a name is a sink
 * or an ordinary accessor — `execute`, `getValue`, `load`, `evaluate` appear in
 * every Java file ever written — so those match only when the receiver or the
 * constructed type names the thing that makes them dangerous.
 *
 * The bias is deliberate and it is toward not claiming: a wrong sink kind turns
 * a scanner's finding into a `reachable` state it did not earn, and the
 * over-claim column in the benchmark report is exactly the cost of that.
 */
function javaMatcher() {
  return (calleeText: string, root: string, prop: string | null): SinkMatch | null => {
    const dotted = prop ? `${root}.${prop}` : calleeText;
    // A constructor arrives as `new X`; the type is what the table keys on.
    const typeName = calleeText.startsWith('new ') ? calleeText.slice(4).split('<')[0] ?? '' : calleeText;
    const method = prop ?? '';
    const receiver = prop ? root : '';
    // `new Random().nextInt()` chains through a constructor: the type is the
    // last segment, with the `new ` stripped.
    const receiverType = receiver.replace(/^new\s+/, '').split('.').pop() ?? '';

    if (typeName === 'ProcessBuilder' || typeName === 'ProcessImpl') {
      return { kind: 'command_exec', cwe: SINK_CWE.command_exec };
    }
    if (method === 'exec' && (JAVA_EXEC_TYPES.has(receiverType) || receiver.includes('Runtime'))) {
      return { kind: 'command_exec', cwe: SINK_CWE.command_exec };
    }
    if (method === 'start' && JAVA_EXEC_TYPES.has(receiverType)) {
      return { kind: 'command_exec', cwe: SINK_CWE.command_exec };
    }

    if (JAVA_SQL_METHODS.has(method)) return { kind: 'sql_injection', cwe: SINK_CWE.sql_injection };
    if (method === 'execute' && JAVA_SQL_RECEIVER.test(receiver)) return { kind: 'sql_injection', cwe: SINK_CWE.sql_injection };

    if (JAVA_FS_WRITE_TYPES.has(typeName)) return { kind: 'fs_write', cwe: SINK_CWE.fs_write };
    if (JAVA_FS_READ_TYPES.has(typeName)) return { kind: 'fs_read', cwe: SINK_CWE.fs_read };
    if (receiver === 'Files' && JAVA_FILES_WRITE.has(method)) return { kind: 'fs_write', cwe: SINK_CWE.fs_write };
    if (receiver === 'Files' && JAVA_FILES_READ.has(method)) return { kind: 'fs_read', cwe: SINK_CWE.fs_read };

    if (JAVA_CODE_TYPES.has(typeName)) return { kind: 'code_injection', cwe: SINK_CWE.code_injection };
    if (method === 'eval' && /^(scriptengine|engine|shell)$/i.test(receiverType)) {
      return { kind: 'code_injection', cwe: SINK_CWE.code_injection };
    }
    if ((method === 'eval' || method === 'evaluate' || method === 'getValue' || method === 'parseExpression') && JAVA_CODE_RECEIVER.test(receiver)) {
      return { kind: 'code_injection', cwe: SINK_CWE.code_injection };
    }
    if ((method === 'forName' || method === 'loadClass' || method === 'newInstance' || method === 'getDeclaredMethod') && /^(class|classloader|classforname)$/i.test(receiverType)) {
      return { kind: 'code_injection', cwe: SINK_CWE.code_injection };
    }

    if (JAVA_DESER_TYPES.has(typeName)) return { kind: 'deserialization', cwe: SINK_CWE.deserialization };
    if (JAVA_DESER_METHODS.has(method) && /(^|\.)(ois|in|stream|input|xstream|yaml|mapper|decoder|parser|reader)$/i.test(receiver)) {
      return { kind: 'deserialization', cwe: SINK_CWE.deserialization };
    }

    if (JAVA_XPATH_RECEIVER.test(receiver) && (method === 'evaluate' || method === 'compile')) {
      return { kind: 'xpath_injection', cwe: SINK_CWE.xpath_injection };
    }
    if (JAVA_LDAP_RECEIVER.test(receiver) && (method === 'search' || method === 'lookup')) {
      return { kind: 'ldap_injection', cwe: SINK_CWE.ldap_injection };
    }

    if (method === 'getInstance' && /^(MessageDigest|Cipher|KeyGenerator|KeyStore)$/.test(receiverType)) {
      return { kind: 'weak_crypto', cwe: SINK_CWE.weak_crypto };
    }
    if (typeName === 'Random') return { kind: 'weak_random', cwe: SINK_CWE.weak_random };
    if ((method === 'nextInt' || method === 'nextDouble' || method === 'nextLong' || method === 'nextBytes' || method === 'nextFloat') && receiverType === 'Random') {
      return { kind: 'weak_random', cwe: SINK_CWE.weak_random };
    }

    if (JAVA_HTTP_METHODS.has(method) && /^(url|uri|httpclient|request|connection|httpurlconnection|httprequest)$/i.test(receiverType)) {
      return { kind: 'outbound_http', cwe: SINK_CWE.outbound_http };
    }
    void dotted;
    return null;
  };
}

/**
 * A C or C++ call that turns a value into an effect.
 *
 * C names its effects in libc, and the names are the whole table: there is no
 * receiver to type-check, no import to consult, and no `strcpy` overload that
 * means something safe. Two things the other languages get for free have to be
 * supplied here, and both are why this table carries more than a kind:
 *
 * - **Which argument is the dangerous one.** `strcpy(dst, src)` is dangerous
 *   through `src` and harmless through `dst`. Recording the whole argument list
 *   as the value path reported `strcpy(buf, "GET /")` as an injection, which is
 *   the false-positive class that made the C rule packs unusable.
 * - **Whether the format is a literal.** `printf("%s", x)` is a correct program
 *   and `printf(x)` is CWE-134. The extractor reads the format argument, so the
 *   table names where it sits and the rulings are applied there.
 *
 * Names are matched after `std::` and a leading `::` are stripped, because the
 * same call is written `strcpy`, `::strcpy` and `std::strcpy`.
 */
interface CSinkRule {
  kind: SinkKind;
  cwe: string;
  /** Argument positions whose value is the dangerous one; absent means all. */
  valueArgs?: number[];
  /** Position of the format string. */
  formatArg?: number;
  /** Position of a fixed destination a literal format can still overflow. */
  bufferDest?: number;
  /** Only a sink when this argument's text matches, for an enum-typed option. */
  whenArg?: { index: number; text: RegExp };
}

const C_SINKS: Record<string, CSinkRule> = {};

function cRule(names: string[], rule: CSinkRule): void {
  for (const name of names) C_SINKS[name] = rule;
}

// An unbounded copy into a destination the caller owns.
const C_COPY = { kind: 'buffer_overflow', cwe: SINK_CWE.buffer_overflow } as const;
cRule(['strcpy', 'wcscpy', 'strcat', 'wcscat', 'stpcpy', 'wcpcpy', 'lstrcpyA', 'lstrcatA', 'StrCpyA'], { ...C_COPY, valueArgs: [1] });
// A length-bounded copy overflows through its length and nothing else.
// `memcpy(dst, src, sizeof dst)` copies exactly what the destination holds, and
// a tainted source is a read problem rather than this write one.
cRule(['memcpy', 'memmove', 'bcopy', 'CopyMemory', 'RtlCopyMemory'], { ...C_COPY, valueArgs: [2] });
cRule(['gets', 'gets_s'], { ...C_COPY, valueArgs: [] });
cRule(['scanf', 'fscanf'], { ...C_COPY, valueArgs: [] });
cRule(['sscanf'], { ...C_COPY, valueArgs: [0] });

// printf-family. Where the destination is a fixed buffer a literal format can
// still overflow it; where there is no destination — printf, syslog, err — a
// literal format is a correct program and the sink is dropped.
const C_FORMAT = { kind: 'format_string', cwe: SINK_CWE.format_string } as const;
cRule(['printf', 'vprintf', 'setproctitle'], { ...C_FORMAT, formatArg: 0 });
cRule(['fprintf', 'vfprintf', 'dprintf', 'vdprintf', 'syslog', 'vsyslog', 'err', 'errx', 'verr', 'verrx'], {
  ...C_FORMAT,
  formatArg: 1,
});
// `err.h` splits two ways: `err(eval, fmt, ...)` and `verr(eval, fmt, ap)` take
// the format second, while `warn(fmt, ...)` and `warnx(fmt, ...)` take it first.
cRule(['warn', 'warnx', 'vwarn', 'vwarnx'], { ...C_FORMAT, formatArg: 0 });
cRule(['snprintf', 'vsnprintf'], { ...C_FORMAT, formatArg: 2 });
cRule(['sprintf', 'vsprintf'], { ...C_FORMAT, formatArg: 1, bufferDest: 0 });
cRule(['asprintf', 'vasprintf'], { ...C_FORMAT, formatArg: 1 });

// A command line assembled in the process and handed to a shell.
const C_COMMAND = { kind: 'command_exec', cwe: SINK_CWE.command_exec } as const;
cRule(['system', 'popen', '_popen', 'WinExec'], { ...C_COMMAND, valueArgs: [0] });
// `ShellExecuteA(hwnd, op, file, params, dir, show)` launches `file` with
// `params`. The handle and the verb are not the command.
cRule(['ShellExecuteA', 'ShellExecuteW'], { ...C_COMMAND, valueArgs: [2, 3] });
cRule(['execl', 'execlp', 'execle', 'execlpe', 'execv', 'execvp', 'execve', 'execvpe', 'posix_spawn', 'posix_spawnp'], C_COMMAND);

// Query text handed to a driver. The handle is the first argument in every one.
const C_SQL = { kind: 'sql_injection', cwe: SINK_CWE.sql_injection } as const;
cRule(['mysql_query', 'mysql_real_query', 'PQexec', 'PQexecParams', 'sqlite3_exec', 'sqlite3_prepare', 'sqlite3_prepare_v2', 'sqlite3_prepare_v3', 'sqlite3_prepare16_v2'], {
  ...C_SQL,
  valueArgs: [1],
});

// A path the caller supplies. `fopen` is refined by its mode in the extractor.
const C_FILE = { kind: 'fs_read', cwe: SINK_CWE.fs_read } as const;
cRule(['fopen', 'freopen', 'open', 'openat', 'opendir', 'access', 'stat', 'lstat'], { ...C_FILE, valueArgs: [0] });
cRule(['unlink', 'remove', 'rename', 'mkdir', 'rmdir', 'chmod', 'chown', 'truncate', 'creat', 'mktemp', 'WriteFile'], {
  kind: 'fs_write',
  cwe: SINK_CWE.fs_write,
  valueArgs: [0],
});

cRule(['MD5_Init', 'MD5_Update', 'MD5_Final', 'MD5', 'MD5_Transform', 'MD4_Init', 'SHA1_Init', 'SHA1_Update', 'SHA1', 'SHA1_Final', 'DES_set_key', 'DES_set_key_unchecked', 'DES_encrypt1', 'DES_encrypt2', 'DES_encrypt3', 'EVP_rc4', 'EVP_des_cbc', 'EVP_des_ede3_cbc', 'EVP_md5'], {
  kind: 'weak_crypto',
  cwe: SINK_CWE.weak_crypto,
});
cRule(['rand', 'random', 'lrand48', 'drand48', 'srand', 'srandom', 'rand_r'], { kind: 'weak_random', cwe: SINK_CWE.weak_random });

// libcurl's URL is an enum-typed option rather than a positional argument, so
// the sink is recognised by the option name and the value is the argument after
// it. `curl_easy_setopt(h, CURLOPT_TIMEOUT, 5)` is not a request for a URL.
cRule(['curl_easy_setopt', 'curl_setopt'], {
  kind: 'outbound_http',
  cwe: SINK_CWE.outbound_http,
  valueArgs: [2],
  whenArg: { index: 1, text: /CURLOPT_URL$/ },
});

/**
 * Whether a `scanf`-family format reads a string with no width limit.
 *
 * `fscanf(f, "%s", buf)` overflows; `fscanf(f, "%255s", buf)` does not. The
 * limit is in the format text and nowhere else, so it is read there.
 */
export function unboundedScanFormat(format: string | null): boolean {
  if (format === null) return true;
  for (const match of format.matchAll(/%(\*)?(\d+)?(?:hh|h|ll|l|L|q|j|z|t)?([a-zA-Z\[])/g)) {
    const width = match[2];
    const conversion = match[3];
    if (width) continue;
    if (conversion === 's' || conversion === 'c' || conversion === '[') return true;
  }
  return false;
}

/**
 * The C sink match.
 *
 * A member call — `ops->read(x)`, `parser->run(x)` — is a call through a value
 * whatever the field is called, so it is never a libc sink named by the table.
 * Reading `ops->system(p)` as a shell call because the field shares the name is
 * the misfire this guard exists to prevent.
 */
function cMatcher() {
  return (calleeText: string): SinkMatch | null => {
    if (calleeText.includes('->') || /^[A-Za-z_][\w\[\]]*\./.test(calleeText)) return null;
    const raw = calleeText.replace(/^::/, '');
    const bare = raw.startsWith('std::') ? raw.slice(5) : raw;
    const rule = C_SINKS[bare];
    if (!rule) return null;
    return {
      kind: rule.kind,
      cwe: rule.cwe,
      ...(rule.valueArgs ? { valueArgs: rule.valueArgs } : {}),
      ...(rule.formatArg !== undefined ? { formatArg: rule.formatArg } : {}),
      ...(rule.bufferDest !== undefined ? { bufferDest: rule.bufferDest } : {}),
      ...(rule.whenArg ? { whenArg: rule.whenArg } : {}),
    };
  };
}
