/**
 * `arniko graph` — build, trace, classify, stats.
 *
 * Kept out of `src/cli.ts` beyond a single dispatch line so the whole spike can
 * be deleted by removing this directory and that line.
 */

import fs from 'node:fs';
import path from 'node:path';
import { buildIndex, type IndexResult } from './indexer.js';
import { GRAPH_INDEX_ENV, indexLocation } from './index-location.js';
import { GraphStore } from './store.js';
import { Tracer, normalizePath, stateLabel } from './trace.js';
import { annotateFindings, summarize, type FindingLike, type GraphAnnotation } from './classify.js';
import { languageReport, languageReportEntry, type LanguageReportEntry } from './language-maturity.js';
import type { PathHop, ReachState, TraceResult } from './types.js';

interface Flags {
  [key: string]: string | boolean | string[];
}

/**
 * Every flag `arniko graph` accepts.
 *
 * A parser that takes any `--key` is a parser where `--targt` scans the working
 * directory and reports success. The check below is the whole of the fix: an
 * argument this command does not know is an error, not something to drop.
 */
const GRAPH_FLAGS = new Set([
  'target',
  't',
  'db',
  // Read at `indexLocation` and named in this command's own usage text: a flag
  // the command implements is not an unknown one.
  'graph-index',
  'full',
  'bind',
  'bindings',
  'json',
  'limit',
  'out',
  'findings',
  'cwe',
  'finding',
  'help',
]);

/** The unknown flags in an argument list, as written. */
function unknownFlags(flags: Flags): string[] {
  return Object.keys(flags)
    .filter((key) => !GRAPH_FLAGS.has(key))
    .map((key) => (key.length === 1 ? `-${key}` : `--${key}`));
}

function parseFlags(argv: string[]): { positional: string[]; flags: Flags } {
  const flags: Flags = {};
  const positional: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg) continue;
    if (arg.startsWith('--')) {
      const eq = arg.indexOf('=');
      if (eq > 0) {
        flags[arg.slice(2, eq)] = arg.slice(eq + 1);
        continue;
      }
      const key = arg.slice(2);
      const next = argv[i + 1];
      // A lone `-` means stdin, which `--findings -` advertises.
      if (next && (next === '-' || !next.startsWith('-'))) {
        if (key === 'finding' || key === 'repo') {
          const existing = flags[key];
          if (Array.isArray(existing)) existing.push(next);
          else flags[key] = [next];
        } else {
          flags[key] = next;
        }
        i += 1;
      } else {
        flags[key] = true;
      }
      continue;
    }
    if (arg.startsWith('-') && arg.length > 1) {
      const next = argv[i + 1];
      if (next && !next.startsWith('-')) {
        flags[arg.slice(1)] = next;
        i += 1;
      } else {
        flags[arg.slice(1)] = true;
      }
      continue;
    }
    positional.push(arg);
  }
  return { positional, flags };
}

function str(value: string | boolean | string[] | undefined): string | undefined {
  if (typeof value === 'string') return value;
  if (Array.isArray(value)) return value[value.length - 1];
  return undefined;
}

function bool(value: string | boolean | string[] | undefined): boolean {
  return value === true || value === 'true' || value === '1';
}

/**
 * The index file for this invocation, from the one resolver every command
 * shares. A relative `--db`, `--graph-index` or `ARNIKO_GRAPH_INDEX` resolves
 * against the working directory, like any other path on a command line; the
 * default resolves against the target, so build and trace of the same
 * directory always meet at the same file.
 */
function dbPathOf(flags: Flags, root: string): string {
  return indexLocation({ root, db: str(flags.db), indexRoot: str(flags['graph-index']) }).dbPath;
}

function relativize(file: string, root: string): string {
  const normalized = normalizePath(file);
  if (!path.isAbsolute(file)) return normalized;
  const rel = normalizePath(path.relative(path.resolve(root), file));
  return rel.startsWith('..') ? normalized : rel;
}

function printBuild(result: IndexResult, root: string): void {
  const s = result.stats;
  console.log(`graph index ${result.incremental ? '(incremental)' : '(full)'}  ${root}`);
  console.log(`  files          ${s.files} (${Object.entries(s.byLang).map(([k, v]) => `${k}:${v}`).join(' ')})`);
  console.log(`  lines          ${s.lines}`);
  console.log(`  functions      ${s.functions}`);
  console.log(`  classes        ${s.classes}`);
  const internalRate = s.internalCalls ? ((100 * s.resolvedInternal) / s.internalCalls).toFixed(1) : '0.0';
  console.log(`  calls          ${s.calls} (${s.resolvedCalls} resolved overall, ${s.resolvedInternal}/${s.internalCalls} of repo-internal calls = ${internalRate}%)`);
  console.log(`  entry points   ${s.entries}`);
  console.log(`  sinks          ${s.sinks}`);
  console.log(`  value edges    ${s.valueEdges}`);
  if (s.parseErrors > 0) console.log(`  parse errors   ${s.parseErrors}`);
  console.log(`  reparsed ${result.reparsed} · reused ${result.reused} · dependents ${result.dependents.length}`);
  console.log(`  timing walk=${result.timings.walkMs}ms parse=${result.timings.parseMs}ms resolve=${result.timings.resolveMs}ms store=${result.timings.storeMs}ms total=${result.timings.totalMs}ms`);
  // Relative to the target, not the working directory: the point of the
  // explicit index root is that this path is a property of the repository.
  const shown = path.relative(root, result.dbPath);
  console.log(`  database       ${shown.startsWith('..') ? result.dbPath : shown}`);
}

function formatHop(hop: PathHop, index: number): string {
  const where = `${hop.file}:${hop.line}`;
  const tail =
    hop.via === 'sink' && hop.symbol
      ? `  ${hop.symbol}`
      : hop.callSite
        ? `  ${hop.symbol ?? ''} (call at ${hop.callSite.file}:${hop.callSite.line})`
        : hop.symbol
          ? `  ${hop.symbol}`
          : '';
  return `    ${String(index + 1).padStart(2)}. ${hop.function.padEnd(40)} ${where.padEnd(34)} ${hop.via}${tail}`;
}

function printTrace(result: TraceResult, root: string): void {
  console.log(`${stateLabel(result.state).padEnd(13)} ${relativize(result.file, root)}:${result.line}${result.sink ? `  ${result.sink.cwe} ${result.sink.kind}` : ''}`);
  console.log(`  ${result.reason}`);
  if (result.path.length > 0) {
    console.log('  path:');
    for (const [index, hop] of result.path.entries()) console.log(formatHop(hop, index));
  }
}

/**
 * A bindings file is `{ "bindings": [{ id, target }] }` (or that array).
 * `graph candidates` prints both `id` — the exact call id, which is the only
 * key that disambiguates a line holding several calls — and `call`, the
 * `file:line` shorthand that binds only where the line is unambiguous.
 * `target` is a function id, as the candidate list prints it.
 */
function readBindings(file: string | undefined, root: string): Map<string, string> | undefined {
  if (!file) return undefined;
  const raw = JSON.parse(fs.readFileSync(path.resolve(root, file), 'utf8')) as unknown;
  const list = Array.isArray(raw) ? raw : ((raw as { bindings?: unknown[] }).bindings ?? []);
  const map = new Map<string, string>();
  for (const entry of list as Array<{ id?: string; call?: string; target?: string }>) {
    const key = entry.id ?? entry.call;
    if (key && entry.target) map.set(key, entry.target);
  }
  return map;
}

function readFindings(file: string): FindingLike[] {
  const raw = file === '-' ? fs.readFileSync(0, 'utf8') : fs.readFileSync(file, 'utf8');
  const parsed = JSON.parse(raw) as unknown;
  if (Array.isArray(parsed)) return parsed as FindingLike[];
  const withFindings = parsed as { findings?: FindingLike[] };
  if (Array.isArray(withFindings.findings)) return withFindings.findings;
  throw new Error('expected a JSON array or an object with a "findings" array');
}

const STATE_ORDER: ReachState[] = ['exploitable', 'reachable', 'unreachable', 'not_modelled', 'not_analysed'];

function printLanguages(languages: LanguageReportEntry[], boundary: string): void {
  console.log('Language identity and declared maturity.');
  console.log(boundary);
  console.log('');
  const idWidth = Math.max('language'.length, ...languages.map((language) => language.id.length));
  const readerWidth = Math.max('reader'.length, ...languages.map((language) => language.reader.length));
  const maturityWidth = Math.max('maturity'.length, ...languages.map((language) => language.maturity.length));
  console.log(
    `${'language'.padEnd(idWidth)}  ${'reader'.padEnd(readerWidth)}  ${'maturity'.padEnd(maturityWidth)}  ${'extensions'.padEnd(30)}  grammar`
  );
  for (const language of languages) {
    console.log(
      `${language.id.padEnd(idWidth)}  ${language.reader.padEnd(readerWidth)}  ${language.maturity.padEnd(maturityWidth)}  ${language.extensions.join(' ').padEnd(30)}  ${language.grammar ?? '-'}`
    );
  }
}

function printLanguage(language: LanguageReportEntry): void {
  console.log(`${language.id}  (${language.reader}, ${language.maturity})`);
  console.log(`  aliases     ${language.aliases.length > 0 ? language.aliases.join(', ') : '-'}`);
  console.log(`  extensions  ${language.extensions.join(' ')}`);
  console.log(`  grammar     ${language.grammar ?? '-'}`);
  if (!language.capabilities) {
    console.log(`  maturity    undeclared — ${language.undeclaredReason}`);
    return;
  }
  const proven = Object.entries(language.capabilities)
    .filter(([, value]) => value)
    .map(([name]) => name);
  const absent = Object.entries(language.capabilities)
    .filter(([, value]) => !value)
    .map(([name]) => name);
  console.log(`  proven      ${proven.join(', ') || '-'}`);
  console.log(`  not claimed ${absent.join(', ') || '-'}`);
  for (const limit of language.limits ?? []) console.log(`  limit       ${limit}`);
  for (const corpus of language.conformance ?? []) console.log(`  corpus      ${corpus}`);
}

export async function handleGraphCommand(argv: string[]): Promise<number> {
  const { positional, flags } = parseFlags(argv);
  const unknown = unknownFlags(flags);
  if (unknown.length > 0) {
    for (const flag of unknown) console.error(`arniko graph: unknown option '${flag}'`);
    console.error(`Known options: ${[...GRAPH_FLAGS].map((name) => `${name.length === 1 ? '-' : '--'}${name}`).join(', ')}`);
    return 2;
  }
  const sub = positional[0];
  const root = path.resolve(str(flags.target) ?? str(flags.t) ?? '.');
  const json = bool(flags.json);

  if (!sub || sub === 'help' || sub === '--help' || bool(flags.help)) {
    console.log(`arniko graph — deterministic call and data-flow graph

USAGE
  arniko graph build    [--target <dir>] [--db <path>] [--full] [--bind unique|none] [--bindings <file>] [--json]
  arniko graph trace    --finding <file:line> [--finding ...] [--cwe CWE-78] [--db <path>] [--target <dir>] [--json]
  arniko graph classify --findings <scan.json|-> [--db <path>] [--out <file>] [--target <dir>] [--json]
  arniko graph candidates [--db <path>] [--limit <n>] [--out <file>] [--json]
  arniko graph stats    [--db <path>] [--json]
  arniko graph languages [language] [--json]

Index location: <target>/.arniko/graph.db by default, so build and trace of
the same directory read the same file whatever the working directory is.
--db <file>, --graph-index <dir> and ${GRAPH_INDEX_ENV} override it.

Binding: a repo-internal call is bound from its import; when the import does
not settle it, a name only one function in the repo has is bound to that
function (--bind unique, the default). --bind none turns that off, and a name
with two or more candidates stays unresolved either way.

States: exploitable (proven value path), reachable (call path only),
unreachable (no entry reaches it, and no unresolved call could),
not_modelled (no sink kind for this weakness class),
not analysed (the graph cannot say).`);
    return 0;
  }

  if (sub === 'languages') {
    const raw = positional[1];
    if (raw !== undefined) {
      const entry = languageReportEntry(raw);
      if (!entry) {
        console.error(`arniko graph languages: unknown language '${raw}'`);
        console.error(`Known languages: ${languageReport().languages.map((language) => language.id).join(', ')}`);
        return 2;
      }
      if (json) console.log(JSON.stringify(entry, null, 2));
      else printLanguage(entry);
      return 0;
    }
    const report = languageReport();
    if (json) console.log(JSON.stringify(report, null, 2));
    else printLanguages(report.languages, report.boundary);
    return 0;
  }

  if (sub === 'build') {
    const result = await buildIndex({
      root,
      dbPath: dbPathOf(flags, root),
      full: bool(flags.full),
      uniqueNames: str(flags.bind) !== 'none',
      bindings: readBindings(str(flags.bindings), root),
    });
    if (json) console.log(JSON.stringify(result, null, 2));
    else printBuild(result, root);
    return 0;
  }

  if (sub === 'candidates') {
    const store = new GraphStore(dbPathOf(flags, root));
    try {
      const unresolved = store.unresolvedCalls();
      const limit = Number(str(flags.limit) ?? '0') || unresolved.length;
      const payload = unresolved.slice(0, limit).map((item) => ({
        id: item.callId,
        call: `${item.file}:${item.line}`,
        caller: item.caller,
        callee: item.callee,
        candidates: item.candidates,
      }));
      const out = str(flags.out);
      if (out) fs.writeFileSync(path.resolve(out), JSON.stringify({ root, bindings: [], candidates: payload }, null, 2));
      if (json) console.log(JSON.stringify({ count: unresolved.length, candidates: payload }, null, 2));
      else {
        console.log(`${unresolved.length} unresolved repo-internal call site(s); ${payload.length} shown`);
        for (const item of payload.slice(0, 20)) {
          console.log(`  ${item.call.padEnd(52)} ${item.callee.padEnd(26)} ${item.candidates.length} candidate(s)`);
        }
        if (out) console.log(`payload written to ${out}`);
      }
      return 0;
    } finally {
      store.close();
    }
  }

  if (sub === 'stats') {
    const store = new GraphStore(dbPathOf(flags, root));
    try {
      const stats = store.stats();
      if (!stats) {
        console.error(`no graph index at ${dbPathOf(flags, root)} — run: arniko graph build`);
        return 1;
      }
      if (json) console.log(JSON.stringify(stats, null, 2));
      else {
        for (const [key, value] of Object.entries(stats)) {
          console.log(`${key.padEnd(14)} ${typeof value === 'object' ? JSON.stringify(value) : String(value)}`);
        }
      }
      return 0;
    } finally {
      store.close();
    }
  }

  if (sub === 'trace') {
    const rawFindings = flags.finding;
    const findings = Array.isArray(rawFindings) ? rawFindings : typeof rawFindings === 'string' ? [rawFindings] : [];
    const specs = findings.flatMap((f) => f.split(',')).map((f) => f.trim()).filter(Boolean);
    if (specs.length === 0) {
      console.error('trace needs --finding <file:line>');
      return 1;
    }
    const store = new GraphStore(dbPathOf(flags, root));
    try {
      const graph = store.loadGraph(root);
      if (graph.fns.size === 0) {
        console.error(`no graph index at ${dbPathOf(flags, root)} — run: arniko graph build`);
        return 1;
      }
      const tracer = new Tracer(graph);
      const results: TraceResult[] = [];
      // A spec the tracer never ran is not an empty trace. Remember it so the
      // exit code says the run failed, even when other specs did trace. A
      // pipeline reading `[]` from stdout must not read it as "no findings".
      let badSpec = false;
      for (const spec of specs) {
        const match = /^(.*):(\d+)$/.exec(spec);
        if (!match) {
          console.error(`bad --finding "${spec}", expected file:line`);
          badSpec = true;
          continue;
        }
        const file = match[1] ?? '';
        const line = Number(match[2]);
        results.push(tracer.trace({ file: relativize(file, root), line, cwe: str(flags.cwe) }));
      }
      if (json) console.log(JSON.stringify(results.length === 1 ? results[0] : results, null, 2));
      else for (const result of results) printTrace(result, root);
      return badSpec ? 1 : 0;
    } finally {
      store.close();
    }
  }

  if (sub === 'classify') {
    const findingsFile = str(flags.findings);
    if (!findingsFile) {
      console.error('classify needs --findings <scan.json|->');
      return 1;
    }
    const store = new GraphStore(dbPathOf(flags, root));
    try {
      const graph = store.loadGraph(root);
      if (graph.fns.size === 0) {
        console.error(`no graph index at ${dbPathOf(flags, root)} — run: arniko graph build`);
        return 1;
      }
      const tracer = new Tracer(graph);
      // The scan writes a finding as `location.file`/`location.line`; a
      // hand-written array uses `file`/`line`. Accepting both means classifying
      // the scanner's own JSON does not report 100% not-analysed because the
      // location was nested one level down.
      const findings = readFindings(findingsFile).map((finding) => {
        const location = (finding as { location?: { file?: unknown; line?: unknown } }).location;
        const file =
          typeof finding.file === 'string'
            ? finding.file
            : typeof location?.file === 'string'
              ? location.file
              : undefined;
        const line =
          typeof finding.line === 'number'
            ? finding.line
            : typeof location?.line === 'number'
              ? location.line
              : undefined;
        return file === undefined ? { ...finding, line } : { ...finding, file: relativize(file, root), line };
      });
      const annotated = annotateFindings(tracer, findings);
      const summary = summarize(annotated);
      const out = str(flags.out);
      if (out) fs.writeFileSync(path.resolve(out), JSON.stringify(annotated, null, 2));

      if (json) {
        console.log(JSON.stringify({ summary: summary.totals, findings: annotated }, null, 2));
        return 0;
      }
      console.log(`${summary.total} finding(s) against ${tracer.entryCount} entry point(s)`);
      for (const state of STATE_ORDER) {
        const count = summary.totals[state];
        const pct = summary.total ? ((100 * count) / summary.total).toFixed(1) : '0.0';
        console.log(`  ${stateLabel(state).padEnd(13)} ${String(count).padStart(4)}  ${pct.padStart(5)}%`);
      }
      const withPaths = annotated.filter((f) => f.graph.state === 'exploitable');
      if (withPaths.length > 0) {
        console.log('\nexploitable, with path:');
        for (const finding of withPaths.slice(0, 20)) {
          const location = `${finding.file}:${finding.line}`;
          console.log(`  ${location.padEnd(48)} ${String(finding.cwe ?? finding.graph.sink?.cwe ?? '').padEnd(8)} ${finding.graph.entry?.detail ?? ''}`);
          for (const [index, hop] of finding.graph.path.entries()) console.log(formatHop(hop, index));
        }
      }
      if (out) console.log(`\nannotated findings written to ${out}`);
      return 0;
    } finally {
      store.close();
    }
  }

  console.error(`unknown graph subcommand "${sub}"`);
  return 1;
}

export type { GraphAnnotation };
