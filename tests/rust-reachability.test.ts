/**
 * Rust in the code graph.
 *
 * A `.rs` tree gets the same six-state treatment as Go, Python or Swift: an
 * entry the framework declares, real call edges through free functions and
 * `impl` methods, and sinks that carry a value from outside the process. The
 * two states that matter here are the ones a triage queue acts on — an Axum or
 * Actix handler that reaches `Command::new`/SQL is `exploitable` with named
 * hops, and a dead function nobody calls is `unreachable` rather than unknown.
 *
 * The extractor assertions pin the structure those answers rest on; the index
 * and CLI assertions pin the wiring from a file walk to the shipped binary.
 */

import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { buildIndex } from '../src/graph/indexer.js';
import { GraphStore } from '../src/graph/store.js';
import { parseRustFile } from '../src/graph/parse/rust.js';
import { Tracer } from '../src/graph/trace.js';
import type { Graph, TraceResult } from '../src/graph/types.js';

const repoRoot = fileURLToPath(new URL('..', import.meta.url));
const cli = join(repoRoot, 'dist', 'cli.js');

/** The 1-based line of the first line containing `needle`. */
function lineIn(source: string, needle: string): number {
  const index = source.split('\n').findIndex((line) => line.includes(needle));
  if (index === -1) throw new Error(`no line containing ${needle}`);
  return index + 1;
}

const AXUM_SOURCE = `use axum::{routing::get, Router};
use std::process::Command;

async fn handler(cmd_query: String) -> String {
    let q = cmd_query;
    spawn(q)
}

fn spawn(cmd: String) {
    Command::new(cmd).status().unwrap();
}

fn dead(cmd: String) {
    Command::new(cmd).status().unwrap();
}

pub fn router() -> Router {
    Router::new().route("/run", get(handler))
}
`;

const ACTIX_SOURCE = `use actix_web::{get, HttpRequest, HttpResponse};

#[get("/search")]
async fn search(req: HttpRequest) -> HttpResponse {
    let name = req.query_string().to_string();
    let sql = format!("SELECT * FROM users WHERE name = '{}'", name);
    run_sql(sql);
    HttpResponse::Ok().finish()
}

fn run_sql(sql: &str) {
    let _ = sqlx::query(sql).execute(pool);
}
`;

let root = '';
const dirs: string[] = [];

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), 'arniko-rust-'));
  dirs.push(root);
});

afterEach(() => {
  while (dirs.length > 0) rmSync(dirs.pop() as string, { recursive: true, force: true });
});

async function indexSource(source: string, name = 'src/app.rs'): Promise<{ graph: Graph; tracer: Tracer }> {
  mkdirSync(join(root, 'src'), { recursive: true });
  writeFileSync(join(root, name), source);
  const dbPath = join(root, '.arniko', 'graph.db');
  mkdirSync(join(root, '.arniko'), { recursive: true });
  await buildIndex({ root, dbPath, full: true });
  const store = new GraphStore(dbPath);
  try {
    const graph = store.loadGraph(root);
    return { graph, tracer: new Tracer(graph) };
  } finally {
    store.close();
  }
}

function run(args: string[]): { status: number | null; stdout: string; stderr: string } {
  const result = spawnSync(process.execPath, [cli, ...args], {
    cwd: root,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
    env: { ...process.env, ARNIKO_DATABASE_URL: '', DATABASE_URL: '', ARNIKO_LOG_LEVEL: 'error' },
  });
  if (result.error) throw result.error;
  return { status: result.status, stdout: result.stdout ?? '', stderr: result.stderr ?? '' };
}

describe('the Rust extractor', () => {
  it('reads an Axum router registration as a handler entry with a real call edge', async () => {
    const parsed = await parseRustFile('src/app.rs', AXUM_SOURCE);
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.routes.map((route) => [route.framework, route.verb, route.path, route.handlerName])).toEqual([
      ['axum', 'ANY', '/run', 'handler'],
    ]);
    expect(parsed.functions.some((fn) => fn.qname === 'handler' && fn.name === 'handler')).toBe(true);
    expect(parsed.calls.some((call) => call.calleeText === 'spawn' && call.args[0]?.refs.some((ref) => ref.endsWith('::q')))).toBe(true);
    expect(parsed.sinks.filter((sink) => sink.kind === 'command_exec')).toHaveLength(2);
    expect(parsed.assigns.some((assign) => assign.target === 'q' && assign.value.refs.some((ref) => ref.endsWith('::cmd_query')))).toBe(true);
  });

  it('reads an Actix attribute, a format-built SQL statement and a helper hop', async () => {
    const parsed = await parseRustFile('src/app.rs', ACTIX_SOURCE);
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.routes[0]).toMatchObject({ framework: 'actix-web', verb: 'GET', path: '/search', handlerName: 'search' });
    const sql = parsed.sinks.filter((sink) => sink.kind === 'sql_injection');
    expect(sql.map((sink) => sink.line)).toEqual([lineIn(ACTIX_SOURCE, 'sqlx::query(sql)')]);
    expect(sql[0]?.dynamic).toBe(true);
    expect(sql[0]?.args.refs.some((ref) => ref.includes('run_sql') && ref.endsWith('::sql'))).toBe(true);
    expect(parsed.assigns.some((assign) => assign.target === 'sql' && assign.value.built === true)).toBe(true);
  });

  it('records module-path, impl and self calls as static edges, not dynamic sites', async () => {
    const source = `pub mod util {
    pub fn run(cmd: String) { let _ = cmd; }
}

pub struct Service;

impl Service {
    fn helper(&self, s: String) { let _ = s; }
    fn caller(&self, s: String) {
        self.helper(s);
        crate::util::run(s);
        Service::helper(self, s);
    }
}
`;
    const parsed = await parseRustFile('src/lib.rs', source);
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.functions.map((fn) => fn.qname)).toContain('Service::helper');
    expect(parsed.functions.map((fn) => fn.qname)).toContain('util::run');
    const callees = parsed.calls.map((call) => call.calleeText);
    expect(callees).toContain('self.helper');
    expect(callees).toContain('crate::util::run');
    expect(callees).toContain('Service::helper');
  });

  it('binds an impl method and a crate:: module function across files', async () => {
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(
      join(root, 'src', 'util.rs'),
      'pub fn run(cmd: String) {\n    let _ = cmd;\n}\n',
    );
    const source = `pub struct Service;

impl Service {
    pub fn helper(&self, s: String) { let _ = s; }
    pub fn caller(&self, s: String) {
        self.helper(s);
        crate::util::run(s);
    }
}

fn main() { let _ = 0; }
`;
    const { graph } = await indexSource(source, 'src/main.rs');
    const caller = [...graph.fns.values()].find((fn) => fn.qname === 'Service::caller');
    const helper = [...graph.fns.values()].find((fn) => fn.qname === 'Service::helper');
    const run = [...graph.fns.values()].find((fn) => fn.qname === 'run');
    expect(caller).toBeDefined();
    expect(helper).toBeDefined();
    expect(run).toBeDefined();
    const edges = graph.callEdgeByCaller.get(caller?.id ?? '') ?? [];
    expect(edges.map((edge) => graph.fns.get(edge.callee)?.qname)).toEqual(expect.arrayContaining(['Service::helper', 'run']));
  });

  it('records unsafe blocks and dynamic filesystem paths as sinks, but not literals', async () => {
    const source = `fn risky(name: &str) {
    let _ = unsafe { std::ptr::read_volatile(name as *const _ as *const u8) };
    std::fs::remove_dir_all(name);
    let _ = std::fs::read("static/config.toml");
}
`;
    const parsed = await parseRustFile('src/fs.rs', source);
    const unsafeSinks = parsed.sinks.filter((sink) => sink.kind === 'code_injection');
    expect(unsafeSinks.map((sink) => sink.line)).toEqual([lineIn(source, 'unsafe {')]);
    const writes = parsed.sinks.filter((sink) => sink.kind === 'fs_write');
    expect(writes.map((sink) => sink.line)).toEqual([lineIn(source, 'remove_dir_all(name)')]);
    expect(writes[0]?.args.refs.some((ref) => ref.endsWith('::name'))).toBe(true);
    expect(parsed.sinks.filter((sink) => sink.kind === 'fs_read' && sink.line === lineIn(source, 'read("static/config.toml")'))).toEqual([]);
  });

  it('records the other Rust entry shapes: main, FFI export, Rocket, Warp and Tonic', async () => {
    const source = `use rocket::get;

#[get("/rocket")]
fn rocket_handler(name: String) -> String { name }

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let _ = args;
}

pub extern "C" fn ffi_export(p: *const u8) { let _ = p; }

fn warp_handler() {}
fn warp_route() {
    warp::path("warp").map(warp_handler);
}

#[tonic::async_trait]
impl Greeter for MyGreeter {
    async fn say_hello(&self, request: Request<HelloRequest>) -> Result<Response<HelloReply>, Status> {
        let _ = request;
        unimplemented!()
    }
}
`;
    const parsed = await parseRustFile('src/entries.rs', source);
    expect(parsed.console.map((entry) => [entry.kind, entry.handlerName])).toEqual(
      expect.arrayContaining([
        ['argv', 'main'],
        ['ffi', 'ffi_export'],
      ]),
    );
    const frameworks = parsed.routes.map((route) => route.framework);
    expect(frameworks).toEqual(expect.arrayContaining(['rocket', 'warp', 'tonic']));
    expect(parsed.routes.find((route) => route.framework === 'tonic')?.handlerName).toBe('say_hello');
    expect(parsed.sources.some((sourceRec) => sourceRec.root === 'std::env::args')).toBe(true);
  });
});

describe('Rust reachability through the index', () => {
  it('classifies a reachable Axum handler -> helper -> Command::new as exploitable with real hops', async () => {
    const { tracer } = await indexSource(AXUM_SOURCE);
    const trace = tracer.trace({ file: 'src/app.rs', line: lineIn(AXUM_SOURCE, 'Command::new(cmd).status().unwrap();'), cwe: 'CWE-78' });
    expect(trace.state).toBe('exploitable');
    expect(trace.evidence).toBe('taint');
    expect(trace.sink?.kind).toBe('command_exec');
    expect(trace.path.map((hop) => hop.function)).toEqual(expect.arrayContaining(['handler', 'spawn']));
    expect(trace.path.length).toBeGreaterThanOrEqual(3);
    expect(trace.path.at(-1)?.via).toBe('sink');
  });

  it('classifies a function no entry reaches as unreachable, not unknown', async () => {
    const { graph, tracer } = await indexSource(AXUM_SOURCE);
    expect(graph.entries.length).toBeGreaterThan(0);
    const trace = tracer.trace({ file: 'src/app.rs', line: lineIn(AXUM_SOURCE, 'fn dead(cmd: String)') + 1, cwe: 'CWE-78' });
    expect(trace.state).toBe('unreachable');
    expect(trace.evidence).toBe('callgraph');
    expect(trace.path).toEqual([]);
    expect(trace.reason).toContain('no entry point reaches');
  });

  it('classifies a reachable Actix SQL sink as exploitable and follows the value across a call', async () => {
    const { tracer } = await indexSource(ACTIX_SOURCE);
    const trace = tracer.trace({ file: 'src/app.rs', line: lineIn(ACTIX_SOURCE, 'sqlx::query(sql)'), cwe: 'CWE-89' });
    expect(trace.state).toBe('exploitable');
    expect(trace.sink?.kind).toBe('sql_injection');
    expect(trace.path.map((hop) => hop.function)).toEqual(expect.arrayContaining(['search', 'run_sql']));
  });

  it('counts Rust in the graph census and the per-language stats', async () => {
    const { graph } = await indexSource(AXUM_SOURCE);
    expect(graph.stats.byLang.rs).toBe(1);
    expect(graph.stats.files).toBe(1);
    expect(graph.stats.entries).toBeGreaterThan(0);
    expect(graph.stats.sinks).toBeGreaterThanOrEqual(2);
  });
});

describe('Rust reachability from the shipped CLI', () => {
  it('traces an Axum sink and a dead function through graph build and graph trace', () => {
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(join(root, 'src', 'app.rs'), AXUM_SOURCE);
    const build = run(['graph', 'build', '--target', root, '--full', '--json']);
    expect(build.status).toBe(0);
    const reachable = run([
      'graph',
      'trace',
      '--finding',
      `src/app.rs:${lineIn(AXUM_SOURCE, 'fn spawn(cmd: String)') + 1}`,
      '--cwe',
      'CWE-78',
      '--target',
      root,
      '--json',
    ]);
    expect(reachable.status).toBe(0);
    const first = JSON.parse(reachable.stdout) as TraceResult;
    expect(first.state).toBe('exploitable');
    expect(first.sink?.kind).toBe('command_exec');
    expect(first.path.length).toBeGreaterThanOrEqual(3);

    const dead = run([
      'graph',
      'trace',
      '--finding',
      `src/app.rs:${lineIn(AXUM_SOURCE, 'fn dead(cmd: String)') + 1}`,
      '--cwe',
      'CWE-78',
      '--target',
      root,
      '--json',
    ]);
    expect(dead.status).toBe(0);
    const second = JSON.parse(dead.stdout) as TraceResult;
    expect(second.state).toBe('unreachable');
  });
});
