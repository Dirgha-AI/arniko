/**
 * SANC-386: the nine classes added to close the SAST coverage gap, on the
 * shapes real repositories produce.
 *
 * `tests/scanners/first-party-rules.test.ts` is the pack's own gate: one
 * planted defect and one corrected twin per class and language. This file
 * pins the precision decisions that keep the new rules from flooding a scan:
 * the mutable tag beside the SHA pin, the canonical link beside the CDN
 * script, the parameterised query beside the f-string, the `token_count`
 * beside the `api_key`, the escaped regex beside the interpolated one, the
 * `codecs.open` beside the opener's `open`.
 *
 * Runs where opengrep is installed; absent binary is a skip, never a pass.
 */

import { describe, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { parse } from 'yaml';

const REPO = process.cwd();
const RULES = join(REPO, 'rules', 'first-party');

/**
 * The class each rule declares, which is not always the id's middle segment:
 * `arniko.sqlalchemy-text.python` covers `sqlalchemy-raw-sql`.
 */
const CLASS_BY_RULE = new Map<string, string>();
for (const file of readdirSync(RULES).filter((name) => name.endsWith('.yml'))) {
  const document = parse(readFileSync(join(RULES, file), 'utf8')) as {
    rules?: Array<{ id: string; metadata?: Record<string, unknown> }>;
  };
  for (const rule of document.rules ?? []) {
    const klass = rule.metadata?.['arniko.class'];
    if (typeof klass === 'string') CLASS_BY_RULE.set(rule.id, klass);
  }
}

const hasOpengrep = ((): boolean => {
  const run = spawnSync('opengrep', ['--version'], { encoding: 'utf8' });
  return run.status === 0;
})();

interface Result {
  check_id: string;
  path: string;
  start: { line: number };
}

function scan(files: Record<string, string>): Result[] {
  const tree = mkdtempSync(join(tmpdir(), 'arniko-sast-coverage-'));
  try {
    for (const [name, body] of Object.entries(files)) {
      mkdirSync(dirname(join(tree, name)), { recursive: true });
      writeFileSync(join(tree, name), body);
    }
    const run = spawnSync(
      'opengrep',
      ['scan', '--config', RULES, '--json', '--no-git-ignore', '--quiet', tree],
      { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 }
    );
    expect(run.status, run.stderr).toBe(0);
    return (JSON.parse(run.stdout) as { results: Result[] }).results;
  } finally {
    rmSync(tree, { recursive: true, force: true });
  }
}

/** The class a finding belongs to, read from the rule's declared metadata. */
function classOf(r: Result): string {
  for (const [id, klass] of CLASS_BY_RULE) {
    if (r.check_id === id || r.check_id.endsWith(`.${id}`)) return klass;
  }
  return '';
}

function linesFor(results: Result[], klass: string, file?: string): number[] {
  return results
    .filter((r) => classOf(r) === klass && (file === undefined || r.path.endsWith(`/${file}`)))
    .map((r) => r.start.line)
    .sort((a, b) => a - b);
}

describe.skipIf(!hasOpengrep)('the coverage-gap rules on the shapes real repositories produce', () => {
  it('github-actions-pinning flags mutable tags and leaves SHA pins, local actions and containers alone', () => {
    const results = scan({
      'ci.yml': [
        'name: CI',
        'on: push',
        'jobs:',
        '  build:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - uses: actions/checkout@v4',
        '      - uses: actions/setup-node@v4',
        '      - uses: actions/checkout@8ade135a41bc03ea155e62e844d188df1ea18608',
        '      - uses: ./local-action',
        '      - uses: docker://alpine:3.18',
        '      - uses: org/action@main',
        '  reuse:',
        '    uses: org/repo/.github/workflows/reuse.yml@v1',
        '  pinned:',
        '    uses: org/repo/.github/workflows/reuse.yml@8ade135a41bc03ea155e62e844d188df1ea18608',
      ].join('\n'),
    });
    expect(linesFor(results, 'github-actions-pinning')).toEqual([7, 8, 12, 14]);
  });

  it('missing-sri flags external scripts and stylesheets without integrity and leaves the rest alone', () => {
    const results = scan({
      'page.html': [
        '<!doctype html>',
        '<html>',
        '  <head>',
        '    <link rel="stylesheet" href="https://cdn.example.com/app.css">',
        '    <link rel="stylesheet" href="https://cdn.example.com/app.css" integrity="sha384-abc">',
        '    <link rel="canonical" href="https://example.com/page">',
        '    <link rel="preconnect" href="https://fonts.googleapis.com">',
        '    <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter">',
        '    <link rel="stylesheet" href="/local.css">',
        '    <link rel="preload" href="https://cdn.example.com/font.woff2" as="font">',
        '    <script src="https://cdn.example.com/app.js"></script>',
        '    <script src="https://cdn.example.com/app.js" integrity="sha384-abc"></script>',
        '    <script src="http://localhost:3000/app.js"></script>',
        '    <script src="/local.js"></script>',
        '    <script src="https://www.googletagmanager.com/gtag/js?id=G-1"></script>',
        '  </head>',
        '</html>',
      ].join('\n'),
    });
    expect(linesFor(results, 'missing-sri')).toEqual([4, 10, 11]);
  });

  it('sqlalchemy-raw-sql flags dynamic statements and leaves bound parameters and identifiers alone', () => {
    const results = scan({
      'queries.py': [
        'from sqlalchemy import text',
        'import sqlalchemy as sa',
        '',
        'def a(conn, user_id):',
        '    conn.execute(f"SELECT * FROM users WHERE id = {user_id}")',
        '',
        'def b(conn, user_id):',
        '    conn.execute("SELECT * FROM users WHERE id = %s" % user_id)',
        '',
        'def c(conn, user_id):',
        '    conn.execute("SELECT * FROM users WHERE id = {}".format(user_id))',
        '',
        'def d(conn, user_id):',
        '    conn.execute("SELECT * FROM users WHERE id = " + user_id)',
        '',
        'def e(conn, user_id):',
        '    conn.execute("SELECT * FROM users WHERE id = :id", {"id": user_id})',
        '',
        'def f(conn, table):',
        '    conn.execute(f"SELECT * FROM {sa.Identifier(table)}")',
        '',
        'def g(conn, table):',
        '    conn.execute(f"SELECT * FROM {quote_ident(table)}")',
        '',
        'def h(conn, user_id):',
        '    conn.execute(f"SELECT * FROM users WHERE id = {int(user_id)}")',
        '',
        'def i(session, user_id):',
        '    session.execute(text(f"SELECT * FROM users WHERE id = {user_id}"))',
        '',
        'def j(session, user_id):',
        '    session.execute(text("SELECT * FROM users WHERE id = :id").bindparams(id=user_id))',
      ].join('\n'),
    });
    expect(linesFor(results, 'sqlalchemy-raw-sql')).toEqual([5, 8, 11, 14, 29]);
  });

  it('dynamic-urllib follows request data to urllib and leaves constants, quoted values and codecs.open alone', () => {
    const results = scan({
      'fetch.py': [
        'from urllib.parse import quote',
        'from urllib.request import urlopen, build_opener',
        'import codecs',
        'from flask import request',
        '',
        'def a():',
        '    return urlopen(request.args.get("url")).read()',
        '',
        'def b():',
        '    return urlopen("https://example.com/data").read()',
        '',
        'def c():',
        '    return urlopen(quote(request.args.get("url", ""))).read()',
        '',
        'def d():',
        '    name = request.args.get("document")',
        '    return codecs.open(f"/docs/{name}", "r", "utf-8").read()',
        '',
        'def e():',
        '    opener = build_opener()',
        '    return opener.open(request.args.get("url")).read()',
      ].join('\n'),
    });
    expect(linesFor(results, 'dynamic-urllib')).toEqual([7, 21]);
  });

  it('logger-credential-leak flags credential-named values and leaves counts, lengths and redacted values alone', () => {
    const results = scan({
      'log.py': [
        'import logging',
        'logger = logging.getLogger(__name__)',
        '',
        'def login(user_id, api_key, password, token, token_count, secret):',
        '    logger.info("api_key=%s", api_key)',
        '    logger.debug(f"password={password}")',
        '    logger.info("user %s logged in", user_id)',
        '    logger.debug("token count: %d", token_count)',
        '    logger.debug("secret length: %d", len(secret))',
        '    logger.info("token: %s", redact(token))',
      ].join('\n'),
    });
    expect(linesFor(results, 'logger-credential-leak')).toEqual([5, 6]);
  });

  it('non-literal-import follows request data to the import and leaves a constant table alone', () => {
    const results = scan({
      'loader.py': [
        'import importlib',
        'from flask import request',
        '',
        'MODULES = {"json": "json", "yaml": "yaml"}',
        '',
        'def a():',
        '    return importlib.import_module(request.args.get("module"))',
        '',
        'def b(name):',
        '    return importlib.import_module(MODULES[name])',
        '',
        'def c():',
        '    return importlib.import_module("json")',
      ].join('\n'),
    });
    expect(linesFor(results, 'non-literal-import')).toEqual([7]);
  });

  it('insecure-websocket flags ws:// to a remote host in Python and JavaScript and leaves wss:// and loopback alone', () => {
    const results = scan({
      'client.py': [
        'import websockets',
        '',
        'async def a():',
        '    return await websockets.connect("ws://example.com/ws")',
        '',
        'async def b():',
        '    return await websockets.connect("wss://example.com/ws")',
        '',
        'async def c():',
        '    return await websockets.connect("ws://localhost:8080/ws")',
        '',
        'async def d():',
        '    return await websockets.connect("ws://127.0.0.1:8080/ws")',
      ].join('\n'),
      'client.ts': [
        'export function a(): WebSocket {',
        '  return new WebSocket("ws://example.com/socket");',
        '}',
        'export function b(): WebSocket {',
        '  return new WebSocket("wss://example.com/socket");',
        '}',
        'export function c(host: string): WebSocket {',
        '  return new WebSocket(`ws://${host}/ws`);',
        '}',
        'export function d(): WebSocket {',
        '  return new WebSocket("ws://localhost:8080/ws");',
        '}',
        '// new WebSocket("ws://example.com/comment")',
      ].join('\n'),
    });
    expect(linesFor(results, 'insecure-websocket', 'client.py')).toEqual([4]);
    expect(linesFor(results, 'insecure-websocket', 'client.ts')).toEqual([2, 8]);
  });

  it('regex-injection follows request data to RegExp and leaves escaped, literal and parameter patterns alone', () => {
    const results = scan({
      'regex.ts': [
        'export function a(req: { query: { pattern: string } }): RegExp {',
        '  return new RegExp(req.query.pattern, "g");',
        '}',
        'export function b(req: { query: { pattern: string } }): RegExp {',
        '  return new RegExp(escapeRegExp(req.query.pattern), "g");',
        '}',
        'export function c(): RegExp {',
        '  return new RegExp("^[a-z]+$");',
        '}',
        'export function d(name: string): RegExp {',
        '  return new RegExp(`^${name}$`);',
        '}',
      ].join('\n'),
    });
    expect(linesFor(results, 'regex-injection')).toEqual([2]);
  });

  it('unsafe-formatstring flags request data in the format position and leaves literal formats alone', () => {
    const results = scan({
      'log.ts': [
        'export function a(req: { query: { fmt: string } }, value: string): void {',
        '  console.log(req.query.fmt, value);',
        '}',
        'export function b(req: { query: { value: string } }, value: string): void {',
        '  console.log("%s", req.query.value);',
        '  console.log(`literal ${value}`, value);',
        '  console.log("literal", value);',
        '}',
      ].join('\n'),
    });
    expect(linesFor(results, 'unsafe-formatstring')).toEqual([2]);
  });

  it('missing-sri leaves Google Identity Services and test-corpus pages alone', () => {
    const results = scan({
      'page.html': [
        '<!doctype html>',
        '<html>',
        '  <head>',
        '    <script src="https://accounts.google.com/gsi/client" async defer></script>',
        '    <script src="https://apis.google.com/js/platform.js" async defer></script>',
        '    <script src="https://cdn.example.com/app.js"></script>',
        '  </head>',
        '</html>',
      ].join('\n'),
      'test-corpus/index.html': '<script src="https://cdn.example.com/app.js"></script>\n',
      'tests/page.html': '<script src="https://cdn.example.com/app.js"></script>\n',
    });
    expect(linesFor(results, 'missing-sri', 'page.html')).toEqual([6]);
    expect(linesFor(results, 'missing-sri', 'index.html')).toEqual([]);
    expect(linesFor(results, 'missing-sri', 'tests/page.html')).toEqual([]);
  });

  it('path-join-resolve-traversal flags request data joined into a path and leaves basename, constants and internal ids alone', () => {
    const results = scan({
      'files.py': [
        'import os',
        'from pathlib import Path',
        'from flask import request',
        '',
        'def a():',
        '    return open(os.path.join("/srv/reports", request.args.get("name"))).read()',
        '',
        'def b():',
        '    return open(os.path.join("/srv/reports", os.path.basename(request.args.get("name")))).read()',
        '',
        'def c():',
        '    return open(os.path.join("/srv/reports", "summary.txt")).read()',
        '',
        'def d():',
        '    return open(os.path.join("/srv/reports", str(int(request.args.get("id"))))).read()',
        '',
        'def e():',
        '    return (Path("/srv/reports") / request.args.get("name")).read_text()',
      ].join('\n'),
      'files.ts': [
        'import fs from "node:fs";',
        'import path from "node:path";',
        'export function a(req: any) {',
        '  return fs.readFileSync(path.join("/srv/reports", req.params.name));',
        '}',
        'export function b(req: any) {',
        '  return fs.readFileSync(path.join("/srv/reports", path.basename(req.params.name)));',
        '}',
        'export function c(req: any) {',
        '  return fs.readFileSync(path.resolve("/srv/reports", req.query.file));',
        '}',
        'export function d(req: any) {',
        '  return fs.readFileSync(path.join("/srv/reports", "summary.txt"));',
        '}',
        'export function e(req: any) {',
        '  return fs.readFileSync(path.join("/srv/reports", String(Number(req.params.id))));',
        '}',
      ].join('\n'),
    });
    expect(linesFor(results, 'path-join-resolve-traversal', 'files.py')).toEqual([6, 18]);
    expect(linesFor(results, 'path-join-resolve-traversal', 'files.ts')).toEqual([4, 10]);
  });

  it('formatted-sql-query flags formatted statements and leaves parameterised, static and non-SQL formats alone', () => {
    const results = scan({
      'queries.py': [
        'import logging',
        'logger = logging.getLogger(__name__)',
        '',
        'def a(cursor, user_id):',
        '    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")',
        '',
        'def b(cursor, user_id):',
        '    cursor.execute("SELECT * FROM users WHERE id = %s" % user_id)',
        '',
        'def c(cursor, user_id):',
        '    cursor.execute("SELECT * FROM users WHERE id = {}".format(user_id))',
        '',
        'def d(cursor, user_id):',
        '    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))',
        '',
        'def e(cursor):',
        '    cursor.execute("SELECT 1")',
        '',
        'def f(name):',
        '    logger.info("user {} logged in".format(name))',
      ].join('\n'),
      'queries.ts': [
        'export async function a(db: any, id: string) {',
        '  return db.query(`SELECT * FROM users WHERE id = ${id}`);',
        '}',
        'export async function b(db: any, id: string) {',
        '  return db.query("SELECT * FROM users WHERE id = " + id);',
        '}',
        'export async function c(db: any, id: string) {',
        '  return db.query("SELECT * FROM users WHERE id = ?", [id]);',
        '}',
        'export async function d(db: any) {',
        '  return db.query("SELECT 1");',
        '}',
        'export function e(name: string) {',
        '  console.log(`hello ${name}`);',
        '}',
      ].join('\n'),
    });
    expect(linesFor(results, 'formatted-sql-query', 'queries.py')).toEqual([5, 8, 11]);
    expect(linesFor(results, 'formatted-sql-query', 'queries.ts')).toEqual([2, 5]);
  });
});
