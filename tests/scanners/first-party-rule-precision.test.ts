/**
 * SANC-374: first-party rule precision on the shapes real repositories produce.
 *
 * The 150-repository pilot of the 1,000-repo corpus found three rules behind
 * most of the false positives that were not test fixtures:
 *
 * - `arniko.deserialization.python` matched `$YAML.load(...)`, so `json.load`,
 *   `np.load` and `self.load` were reported as unsafe deserialisation;
 * - `arniko.sql-injection.javascript` treated `$DB.get` and `$DB.all` as SQL
 *   sinks, so `Map.get` and `Promise.all` were reported as SQL injection;
 * - `arniko.hardcoded-credentials.*` fired on any credential-shaped name
 *   assigned a six-character literal, so `token: "Bearer"` and
 *   `apiKey: "application/json"` were reported as secrets.
 *
 * These cases pin the corrected behaviour with the real engine: the benign
 * shapes produce nothing, and the planted defects still produce a finding.
 * `tests/scanners/first-party-rules.test.ts` remains the pack's own gate.
 */

import { describe, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const REPO = process.cwd();
const RULES = join(REPO, 'rules', 'first-party');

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
  const tree = mkdtempSync(join(tmpdir(), 'arniko-rule-precision-'));
  try {
    for (const [name, body] of Object.entries(files)) writeFileSync(join(tree, name), body);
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

const ruleOf = (r: Result): string => r.check_id.split('.').slice(-2).join('.');

describe.skipIf(!hasOpengrep)('first-party rules on the shapes that flooded the 150-repo pilot', () => {
  it('deserialization.python ignores json.load, np.load and self.load, and still catches yaml.load, pickle.loads and unsafe ruamel loaders', () => {
    const results = scan({
      'deser.py': [
        'import json, pickle, yaml',
        'import numpy as np',
        'import ruamel.yaml',
        'from ruamel.yaml import YAML',
        'def a(f): return json.load(f)',
        'def b(f): return np.load(f)',
        'class C:',
        '    def load(self, x): return x',
        '    def c(self, x): return self.load(x)',
        'def d(s): return yaml.load(s)',
        'def e(b): return pickle.loads(b)',
        'def f(s): return ruamel.yaml.load(s)',
        'def g(s): return YAML(typ="unsafe").load(s)',
        'def h(s): return ruamel.yaml.YAML(typ="unsafe").load(s)',
        'def i(s):',
        '    loader = YAML(typ="unsafe")',
        '    return loader.load(s)',
        'def j(s):',
        '    loader = ruamel.yaml.YAML(typ="unsafe")',
        '    return loader.load(s)',
      ].join('\n'),
    });
    const hits = results.filter((r) => ruleOf(r) === 'deserialization.python').map((r) => r.start.line);
    expect(hits).toEqual([10, 11, 12, 13, 14, 17, 20]);
  });

  it('sql-injection.javascript ignores Map.get and Promise.all and still catches tainted query, get and all sinks', () => {
    const results = scan({
      'sqli.ts': [
        'import express from "express";',
        'const app = express();',
        'const rateLimitMap = new Map();',
        'app.get("/x", async (req, res) => {',
        '  const ip = req.query.ip;',
        '  const entry = rateLimitMap.get(ip);',
        '  const all = await Promise.all([req.query.a, req.query.b]);',
        '  const rows = await pool.query(`SELECT * FROM t WHERE id = ${req.query.id}`);',
        '  const safe = await pool.query("SELECT * FROM t WHERE id = $1", [req.query.id]);',
        '  const row = await db.get(`SELECT * FROM t WHERE id = ${req.query.id}`);',
        '  const rows2 = await pool.all(`SELECT * FROM t WHERE id = ${req.query.id}`);',
        '  res.json({ entry, all, rows, safe, row, rows2 });',
        '});',
      ].join('\n'),
    });
    const hits = results.filter((r) => ruleOf(r) === 'sql-injection.javascript').map((r) => r.start.line);
    expect(hits).toEqual([8, 10, 11]);
  });

  it('hardcoded-credentials ignores benign literals and still catches a secret-shaped one', () => {
    const results = scan({
      'creds.ts': [
        'export const config = {',
        '  token: "Bearer",',
        '  authToken: "application/json",',
        '  apiKey: "my-api-key",',
        '  secret: "top-secret",',
        '};',
        'export const live = { dbPassword: "Pr0d-Passw0rd-2026" };',
      ].join('\n'),
      'creds.py': [
        'API_TOKEN = "Bearer"',
        'SECRET_NAME = "my-secret-name"',
        'PASSWORD_URL = "https://example.com/reset"',
        'DATABASE_PASSWORD = "Pr0d-Passw0rd-2026"',
      ].join('\n'),
      'creds.go': [
        'package config',
        'const apiToken = "no-key-required"',
        'const tokenHeader = "X-Api-Token"',
        'const sessionSecret = "s3cr3t-session-key-value"',
      ].join('\n'),
    });
    const hits = results
      .filter((r) => ruleOf(r).startsWith('hardcoded-credentials'))
      .map((r) => `${r.path.split('/').pop()}:${r.start.line}`);
    expect(hits.sort()).toEqual(['creds.go:4', 'creds.py:4', 'creds.ts:7']);
  });
});
