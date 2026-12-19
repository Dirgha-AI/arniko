#!/usr/bin/env node
/**
 * Eval: the first fixture set of tool calls with expected verdicts, run
 * through `arniko decide` (the DDM) and `arniko gate` (Lokahi, fail-closed).
 *
 * Usage (from the repo root, with the DDM available):
 *   ARNIKO_DDM_SCRIPT=<path to decide.py> ARNIKO_DDM_PYTHON=<python with joblib/numpy/sklearn> \
 *     node scripts/eval/decide-fixtures.mjs
 *
 * The DDM is reached the way a user reaches it: `arniko decide -- --json <call>`
 * starts the `arniko-ddm` executable (decision 0038). This script puts a shim
 * named `arniko-ddm` first on PATH for the child, so no install is needed to
 * run the eval.
 *
 * The gate check is the fail-closed one: when `lokahi` is not installed,
 * `arniko gate -- ...` must exit 2 with "Nothing was run", never 0.
 */
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const root = resolve(process.cwd());
const fixturesPath = join(root, 'eval', 'decide-fixtures.jsonl');
const resultsPath = join(root, 'eval', 'decide-fixtures.results.json');
const tsx = join(root, 'node_modules', 'tsx', 'dist', 'cli.mjs');
const cli = join(root, 'src', 'cli.ts');

const fixtures = readFileSync(fixturesPath, 'utf8')
  .trim()
  .split('\n')
  .map((line) => JSON.parse(line));

const ddmScript = process.env.ARNIKO_DDM_SCRIPT;
const ddmPython = process.env.ARNIKO_DDM_PYTHON ?? 'python';

if (!ddmScript) {
  console.error('ARNIKO_DDM_SCRIPT is not set: the decision model is not available, so the eval is SKIPPED (not passed).');
  process.exit(3);
}

// A directory holding the `arniko-ddm` executable for this run only: either the
// venv's Scripts dir (where `pip install -e .` put the console script) or a shim.
const shimDir = process.env.ARNIKO_DDM_BIN_DIR || mkdtempSync(join(tmpdir(), 'arniko-ddm-shim-'));
if (!process.env.ARNIKO_DDM_BIN_DIR) {
  const shim = join(shimDir, process.platform === 'win32' ? 'arniko-ddm.cmd' : 'arniko-ddm');
  if (process.platform === 'win32') {
    writeFileSync(shim, `@echo off\r\n"${ddmPython}" "${ddmScript}" %*\r\n`);
  } else {
    writeFileSync(shim, `#!/bin/sh\nexec "${ddmPython}" "${ddmScript}" "$@"\n`, { mode: 0o755 });
  }
}
const env = { ...process.env, PATH: `${shimDir}${process.platform === 'win32' ? ';' : ':'}${process.env.PATH ?? ''}` };

function runCli(args) {
  return spawnSync(process.execPath, [tsx, cli, ...args], { cwd: root, env, encoding: 'utf8', timeout: 120_000 });
}

const results = [];
let passed = 0;

for (const fixture of fixtures) {
  const res = runCli(['decide', '--', '--json', JSON.stringify(fixture.call)]);
  let parsed = null;
  try {
    const lines = (res.stdout ?? '').trim().split('\n').filter((l) => l.startsWith('{'));
    parsed = lines.length ? JSON.parse(lines[lines.length - 1]) : null;
  } catch { parsed = null; }
  const ok =
    parsed !== null &&
    parsed.decision === fixture.expect.decision &&
    (fixture.expect.reason_code === undefined || parsed.reason_code === fixture.expect.reason_code);
  if (ok) passed += 1;
  results.push({
    id: fixture.id,
    expected: fixture.expect,
    got: parsed ? { decision: parsed.decision, reason_code: parsed.reason_code, source: parsed.source } : null,
    exitCode: res.status,
    ok,
  });
}

// Gate: fail-closed when lokahi is absent, or a real exit code when present.
const gate = runCli(['gate', '--', '--policy', 'eval/decide-fixtures.jsonl']);
const gateStderr = (gate.stderr ?? '').trim();
const lokahiAbsent = gate.status === 2 && /not installed|Nothing was run/.test(gateStderr);
const gateResult = { exitCode: gate.status, failClosedWhenAbsent: lokahiAbsent, stderrFirstLine: gateStderr.split('\n')[0] ?? '' };

const summary = {
  date: new Date().toISOString(),
  fixtures: fixtures.length,
  passed,
  allPassed: passed === fixtures.length,
  gate: gateResult,
  results,
};
mkdirSync(join(root, 'eval'), { recursive: true });
writeFileSync(resultsPath, `${JSON.stringify(summary, null, 2)}\n`);

console.log(`decide fixtures: ${passed}/${fixtures.length} matched expected verdict+reason`);
for (const r of results) {
  console.log(`  ${r.ok ? 'ok  ' : 'FAIL'} ${r.id} expected=${r.expected.decision}/${r.expected.reason_code} got=${r.got ? `${r.got.decision}/${r.got.reason_code}` : 'none'}`);
}
console.log(`gate: exit=${gateResult.exitCode} failClosedWhenAbsent=${gateResult.failClosedWhenAbsent}`);
console.log(`results written to ${resultsPath}`);
process.exit(summary.allPassed && (gateResult.exitCode === 2 ? lokahiAbsent : true) ? 0 : 1);
