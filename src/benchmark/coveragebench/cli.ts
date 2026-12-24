#!/usr/bin/env node
/**
 * CoverageBench v0 — the coverage-honesty benchmark's one command.
 *
 *   pnpm coveragebench                          run every scenario, write results and the matrix
 *   pnpm coveragebench --only binary-missing   run named scenarios only
 *   pnpm coveragebench --skip scanner-times-out skip the 2-minute timeout scenario
 *
 * Exit codes: 0 every check passed, 1 a check failed, 2 the corpus, the CLI or
 * the arguments are unusable.
 */

import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildScenarioResult, evaluateCrossChecks } from './checks.js';
import { loadCorpus } from './corpus.js';
import { renderReport } from './report.js';
import { runScenario } from './run.js';
import { COVERAGEBENCH_SCHEMA, type CoverageBenchResult, type ScenarioResult } from './types.js';

const REPO = fileURLToPath(new URL('../../..', import.meta.url));
const DEFAULT_CORPUS = join(REPO, 'benchmark', 'coveragebench');
const DEFAULT_CLI = join(REPO, 'dist', 'cli.js');

interface Arguments {
  cli: string;
  corpus: string;
  output: string;
  report: string;
  only: string[];
  skip: string[];
  help: boolean;
}

function parseArguments(argv: string[]): Arguments {
  const args: Arguments = {
    cli: DEFAULT_CLI,
    corpus: DEFAULT_CORPUS,
    output: join(DEFAULT_CORPUS, 'results.json'),
    report: join(DEFAULT_CORPUS, 'REPORT.md'),
    only: [],
    skip: [],
    help: false,
  };
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index]!;
    if (arg === '--cli') {
      const value = argv[++index];
      if (!value) throw new Error('--cli needs a path to the built CLI');
      args.cli = resolve(value);
    } else if (arg === '--corpus') {
      const value = argv[++index];
      if (!value) throw new Error('--corpus needs a directory');
      args.corpus = resolve(value);
    } else if (arg === '--output') {
      const value = argv[++index];
      if (!value) throw new Error('--output needs a file');
      args.output = resolve(value);
    } else if (arg === '--report') {
      const value = argv[++index];
      if (!value) throw new Error('--report needs a file');
      args.report = resolve(value);
    } else if (arg === '--only') {
      const value = argv[++index];
      if (!value) throw new Error('--only needs a comma-separated list of scenario ids');
      args.only.push(...value.split(',').map((entry) => entry.trim()).filter(Boolean));
    } else if (arg === '--skip') {
      const value = argv[++index];
      if (!value) throw new Error('--skip needs a comma-separated list of scenario ids');
      args.skip.push(...value.split(',').map((entry) => entry.trim()).filter(Boolean));
    } else if (arg === '--help' || arg === '-h') {
      args.help = true;
    } else {
      throw new Error(`unknown argument '${arg}'`);
    }
  }
  return args;
}

function engineVersion(): string {
  try {
    const packagePath = join(REPO, 'package.json');
    return (JSON.parse(readFileSync(packagePath, 'utf8')) as { version?: string }).version ?? '0.0.0';
  } catch {
    return '0.0.0';
  }
}

function gitCommit(): string | null {
  try {
    return execFileSync('git', ['rev-parse', '--short', 'HEAD'], { cwd: REPO, encoding: 'utf8' }).trim();
  } catch {
    return null;
  }
}

const USAGE = `usage: coveragebench [--cli <dist/cli.js>] [--corpus <dir>] [--output <file>] [--report <file>] [--only <ids>] [--skip <ids>]

Runs the CoverageBench corpus against the built arniko CLI and writes the
pass/fail matrix to --report (default: benchmark/coveragebench/REPORT.md) and
the machine-readable result to --output (default: benchmark/coveragebench/results.json).
Exit 1 when any check fails.`;

async function main(argv: string[]): Promise<number> {
  const args = parseArguments(argv);
  if (args.help) {
    process.stdout.write(`${USAGE}\n`);
    return 0;
  }
  if (!existsSync(args.cli)) {
    process.stderr.write(`coveragebench: no built CLI at ${args.cli}; run \`pnpm build\` first\n`);
    return 2;
  }
  const loaded = loadCorpus(args.corpus);
  const known = new Set(loaded.corpus.scenarios.map((scenario) => scenario.id));
  for (const id of [...args.only, ...args.skip]) {
    if (!known.has(id)) throw new Error(`unknown scenario '${id}'`);
  }
  const selected = loaded.corpus.scenarios.filter(
    (scenario) =>
      (args.only.length === 0 || args.only.includes(scenario.id)) && !args.skip.includes(scenario.id)
  );
  if (selected.length === 0) {
    process.stderr.write('coveragebench: no scenarios selected\n');
    return 2;
  }

  const results: ScenarioResult[] = [];
  for (const scenario of selected) {
    process.stderr.write(`coveragebench: ${scenario.id} ... `);
    const { json, table } = runScenario(args.cli, loaded.root, scenario);
    const result = buildScenarioResult(scenario, json, table);
    results.push(result);
    process.stderr.write(`${result.pass ? 'pass' : 'FAIL'} (${json.durationMs}ms)\n`);
  }
  const crossChecks = evaluateCrossChecks(results);
  const scenarioChecks = results.flatMap((result) => result.checks.filter((entry) => entry.status !== 'n/a'));
  const countedCross = crossChecks.filter((entry) => entry.status !== 'n/a');
  const passed =
    scenarioChecks.filter((entry) => entry.status === 'pass').length +
    countedCross.filter((entry) => entry.status === 'pass').length;
  const failed =
    scenarioChecks.filter((entry) => entry.status === 'fail').length +
    countedCross.filter((entry) => entry.status === 'fail').length;
  const verdict = failed === 0 ? 'pass' : 'fail';
  const result: CoverageBenchResult = {
    schema: COVERAGEBENCH_SCHEMA,
    generatedAt: new Date().toISOString(),
    engineVersion: engineVersion(),
    commit: gitCommit(),
    corpusDigest: loaded.digest,
    scenarios: results,
    crossChecks,
    summary: {
      scenarios: results.length,
      checks: scenarioChecks.length + countedCross.length,
      passed,
      failed,
      verdict,
    },
  };
  mkdirSync(dirname(args.output), { recursive: true });
  writeFileSync(args.output, `${JSON.stringify(result, null, 2)}\n`);
  mkdirSync(dirname(args.report), { recursive: true });
  writeFileSync(args.report, renderReport(result));
  process.stdout.write(
    `coveragebench: ${verdict.toUpperCase()} — ${result.summary.scenarios} scenarios, ${result.summary.passed}/${result.summary.checks} checks passed\n`
  );
  process.stdout.write(`results: ${args.output}\nreport: ${args.report}\n`);
  return verdict === 'pass' ? 0 : 1;
}

main(process.argv.slice(2))
  .then((code) => {
    process.exitCode = code;
  })
  .catch((error: unknown) => {
    process.stderr.write(`coveragebench: ${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 2;
  });
