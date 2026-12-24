/**
 * Running one CoverageBench scenario against the built CLI.
 *
 * Each run gets a fresh temporary directory holding only the shims the scenario
 * names, and PATH is set to that directory alone. A tool without a shim is
 * therefore missing for the same reason it is missing on a host that never
 * installed it: the process cannot be found. The scanner under test is the
 * compiled `dist/cli.js`, spawned as a user spawns it.
 */

import { spawnSync } from 'node:child_process';
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { shimScript } from './shims.js';
import type { ContractDocumentLike, RunCapture, Scenario, ShimKind } from './types.js';

export interface RunOptions {
  cli: string;
  repo: string;
  tools: string[];
  shims: Record<string, ShimKind>;
  format: 'json' | 'table';
  timeoutMs?: number;
}

/** Removes the colour codes the CLI writes when it is not sure it has a TTY. */
export function stripAnsi(text: string): string {
  return text.replace(/\u001b\[[0-9;]*m/g, '');
}

/** What a terminal shows of a line that rewrote itself with carriage returns. */
function foldCarriageReturns(text: string): string {
  return text
    .split('\n')
    .map((line) => {
      if (!line.includes('\r')) return line;
      const segments = line.split('\r').filter((segment) => segment.length > 0);
      return segments.at(-1) ?? '';
    })
    .join('\n');
}

/**
 * The child's environment: the host's, minus every `ARNIKO_*` variable, so a
 * developer's own configuration cannot change what a scenario measures. PATH
 * holds only the scenario's shims, and Node's experimental warnings are off so
 * the captures are the CLI's output and nothing else.
 */
function childEnv(binDir: string): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (key.startsWith('ARNIKO_')) continue;
    env[key] = value;
  }
  env['PATH'] = binDir;
  env['ARNIKO_DATABASE_URL'] = '';
  env['DATABASE_URL'] = '';
  env['ARNIKO_LOG_LEVEL'] = 'error';
  env['NODE_NO_WARNINGS'] = '1';
  return env;
}

/** The parts of the contract document every check reads, or the reason it is not one. */
function documentShapeProblem(value: unknown): string | null {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return 'the JSON document is not an object';
  }
  const doc = value as Record<string, unknown>;
  if (typeof doc['scan'] !== 'object' || doc['scan'] === null) return 'the JSON document has no scan record';
  if (!Array.isArray(doc['scanners'])) return 'the JSON document has no scanners array';
  if (typeof doc['coverage'] !== 'object' || doc['coverage'] === null) {
    return 'the JSON document has no coverage record';
  }
  if (!Array.isArray(doc['findings'])) return 'the JSON document has no findings array';
  if (typeof doc['summary'] !== 'object' || doc['summary'] === null) return 'the JSON document has no summary record';
  return null;
}

export function runScan(options: RunOptions): RunCapture {
  const binDir = mkdtempSync(join(tmpdir(), 'arniko-coveragebench-'));
  try {
    for (const [tool, kind] of Object.entries(options.shims)) {
      const file = join(binDir, tool);
      writeFileSync(file, shimScript(tool, kind));
      chmodSync(file, 0o755);
    }
    const timeoutMs = options.timeoutMs ?? 60_000;
    const started = Date.now();
    const result = spawnSync(
      process.execPath,
      [
        options.cli,
        'scan',
        '--target',
        options.repo,
        '--tools',
        options.tools.join(','),
        '--format',
        options.format,
      ],
      {
        cwd: options.repo,
        encoding: 'utf8',
        maxBuffer: 64 * 1024 * 1024,
        timeout: timeoutMs,
        env: childEnv(binDir),
      }
    );
    const durationMs = Date.now() - started;
    const timedOut = (result.error as NodeJS.ErrnoException | undefined)?.code === 'ETIMEDOUT';
    if (result.error && !timedOut) throw result.error;
    const root = resolve(options.cli, '..', '..');
    const scrub = (text: string): string =>
      foldCarriageReturns(text).split(options.repo).join('<repo>').split(root).join('<arniko>');
    const stdout = scrub(stripAnsi(result.stdout ?? ''));
    const stderr = scrub(
      stripAnsi(result.stderr ?? '') + (timedOut ? `\ncoveragebench: the CLI did not exit within ${timeoutMs}ms` : '')
    );
    let document: ContractDocumentLike | null = null;
    let parseError: string | undefined;
    if (options.format === 'json') {
      try {
        const parsed = JSON.parse(stdout) as unknown;
        const problem = documentShapeProblem(parsed);
        if (problem) parseError = problem;
        else document = parsed as ContractDocumentLike;
      } catch (error) {
        parseError = error instanceof Error ? error.message : String(error);
      }
    }
    return {
      format: options.format,
      exitCode: result.status,
      stdout,
      stderr,
      durationMs,
      document,
      ...(parseError ? { parseError } : {}),
    };
  } finally {
    rmSync(binDir, { recursive: true, force: true });
  }
}

export function runScenario(
  cli: string,
  corpusRoot: string,
  scenario: Scenario
): { json: RunCapture; table?: RunCapture } {
  const repo = join(corpusRoot, 'repos', scenario.repo);
  const json = runScan({
    cli,
    repo,
    tools: scenario.tools,
    shims: scenario.shims,
    format: 'json',
    ...(scenario.timeoutMs !== undefined ? { timeoutMs: scenario.timeoutMs } : {}),
  });
  const table = scenario.table
    ? runScan({
        cli,
        repo,
        tools: scenario.tools,
        shims: scenario.shims,
        format: 'table',
        ...(scenario.timeoutMs !== undefined ? { timeoutMs: scenario.timeoutMs } : {}),
      })
    : undefined;
  return { json, ...(table ? { table } : {}) };
}
