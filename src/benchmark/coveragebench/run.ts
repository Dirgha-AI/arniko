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
        env: {
          ...process.env,
          PATH: binDir,
          ARNIKO_DATABASE_URL: '',
          DATABASE_URL: '',
          ARNIKO_LOG_LEVEL: 'error',
        },
      }
    );
    const durationMs = Date.now() - started;
    const timedOut = (result.error as NodeJS.ErrnoException | undefined)?.code === 'ETIMEDOUT';
    if (result.error && !timedOut) throw result.error;
    const root = resolve(options.cli, '..', '..');
    const scrub = (text: string): string => text.split(options.repo).join('<repo>').split(root).join('<arniko>');
    const stdout = scrub(stripAnsi(result.stdout ?? ''));
    const stderr = scrub(
      stripAnsi(result.stderr ?? '') + (timedOut ? `\ncoveragebench: the CLI did not exit within ${timeoutMs}ms` : '')
    );
    let document: ContractDocumentLike | null = null;
    let parseError: string | undefined;
    if (options.format === 'json') {
      try {
        document = JSON.parse(stdout) as ContractDocumentLike;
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
