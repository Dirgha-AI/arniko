/**
 * `arniko aggregate` as a function: each subcommand against a temporary store.
 *
 * The CLI is called in-process with its output captured, so what is tested is
 * the dispatch and the store it writes, not a terminal.
 */

import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { handleAggregateCommand, type AggregateIo } from '../../src/aggregate/cli.js';
import { RunStore } from '../../src/aggregate/history.js';

let directory: string;

beforeEach(() => {
  directory = mkdtempSync(join(tmpdir(), 'arniko-aggregate-cli-'));
});

afterEach(() => {
  rmSync(directory, { recursive: true, force: true });
});

function capture(): { io: AggregateIo; out: string[]; err: string[] } {
  const out: string[] = [];
  const err: string[] = [];
  return { io: { out: (text) => out.push(text), err: (text) => err.push(text) }, out, err };
}

function sarif(ruleId: string, uri: string, line: number): string {
  return JSON.stringify({
    version: '2.1.0',
    runs: [
      {
        tool: { driver: { name: 'peer', version: '1.0' } },
        results: [
          {
            ruleId,
            level: 'error',
            message: { text: `${ruleId} at ${uri}` },
            locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine: line } } }],
          },
        ],
      },
    ],
  });
}

function file(name: string, text: string): string {
  const path = join(directory, name);
  writeFileSync(path, text);
  return path;
}

describe('arniko aggregate', () => {
  it('imports, lists, diffs, trends and renders a dashboard from one store', async () => {
    const first = file('first.sarif', sarif('CWE-79', 'src/app.ts', 3));
    const second = file('second.sarif', sarif('CWE-89', 'src/db.ts', 9));
    const store = join(directory, 'store');

    let captured = capture();
    expect(await handleAggregateCommand(['import', first, '--store', store, '--run-id', 'run_a', '--at', '2026-12-19T00:00:00.000Z'], captured.io)).toBe(0);
    expect(captured.out.join('\n')).toMatch(/run run_a: 1 finding/);

    captured = capture();
    expect(await handleAggregateCommand(['import', second, '--store', store, '--run-id', 'run_b', '--at', '2026-12-19T01:00:00.000Z'], captured.io)).toBe(0);
    expect(new RunStore(store).runs()).toHaveLength(2);

    captured = capture();
    expect(await handleAggregateCommand(['list', '--store', store, '--json'], captured.io)).toBe(0);
    const listed = JSON.parse(captured.out.join('\n'));
    expect(listed.runs.map((run: { id: string }) => run.id)).toEqual(['run_a', 'run_b']);

    captured = capture();
    expect(await handleAggregateCommand(['diff', '--store', store, '--from', 'run_a', '--to', 'run_b', '--json'], captured.io)).toBe(0);
    const diff = JSON.parse(captured.out.join('\n'));
    expect(diff.counts).toMatchObject({ added: 1, removed: 1, unchanged: 0 });

    captured = capture();
    expect(await handleAggregateCommand(['trend', '--store', store, '--by', 'rule', '--json'], captured.io)).toBe(0);
    const trend = JSON.parse(captured.out.join('\n'));
    expect(trend.series.map((series: { key: string }) => series.key)).toEqual(['CWE-79', 'CWE-89']);

    const dashboard = join(directory, 'dashboard.html');
    captured = capture();
    expect(await handleAggregateCommand(['dashboard', '--store', store, '--out', dashboard], captured.io)).toBe(0);
    expect(existsSync(dashboard)).toBe(true);
    const html = readFileSync(dashboard, 'utf8');
    expect(html).toContain('id="summary"');
    expect(html).toContain('id="diff"');
    expect(html).toContain('CWE-89');
  });

  it('applies VEX at import and keeps the finding counted as suppressed', async () => {
    const scan = file(
      'scan.sarif',
      sarif('CVE-2024-1234', 'package-lock.json', 40).replace(
        'CVE-2024-1234 at package-lock.json',
        'CVE-2024-1234 in pkg:npm/left-pad@1.0.0',
      ),
    );
    const vex = file(
      'supplier.openvex.json',
      JSON.stringify({
        '@context': 'https://openvex.dev/ns/v0.2.0',
        statements: [
          {
            vulnerability: { name: 'CVE-2024-1234' },
            products: [{ '@id': 'pkg:npm/left-pad@1.0.0' }],
            status: 'not_affected',
            justification: 'code_not_reachable',
          },
        ],
      }),
    );
    const store = join(directory, 'store');

    const captured = capture();
    const code = await handleAggregateCommand(['import', scan, '--store', store, '--run-id', 'run_vex', '--vex', vex], captured.io);
    expect(code).toBe(0);
    expect(captured.out.join('\n')).toMatch(/1 suppressed/);

    const run = new RunStore(store).get('run_vex')!;
    expect(run.findings).toHaveLength(1);
    expect(run.findings[0]!.suppressed).toBe(true);
    expect(run.summary).toMatchObject({ total: 1, suppressed: 1, actionable: 0 });
  });

  it('refuses what it cannot do instead of doing part of it', async () => {
    const store = join(directory, 'store');
    let captured = capture();
    expect(await handleAggregateCommand(['import', '--store', store], captured.io)).toBe(1);
    expect(captured.err.join('\n')).toMatch(/at least one SARIF file/);

    captured = capture();
    expect(await handleAggregateCommand(['import', join(directory, 'nope.sarif'), '--store', store], captured.io)).toBe(1);
    expect(captured.err.join('\n')).toMatch(/cannot read/);

    captured = capture();
    expect(await handleAggregateCommand(['diff', '--store', store], captured.io)).toBe(1);
    expect(captured.err.join('\n')).toMatch(/--from <run> and --to <run>/);

    captured = capture();
    expect(await handleAggregateCommand(['trend', '--store', store, '--by', 'severity'], captured.io)).toBe(1);

    captured = capture();
    expect(await handleAggregateCommand(['list', '--store', store, '--arniko-not-a-flag'], captured.io)).toBe(2);
    expect(captured.err.join('\n')).toMatch(/unknown option '--arniko-not-a-flag'/);
  });
});
