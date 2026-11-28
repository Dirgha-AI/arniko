/**
 * `arniko energy annotate` end to end, through the real CLI.
 *
 * The exit codes are part of the contract: 2 means the graph was unavailable
 * and nothing could be recognised, which is not the same as 0 with an empty
 * table.
 */

import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { bundledGraphDir } from '../../src/knowledge/graph-location.js';
import { makeRecord, writeCheckout, writeGraph } from './helpers.js';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));

function runCli(args: string[], env: Record<string, string> = {}): { stdout: string; stderr: string; status: number | null } {
  const result = spawnSync('pnpm', ['exec', 'tsx', 'src/cli.ts', ...args], {
    cwd: repoRoot,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
    env: { ...process.env, ...env },
  });
  return { stdout: result.stdout ?? '', stderr: result.stderr ?? '', status: result.status };
}

function scanFile(): string {
  const dir = mkdtempSync(join(tmpdir(), 'arniko-scan-'));
  const path = join(dir, 'scan.json');
  writeFileSync(
    path,
    JSON.stringify({
      schema: 'arniko.findings/2',
      scan: { id: 'scan_test' },
      findings: [
        {
          id: 'fnd_1',
          cwe: 'CWE-78',
          category: 'sast',
          severity: 'high',
          state: 'present',
          title: 'command injection',
          scanner: 'opengrep',
        },
      ],
    }),
  );
  return path;
}

describe('arniko energy annotate', () => {
  it('annotates a known repository and exits 0', () => {
    const graph = writeGraph([makeRecord()]);
    const checkout = writeCheckout('https://github.com/acme/widget.git');
    const out = join(mkdtempSync(join(tmpdir(), 'arniko-out-')), 'energy.json');
    const result = runCli(['energy', 'annotate', '--scan', scanFile(), '--graph', graph, '--target', checkout, '--out', out]);

    expect(result.status).toBe(0);
    const doc = JSON.parse(readFileSync(out, 'utf8'));
    expect(doc.schema).toBe('arniko.energy/1');
    expect(doc.repository.recordId).toBe('acme/widget');
    expect(doc.findings[0].impactClass).toBe('control-path-compromise');
    expect(doc.findings[0].evidence.length).toBeGreaterThan(0);
  });

  it('exits 2 when the graph directory holds nothing readable, and still writes the reason', () => {
    const empty = mkdtempSync(join(tmpdir(), 'arniko-empty-'));
    const checkout = writeCheckout('https://github.com/acme/widget.git');
    const out = join(mkdtempSync(join(tmpdir(), 'arniko-out-')), 'energy.json');
    const result = runCli(['energy', 'annotate', '--scan', scanFile(), '--graph', empty, '--target', checkout, '--out', out]);

    expect(result.status).toBe(2);
    expect(result.stderr).toContain('Energy graph unavailable');
    const doc = JSON.parse(readFileSync(out, 'utf8'));
    expect(doc.corpus.loaded).toBe(false);
    expect(doc.findings[0].unrecognisedReason).toContain('did not load');
  });

  it('exits 2 when the variable names a graph directory that is not there', () => {
    const result = runCli(['energy', 'annotate', '--scan', scanFile(), '--target', writeCheckout(null)], {
      ARNIKO_ENERGY_GRAPH: '/nonexistent/env-graph',
    });
    expect(result.status).toBe(2);
    expect(result.stderr).toContain('unreadable');
  });

  it('annotates from the shipped corpus when no graph directory is given', () => {
    const out = join(mkdtempSync(join(tmpdir(), 'arniko-energy-out-')), 'annotation.json');
    const result = runCli(['energy', 'annotate', '--scan', scanFile(), '--target', writeCheckout(null), '--out', out], {
      ARNIKO_ENERGY_GRAPH: '',
    });
    expect(result.status).toBe(0);
    const doc = JSON.parse(readFileSync(out, 'utf8'));
    expect(doc.corpus.loaded).toBe(true);
    expect(doc.corpus.source).toBe(bundledGraphDir('energy'));
  });

  it('takes the graph directory from ARNIKO_ENERGY_GRAPH', () => {
    const graph = writeGraph([makeRecord()]);
    const checkout = writeCheckout('https://github.com/acme/widget.git');
    const result = runCli(['energy', 'annotate', '--scan', scanFile(), '--target', checkout, '--format', 'table'], {
      ARNIKO_ENERGY_GRAPH: graph,
    });
    expect(result.status).toBe(0);
    expect(result.stdout).toContain('acme/widget');
    expect(result.stdout).toContain('control-path-compromise');
  });

  it('exits 1 on a scan the scanner itself recorded as failed, naming why', () => {
    // A failed scan carries no findings. Annotating the empty list would print
    // `findings: 0`, which reads as a clean scan of an energy repository.
    const dir = mkdtempSync(join(tmpdir(), 'arniko-failed-'));
    const path = join(dir, 'scan.json');
    writeFileSync(
      path,
      JSON.stringify({
        schema: 'arniko.findings/2',
        scan: { id: 'scan_failed', status: 'failed', error: 'no scanner completed a scan' },
        findings: [],
      }),
    );
    const graph = writeGraph([makeRecord()]);
    const result = runCli(['energy', 'annotate', '--scan', path, '--graph', graph, '--target', writeCheckout(null)]);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('no scanner completed a scan');
  });

  it('exits 1 on a scan that is not JSON, naming the file', () => {
    const dir = mkdtempSync(join(tmpdir(), 'arniko-bad-'));
    const path = join(dir, 'scan.json');
    writeFileSync(path, 'not json');
    const result = runCli(['energy', 'annotate', '--scan', path, '--graph', writeGraph([makeRecord()])]);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain(path);
  });
});

describe('arniko energy records', () => {
  it('lists the graph with its digest', () => {
    const graph = writeGraph([makeRecord()]);
    const result = runCli(['energy', 'records', '--graph', graph]);
    expect(result.status).toBe(0);
    expect(result.stdout).toContain('acme/widget');
    expect(result.stdout).toContain('sha256:');
  });

  it('exits 2 on a graph that does not load', () => {
    const result = runCli(['energy', 'records', '--graph', join(tmpdir(), 'definitely-absent')]);
    expect(result.status).toBe(2);
  });
});
