/**
 * Tasks: mechanical, idempotent, and always a change of state.
 *
 * The point of these cases is that nothing here is written by a person. A task
 * names a finding, the state it has to reach, and the evidence that state needs;
 * running the same pair twice produces the same task ids, so a tracker can tell a
 * re-derived task from a new one. A finding that already sits where the loop wants
 * it proposes nothing.
 */

import { describe, expect, it } from 'vitest';
import { censusOf } from '../../src/loop/census.js';
import { deriveTasks } from '../../src/loop/tasks.js';
import { transitionsOf } from '../../src/loop/transitions.js';
import { pairFindings } from '../../src/loop/identity.js';
import type { ScannerReport } from '../../src/types/index.js';
import { documentFrom, type FindingSpec } from './documents.js';

const SINK: FindingSpec = { file: 'app/service.ts', line: 4, state: 'reachable' };
const MONITORED: ScannerReport[] = [{ tool: 'opengrep', status: 'completed', durationMs: 10, findings: 0 }];

async function tasksFor(baseSpecs: FindingSpec[], headSpecs: FindingSpec[], scanners?: ScannerReport[]) {
  const base = await documentFrom(baseSpecs, { scanId: 'scan-base' });
  const head = await documentFrom(headSpecs, {
    scanId: 'scan-head',
    ...(scanners ? { scanners } : {}),
  });
  const transitions = transitionsOf(pairFindings(base.findings, head.findings), {
    headScanners: new Map((scanners ?? MONITORED).map((scanner) => [scanner.tool, scanner])),
  });
  return deriveTasks({ transitions, base: censusOf(base), head: censusOf(head) });
}

describe('what a task asks for', () => {
  it('schedules a route that appeared at the highest priority, as an unreachable with the analysis', async () => {
    const tasks = await tasksFor([SINK], [SINK, { file: 'app/legacy.ts', line: 4, state: 'reachable' }]);
    const task = tasks.find((entry) => entry.kind === 'contain-escalation');

    expect(task?.priority).toBe(1);
    expect(task?.target.file).toBe('app/legacy.ts');
    expect(task?.success.states).toEqual(['unreachable']);
    expect(task?.success.evidence).toEqual(['graph_analysis']);
    expect(task?.success.note).toContain('bring app/legacy.ts:4 to unreachable');
  });

  it('asks for the analysis back when the second document settles less', async () => {
    const tasks = await tasksFor([{ ...SINK, state: 'exploitable' }], [{ ...SINK, state: 'present' }]);
    const task = tasks.find((entry) => entry.kind === 'restore-analysis');

    expect(task?.priority).toBe(1);
    expect(task?.success.states).toEqual(['exploitable']);
    expect(task?.success.evidence).toEqual(['executable_proof']);
    expect(task?.success.note).toContain('restore the evidence');
  });

  it('asks for a file the graph could not read to be made analysable', async () => {
    const tasks = await tasksFor([{ file: 'app/legacy.rb', line: 2, state: 'unknown' }], [
      { file: 'app/legacy.rb', line: 2, state: 'unknown' },
    ]);
    const task = tasks.find((entry) => entry.kind === 'make-analysable');

    expect(task?.priority).toBe(2);
    expect(task?.success.states).toEqual(['reachable', 'unreachable']);
    expect(task?.success.evidence).toEqual(['graph_path', 'graph_analysis']);
  });

  it('asks a scanner report to become a route answer', async () => {
    const tasks = await tasksFor([], [{ ...SINK, state: 'present' }]);
    const task = tasks.find((entry) => entry.kind === 'determine');
    expect(task?.priority).toBe(3);
    expect(task?.success.note).toContain('not a scanner report');
  });

  it('asks for a scanner that stopped running to be restored', async () => {
    const tasks = await tasksFor([{ ...SINK, scanner: 'trufflehog' }], [], [
      { tool: 'opengrep', status: 'completed', durationMs: 10, findings: 0 },
      { tool: 'trufflehog', status: 'skipped', durationMs: 0, findings: 0, reason: 'not found on PATH' },
    ]);
    const task = tasks.find((entry) => entry.kind === 'restore-scanner');

    expect(task?.priority).toBe(2);
    expect(task?.target.scanner).toBe('trufflehog');
    expect(task?.reason).toContain('trufflehog completed on the base document and skipped');
    expect(task?.success.note).toContain('reports completed on the head document');
  });

  it('asks for a retirement nobody can settle to be re-reported', async () => {
    const tasks = await tasksFor([SINK], [], MONITORED);
    const kinds = tasks.map((entry) => entry.kind);
    expect(kinds).toContain('settle-retirement');
  });

  it('asks for a new excluding rule to be reviewed, and not for an old one', async () => {
    const fresh = await tasksFor([SINK], [{ ...SINK, state: 'not_applicable' }]);
    const review = fresh.find((entry) => entry.kind === 'review-exclusion');
    expect(review?.priority).toBe(4);
    expect(review?.reason).toContain('policy:exclude-test-fixtures');

    const existing = await tasksFor([{ ...SINK, state: 'not_applicable' }], [{ ...SINK, state: 'not_applicable' }]);
    expect(existing.some((entry) => entry.kind === 'review-exclusion')).toBe(false);
  });
});

describe('what a task does not ask for', () => {
  it('proposes nothing for a finding that already sits where the loop wants it', async () => {
    const tasks = await tasksFor([{ ...SINK, state: 'unreachable' }], [{ ...SINK, state: 'unreachable' }]);
    expect(tasks).toEqual([]);
  });

  it('derives the same task ids from the same pair', async () => {
    const first = await tasksFor([SINK], [{ ...SINK, state: 'unknown' }]);
    const second = await tasksFor([SINK], [{ ...SINK, state: 'unknown' }]);
    expect(first.map((task) => task.id)).toEqual(second.map((task) => task.id));
  });

  it('names the two documents each task was derived from', async () => {
    const tasks = await tasksFor([SINK], [{ ...SINK, state: 'unknown' }]);
    expect(tasks[0]?.refs.base).toMatch(/^sha256:/);
    expect(tasks[0]?.refs.head).toMatch(/^sha256:/);
  });
});
