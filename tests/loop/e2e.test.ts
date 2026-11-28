/**
 * The loop, end to end, on two commits of a real repository.
 *
 * Four documents come out of the shipped scan path — the stand-in scanner reports
 * findings, the normaliser writes the contract document, the code graph decides
 * the states — and `arniko loop report` is driven as a process over them, because
 * the report a person reads is the one the CLI prints.
 *
 * Two pairs are compared. The first keeps the same scanner on both sides and the
 * KPIs are comparable. The second asks for trufflehog on a head scan where the
 * binary is gone, which is how a pipeline loses a scanner without anyone deciding
 * to stop looking: one retirement becomes unobserved, every KPI is marked not
 * comparable, and a task asks for the scanner back.
 */

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { LoopReport } from '../../src/loop/report.js';
import { buildLoopFixture, type LoopFixture } from './fixture.js';

const REPO_ROOT = fileURLToPath(new URL('../..', import.meta.url));
const CLI = path.join(REPO_ROOT, 'src', 'cli.ts');

let fixture: LoopFixture;

function loop(args: string[]) {
  return spawnSync('pnpm', ['exec', 'tsx', CLI, 'loop', ...args], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
    timeout: 120_000,
  });
}

function reportOf(base: string, head: string, extra: string[] = []): LoopReport {
  const result = loop([
    'report',
    '--base',
    base,
    '--head',
    head,
    '--repo',
    fixture.root,
    '--base-commit',
    fixture.commitA,
    '--head-commit',
    fixture.commitB,
    '--format',
    'json',
    ...extra,
  ]);
  expect(result.status).toBe(0);
  return JSON.parse(result.stdout) as LoopReport;
}

function row(report: LoopReport, file: string) {
  const found = report.transitions.find(
    (transition) => transition.location.file === file || transition.location.file === file.split(':')[0],
  );
  if (!found) throw new Error(`no transition for ${file}`);
  return found;
}

beforeAll(() => {
  fixture = buildLoopFixture();
}, 300_000);

afterAll(() => {
  fixture?.cleanup();
});

describe('a pair where the scanner set held', () => {
  it('reports the planted injection as narrowed, with the analysis that excluded it', () => {
    const report = reportOf(fixture.documents.base, fixture.documents.head);
    const transition = report.transitions.find((entry) => entry.location.head === 'app/service.ts:4');

    expect(transition?.kind).toBe('narrowed_proven');
    expect(transition?.identity).toBe('id');
    expect(transition?.state).toEqual({ base: 'reachable', head: 'unreachable' });
    expect(transition?.evidence.head).toMatch(/^graph_/);
    expect(report.movement.narrowed_proven).toBe(1);
  });

  it('follows a finding that moved down its file without calling it a new one', () => {
    const report = reportOf(fixture.documents.base, fixture.documents.head);
    const transition = row(report, 'app/admin.ts');

    expect(transition.identity).toBe('content');
    expect(transition.kind).toBe('held');
    expect(transition.movement).toBe('location');
    expect(transition.location.base).toBe('app/admin.ts:3');
    expect(transition.location.head).toBe('app/admin.ts:9');
  });

  it('tells an observed retirement from a deleted file', () => {
    const report = reportOf(fixture.documents.base, fixture.documents.head);
    expect(row(report, 'config/app.env').kind).toBe('retired_observed');
    expect(row(report, 'app/temp.ts').kind).toBe('retired_deleted_file');
  });

  it('reports the new route as an appearance with a containment task', () => {
    const report = reportOf(fixture.documents.base, fixture.documents.head);
    expect(row(report, 'app/legacy.ts').kind).toBe('widened_new');
    const task = report.tasks.find((entry) => entry.kind === 'contain-escalation');
    expect(task?.priority).toBe(1);
    expect(task?.success.states).toEqual(['unreachable']);
  });

  it('counts the movement honestly: one narrowing against three other movements', () => {
    const report = reportOf(fixture.documents.base, fixture.documents.head);
    const narrowing = report.kpis.find((kpi) => kpi.id === 'narrowing_rate');

    expect(narrowing?.numerator).toBe(1);
    expect(narrowing?.denominator).toBe(4);
    expect(narrowing?.comparable).toBe(true);
    expect(report.kpis.every((kpi) => kpi.comparable)).toBe(true);
  });

  it('verifies both commits against the repository it was given', () => {
    const report = reportOf(fixture.documents.base, fixture.documents.head);
    expect(report.base.commit).toEqual({ id: fixture.commitA, verified: true });
    expect(report.head.commit).toEqual({ id: fixture.commitB, verified: true });
  });

  it('prints a table that reads through the presentation contract', () => {
    const result = loop([
      'report',
      '--base',
      fixture.documents.base,
      '--head',
      fixture.documents.head,
      '--repo',
      fixture.root,
      '--base-commit',
      fixture.commitA,
      '--head-commit',
      fixture.commitB,
    ]);
    expect(result.status).toBe(0);
    expect(result.stdout).toContain('arniko loop report');
    expect(result.stdout).toContain('narrowed_proven');
    expect(result.stdout).toContain('BOUNDARY');
    expect(result.stderr).toBe('');
  });
});

describe('a pair where a scanner was lost', () => {
  it('refuses to call the missing scanner\'s finding remediated', () => {
    const report = reportOf(fixture.documents.baseWithSecrets, fixture.documents.headWithoutSecrets);
    const transition = row(report, 'config/keys.env');

    expect(transition.kind).toBe('retired_unobserved');
    expect(transition.reason).toContain('trufflehog reported skipped in the head document');
  });

  it('marks every KPI not comparable and names the scanner', () => {
    const report = reportOf(fixture.documents.baseWithSecrets, fixture.documents.headWithoutSecrets);

    expect(report.kpis.every((kpi) => kpi.comparable === false)).toBe(true);
    expect(report.kpis[0]?.note).toContain('not comparable: trufflehog');
    expect(report.boundary.couldNotAnalyse.join(' ')).toContain('trufflehog did not complete');
  });

  it('asks for the scanner back and for the retirement to be settled', () => {
    const report = reportOf(fixture.documents.baseWithSecrets, fixture.documents.headWithoutSecrets);
    const kinds = report.tasks.map((task) => task.kind);
    expect(kinds).toContain('restore-scanner');
    expect(kinds).toContain('settle-retirement');
  });
});

describe('the journal', () => {
  it('appends one chained entry per report and verifies it', () => {
    const journal = path.join(fixture.work, 'journal.jsonl');
    const first = loop([
      'report',
      '--base',
      fixture.documents.base,
      '--head',
      fixture.documents.head,
      '--repo',
      fixture.root,
      '--base-commit',
      fixture.commitA,
      '--head-commit',
      fixture.commitB,
      '--journal',
      journal,
      '--format',
      'json',
    ]);
    expect(first.status).toBe(0);

    const verified = loop(['verify', '--journal', journal]);
    expect(verified.status).toBe(0);
    expect(verified.stdout).toContain('intact');
    expect(verified.stdout).toContain(fixture.commitB);
  });

  it('catches a document edited after it was recorded', () => {
    const journal = path.join(fixture.work, 'journal-tamper.jsonl');
    const copy = path.join(fixture.work, 'head-copy.json');
    fs.copyFileSync(fixture.documents.head, copy);

    const appended = loop([
      'report',
      '--base',
      fixture.documents.base,
      '--head',
      copy,
      '--journal',
      journal,
      '--format',
      'json',
    ]);
    expect(appended.status).toBe(0);

    const document = JSON.parse(fs.readFileSync(copy, 'utf8')) as { findings: Array<{ title: string }> };
    const firstFinding = document.findings[0];
    if (firstFinding) firstFinding.title = 'edited after the fact';
    fs.writeFileSync(copy, JSON.stringify(document, null, 2));

    const verified = loop(['verify', '--journal', journal]);
    expect(verified.status).toBe(1);
    expect(verified.stdout).toContain('broken');
  });
});

describe('a document that does not validate', () => {
  it('is refused rather than compared', () => {
    const broken = path.join(fixture.work, 'broken.json');
    fs.writeFileSync(broken, JSON.stringify({ schema: 'arniko.findings/2', findings: [] }));
    const result = loop(['report', '--base', broken, '--head', fixture.documents.head]);

    expect(result.status).toBe(1);
    expect(result.stderr).toContain('is not a valid arniko.findings/2 document');
  });
});
