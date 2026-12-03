/**
 * The loop, end to end, on real git and a real snapshot.
 *
 * The scan and the graph are seams: the scan returns a contract document and the
 * graph answers from a function, so this file proves the state rules against
 * fixed evidence rather than against whatever scanners are installed. The
 * snapshot, the diff, the tree-sitter summary, the quote check and the receipt
 * are the real modules.
 */

import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { normaliseScan } from '../../src/contract/normalise.js';
import type { ContractDocument, Severity } from '../../src/contract/types.js';
import type { ReachabilityProvider, ReachabilityQuery, ReachabilityResult } from '../../src/judge/types.js';
import { providerReviewer } from '../../src/review/reviewer.js';
import { runReview } from '../../src/review/run.js';
import { verifyReceipt } from '../../src/review/receipt.js';
import type { ReviewGraph, ReviewScan } from '../../src/review/run.js';

const worked: string[] = [];

afterEach(() => {
  for (const dir of worked.splice(0)) rmSync(dir, { recursive: true, force: true });
});

const BASE = ["import { db } from './db';", 'export const enabled = true;', ''].join('\n');
const HEAD = [
  "import { db } from './db';",
  'export function find(userInput: string) {',
  '  return db.query(userInput);',
  '}',
  '',
].join('\n');

function git(cwd: string, args: string[]): string {
  return execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
}

/** A repository with two commits and one changed file. */
function repository(files: Record<string, string> = { 'src/app.ts': HEAD }): string {
  const dir = mkdtempSync(join(tmpdir(), 'arniko-review-'));
  worked.push(dir);
  git(dir, ['init', '-q']);
  mkdirSync(join(dir, 'src'), { recursive: true });
  writeFileSync(join(dir, 'src/app.ts'), BASE);
  git(dir, ['add', '-A']);
  git(dir, ['-c', 'user.email=review@test', '-c', 'user.name=Review', 'commit', '-qm', 'base']);
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(join(dir, path, '..'), { recursive: true });
    writeFileSync(join(dir, path), text);
  }
  git(dir, ['add', '-A']);
  git(dir, ['-c', 'user.email=review@test', '-c', 'user.name=Review', 'commit', '-qm', 'head']);
  return dir;
}

async function documentWith(
  findings: Array<{ title: string; file: string; line: number; severity: Severity; cwe?: string }>,
): Promise<ContractDocument> {
  return normaliseScan({
    scanId: 'review_test',
    status: 'completed',
    target: 'snapshot',
    findings: findings.map((finding) => ({
      tool: 'opengrep',
      severity: finding.severity,
      title: finding.title,
      description: finding.title,
      message: finding.title,
      file: finding.file,
      line: finding.line,
      rule: 'arniko-test-rule',
      ...(finding.cwe ? { cwe: finding.cwe } : {}),
    })),
    scanners: [{ tool: 'opengrep', status: 'completed', durationMs: 5, findings: findings.length }],
    startedAt: new Date('2026-12-04T00:00:00.000Z'),
    completedAt: new Date('2026-12-04T00:00:01.000Z'),
    durationMs: 1000,
  });
}

function scanOf(document: ContractDocument): ReviewScan {
  return async () => ({ document });
}

const transport = (findings: unknown) => ({
  async complete() {
    return { text: JSON.stringify({ findings }) };
  },
});

const modelFinding = {
  title: 'SQL built from request input',
  severity: 'high',
  file: 'src/app.ts',
  line: 3,
  quote: '  return db.query(userInput);',
  cwe: 'CWE-89',
};

function graphProvider(answer: (query: ReachabilityQuery) => ReachabilityResult): ReviewGraph {
  const provider: ReachabilityProvider = {
    id: 'fake-graph',
    version: '1',
    probe: async (query) => answer(query),
  };
  return {
    ...provider,
    describe: () => ({ status: 'ready', analysisId: 'graph_test', files: 1, entries: 2 }),
  };
}

const reachable = (query: ReachabilityQuery): ReachabilityResult =>
  query.scanner.startsWith('provider:')
    ? {
        status: 'analysed',
        analysisId: 'graph_test',
        reachable: true,
        sinkConfirmed: true,
        path: [
          { qualifiedName: 'handler', file: 'src/app.ts', line: 2, inference: 'static', bindingId: null },
          { qualifiedName: 'find', file: 'src/app.ts', line: 3, inference: 'static', bindingId: null },
        ],
      }
    : { status: 'analysed', analysisId: 'graph_test', reachable: false, sinkConfirmed: false, path: [] };

describe('runReview', () => {
  it('writes an advisory receipt with no reviewer and never says passed', async () => {
    const repo = repository();
    const document = await documentWith([{ title: 'sink', file: 'src/app.ts', line: 3, severity: 'high' }]);
    const run = await runReview({
      repo,
      base: 'HEAD~1',
      head: 'HEAD',
      all: false,
      // The none reviewer is constructed by the caller in production; use the
      // real one through createReviewer in the CLI test. Here it is the same
      // object shape, imported from the module under test.
      reviewer: (await import('../../src/review/reviewer.js')).noneReviewer(),
      scan: scanOf(document),
      graph: () => null,
    });

    expect(run.exitCode).toBe(2);
    expect(run.receipt.verdict).toBe('advisory_unavailable');
    expect(run.receipt.review.available).toBe(false);
    expect(run.receipt.findings).toHaveLength(1);
    expect(run.receipt.findings[0]?.state).toBe('present');
    expect(run.receipt.scan?.document).toBe('arniko.findings/2');
    expect(run.receipt.incomplete.join(' ')).toContain('reviewer:none');
    expect(verifyReceipt(JSON.parse(JSON.stringify(run.receipt))).ok).toBe(true);
  });

  it('keeps a model finding at present without a graph path, and passes over it', async () => {
    const repo = repository();
    const document = await documentWith([{ title: 'noise', file: 'src/app.ts', line: 2, severity: 'low' }]);
    const run = await runReview({
      repo,
      base: 'HEAD~1',
      head: 'HEAD',
      all: false,
      reviewer: providerReviewer({ model: 'test-model', transport: transport([modelFinding]) }),
      scan: scanOf(document),
      graph: () => null,
    });

    const model = run.receipt.findings.find((finding) => finding.producer === 'model');
    expect(model?.state).toBe('present');
    expect(model?.reason).toContain('no graph was asked');
    expect(run.receipt.verdict).toBe('pass');
    expect(run.exitCode).toBe(0);
  });

  it('promotes a confirmed model finding to reachable only with a recorded path', async () => {
    const repo = repository();
    const document = await documentWith([]);
    const run = await runReview({
      repo,
      base: 'HEAD~1',
      head: 'HEAD',
      all: false,
      reviewer: providerReviewer({ model: 'test-model', transport: transport([modelFinding]) }),
      scan: scanOf(document),
      graph: () => graphProvider(reachable),
    });

    const model = run.receipt.findings.find((finding) => finding.producer === 'model');
    expect(model?.state).toBe('reachable');
    expect(model?.evidence.graph?.path).toHaveLength(2);
    expect(run.receipt.verdict).toBe('blocked');
    expect(run.exitCode).toBe(1);
  });

  it('does not promote a reachable answer with an empty path', async () => {
    const repo = repository();
    const document = await documentWith([]);
    const run = await runReview({
      repo,
      base: 'HEAD~1',
      head: 'HEAD',
      all: false,
      reviewer: providerReviewer({ model: 'test-model', transport: transport([modelFinding]) }),
      scan: scanOf(document),
      graph: () =>
        graphProvider(() => ({
          status: 'analysed',
          analysisId: 'graph_test',
          reachable: true,
          sinkConfirmed: false,
          path: [],
        })),
    });

    const model = run.receipt.findings.find((finding) => finding.producer === 'model');
    expect(model?.state).toBe('present');
  });

  it('refutes a model finding whose quote is not in the snapshot', async () => {
    const repo = repository();
    const document = await documentWith([]);
    const run = await runReview({
      repo,
      base: 'HEAD~1',
      head: 'HEAD',
      all: false,
      reviewer: providerReviewer({
        model: 'test-model',
        transport: transport([{ ...modelFinding, quote: '  return db.query(user_input);' }]),
      }),
      scan: scanOf(document),
      graph: () => null,
    });

    expect(run.receipt.findings).toHaveLength(0);
    expect(run.receipt.refuted).toHaveLength(1);
    expect(run.receipt.refuted[0]?.reason).toContain('does not appear');
  });

  it('keeps a scanner finding with no source line as unknown instead of dropping it', async () => {
    const repo = repository();
    const document = await documentWith([{ title: 'sink past the end', file: 'src/app.ts', line: 99, severity: 'medium' }]);
    const run = await runReview({
      repo,
      base: 'HEAD~1',
      head: 'HEAD',
      all: false,
      reviewer: (await import('../../src/review/reviewer.js')).noneReviewer(),
      scan: scanOf(document),
      graph: () => null,
    });

    expect(run.receipt.findings).toHaveLength(1);
    expect(run.receipt.findings[0]?.state).toBe('unknown');
    expect(run.receipt.findings[0]?.evidence.quote.reason).toContain('empty');
    expect(run.receipt.refuted).toHaveLength(0);
  });

  it('names a unit it did not open instead of dropping it', async () => {
    const repo = repository({ 'src/app.ts': HEAD, 'src/other.ts': 'export const other = 1;\n' });
    const document = await documentWith([]);
    const run = await runReview({
      repo,
      base: 'HEAD~1',
      head: 'HEAD',
      all: false,
      reviewer: providerReviewer({ model: 'test-model', transport: transport([]) }),
      scan: scanOf(document),
      graph: () => null,
      maxUnits: 1,
    });

    expect(run.receipt.review.units).toBe(2);
    expect(run.receipt.review.unitsUnreviewed).toBe(1);
    expect(run.receipt.verdict).toBe('incomplete');
    expect(run.exitCode).toBe(3);
  });
});
