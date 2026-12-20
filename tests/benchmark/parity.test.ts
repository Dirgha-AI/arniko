/**
 * The parity benchmark's own claims.
 *
 * The corpus is pinned and the gate is the point, so these tests check the
 * things a green scorecard would otherwise be trusted for: the manifest catches
 * an edited, added or removed fixture; the full corpus is detected with zero
 * false cleans; a scanner that stays silent or never runs fails the gate
 * instead of passing it; a finding on a clean control is counted as a false
 * positive; two runs produce the same scorecard and the same raw artifacts; and
 * the non-coverage section is in every rendered scorecard.
 *
 * The one test that needs the external engine is skipped by name when it is not
 * installed, the way the rest of the benchmark suites are.
 */

import { spawnSync } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import { rawArtifacts } from '../../src/benchmark/parity/artifacts.js';
import { loadCorpus } from '../../src/benchmark/parity/corpus.js';
import { loadManifest, writeManifest } from '../../src/benchmark/parity/manifest.js';
import { loadNonCoverage } from '../../src/benchmark/parity/non-coverage.js';
import { renderMarkdown } from '../../src/benchmark/parity/report.js';
import { runParity, type ParityRunOutput } from '../../src/benchmark/parity/run.js';
import { scoreRun } from '../../src/benchmark/parity/score.js';
import type { NonCoverageItem, ParityFinding, ParityScanner, ScannerRun } from '../../src/benchmark/parity/types.js';

const REPO = fileURLToPath(new URL('../..', import.meta.url));
const CORPUS = join(REPO, 'benchmark', 'parity');
const roots: string[] = [];

function tempRoot(): string {
  const root = mkdtempSync(join(tmpdir(), 'arniko-parity-test-'));
  roots.push(root);
  return root;
}

function copyCorpus(): string {
  const root = join(tempRoot(), 'parity');
  cpSync(CORPUS, root, { recursive: true });
  return root;
}

afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

const hasOpengrep = spawnSync('opengrep', ['--version'], { stdio: 'ignore' }).status === 0;

function score(output: ParityRunOutput, nonCoverage: NonCoverageItem[] = loadNonCoverage(CORPUS)) {
  return scoreRun(output.run, {
    engineVersion: '0.0.0-test',
    nonCoverage,
    corpus: {
      id: output.corpus.manifest.corpus,
      version: output.corpus.manifest.version,
      digest: output.corpus.digest,
      files: output.corpus.manifest.files.length,
    },
  });
}

/** Stub scanners that always answer `completed` with no findings. */
function silentScanners(ids: string[]): Map<string, ParityScanner> {
  return new Map(
    ids.map((id) => [
      id,
      {
        id,
        run: async (): Promise<ScannerRun> => ({ scanner: id, status: 'completed', reason: null, findings: [], rulePacks: [] }),
      },
    ]),
  );
}

function finding(rule: string, file: string, line: number): ParityFinding {
  return { scanner: 'stub', rule, severity: 'high', file, line, title: rule, cwe: null };
}

/** A one-case corpus on disk with its manifest written. */
function oneCaseCorpus(options: {
  category: string;
  id: string;
  scanners: string[];
  kind?: 'planted' | 'clean';
  planted?: unknown[];
  files?: Record<string, string>;
  findings?: ParityFinding[];
}): string {
  const root = tempRoot();
  const directory = join(root, 'cases', options.category, options.id);
  const files = options.files ?? { 'app.js': 'export const value = 1;\n' };
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(join(directory, 'tree', dirname(path)), { recursive: true });
    writeFileSync(join(directory, 'tree', path), text);
  }
  writeFileSync(
    join(directory, 'case.json'),
    `${JSON.stringify(
      {
        id: options.id,
        category: options.category,
        kind: options.kind ?? 'planted',
        scanners: options.scanners,
        planted: options.planted ?? [],
      },
      null,
      2,
    )}\n`,
  );
  writeManifest(root);
  return root;
}

describe('the pinned manifest', () => {
  it('verifies the shipped corpus and digests it', () => {
    const loaded = loadManifest(CORPUS);
    expect(loaded.problems).toEqual([]);
    expect(loaded.digest).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(loaded.manifest.files.length).toBeGreaterThan(10);
  });

  it('refuses a fixture whose bytes changed', () => {
    const root = copyCorpus();
    const target = join(root, 'cases', 'secret', 'aws-key-in-env', 'tree', 'config', 'credentials.env');
    writeFileSync(target, `${readFileSync(target, 'utf8')}# edited\n`);
    const loaded = loadManifest(root);
    expect(loaded.problems.join('\n')).toContain('cases/secret/aws-key-in-env/tree/config/credentials.env: sha256 is');
  });

  it('refuses a file on disk that nobody listed, and one listed that is gone', () => {
    const root = copyCorpus();
    writeFileSync(join(root, 'cases', 'secret', 'aws-key-in-env', 'tree', 'extra.txt'), 'not pinned\n');
    rmSync(join(root, 'cases', 'sast', 'js-command-injection', 'tree', 'app.js'));
    const problems = loadManifest(root).problems.join('\n');
    expect(problems).toContain('cases/secret/aws-key-in-env/tree/extra.txt: on disk but not in manifest.json');
    expect(problems).toContain('cases/sast/js-command-injection/tree/app.js: in manifest.json but not on disk');
  });

  it('is repaired by --write-manifest', () => {
    const root = copyCorpus();
    writeFileSync(join(root, 'cases', 'secret', 'aws-key-in-env', 'tree', 'config', 'credentials.env'), 'AWS_REGION=eu-west-1\n');
    expect(loadManifest(root).problems.length).toBeGreaterThan(0);
    writeManifest(root);
    expect(loadManifest(root).problems).toEqual([]);
  });
});

describe('the corpus loader', () => {
  it('loads every shipped case', () => {
    const loaded = loadCorpus(CORPUS);
    expect(loaded.problems).toEqual([]);
    expect(loaded.corpus?.cases).toHaveLength(10);
    expect(loaded.corpus?.cases.filter((entry) => entry.label.kind === 'planted')).toHaveLength(5);
  });

  it('refuses a plant pointing at a file the tree does not hold', () => {
    const root = oneCaseCorpus({
      category: 'sast',
      id: 'bad-plant',
      scanners: ['opengrep'],
      planted: [{ id: 'missing', file: 'nope.js', line: 1, rule: 'x.y' }],
    });
    const loaded = loadCorpus(root);
    expect(loaded.corpus).toBeNull();
    expect(loaded.problems.join('\n')).toContain("planted 'missing' points at 'nope.js', which is not in tree/");
  });

  it('refuses a scanner that does not answer the case category', () => {
    const root = oneCaseCorpus({
      category: 'iac',
      id: 'wrong-scanner',
      scanners: ['opengrep'],
      planted: [{ id: 'x', rule: 'x.y' }],
    });
    const loaded = loadCorpus(root);
    expect(loaded.corpus).toBeNull();
    expect(loaded.problems.join('\n')).toContain("scanner 'opengrep' does not answer for 'iac'");
  });
});

describe('the 0 false-clean gate', () => {
  it.skipIf(!hasOpengrep)(
    'detects every planted issue in the shipped corpus',
    async () => {
      const output = await runParity({ corpus: CORPUS });
      const card = score(output);
      expect(card.gate.pass).toBe(true);
      expect(card.gate.failures).toEqual([]);
      expect(card.overall.planted).toBeGreaterThan(0);
      expect(card.overall.detected).toBe(card.overall.planted);
      for (const category of card.categories) expect(category.detected).toBe(category.planted);
      expect(card.overall.false_positives).toBe(0);
    },
    180_000,
  );

  it('fails every planted issue when the scanners stay silent', async () => {
    const output = await runParity({ corpus: CORPUS, scanners: silentScanners(['arniko-secrets', 'opengrep', 'arniko-iac']) });
    const card = score(output);
    expect(card.gate.pass).toBe(false);
    expect(card.false_clean).toHaveLength(card.overall.planted);
    expect(card.gate.failures).toEqual(card.false_clean);
    expect(card.false_clean.map((failure) => failure.issue).sort()).toEqual(card.issues.map((issue) => issue.issue.id).sort());
    // A case whose scanner is not in the run says so; it is never a clean tree.
    const dependency = card.false_clean.find((failure) => failure.category === 'vuln-package');
    expect(dependency?.reason).toContain('dependencies did not run: scanner not configured for this run');
  });

  it('fails closed when the only scanner for a planted issue is missing', async () => {
    const root = oneCaseCorpus({
      category: 'sast',
      id: 'missing-scanner',
      scanners: ['opengrep'],
      planted: [{ id: 'shell', file: 'app.js', line: 1, rule: 'stub.rule' }],
    });
    const scanners = new Map<string, ParityScanner>([
      [
        'opengrep',
        {
          id: 'opengrep',
          run: async (): Promise<ScannerRun> => ({
            scanner: 'opengrep',
            status: 'skipped',
            reason: 'opengrep CLI not found',
            findings: [],
            rulePacks: [],
          }),
        },
      ],
    ]);
    const output = await runParity({ corpus: root, scanners });
    const card = score(output, []);
    expect(card.gate.pass).toBe(false);
    expect(card.false_clean[0]?.reason).toContain('opengrep did not run: opengrep CLI not found');
  });
});

describe('false positives', () => {
  it('counts a finding on a clean control, and keeps the gate about false cleans', async () => {
    const root = oneCaseCorpus({ category: 'secret', id: 'clean-control', scanners: ['arniko-secrets'], kind: 'clean' });
    const scanners = new Map<string, ParityScanner>([
      [
        'arniko-secrets',
        {
          id: 'arniko-secrets',
          run: async (): Promise<ScannerRun> => ({
            scanner: 'arniko-secrets',
            status: 'completed',
            reason: null,
            findings: [finding('stub.rule', 'app.js', 1)],
            rulePacks: [],
          }),
        },
      ],
    ]);
    const output = await runParity({ corpus: root, scanners });
    const card = score(output, []);
    expect(card.gate.pass).toBe(true);
    const secret = card.categories.find((entry) => entry.category === 'secret');
    expect(secret?.false_positives).toBe(1);
    expect(secret?.precision).toBe(0);
  });
});

describe('determinism', () => {
  it('writes the same scorecard and raw artifacts twice', async () => {
    const root = copyCorpus();
    // The external engine is the one input this test cannot pin, so its cases
    // are removed; everything else is the real in-process pipeline.
    rmSync(join(root, 'cases', 'sast'), { recursive: true });
    writeManifest(root);

    const first = await runParity({ corpus: root });
    const second = await runParity({ corpus: root });
    const firstCard = score(first);
    const secondCard = score(second);

    expect(JSON.stringify(firstCard)).toBe(JSON.stringify(secondCard));
    expect(renderMarkdown(firstCard)).toBe(renderMarkdown(secondCard));
    expect(JSON.stringify(rawArtifacts(first.run))).toBe(JSON.stringify(rawArtifacts(second.run)));
    // Nothing time-shaped or checkout-shaped survives into the artifacts.
    const artifacts = JSON.stringify(rawArtifacts(first.run));
    expect(artifacts).not.toMatch(/startedAt|completedAt|durationMs|scanId/);
    expect(artifacts).not.toContain(root);
  }, 180_000);
});

describe('non-coverage', () => {
  it('is data, and every item is rendered in the scorecard', async () => {
    const items = loadNonCoverage(CORPUS);
    expect(items.length).toBeGreaterThan(0);
    const output = await runParity({ corpus: CORPUS, scanners: silentScanners(['arniko-secrets', 'opengrep', 'arniko-iac']) });
    const card = score(output, items);
    expect(card.non_coverage).toEqual(items);
    const markdown = renderMarkdown(card);
    expect(markdown).toContain('## What this benchmark does not prove');
    for (const item of items) expect(markdown).toContain(item.statement);
  });
});
