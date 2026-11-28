/**
 * The cost preview has to describe the target it was pointed at and the scanners
 * it was asked to price. These tests fail if it counts directories a scanner
 * never reads, if a source-only scanner is charged for prose, if it invents
 * model tokens for a local scanner, or if a figure stops being a range.
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'child_process';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { estimateCost, measureDiff, measureTarget } from '../../src/cost/estimate.js';

const trees: string[] = [];

/** Writes a throwaway tree and returns its root. */
function tree(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), 'arniko-cost-'));
  trees.push(root);
  for (const [path, contents] of Object.entries(files)) {
    const full = join(root, path);
    mkdirSync(join(full, '..'), { recursive: true });
    writeFileSync(full, contents);
  }
  return root;
}

const lines = (count: number, prefix = 'line') =>
  Array.from({ length: count }, (_, index) => `${prefix} ${index}`).join('\n');

afterAll(() => {
  while (trees.length > 0) rmSync(trees.pop()!, { recursive: true, force: true });
});

describe('measureTarget', () => {
  let root: string;

  beforeAll(() => {
    root = tree({
      'src/app.ts': lines(10),
      'src/model.py': lines(5),
      'README.md': lines(7),
      'node_modules/left-pad/index.js': lines(100),
      '.git/objects/blob.ts': lines(100),
      'dist/bundle.js': lines(100),
      'assets/logo.png': 'binary',
    });
  });

  it('counts source files and their lines', () => {
    const inventory = measureTarget(root);

    // Three text files; the PNG is not something these scanners parse, so it is
    // neither counted nor read.
    expect(inventory.files).toBe(3);
    // app.ts and model.py are source; a markdown note is not.
    expect(inventory.sourceFiles).toBe(2);
    expect(inventory.sourceLines).toBe(15);
  });

  it('counts prose in the total but not as source', () => {
    const inventory = measureTarget(root);

    expect(inventory.lines).toBe(22);
    expect(inventory.lines - inventory.sourceLines).toBe(7);
  });

  it('never walks a dependency, build or VCS directory', () => {
    const inventory = measureTarget(root);

    // 10 + 5 + 7; nothing from node_modules, .git or dist.
    expect(inventory.lines).toBe(22);
    expect(inventory.bytes).toBeGreaterThan(0);
  });

  it('measures a single file when the target is one', () => {
    const inventory = measureTarget(join(root, 'src/app.ts'));

    expect(inventory.files).toBe(1);
    expect(inventory.sourceLines).toBe(10);
  });

  it('reports nothing for a path that does not exist', () => {
    expect(measureTarget(join(root, 'no-such-directory')).files).toBe(0);
  });
});

describe('a diff preview', () => {
  let repo: string;

  beforeAll(() => {
    repo = tree({
      'src/touched.ts': lines(100),
      'src/untouched.ts': lines(20_000),
      'src/deleted.ts': lines(50),
    });
    spawnSync('git', ['-C', repo, 'init', '-q']);
    spawnSync('git', ['-C', repo, 'add', '.']);
    spawnSync('git', ['-C', repo, '-c', 'user.email=test@example.com', '-c', 'user.name=test', 'commit', '-qm', 'base']);

    writeFileSync(join(repo, 'src/touched.ts'), lines(120));
    rmSync(join(repo, 'src/deleted.ts'));
  });

  it('measures only the files that changed against the revision', () => {
    const inventory = measureDiff(repo, 'HEAD');

    expect(inventory.files).toBe(1);
    expect(inventory.sourceLines).toBe(120);
  });

  it('reports the mode and the revision it compared against', () => {
    const preview = estimateCost({ target: repo, tools: ['opengrep'], diff: 'HEAD' });

    expect(preview.mode).toBe('diff');
    expect(preview.diffRef).toBe('HEAD');
    expect(preview.sourceLines).toBe(120);
    expect(preview.assumptions.join(' ')).toContain('diff mode');
  });

  it('prices a diff below a full scan of the same tree', () => {
    const diff = estimateCost({ target: repo, tools: ['opengrep'], diff: 'HEAD' });
    const full = estimateCost({ target: repo, tools: ['opengrep'] });

    // Both pay opengrep's start-up; the diff saves the per-line rate on the
    // 20,000 lines it did not touch.
    expect(diff.cpuSeconds.low).toBeLessThan(full.cpuSeconds.low);
    expect(diff.cpuSeconds.high).toBeLessThan(full.cpuSeconds.high);
  });

  it('resolves changed paths inside a subdirectory target', () => {
    // Git reports repository-root-relative paths; a preview of src/ must join
    // them to src/, not to the repository root.
    const subdirectory = measureDiff(join(repo, 'src'), 'HEAD');

    expect(subdirectory.files).toBe(1);
    expect(subdirectory.sourceLines).toBe(120);
  });

  it('counts a changed file whose name git would quote', () => {
    writeFileSync(join(repo, 'src/café.ts'), lines(7));
    spawnSync('git', ['-C', repo, 'add', '.']);
    spawnSync('git', ['-C', repo, '-c', 'user.email=test@example.com', '-c', 'user.name=test', 'commit', '-qm', 'unicode']);
    writeFileSync(join(repo, 'src/café.ts'), lines(9));

    const inventory = measureDiff(repo, 'HEAD');

    expect(inventory.files).toBe(1);
    expect(inventory.sourceLines).toBe(9);
  });

  it('refuses a revision it cannot resolve instead of pretending the diff is empty', () => {
    expect(() => measureDiff(repo, 'no-such-branch')).toThrow(/cannot measure a diff/);
  });

  it('refuses a target that is not a git repository', () => {
    const outside = tree({ 'src/app.ts': lines(10) });

    expect(() => measureDiff(outside, 'HEAD')).toThrow(/cannot measure a diff/);
  });
});

describe('estimateCost', () => {
  let small: string;
  let withProse: string;

  beforeAll(() => {
    small = tree({ 'src/app.ts': lines(1000) });
    withProse = tree({ 'src/app.ts': lines(1000), 'notes/design.md': lines(10000) });
  });

  it('returns a range, never a single number', () => {
    const preview = estimateCost({ target: small, tools: ['opengrep'] });

    expect(preview.cpuSeconds.low).toBeGreaterThan(0);
    expect(preview.cpuSeconds.high).toBeGreaterThan(preview.cpuSeconds.low);
    expect(preview.wallSeconds.high).toBeGreaterThanOrEqual(preview.wallSeconds.low);
  });

  it('charges a source-only scanner for source lines and an all-files scanner for every line', () => {
    const opengrepSmall = estimateCost({ target: small, tools: ['opengrep'] }).perTool[0]!;
    const opengrepProse = estimateCost({ target: withProse, tools: ['opengrep'] }).perTool[0]!;
    const betterleaksSmall = estimateCost({ target: small, tools: ['betterleaks'] }).perTool[0]!;
    const betterleaksProse = estimateCost({ target: withProse, tools: ['betterleaks'] }).perTool[0]!;

    expect(opengrepProse.cpuSeconds.high).toBe(opengrepSmall.cpuSeconds.high);
    expect(betterleaksProse.cpuSeconds.high).toBeGreaterThan(betterleaksSmall.cpuSeconds.high);
  });

  it('predicts no model tokens for scanners that do not call a model', () => {
    const preview = estimateCost({ target: small, tools: ['opengrep', 'betterleaks', 'trivy'] });

    expect(preview.modelTokens).toEqual({ low: 0, high: 0 });
    expect(preview.modelSpendUSD).toBeNull();
    expect(preview.assumptions.join(' ')).toContain('0 tokens');
  });

  it('predicts tokens, and money, only for model-backed scanners with a price', () => {
    const unpriced = estimateCost({ target: small, tools: ['garak'] });
    const priced = estimateCost({ target: small, tools: ['garak'], tokenPricePerMillion: 3 });

    expect(unpriced.modelTokens.high).toBeGreaterThan(0);
    expect(unpriced.modelSpendUSD).toBeNull();
    expect(priced.modelSpendUSD?.low).toBeCloseTo((priced.modelTokens.low / 1_000_000) * 3, 6);
    expect(priced.modelSpendUSD!.high).toBeGreaterThan(priced.modelSpendUSD!.low);
  });

  it('adds up the per-scanner figures into its totals', () => {
    const preview = estimateCost({ target: small, tools: ['opengrep', 'betterleaks'] });
    const low = preview.perTool.reduce((total, tool) => total + tool.cpuSeconds.low, 0);

    expect(preview.cpuSeconds.low).toBeCloseTo(low, 1);
  });

  it('shortens wall clock as concurrency rises, never below the longest scanner', () => {
    const serial = estimateCost({ target: small, tools: ['opengrep', 'codeql'], concurrency: 1 });
    const parallel = estimateCost({ target: small, tools: ['opengrep', 'codeql'], concurrency: 2 });
    const longest = Math.max(...serial.perTool.map((tool) => tool.cpuSeconds.low));

    expect(parallel.wallSeconds.low).toBeLessThan(serial.wallSeconds.low);
    expect(parallel.wallSeconds.low).toBeGreaterThanOrEqual(longest);
  });

  it('names a scanner it has no rate for instead of dropping it', () => {
    const preview = estimateCost({ target: small, tools: ['opengrep', 'a-scanner-from-the-future'] });

    expect(preview.unratedTools).toEqual(['a-scanner-from-the-future']);
    expect(preview.perTool.map((tool) => tool.tool)).toContain('a-scanner-from-the-future');
    expect(preview.cpuSeconds.high).toBeGreaterThan(
      estimateCost({ target: small, tools: ['opengrep'] }).cpuSeconds.high
    );
  });

  it('prices an empty target at the start-up cost of the scanners only', () => {
    const empty = tree({});
    const preview = estimateCost({ target: empty, tools: ['opengrep'] });

    expect(preview.files).toBe(0);
    expect(preview.lines).toBe(0);
    expect(preview.cpuSeconds.low).toBeGreaterThan(0);
  });
});
