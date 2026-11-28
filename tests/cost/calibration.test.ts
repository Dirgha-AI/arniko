/**
 * The cost model against real runs.
 *
 * A prediction nobody checks is a guess with a table around it. This test times
 * opengrep and betterleaks on two real trees — this repository's `src`, and the
 * hono package that pnpm installed — and compares the measured seconds with the
 * range the preview predicted for that tree.
 *
 * It skips when a scanner is not installed, because a machine without the binary
 * cannot measure anything. The rates themselves were calibrated on the trees and
 * versions recorded in `src/cost/estimate.ts`.
 *
 * `bearer` is measured there but not gated here: its data-flow pass takes about
 * 25 seconds on this repository alone, and two warm-up plus measured runs on two
 * trees would add a minute and a half to every merge to check one rate. Its
 * figure is the one in the `TOOL_RATES` comment.
 */

import { spawnSync } from 'node:child_process';
import { mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { cpSync, existsSync, mkdtempSync, realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { estimateCost, measureTarget } from '../../src/cost/estimate.js';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));

/**
 * How much slower than the predicted high a run may be before the rate is wrong.
 *
 * The check is one-sided on purpose. `arniko cost` is a budget: what hurts is a
 * plan that promises 0.6 s and takes 1.2 s. A machine that beats the budget is
 * not a planning failure, and asserting a floor makes the test a measurement of
 * the host rather than of the rate — Betterleaks takes 0.17 s on a fast idle
 * machine and 1.16 s on a 2-core CI runner under the rest of the suite, and a
 * two-sided window wide enough to hold both would accept any rate within a
 * factor of seven and stop checking anything. So rates are calibrated on the
 * slowest machine observed, and only the overshoot fails.
 */
const SLOWER_ALLOWANCE = 1.25;

function onPath(binary: string): string | null {
  const result = spawnSync('sh', ['-c', `command -v ${binary}`], { encoding: 'utf8' });
  const path = String(result.stdout ?? '').trim();
  return result.status === 0 && path ? path : null;
}

function seconds(args: string[]): number {
  const started = process.hrtime.bigint();
  const result = spawnSync(args[0]!, args.slice(1), { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
  const elapsed = Number(process.hrtime.bigint() - started) / 1e9;
  if (result.status !== 0 && result.status !== 1) {
    throw new Error(`${args.join(' ')} failed (${result.status}): ${result.stderr}`);
  }
  return elapsed;
}

// Two real code trees of very different size. pnpm links the second one, and a
// scanner refuses a symlinked root, so it is resolved to what it points at.
const candidates = [
  { label: 'this repository', path: join(repoRoot, 'src') },
  { label: 'the installed hono package', path: join(repoRoot, 'node_modules', 'hono') },
];

const targets = candidates
  .filter((target) => existsSync(target.path))
  .map((target) => ({ label: target.label, path: realpathSync(target.path) }));

/**
 * A path opengrep will actually read. It ignores any path with a `tests/`,
 * `vendor/` or `node_modules/` component, so a tree under one of those is copied
 * somewhere neutral first: otherwise the timing measures an empty scan and the
 * assertion would pass on a rule that never ran.
 */
function readableByOpengrep(path: string): string {
  if (!/(^|\/)(tests|vendor|node_modules)\//.test(path)) return path;
  const copy = mkdtempSync(join(tmpdir(), 'arniko-calibration-'));
  cpSync(path, join(copy, 'tree'), { recursive: true });
  return join(copy, 'tree');
}

describe.each(targets)('cost prediction for $label', (target) => {
  // Resolved once per target; the assertions below only run when a binary exists.
  const opengrep = onPath('opengrep') ?? '';
  const betterleaks = onPath('betterleaks') ?? '';

  it.skipIf(!opengrep)(
    'opengrep finishes inside the predicted range',
    async () => {
      const lazy = await mkdtemp(join(tmpdir(), 'arniko-rule-'));
      const rule = join(lazy, 'rule.yml');
      await writeFile(
        rule,
        'rules:\n  - id: js-eval-call\n    languages: [javascript, typescript]\n    message: eval() usage\n    severity: WARNING\n    pattern: eval(...)\n'
      );

      const scanPath = readableByOpengrep(target.path);
      const predicted = estimateCost({ target: target.path, tools: ['opengrep'] }).perTool[0]!.cpuSeconds;
      // One warm-up run so a rule-set or cache load is not charged to the scan.
      seconds([opengrep, 'scan', '--config', rule, '--json', '--quiet', '--no-git-ignore', scanPath]);
      const measured = seconds([opengrep, 'scan', '--config', rule, '--json', '--quiet', '--no-git-ignore', scanPath]);

      const lines = measureTarget(target.path).sourceLines;
      const report =
        `COST CALIBRATION FAILED: opengrep on ${lines} lines of ${target.label} took ` +
        `${measured.toFixed(2)}s, predicted ${predicted.low}-${predicted.high}s ` +
        `(allowance ${SLOWER_ALLOWANCE}x on the slow side). Either the rate in ` +
        `src/cost/estimate.ts no longer matches the scanner, or this machine is far ` +
        `slower than the calibrated one.`;
      expect(measured, report).toBeGreaterThan(0);
      expect(measured, report).toBeLessThanOrEqual(predicted.high * SLOWER_ALLOWANCE);
    },
    180_000
  );

  it.skipIf(!betterleaks)(
    'betterleaks finishes inside the predicted range',
    async () => {
      const work = await mkdtemp(join(tmpdir(), 'arniko-betterleaks-'));
      const report = join(work, 'report.json');
      const args = [betterleaks, 'detect', '--source', target.path, '--no-git', '--no-banner', '--report-format', 'json', '--report-path', report, '--exit-code', '0', '--redact'];

      const predicted = estimateCost({ target: target.path, tools: ['betterleaks'] }).perTool[0]!.cpuSeconds;
      seconds(args);
      const measured = seconds(args);

      const lines = measureTarget(target.path).lines;
      const failure =
        `COST CALIBRATION FAILED: betterleaks on ${lines} lines of ${target.label} took ` +
        `${measured.toFixed(2)}s, predicted ${predicted.low}-${predicted.high}s ` +
        `(allowance ${SLOWER_ALLOWANCE}x on the slow side). Either the rate in ` +
        `src/cost/estimate.ts no longer matches the scanner, or this machine is far ` +
        `slower than the calibrated one.`;
      expect(measured, failure).toBeGreaterThan(0);
      expect(measured, failure).toBeLessThanOrEqual(predicted.high * SLOWER_ALLOWANCE);
    },
    180_000
  );
});
