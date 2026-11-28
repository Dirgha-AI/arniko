/**
 * The measured recall of the six language packs, as a gate.
 *
 * `docs/language-packs-recall.md` publishes a recall figure per language from
 * `scripts/language-recall.mjs`. A published number that nothing re-checks is
 * the kind of claim this repository has learned to distrust, so this test runs
 * the same script over the same corpus and compares the result with the
 * committed `benchmark/languages-results.json`.
 *
 * The comparison is per case, not per rate: a case that was caught when the
 * number was published and is not caught now fails this test by name. A rate
 * comparison would let one case in and one case out cancel and read as no
 * change.
 *
 * Where opengrep is not installed the suite is skipped and named in the report,
 * never silently green.
 */

import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const REPO = fileURLToPath(new URL('../..', import.meta.url));
const RECORDED = join(REPO, 'benchmark', 'languages-results.json');

interface LanguageResult {
  pack: string;
  cases: number;
  caught: number;
  recall: number | null;
  false_positives: number;
  missed: string[];
}

interface Results {
  window: number;
  languages: Record<string, LanguageResult>;
}

const hasOpengrep = (): boolean => spawnSync('opengrep', ['--version'], { encoding: 'utf8' }).status === 0;

const HAS_OPENGREP = hasOpengrep();

describe('the measured recall of the six language packs', () => {
  it('records a result for every pack this branch added', () => {
    const recorded = JSON.parse(readFileSync(RECORDED, 'utf8')) as Results;
    expect(Object.keys(recorded.languages).sort()).toEqual(['c', 'go', 'kotlin', 'php', 'ruby', 'scala']);
    for (const [language, result] of Object.entries(recorded.languages)) {
      expect(result.pack, language).toBe(`rules/first-party/${language}.yml`);
      expect(result.cases, language).toBeGreaterThanOrEqual(7);
      expect(result.caught + result.missed.length, language).toBe(result.cases);
    }
  });
});

describe.skipIf(!HAS_OPENGREP)('the packs against the corpus they were measured on', () => {
  it('catches every case it caught when the number was published, and no case it did not', () => {
    const workspace = mkdtempSync(join(tmpdir(), 'arniko-language-recall-'));
    const out = join(workspace, 'results.json');
    try {
      const run = spawnSync(process.execPath, [join(REPO, 'scripts', 'language-recall.mjs'), '--json', out], {
        cwd: REPO,
        encoding: 'utf8',
        maxBuffer: 32 * 1024 * 1024,
        timeout: 300_000,
      });
      // A scorer that could not run is not a clean run.
      expect(run.status, `language-recall.mjs exited ${run.status}: ${run.stderr}`).toBe(0);
      const measured = JSON.parse(readFileSync(out, 'utf8')) as Results;
      const recorded = JSON.parse(readFileSync(RECORDED, 'utf8')) as Results;

      for (const [language, before] of Object.entries(recorded.languages)) {
        const now = measured.languages[language] as LanguageResult | undefined;
        // A language the scorer skipped is a result that never arrived, not a
        // language with nothing to report.
        if (now === undefined) {
          expect.fail(`${language}: the scorer returned no result`);
        }
        // A case that was caught when the number was published must still be
        // caught. A case that was already published as a miss may be fixed;
        // that direction is not a regression.
        const regressed = now.missed.filter((missed) => !before.missed.includes(missed));
        expect(regressed, `${language}: cases that were caught and are not caught now`).toEqual([]);
        expect(now.cases, `${language}: the corpus grew or shrank without the number being re-recorded`).toBe(
          before.cases
        );
        expect(now.false_positives, `${language}: a rule now fires on a safe twin`).toBe(before.false_positives);
      }
    } finally {
      rmSync(workspace, { recursive: true, force: true });
    }
  }, 300_000);
});
