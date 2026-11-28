/**
 * Every invariant points at the code or the test that enforces it.
 *
 * This exists because of D-013. `src/feeds/AGENTS.md` said "`none` requires both
 * feeds"; `src/feeds/catalog.ts` did not enforce it; `tests/feeds/catalog.test.ts`
 * asserted the opposite, so the suite went green on the defect and only an
 * independent reviewer caught it. Prose cannot be checked against behaviour, and a
 * test that tried would be a classifier nobody trusts.
 *
 * What *can* be checked mechanically is that no invariant is left as an assertion
 * with nothing behind it: every bullet in `## Invariants` names a file that exists,
 * and that file is where a reader goes to see the rule. It does not prove the file
 * implements the sentence — no test can — but it makes the sentence falsifiable in one
 * step, and it fails when an invariant is added without a branch.
 *
 * The rule applies to contracts written after it. The other module contracts predate
 * it and are adopted one at a time rather than in a sweep, because editing twenty-five
 * files to satisfy a new test is how a good rule gets disabled.
 */

import { describe, expect, it } from 'vitest';
import { existsSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

const ROOT = resolve(__dirname, '../..');

/** Contracts that carry an enforcing reference on every invariant bullet. */
const ADOPTED = ['feeds', 'pool'];

/** `src/...` and `tests/...` paths, without any trailing line reference or punctuation. */
function pathsIn(text: string): string[] {
  return [...text.matchAll(/(?:src|tests)\/[\w./-]+\.(?:ts|json)/g)].map((match) => match[0]);
}

/** The bullets under `## Invariants`, up to the next heading. */
function invariantBullets(contract: string): string[] {
  const start = contract.indexOf('## Invariants');
  if (start === -1) return [];
  const end = contract.indexOf('##', start + '## Invariants'.length);
  const section = contract.slice(start, end === -1 ? undefined : end);
  return section
    .split('\n')
    .filter((line) => /^\s*-\s+/.test(line) || /^\s{2,}\S/.test(line))
    .reduce<string[]>((bullets, line) => {
      if (/^\s*-\s+/.test(line)) bullets.push(line);
      else if (bullets.length > 0) bullets[bullets.length - 1] += ` ${line.trim()}`;
      return bullets;
    }, []);
}

const at = (...parts: string[]): string => join(ROOT, ...parts);

describe('module contracts that must name their enforcement', () => {
  for (const module of ADOPTED) {
    describe(`src/${module}/AGENTS.md`, () => {
      const contract = readFileSync(at('src', module, 'AGENTS.md'), 'utf8');

      it('has invariants to point at', () => {
        expect(invariantBullets(contract).length).toBeGreaterThan(3);
      });

      for (const [index, bullet] of invariantBullets(contract).entries()) {
        const label = bullet.replace(/\s+/g, ' ').slice(0, 70);

        it(`invariant ${index + 1} names a file that exists: ${label}`, () => {
          const paths = pathsIn(bullet);
          expect(paths.length, `invariant ${index + 1} names no src/ or tests/ file`).toBeGreaterThan(0);
          for (const path of paths) {
            expect(existsSync(at(path)), `invariant ${index + 1} names ${path}, which does not exist`).toBe(true);
          }
        });
      }
    });
  }

  it('flags a contract whose invariant is prose with nothing behind it', () => {
    // The rule has to fail on the shape it exists for, not only pass on the files
    // that already satisfy it.
    const unanchored = '## Invariants\n\n- **A claim with no branch.** This must never happen.\n\n## Tests\n';
    expect(invariantBullets(unanchored)).toHaveLength(1);
    expect(pathsIn(invariantBullets(unanchored)[0] as string)).toEqual([]);
  });
});
