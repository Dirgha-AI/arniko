/**
 * What the suite does not collect.
 *
 * Setting `exclude` replaces vitest's defaults wholesale, which is how this
 * repository came to run a dependency's own test suite: the list said
 * `'node_modules'`, a literal path that matches no file, so `include:
 * ['tests/**\/*.test.ts']` reached every dependency tree under `tests/` and the
 * run went red for cases this repository cannot fix.
 *
 * Two things follow, and both are why this list lives in one file that every
 * vitest config imports:
 *
 * 1. **The defaults are written out.** Three of the five keep real cases out of
 *    a run — `.git`, `cache`, `temp`, and `output` in particular, which
 *    `tests/fixtures/output` is.
 * 2. **A fixture tree is scanner input, not a suite member.** `tests/fixtures`,
 *    `tests/e2e/fixtures` and `tests/verify/fixtures` hold sample code that
 *    scanners read; a `.test.ts` that lands in one is somebody's sample
 *    vulnerability, and collecting it fails this repository's tree for a file it
 *    does not own. They stay on disk.
 *
 * `tests/collection.test.ts` fails if a path these patterns cover is collected,
 * and if a config stops carrying them.
 */
export const TEST_EXCLUDE = [
  // Vitest 2.1.9's documented default `test.exclude`.
  '**/node_modules/**',
  '**/dist/**',
  '**/cypress/**',
  '**/.{idea,git,cache,output,temp}/**',
  '**/{karma,rollup,webpack,vite,vitest,jest,ava,babel,nyc,cypress,tsup,build,eslint,prettier}.config.*',
  // This repository's own: every fixture tree, wherever it sits.
  'tests/**/fixtures/**',
] as const;

/** The patterns that exist because a fixture tree is scanner input. */
export const FIXTURE_EXCLUDE = 'tests/**/fixtures/**';
