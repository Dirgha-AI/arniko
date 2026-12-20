import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';
import { TEST_EXCLUDE } from './vitest.exclude.js';

export default defineConfig({
  test: {
    globals: true,
    environment: 'node',
    include: ['tests/**/*.test.ts'],
    // `vitest.exclude.ts` holds this list, and says why: setting `exclude`
    // replaces vitest's defaults, a bare 'node_modules' matches no file, and the
    // fixture trees are scanner input rather than suite members.
    exclude: [...TEST_EXCLUDE],
    // 30s is not enough for the CLI suites on a loaded host: docs/testing.md
    // says they are load-sensitive enough to fail for reasons that are not
    // the code, and this suite spawns the built binary (or tsx) per case. A
    // hang still fails, two minutes later; a slow box no longer reports
    // itself as a product failure. Hooks build databases and servers, so they
    // get the same allowance.
    testTimeout: 120000,
    hookTimeout: 60000,
    // Three captured trees are committed as tarballs (they carry synthetic
    // provider-shaped tokens), so they are extracted here, before any test file
    // is imported: `tests/scanners/*.test.ts` read `tests/fixtures/output/**` at
    // module scope. See `scripts/ensure-captured-fixtures.mjs`.
    globalSetup: ['./tests/global-setup.mjs'],
    // Vite's builtin list predates `node:sqlite`; treat it as an external so
    // Node resolves it instead of Vite trying to bundle it.
    server: { deps: { external: [/^node:sqlite$/] } },
    coverage: {
      provider: 'v8',
      reporter: ['text', 'json-summary'],
      // Absolute on purpose: a test that changes the process working directory
      // (tests/security/lokahi-gate.test.ts does) makes a relative directory
      // resolve somewhere else, and vitest then cannot find its own temporary
      // coverage files.
      reportsDirectory: fileURLToPath(new URL('./coverage', import.meta.url)),
      // `src/graph/**`, `src/contract/**` and `src/judge/**` are product code
      // and are measured with the rest. The graph has no floor yet: the number
      // comes from CI once it lands, and the same rule applies — pin a floor
      // from the runner's figure, never from a local run.
      // `src/rules/**` has no floor yet, like the graph: the figure comes from
      // CI once it lands, and the same rule applies — pin it from the runner,
      // never from a local run.
      // `src/context/**` arrived with a floor of 78, which the CI coverage leg
      // then passed on node 22, so the figure holds on the runner.
      include: [
        'src/scanners/**/*.ts',
        'src/rules/**/*.ts',
        'src/orchestrator.ts',
        'src/graph/**/*.ts',
        'src/contract/**/*.ts',
        'src/judge/**/*.ts',
        'src/context/**/*.ts',
        'src/feeds/**/*.ts',
        'src/pool/**/*.ts',
        'src/knowledge/**/*.ts',
      ],
      // Set from the CI-measured figure with headroom for platform variance:
      // node 22 on ubuntu-24.04 measures 78.57% for src/scanners, and a machine
      // with the scanner binaries installed measures 78.84%, because the two e2e
      // cases that need a real binary stop being skipped. The orchestrator is
      // 89.51% in both. Raise these only from CI numbers, never from a local run:
      // a floor pinned to a locally measured decimal fails on the runner.
      // src/context measures 82.9% lines locally and the type-only modules
      // (types.ts, index.ts) contribute 0, so the floor sits below that.
      thresholds: {
        'src/scanners/**': { lines: 78 },
        'src/orchestrator.ts': { lines: 89 },
        // Measured on this branch at 93.99% and 97.06% lines; the floors sit
        // below that with headroom for platform variance, per the note above.
        // Raise them from CI numbers, not from a local decimal.
        'src/contract/**': { lines: 90 },
        'src/judge/**': { lines: 92 },
        'src/context/**': { lines: 78 },
        // src/knowledge is new on this branch and has no floor yet: the number
        // comes from CI once it lands, and the rule is the same — pin a floor
        // from the runner's figure, never from a local run.
      },
    },
  },
  resolve: {
    alias: {
      '@': './src',
    },
  },
});
