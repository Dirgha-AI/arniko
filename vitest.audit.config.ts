import { defineConfig } from 'vitest/config';
import { TEST_EXCLUDE } from './vitest.exclude.js';

/**
 * Coverage over the whole of `src/`, for the module audit in `docs/testing.md`.
 *
 * `vitest.config.ts` measures six units — the ones on the product path that carry
 * a floor. That is the right default for a merge check and the wrong instrument
 * for an audit: `pnpm test:coverage` reports nothing at all for `src/api`,
 * `src/auth`, `src/db`, `src/observability`, `src/mcp`, `src/scoring` or
 * `src/verify`, so a module outside the list can lose every test it has without
 * the number moving (D-006).
 *
 * This config measures every file under `src/` and enforces no floors, so the
 * output is a census rather than a gate:
 *
 *   pnpm coverage:audit
 *
 * Read the per-directory table out of `coverage-audit/coverage-summary.json`.
 * Figures from here are for the audit; a floor is still pinned from the runner,
 * per the policy in `docs/testing.md`.
 */
export default defineConfig({
  test: {
    globals: true,
    environment: 'node',
    include: ['tests/**/*.test.ts'],
    // The same list as `vitest.config.ts`, from one place: the audit run had the
    // bare 'node_modules' too, so `pnpm coverage:audit` collected a fixture's
    // dependency tests exactly as `pnpm test` did.
    exclude: [...TEST_EXCLUDE],
    testTimeout: 30000,
    // Same reason as `vitest.config.ts`: the tarred captured trees are restored
    // before collection so the audit run measures the same suite the merge check
    // does. See `scripts/ensure-captured-fixtures.mjs`.
    globalSetup: ['./tests/global-setup.mjs'],
    server: { deps: { external: [/^node:sqlite$/] } },
    coverage: {
      provider: 'v8',
      reporter: ['text', 'json-summary'],
      reportsDirectory: './coverage-audit',
      include: ['src/**/*.ts'],
      thresholds: {},
    },
  },
  resolve: {
    alias: { '@': './src' },
  },
});
