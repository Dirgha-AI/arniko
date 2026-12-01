#!/usr/bin/env node
/**
 * Restores the test fixtures that are stored in the tree as tarballs.
 *
 * Three captured trees carry synthetic, provider-shaped credentials, so they
 * are committed as `.tar.gz` (see `benchmark/rules/fixtures/README.md`): the
 * bytes have to be in the tree for the parser and rule-pack tests to run, but
 * the plaintext trips GitHub Push Protection on a public push. The archive is
 * the committed form; tests read the extracted form.
 *
 * This module is the one place that knows how to turn the first into the
 * second, and it is wired in as vitest's `globalSetup` (see `vitest.config.ts`
 * and `vitest.audit.config.ts`) so every run - `pnpm test`, `pnpm test:coverage`
 * and a bare `pnpm exec vitest run <file>` in CI - restores what it needs. It is
 * idempotent: a tree that is already extracted is left alone, which is the case
 * on a developer's machine that followed the README once.
 *
 *   node scripts/ensure-captured-fixtures.mjs   # restore by hand, if wanted
 */

import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');

/**
 * `sentinel` is a file the archive is known to contain. Its presence is what
 * "already extracted" means, so a half-written tree is re-extracted rather than
 * trusted. `into` is the directory the archive's top-level entry unpacks under.
 */
const ARCHIVES = [
  // Captured scanner output replayed by tests/scanners/*.test.ts.
  {
    archive: 'tests/fixtures/output/opengrep.tar.gz',
    into: 'tests/fixtures/output',
    sentinel: 'tests/fixtures/output/opengrep/opengrep.json',
  },
  {
    archive: 'tests/fixtures/output/trufflehog.tar.gz',
    into: 'tests/fixtures/output',
    sentinel: 'tests/fixtures/output/trufflehog/trufflehog.jsonl',
  },
  // Planted-vulnerability trees the adapters scan for real.
  {
    archive: 'tests/fixtures/scan/app.tar.gz',
    into: 'tests/fixtures/scan',
    sentinel: 'tests/fixtures/scan/app',
  },
  {
    archive: 'tests/fixtures/polyglot/app.tar.gz',
    into: 'tests/fixtures/polyglot',
    sentinel: 'tests/fixtures/polyglot/app',
  },
  // Synthetic provider-shaped secrets: the rule-pack and corpus fixtures.
  {
    archive: 'benchmark/rules/fixtures/arniko-secrets.tar.gz',
    into: 'benchmark/rules/fixtures',
    sentinel: 'benchmark/rules/fixtures/arniko-secrets',
  },
  {
    archive: 'benchmark/rules/fixtures/arniko-core-javascript/hardcoded-credentials.aws-key.tar.gz',
    into: 'benchmark/rules/fixtures/arniko-core-javascript',
    sentinel: 'benchmark/rules/fixtures/arniko-core-javascript/hardcoded-credentials.aws-key',
  },
  {
    archive: 'benchmark/corpus/secrets.tar.gz',
    into: 'benchmark/corpus',
    sentinel: 'benchmark/corpus/secrets',
  },
];

export function ensureCapturedFixtures() {
  const restored = [];
  for (const { archive, into, sentinel } of ARCHIVES) {
    const archivePath = join(root, archive);
    if (!existsSync(archivePath)) continue; // nothing committed to restore from
    if (existsSync(join(root, sentinel))) continue; // already extracted
    // GNU tar on the runners, bsdtar on Windows and macOS: both read -xzf.
    execFileSync('tar', ['-xzf', archivePath, '-C', join(root, into)], {
      stdio: 'inherit',
    });
    restored.push(archive);
  }
  return restored;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const restored = ensureCapturedFixtures();
  if (restored.length === 0) {
    console.log('arniko: captured fixtures already present');
  } else {
    console.log(`arniko: restored ${restored.length} captured fixture archive(s)`);
  }
}
