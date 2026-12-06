/**
 * Makes the built CLI executable.
 *
 * `tsc` writes plain files (0644). The package's `bin` entry points at
 * `dist/cli.js`, and `npm link` (the README install step) symlinks that
 * file onto `PATH`. A non-executable bin exits 126 with "Permission
 * denied" before any Arniko code runs. Tarball installs mask this because
 * npm chmods bins while installing from a tarball; a linked checkout does
 * not get that chmod. Measured on dirgha-server, 2026-12-05: `npm link`
 * rc=0, `/usr/bin/arniko` present, every invocation rc=126.
 *
 * Idempotent and quiet when `dist/` is absent (production installs).
 */
import { chmodSync, existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const cli = join(dirname(dirname(fileURLToPath(import.meta.url))), 'dist', 'cli.js');
if (existsSync(cli)) chmodSync(cli, 0o755);
