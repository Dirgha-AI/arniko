/**
 * The one release version every surface reports.
 *
 * `package.json` is the source: `arniko --version` reads it, `scripts/package.sh`
 * names the tarball from it, and the publish workflow refuses a tag that does
 * not match it. The CLI, the HTTP `/health` payload, the SARIF driver and the
 * generated CI templates call this function rather than carry a copy that
 * drifts; `tests/version/release.test.ts` checks the readers agree with the
 * manifest.
 *
 * A missing or unreadable manifest answers `0.0.0`, the same fallback the CLI
 * has always used, rather than inventing the tree's version.
 */

import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export function releaseVersion(): string {
  try {
    // dist/version/release.js -> ../../package.json, and src/version/release.ts
    // under tsx -> ../../package.json: the package's own manifest either way,
    // never the working directory's (a global CLI runs inside the user's project).
    const manifest = resolve(dirname(fileURLToPath(import.meta.url)), '../../package.json');
    const parsed = JSON.parse(readFileSync(manifest, 'utf8')) as { version?: unknown };
    return typeof parsed.version === 'string' && parsed.version.length > 0 ? parsed.version : '0.0.0';
  } catch {
    return '0.0.0';
  }
}
