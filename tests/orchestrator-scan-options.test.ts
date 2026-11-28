/**
 * A per-scanner option has to reach the child's argv, or it is a setting with no
 * way to set it.
 *
 * The orchestrator's command-line shape took `{ tools, target, concurrency,
 * graph }` and turned every tool into `{ enabled: true }`, so nothing a user
 * could put on the command line reached an adapter: rule paths, excludes,
 * file-size limits and taint mode were all unreachable from `arniko scan`. This
 * file asserts the wire end to end — an option in, an argument out — with a
 * stand-in binary that records what it was invoked with, because asserting that
 * the config object was stored would pass on a plumbing that still drops it.
 */

import { chmodSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { ScanOrchestrator } from '../src/orchestrator.js';

const REPO = fileURLToPath(new URL('..', import.meta.url));

/** A stand-in opengrep that answers its version probe and records its argv. */
function recordingBinary(): { bin: string; argsFile: string } {
  const directory = mkdtempSync(join(tmpdir(), 'arniko-scan-options-'));
  const bin = join(directory, 'opengrep');
  const argsFile = join(directory, 'argv.txt');
  writeFileSync(
    bin,
    `#!/bin/sh
if [ "$1" = "--version" ]; then echo "1.50.0"; exit 0; fi
printf '%s\\n' "$*" >> "${argsFile}"
printf '{"results":[],"errors":[],"paths":{"scanned":[]}}'
exit 0
`,
  );
  chmodSync(bin, 0o755);
  return { bin, argsFile };
}

/** The command-line shape `arniko scan` builds, with one scanner's options. */
function run(options: { interprocedural?: boolean }) {
  const { bin, argsFile } = recordingBinary();
  const orchestrator = new ScanOrchestrator({
    tools: ['opengrep'],
    target: REPO,
    concurrency: 1,
    ...(options.interprocedural === undefined
      ? { scanners: { opengrep: { config: { binary: bin } } } }
      : { scanners: { opengrep: { config: { binary: bin, interprocedural: options.interprocedural } } } }),
  });
  return { orchestrator, argsFile };
}

/** `start()` is fire-and-forget, so the file is read once the scan reports a verdict. */
async function scanToRest(orchestrator: ScanOrchestrator): Promise<void> {
  orchestrator.start();
  for (let attempt = 0; attempt < 600; attempt++) {
    const state = orchestrator.getState();
    if (state.status !== 'running') return;
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  throw new Error('the scan did not finish');
}

describe('a per-scanner option reaches the adapter', () => {
  it('passes interprocedural taint flags by default', async () => {
    const { orchestrator, argsFile } = run({});
    await scanToRest(orchestrator);
    expect(readFileSync(argsFile, 'utf8')).toContain('--taint-intrafile');
  }, 60_000);

  it('leaves them out when the option says so, which is what --fast sets', async () => {
    const { orchestrator, argsFile } = run({ interprocedural: false });
    await scanToRest(orchestrator);
    const argv = readFileSync(argsFile, 'utf8');
    expect(argv).not.toContain('--taint-intrafile');
    expect(argv).toContain('--config');
  }, 60_000);
});
