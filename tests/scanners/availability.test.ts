/**
 * Asking whether a binary runs, once, and without turning a slow tool into a
 * missing one.
 *
 * The probe costs 100–130 ms because these tools are interpreters, so a scan
 * that asks once per adapter and one at a time puts a chain of process starts
 * in front of its real work. `probeOnce` answers once per process and shares
 * the promise, so concurrent callers run one process between them.
 *
 * The other half is the timeout. The first version of this used a 2 s default
 * for every adapter, including the ones that had no timeout before, and checkov
 * — a Python tool — was still starting at 2 s. A scan then reported a working
 * scanner as `skipped, binary missing`, which is the difference this product
 * sells. The timeout is per adapter for that reason, and the second case below
 * is what pins it.
 */

import { chmodSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { CheckovScanner } from '../../src/scanners/checkov.js';
import { probeOnce, resetAvailabilityCache } from '../../src/scanners/availability.js';

/** A stub binary that takes `delaySeconds` to answer its version flag. */
function slowBinary(delaySeconds: number, exitCode = 0): string {
  const dir = mkdtempSync(join(tmpdir(), 'arniko-probe-'));
  const bin = join(dir, 'slow-tool');
  writeFileSync(bin, `#!/bin/sh\nsleep ${delaySeconds}\necho "1.2.3"\nexit ${exitCode}\n`);
  chmodSync(bin, 0o755);
  return bin;
}

describe('probing a scanner binary', () => {
  it('runs the probe once for concurrent callers', async () => {
    resetAvailabilityCache();
    const dir = mkdtempSync(join(tmpdir(), 'arniko-probe-count-'));
    const tally = join(dir, 'count');
    const bin = join(dir, 'counted-tool');
    // Appends a byte per invocation, so the file length is the number of times
    // the binary actually started.
    writeFileSync(bin, `#!/bin/sh\nprintf x >> "${tally}"\necho "1.2.3"\nexit 0\n`);
    chmodSync(bin, 0o755);

    const answers = await Promise.all([
      probeOnce(bin, ['--version']),
      probeOnce(bin, ['--version']),
      probeOnce(bin, ['--version']),
    ]);

    expect(answers).toEqual([true, true, true]);
    const { readFileSync } = await import('node:fs');
    expect(readFileSync(tally, 'utf8')).toHaveLength(1);
  });

  it('reports a binary that does not exist as unavailable, and remembers it', async () => {
    resetAvailabilityCache();
    const missing = join(tmpdir(), `arniko-no-such-binary-${process.pid}`);
    await expect(probeOnce(missing, ['--version'])).resolves.toBe(false);
    await expect(probeOnce(missing, ['--version'])).resolves.toBe(false);
  });

  it('calls a binary that does not answer in time unavailable', async () => {
    resetAvailabilityCache();
    const slow = slowBinary(3);
    const startedAt = Date.now();
    await expect(probeOnce(slow, ['--version'], 200)).resolves.toBe(false);
    expect(Date.now() - startedAt).toBeLessThan(2_000);
  });

  it('does not report a slow-starting scanner as missing', async () => {
    // checkov is Python and was still starting when the shared 2 s default cut
    // it off. It has to be reported installed here, from a stub that takes
    // longer than that default to answer.
    resetAvailabilityCache();
    const slow = slowBinary(3);
    const scanner = new CheckovScanner({ binary: slow });
    await expect(scanner.checkInstalled()).resolves.toBe(true);
  }, 30_000);
});
