/**
 * Deciding whether a scanner is available did not used to be free.
 *
 * The promptfoo adapter asked `npx promptfoo --version`. Where promptfoo is not
 * installed, npx resolves it from the registry before it can answer — four and
 * a half seconds of a scan, spent deciding not to run a scanner, with a package
 * install as a side effect of the question.
 *
 * The adapter now runs the binary it finds, and asks nothing it does not run.
 * These assert the two halves of that: an absent binary is reported `skipped`
 * with a reason, and `npx` is never invoked to find out.
 */

import { chmodSync, existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { PromptfooScanner } from '../../src/scanners/promptfoo.js';

const target = { type: 'llm_endpoint' as const, identifier: 'prompt-suite.yaml' };

describe('promptfoo availability', () => {
  it('reports a missing binary as skipped, with a reason, without reaching for npx', async () => {
    const stubDir = mkdtempSync(join(tmpdir(), 'arniko-promptfoo-probe-'));
    const marker = join(stubDir, 'npx-was-called');
    // An `npx` that records being called and then stalls. The old probe called
    // it and spent its whole timeout here; the new one never looks at it.
    const npx = join(stubDir, 'npx');
    writeFileSync(npx, `#!/bin/sh\ntouch "${marker}"\nsleep 3\nexit 1\n`);
    chmodSync(npx, 0o755);

    const saved = process.env['PATH'];
    process.env['PATH'] = `${stubDir}:/usr/bin:/bin`;
    try {
      const startedAt = Date.now();
      const result = await new PromptfooScanner({}).run(target);
      const elapsed = Date.now() - startedAt;

      expect(result.status).toBe('skipped');
      expect(result.reason).toContain('promptfoo CLI not found');
      expect(result.findings).toEqual([]);
      expect(existsSync(marker), 'the probe invoked npx').toBe(false);
      expect(elapsed).toBeLessThan(1_500);
    } finally {
      if (saved === undefined) delete process.env['PATH'];
      else process.env['PATH'] = saved;
    }
  });

  it('runs the binary it probed, so a completed scan is one that really started', async () => {
    const stubDir = mkdtempSync(join(tmpdir(), 'arniko-promptfoo-run-'));
    const ran = join(stubDir, 'ran');
    const bin = join(stubDir, 'promptfoo');
    writeFileSync(
      bin,
      `#!/bin/sh
for a in "$@"; do
  if [ "$a" = "--version" ]; then echo "0.100.0"; exit 0; fi
done
touch "${ran}"
cat <<'JSON'
{"results":[{"description":"exfiltration","grade":"fail","success":false}]}
JSON
`
    );
    chmodSync(bin, 0o755);

    const saved = process.env['PATH'];
    process.env['PATH'] = `${stubDir}:${saved ?? ''}`;
    try {
      const result = await new PromptfooScanner({}).run(target);
      expect(result.status).toBe('completed');
      expect(readFileSync(ran, 'utf8')).toBe('');
      expect(result.findings).toHaveLength(1);
    } finally {
      if (saved === undefined) delete process.env['PATH'];
      else process.env['PATH'] = saved;
    }
  });
});
