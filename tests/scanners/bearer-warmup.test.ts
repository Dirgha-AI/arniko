/**
 * Bearer's rule-pack download is a cold-start race: two bearer processes that
 * start together both create the shared temp rule directory and one fails
 * ("mkdir /tmp/bearer-rules: file exists" or "unexpected EOF"). The adapter
 * runs the first scan in the process alone so the pack is downloaded once.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { chmodSync, mkdtempSync, readFileSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

let binDir: string;

beforeAll(() => {
  binDir = mkdtempSync(join(tmpdir(), 'arniko-bearer-bins-'));
});

describe('bearer rule-pack warm-up', () => {
  it('runs the first scan alone and lets later scans overlap', async () => {
    const { BearerScanner } = await import('../../src/scanners/bearer.js');
    const log = join(binDir, 'bearer.log');
    const bin = join(binDir, 'bearer-slow');
    writeFileSync(
      bin,
      `#!/bin/sh
if [ "$1" = "version" ]; then echo "2.1.3"; exit 0; fi
echo "start $$" >> "${log}"
sleep 0.4
echo "end $$" >> "${log}"
echo '{}'
`
    );
    chmodSync(bin, 0o755);
    const scanner = new BearerScanner({ binary: bin });
    const results = await Promise.all([scanner.run(binDir), scanner.run(binDir)]);
    expect(results.map((result) => result.status)).toEqual(['completed', 'completed']);
    const lines = readFileSync(log, 'utf8').trim().split('\n');
    expect(lines).toHaveLength(4);
    expect(lines[0]).toMatch(/^start /);
    expect(lines[1]).toMatch(/^end /);
    expect(lines[2]).toMatch(/^start /);
    expect(lines[3]).toMatch(/^end /);
  });
});
