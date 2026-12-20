/**
 * The optional external verification adapter.
 *
 * It runs only when the user-installed binary is present, is never bundled, and
 * reports an honest skipped result when it is absent. Verification is off by
 * default so a scan stays offline; the raw value from a detection is scrubbed
 * before it reaches a finding. The binary is a stub in these tests, so no real
 * detector and no network is involved.
 */

import { chmodSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { TruffleHogScanner } from '../../src/scanners/trufflehog.js';

const RAW = 'ghp_' + 'K3f9mQ2xW7bN5vR8tY1pL4cZ6hJ0gD9sA2eU';

function stubBinary(payload: string): { binary: string; argsFile: string } {
  const root = mkdtempSync(join(tmpdir(), 'arniko-trufflehog-stub-'));
  const binary = join(root, 'trufflehog');
  const argsFile = join(root, 'args.txt');
  writeFileSync(
    binary,
    `#!/bin/sh
printf '%s\\n' "$@" > "${argsFile}"
if [ "$1" = "--version" ]; then echo "stub 3.100.0"; exit 0; fi
cat <<'PAYLOAD'
${payload}
PAYLOAD
exit 0
`
  );
  chmodSync(binary, 0o755);
  return { binary, argsFile };
}

describe('optional external verification adapter', () => {
  it('reports skipped, not clean, when the binary is absent', async () => {
    const scanner = new TruffleHogScanner({ binary: join(tmpdir(), 'arniko-no-such-trufflehog-binary') });
    const result = await scanner.run({ type: 'codebase', identifier: tmpdir() });
    expect(result.status).toBe('skipped');
    expect(result.findings).toEqual([]);
    expect(result.reason).toContain('trufflehog');
    expect(result.metadata).toMatchObject({ licence: 'AGPL-3.0-only', invocation: 'external-binary' });
  });

  it('runs the installed binary offline by default and redacts the raw detection', async () => {
    const payload = JSON.stringify({
      DetectorName: 'Fixture',
      Verified: false,
      Raw: RAW,
      ExtraData: { echoed: RAW },
      SourceMetadata: { Data: { Filesystem: { file: 'app.env', line: 2 } } },
    });
    const { binary, argsFile } = stubBinary(payload);
    const result = await new TruffleHogScanner({ binary }).run({
      type: 'codebase',
      identifier: tmpdir(),
    });
    expect(result.status).toBe('completed');
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]?.evidence).not.toContain(RAW);
    expect(JSON.stringify(result)).not.toContain(RAW);
    expect(result.metadata).toMatchObject({
      licence: 'AGPL-3.0-only',
      invocation: 'external-binary',
      verification: 'disabled-by-default',
    });
    const args = readFileSync(argsFile, 'utf8');
    expect(args).toContain('--no-verification');
    expect(args).toContain('--no-update');
  });
});
