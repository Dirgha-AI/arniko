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

describe('trufflehog target classification and argument safety', () => {
  it('only treats docker:// as a Docker image and supplies the --image flag', async () => {
    const scanner = new TruffleHogScanner({});
    const args = (scanner as unknown as { scanArguments(target: string): string[] }).scanArguments(
      'docker://alpine:3.19'
    );
    expect(args[0]).toBe('docker');
    expect(args).toContain('--image=alpine:3.19');
  });

  it('does not classify a path containing the word docker as a Docker target', async () => {
    const scanner = new TruffleHogScanner({});
    const args = (scanner as unknown as { scanArguments(target: string): string[] }).scanArguments('./docker/app');
    expect(args[0]).toBe('filesystem');
    expect(args.slice(-2)).toEqual(['--', './docker/app']);
  });

  it('ends flag parsing before a target that starts with a dash', async () => {
    const scanner = new TruffleHogScanner({});
    const args = (scanner as unknown as { scanArguments(target: string): string[] }).scanArguments('--only-verified');
    expect(args.slice(-2)).toEqual(['--', '--only-verified']);
  });

  it('does not turn a path such as repo.gitlab into a file:// git URL', async () => {
    const scanner = new TruffleHogScanner({});
    const args = (scanner as unknown as { scanArguments(target: string): string[] }).scanArguments('repo.gitlab/app');
    expect(args[0]).toBe('filesystem');
  });

  it('builds a proper file URL for a .git directory', async () => {
    const scanner = new TruffleHogScanner({});
    const args = (scanner as unknown as { scanArguments(target: string): string[] }).scanArguments('/tmp/repo.git');
    expect(args[0]).toBe('git');
    expect(args.slice(-2, -1)).toEqual(['--']);
    expect(args.at(-1)).toMatch(/^file:\/\/.*\/tmp\/repo\.git$/);
  });

  it('puts every option before -- and the target last, so --json is parsed as a flag', async () => {
    const scanner = new TruffleHogScanner({});
    for (const target of ['./some/tree', '--only-verified', '/tmp/repo.git', 'docker://alpine:3.19']) {
      const args = (scanner as unknown as { scanArguments(target: string): string[] }).scanArguments(target);
      const separator = args.indexOf('--');
      if (separator !== -1) {
        expect(separator, `${target}: "--" must be the second-to-last argument`).toBe(args.length - 2);
      }
      expect(args).toContain('--json');
      expect(args.indexOf('--json')).toBeLessThan(separator === -1 ? args.length : separator);
    }
  });
});

describe('trufflehog redaction does not leak secret characters', () => {
  it('masks the whole secret instead of revealing its first and last four characters', () => {
    const secret = 'abcd1234wxyz';
    const scanner = new TruffleHogScanner({});
    const findings = scanner.parseOutput(
      JSON.stringify({
        DetectorName: 'Fixture',
        Verified: false,
        Raw: secret,
        ExtraData: { echoed: secret },
        SourceMetadata: { Data: { Filesystem: { file: 'app.env', line: 1 } } },
      })
    );
    const serialized = JSON.stringify(findings);
    expect(serialized).not.toContain(secret);
    expect(serialized).not.toContain('abcd');
    expect(serialized).not.toContain('wxyz');
    expect(findings[0]?.evidence).toBe('[REDACTED]');
  });

  it('prefers the detector redaction when trufflehog supplies one', () => {
    const scanner = new TruffleHogScanner({});
    const findings = scanner.parseOutput(
      JSON.stringify({
        DetectorName: 'Fixture',
        Verified: false,
        Raw: 'abcd1234wxyz',
        Redacted: 'trufflehog-redacted',
        SourceMetadata: { Data: { Filesystem: { file: 'app.env', line: 1 } } },
      })
    );
    expect(findings[0]?.evidence).toBe('trufflehog-redacted');
  });

  it('scrubs RawV2 and structured data when Raw is empty', () => {
    const secret = 'v2secret' + '9876543210';
    const scanner = new TruffleHogScanner({});
    const findings = scanner.parseOutput(
      JSON.stringify({
        DetectorName: 'Fixture',
        Verified: false,
        RawV2: secret,
        ExtraData: { echoed: secret },
        StructuredData: { nested: { value: secret } },
        SourceMetadata: { Data: { Filesystem: { file: 'app.env', line: 1 } } },
      })
    );
    expect(JSON.stringify(findings)).not.toContain(secret);
  });
});
