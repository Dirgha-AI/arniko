import { chmodSync, mkdtempSync, readFileSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { beforeAll, describe, expect, it } from 'vitest';
import { OpenGrepScanner } from '../../src/scanners/opengrep.js';

describe('opengrep engine memory budget', () => {
  let binDir: string;
  let rules: string;

  beforeAll(() => {
    binDir = mkdtempSync(join(tmpdir(), 'arniko-opengrep-memory-'));
    rules = join(binDir, 'rules.yml');
    writeFileSync(rules, 'rules: []\n');
  });

  const runWithMemory = async (value: number) => {
    const binary = join(binDir, `opengrep-${String(value)}`);
    const argsFile = `${binary}.args`;
    writeFileSync(
      binary,
      `#!/bin/sh
if [ "$1" = "--version" ]; then echo "2.0.0"; exit 0; fi
for arg in "$@"; do echo "$arg" >> "${argsFile}"; done
echo '{"results":[],"errors":[],"paths":{"scanned":["src/app.py"]}}'
`
    );
    chmodSync(binary, 0o755);
    const result = await new OpenGrepScanner({ binary, rules: [rules], maxMemoryMb: value }).run({
      type: 'codebase',
      identifier: 'tests/fixtures/scan',
    });
    return { result, argv: readFileSync(argsFile, 'utf8').split('\n').filter(Boolean) };
  };

  it('passes the MiB budget to --max-memory without converting its unit', async () => {
    const { result, argv } = await runWithMemory(512);
    expect(result.status).toBe('completed');
    const index = argv.indexOf('--max-memory');
    expect(index).toBeGreaterThanOrEqual(0);
    expect(argv.slice(index, index + 2)).toEqual(['--max-memory', '512']);
  });

  it('preserves the explicit zero value that disables the engine memory budget', async () => {
    const { result, argv } = await runWithMemory(0);
    expect(result.status).toBe('completed');
    const index = argv.indexOf('--max-memory');
    expect(index).toBeGreaterThanOrEqual(0);
    expect(argv.slice(index, index + 2)).toEqual(['--max-memory', '0']);
  });

  it('rejects invalid MiB values before probing the engine', async () => {
    for (const maxMemoryMb of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, Number.MAX_SAFE_INTEGER + 1]) {
      const result = await new OpenGrepScanner({
        binary: '/no/engine/should/be/probed',
        rules: [rules],
        maxMemoryMb,
      }).run({ type: 'codebase', identifier: 'tests/fixtures/scan' });
      expect(result.status, String(maxMemoryMb)).toBe('failed');
      expect(result.failureKind, String(maxMemoryMb)).toBe('internal');
      expect(result.error ?? result.reason, String(maxMemoryMb)).toContain(
        'maxMemoryMb (--max-memory) must be a non-negative safe integer'
      );
    }
  });
});
