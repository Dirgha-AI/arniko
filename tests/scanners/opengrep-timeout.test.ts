import { chmodSync, mkdtempSync, readFileSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { beforeAll, describe, expect, it } from 'vitest';
import { OpenGrepScanner } from '../../src/scanners/opengrep.js';

describe('opengrep native per-rule timeout', () => {
  let binDir: string;
  let rules: string;

  beforeAll(() => {
    binDir = mkdtempSync(join(tmpdir(), 'arniko-opengrep-timeout-'));
    rules = join(binDir, 'rules.yml');
    writeFileSync(rules, 'rules: []\n');
  });

  const runWithTimeout = async (value: number) => {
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
    const result = await new OpenGrepScanner({ binary, rules: [rules], timeoutSeconds: value }).run({
      type: 'codebase',
      identifier: 'tests/fixtures/scan',
    });
    return { result, argv: readFileSync(argsFile, 'utf8').split('\n').filter(Boolean) };
  };

  it('passes whole seconds to the per-rule --timeout option', async () => {
    const { result, argv } = await runWithTimeout(3);
    expect(result.status).toBe('completed');
    const index = argv.indexOf('--timeout');
    expect(index).toBeGreaterThanOrEqual(0);
    expect(argv[index + 1]).toBe('3');
  });

  it('preserves zero as the engine setting for no native per-rule clock', async () => {
    const { result, argv } = await runWithTimeout(0);
    expect(result.status).toBe('completed');
    const index = argv.indexOf('--timeout');
    expect(index).toBeGreaterThanOrEqual(0);
    expect(argv[index + 1]).toBe('0');
  });

  it('rejects invalid second values before probing the engine', async () => {
    for (const timeoutSeconds of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, Number.MAX_SAFE_INTEGER + 1]) {
      const result = await new OpenGrepScanner({
        binary: '/no/engine/should/be/probed',
        rules: [rules],
        timeoutSeconds,
      }).run({ type: 'codebase', identifier: 'tests/fixtures/scan' });
      expect(result.status, String(timeoutSeconds)).toBe('failed');
      expect(result.failureKind, String(timeoutSeconds)).toBe('internal');
      expect(result.error ?? result.reason, String(timeoutSeconds)).toContain(
        'timeoutSeconds (--timeout) must be a non-negative safe integer'
      );
    }
  });

  it('keeps the shorter whole-process deadline independent of the native clock', async () => {
    const binary = join(binDir, 'opengrep-slow');
    writeFileSync(
      binary,
      `#!/bin/sh
if [ "$1" = "--version" ]; then echo "2.0.0"; exit 0; fi
exec sleep 30
`
    );
    chmodSync(binary, 0o755);
    const result = await new OpenGrepScanner({ binary, rules: [rules], timeoutSeconds: 30, timeoutMs: 300 }).run({
      type: 'codebase',
      identifier: 'tests/fixtures/scan',
    });
    expect(result.status).toBe('failed');
    expect(result.failureKind).toBe('timeout');
  }, 20_000);
});
