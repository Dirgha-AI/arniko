import { chmodSync, mkdtempSync, readFileSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { beforeAll, describe, expect, it } from 'vitest';
import { sourceErrorsFromMetadata } from '../../src/scanners/executionErrors.js';
import { OpenGrepScanner } from '../../src/scanners/opengrep.js';

describe('opengrep timeout-threshold file handling', () => {
  let binDir: string;
  let rules: string;

  beforeAll(() => {
    binDir = mkdtempSync(join(tmpdir(), 'arniko-opengrep-threshold-'));
    rules = join(binDir, 'rules.yml');
    writeFileSync(rules, 'rules: []\n');
  });

  const runWithThreshold = async (value: number, payload = '{"results":[],"errors":[],"paths":{"scanned":["src/app.py"]}}') => {
    const binary = join(binDir, `opengrep-${String(value)}-${Math.random().toString(36).slice(2)}`);
    const argsFile = `${binary}.args`;
    writeFileSync(
      binary,
      `#!/bin/sh
if [ "$1" = "--version" ]; then echo "2.0.0"; exit 0; fi
for arg in "$@"; do echo "$arg" >> "${argsFile}"; done
cat <<'REPORT'
${payload}
REPORT
`
    );
    chmodSync(binary, 0o755);
    const result = await new OpenGrepScanner({ binary, rules: [rules], timeoutThreshold: value }).run({
      type: 'codebase',
      identifier: 'tests/fixtures/scan',
    });
    return { result, argv: readFileSync(argsFile, 'utf8').split('\n').filter(Boolean) };
  };

  it('passes the per-file rule timeout threshold to the engine', async () => {
    const { result, argv } = await runWithThreshold(2);
    expect(result.status).toBe('completed');
    expect(argv[argv.indexOf('--timeout-threshold') + 1]).toBe('2');
  });

  it('passes zero rather than accidentally enabling a skipping threshold', async () => {
    const { result, argv } = await runWithThreshold(0);
    expect(result.status).toBe('completed');
    expect(argv[argv.indexOf('--timeout-threshold') + 1]).toBe('0');
  });

  it('rejects invalid thresholds before probing the engine', async () => {
    for (const timeoutThreshold of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, Number.MAX_SAFE_INTEGER + 1]) {
      const result = await new OpenGrepScanner({
        binary: '/no/engine/should/be/probed',
        rules: [rules],
        timeoutThreshold,
      }).run({ type: 'codebase', identifier: 'tests/fixtures/scan' });
      expect(result.status, String(timeoutThreshold)).toBe('failed');
      expect(result.failureKind, String(timeoutThreshold)).toBe('internal');
      expect(result.error ?? result.reason, String(timeoutThreshold)).toContain(
        'timeoutThreshold (--timeout-threshold) must be a non-negative safe integer'
      );
    }
  });

  it('keeps recoverable per-file warnings and findings, including at zero', async () => {
    const payload = JSON.stringify({
      results: [
        {
          check_id: 'timeout-threshold-test',
          path: 'app.py',
          start: { line: 1 },
          extra: { message: 'reported finding', severity: 'ERROR' },
        },
      ],
      errors: [{ level: 'warn', type: 'Timeout', message: 'other.py: one rule exceeded the per-file timeout' }],
      paths: { scanned: ['app.py'] },
    });
    const { result, argv } = await runWithThreshold(0, payload);
    expect(argv[argv.indexOf('--timeout-threshold') + 1]).toBe('0');
    expect(result.status).toBe('completed');
    expect(result.findings).toHaveLength(1);
    expect(result.metadata?.ruleSources).toEqual([
      expect.objectContaining({
        warnings: [expect.objectContaining({
          reason: 'Timeout: other.py: one rule exceeded the per-file timeout', reasonCodes: ['Timeout'],
        })],
      }),
    ]);
    expect(sourceErrorsFromMetadata(result.metadata)).toEqual([]);
  });
});
