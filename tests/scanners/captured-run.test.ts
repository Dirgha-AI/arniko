/**
 * Each adapter's whole run path, driven against its real captured output.
 *
 * `parsers.test.ts` checks the parsers; this file checks everything around
 * them: the install probe, the CLI invocation, the exit-code handling and the
 * skip/fail policy. The binary each test spawns is a stub that replays the
 * captured bytes in `tests/fixtures/output/<tool>/`, so the assertions hold on a
 * CI machine with no scanners installed and the bytes are still the real tool's.
 *
 * A stub that exits non-zero must produce `failed` with no findings: a scanner
 * that did not finish must never read as a clean one.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { TOOL_VERSIONS } from '../../src/scanners/versions.js';
import { chmodSync, mkdtempSync, readFileSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

const captured = (path: string): string =>
  readFileSync(new URL(`../fixtures/output/${path}`, import.meta.url), 'utf8');

let binDir: string;

/**
 * Writes a stub that answers the version probe, then replays `payload` on
 * stdout (or into the file named after `--report-path`).
 */
function replayStub(
  name: string,
  options: {
    versionArgs?: string[];
    versionOutput?: string;
    payload?: string;
    reportFile?: boolean;
    exitCode?: number;
    /**
     * Answer only an invocation whose argv names this, and report an empty run
     * otherwise. The default rule set is more than one pack, so the adapter runs
     * the engine once per pack; without this a single captured report would be
     * replayed once per pack and the count below would measure that instead.
     */
    answerFor?: string;
    /** Append the scanner argv to this file, one argument per line. */
    argvFile?: string;
  }
): string {
  const bin = join(binDir, name);
  const versionCheck = (options.versionArgs ?? ['--version'])
    .map((arg) => `[ "$1" = "${arg}" ]`)
    .join(' || ');
  const body = options.reportFile
    ? `for a in "$@"; do
  if [ "$prev" = "--report-path" ]; then out="$a"; fi
  prev="$a"
done
[ -n "$out" ] && cat > "$out" <<'PAYLOAD'
${options.payload ?? ''}
PAYLOAD
exit ${options.exitCode ?? 0}`
    : `cat <<'PAYLOAD'
${options.payload ?? ''}
PAYLOAD
exit ${options.exitCode ?? 0}`;

  const gate = options.answerFor
    ? `case "$*" in
  *"${options.answerFor}"*) ;;
  *) printf '{"results":[],"errors":[],"paths":{"scanned":[]}}'; exit 0 ;;
esac
`
    : '';
  const captureArgs = options.argvFile
    ? `for a in "$@"; do printf '%s\\n' "$a" >> "${options.argvFile}"; done
`
    : '';
  const tool = Object.keys(TOOL_VERSIONS).find((id) => name === id || name.startsWith(`${id}-`));
  const defaultVersion = tool ? (TOOL_VERSIONS[tool]?.min ?? 'stub 0.0.0') : 'stub 0.0.0';
  writeFileSync(
    bin,
    `#!/bin/sh
prev=""
out=""
if ${versionCheck || 'false'}; then echo "${options.versionOutput ?? defaultVersion}"; exit 0; fi
${captureArgs}${gate}${body}
`
  );
  chmodSync(bin, 0o755);
  return bin;
}

beforeAll(() => {
  binDir = mkdtempSync(join(tmpdir(), 'arniko-replay-bins-'));
});

describe('opengrep run path (captured output replayed through a stub binary)', () => {
  it('runs, parses and standardises the real capture', async () => {
    const bin = replayStub('opengrep', { payload: captured('opengrep/opengrep.json'), answerFor: 'rules/first-party' });
    const { OpenGrepScanner } = await import('../../src/scanners/opengrep.js');
    const result = await new OpenGrepScanner({ binary: bin }).run({
      type: 'codebase',
      identifier: 'tests/fixtures/scan',
    });

    expect(result.status).toBe('completed');
    expect(result.findings.length).toBe(5);
    expect(result.findings[3]?.location).toMatchObject({
      file: 'tests/fixtures/scan/app/vulnerable.py',
      line: 20,
    });
  });

  it('reports a non-zero exit as failed, not as a clean scan', async () => {
    const bin = replayStub('opengrep-failing', { payload: '{}', exitCode: 2, answerFor: 'rules/first-party' });
    const { OpenGrepScanner } = await import('../../src/scanners/opengrep.js');
    const result = await new OpenGrepScanner({ binary: bin }).run({
      type: 'codebase',
      identifier: 'tests/fixtures/scan',
    });

    expect(result.status).toBe('failed');
    expect(result.findings).toEqual([]);
    // Failures carry their reason; the wrapper's own classification says why.
    expect(result.error ?? result.reason).toContain('exited with code 2');
    expect(result.failureKind).toBe('exit_nonzero');
  });
});

describe('bandit run path (captured output replayed through a stub binary)', () => {
  it('runs, parses and standardises the real capture', async () => {
    const bin = replayStub('bandit', { payload: captured('bandit/bandit.json'), exitCode: 1 });
    const { BanditScanner } = await import('../../src/scanners/bandit.js');
    const result = await new BanditScanner({ binary: bin }).run({
      type: 'codebase',
      identifier: 'tests/fixtures/scan',
    });

    expect(result.status).toBe('completed');
    expect(result.findings.length).toBe(7);
    expect(result.findings.map((f) => f.metadata?.['testId'])).toContain('B602');
  });
});

describe('trivy run path (captured output replayed through a stub binary)', () => {
  it('runs, parses and standardises the real capture', async () => {
    const bin = replayStub('trivy', { payload: captured('trivy/trivy.json') });
    const { TrivyScanner } = await import('../../src/scanners/trivy.js');
    const result = await new TrivyScanner({ binary: bin }).run({
      type: 'codebase',
      identifier: 'tests/fixtures/scan',
    });

    expect(result.status).toBe('completed');
    expect(result.findings.length).toBe(18);
    expect(result.findings.some((f) => f.severity === 'critical')).toBe(true);
  });
});

describe('betterleaks run path (captured report replayed through a stub binary)', () => {
  it('runs, reads the report file and standardises the real capture', async () => {
    const bin = replayStub('betterleaks', {
      versionArgs: ['version'],
      // betterleaks' own install probe only accepts a semver or the tool name.
      versionOutput: '1.10.1',
      payload: captured('betterleaks/betterleaks.json'),
      reportFile: true,
    });
    const { BetterLeaksScanner } = await import('../../src/scanners/betterleaks.js');
    const result = await new BetterLeaksScanner({ binary: bin }).run({
      type: 'codebase',
      identifier: 'tests/fixtures/scan',
    });

    expect(result.status).toBe('completed');
    // Four findings from five captured entries: the base64 decode of the PEM
    // block is the same secret at the same line and is dropped.
    expect(result.findings.length).toBe(4);
    expect(result.findings.map((f) => f.severity)).toContain('low');
    expect(JSON.stringify(result.findings)).not.toContain('Zx9Kq2LmP4Rt7Vw1Yb3Nc6Hd8Jf5Gs0Aa2Bd4Ce');
  });
});

describe('bearer run path (captured output replayed through a stub binary)', () => {
  it('runs, parses and standardises the real capture', async () => {
    const bin = replayStub('bearer', { versionArgs: ['version'], payload: captured('bearer/bearer.json') });
    const { BearerScanner } = await import('../../src/scanners/bearer.js');
    const result = await new BearerScanner({ binary: bin }).run({
      type: 'codebase',
      identifier: 'tests/fixtures/scan',
    });

    expect(result.status).toBe('completed');
    expect(result.findings.length).toBe(5);
    expect(result.findings.map((f) => f.cwe)).toContain('CWE-89');
    expect(result.findings.every((f) => f.severity === 'critical')).toBe(true);
  });
});

describe('trufflehog run path (captured output replayed through a stub binary)', () => {
  it('runs, parses and standardises the real capture', async () => {
    const bin = replayStub('trufflehog', { payload: captured('trufflehog/trufflehog.jsonl') });
    const { TruffleHogScanner } = await import('../../src/scanners/trufflehog.js');
    const result = await new TruffleHogScanner({ binary: bin }).run({
      type: 'codebase',
      identifier: 'tests/fixtures/scan',
    });

    expect(result.status).toBe('completed');
    expect(result.findings.length).toBe(1);
    expect(result.findings[0]?.metadata?.['detectorName']).toBe('Stripe');
  });

  it('never asks TruffleHog to verify a discovered credential', async () => {
    const argvFile = join(binDir, 'trufflehog-argv.txt');
    const bin = replayStub('trufflehog-argv', {
      payload: captured('trufflehog/trufflehog.jsonl'),
      argvFile,
    });
    const { TruffleHogScanner } = await import('../../src/scanners/trufflehog.js');
    await new TruffleHogScanner({ binary: bin }).run({
      type: 'codebase',
      identifier: 'tests/fixtures/scan',
    });

    const argv = readFileSync(argvFile, 'utf8')
      .split(/\r?\n/)
      .filter((line) => line.length > 0);
    expect(argv).toContain('--no-verification');
  });
});

describe('checkov run path (captured output replayed through a stub binary)', () => {
  it('runs, parses and standardises the real capture', async () => {
    const bin = replayStub('checkov', { payload: captured('checkov/checkov.json') });
    const { CheckovScanner } = await import('../../src/scanners/checkov.js');
    const result = await new CheckovScanner({ binary: bin }).run({
      type: 'codebase',
      identifier: 'tests/fixtures/scan',
    });

    expect(result.status).toBe('completed');
    expect(result.findings.length).toBe(14);
    expect(result.findings[0]).toMatchObject({ tool: 'checkov', severity: 'medium' });
  });
});

describe('grype run path (captured output replayed through a stub binary)', () => {
  it('runs, parses and standardises the real capture', async () => {
    const bin = replayStub('grype', { versionArgs: ['version'], payload: captured('grype/grype.json') });
    const { GrypeScanner } = await import('../../src/scanners/grype.js');
    const result = await new GrypeScanner({ binary: bin }).run({
      type: 'codebase',
      identifier: 'tests/fixtures/scan-deps',
    });

    expect(result.status).toBe('completed');
    expect(result.findings.length).toBe(7);
    expect(result.findings.map((f) => f.id)).toContain('GHSA-xvch-5gv4-984h');
  });
});
