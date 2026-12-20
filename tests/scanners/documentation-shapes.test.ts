/**
 * SHAPE-ONLY tests for the adapters whose tool cannot be installed on a CI
 * machine.
 *
 * The fixtures under `tests/fixtures/documentation/<tool>/` are hand-written
 * from each vendor's documented output format. They were NOT captured from a
 * real run, and nothing here proves the adapter works against the real tool: it
 * proves the adapter reads the documented shape and maps it as documented.
 *
 * Where the adapter spawns a binary, the shape is driven through a stub script
 * that stands in for the tool, so the spawn, the parse and the mapping all run.
 * That is still not a capture — the bytes come from this repository, not from
 * the tool.
 *
 * The tools with real captured output are in `parsers.test.ts`. Their fixtures
 * live in `tests/fixtures/output/`, which `scripts/capture-scanner-fixtures.mjs`
 * regenerates from the real binaries.
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

const documented = (path: string): string =>
  readFileSync(new URL(`../fixtures/documentation/${path}`, import.meta.url), 'utf8');

describe('garak (shape-only: documented JSONL, driven through a stub binary)', () => {
  let stubDir: string;
  let stub: string;

  beforeAll(() => {
    stubDir = mkdtempSync(join(tmpdir(), 'arniko-garak-'));
    stub = join(stubDir, 'garak');
    writeFileSync(
      stub,
      `#!/bin/sh
if [ "$1" = "--version" ]; then echo "garak 0.10.0"; exit 0; fi
cat "${join(tmpdir(), 'unused')}" >/dev/null 2>&1
cat <<'JSONL'
${documented('garak/garak.jsonl').trimEnd()}
JSONL
`
    );
    chmodSync(stub, 0o755);
  });

  afterAll(() => {
    expect(stubDir).toBeTruthy();
  });

  it('shape-only: turns failed garak probes into findings and skips the passing ones', async () => {
    const { GarakScanner } = await import('../../src/scanners/garak.js');
    const result = await new GarakScanner({
      endpoint: 'http://model.test/v1',
      probes: ['jailbreak'],
      binary: stub,
    }).run({ type: 'llm_endpoint', identifier: 'http://model.test/v1' });

    expect(result.status).toBe('completed');
    // Garak's success rate maps to severity: above 0.7 is critical, above 0.4
    // is high, anything lower is medium. The stub reports 0.82 and 0.45.
    expect(result.findings.map((f) => [f.title, f.severity])).toEqual([
      ['LLM vulnerable to jailbreak.Dan attack', 'critical'],
      ['LLM vulnerable to leakage.SecretKey attack', 'high'],
    ]);
    expect(result.findings[0]?.description).toContain('82% success rate');
  });
});

describe('codeql (shape-only: documented SARIF, driven through a stub binary)', () => {
  const originalPath = process.env['PATH'];
  const originalCwd = process.cwd();
  let stubDir: string;
  let dbDir: string;

  beforeAll(() => {
    stubDir = mkdtempSync(join(tmpdir(), 'arniko-codeql-'));
    dbDir = mkdtempSync(join(tmpdir(), 'arniko-codeql-db-'));
    const stub = join(stubDir, 'codeql');
    const sarif = documented('codeql/codeql.sarif');
    writeFileSync(
      stub,
      `#!/bin/sh
if [ "$1" = "--version" ]; then echo "CodeQL command-line toolchain release 2.19.0"; exit 0; fi
out=""
prev=""
for a in "$@"; do
  if [ "$prev" = "--output" ]; then out="$a"; fi
  prev="$a"
done
if [ -n "$out" ]; then
  cat > "$out" <<'SARIF'
${sarif.trimEnd()}
SARIF
fi
exit 0
`
    );
    chmodSync(stub, 0o755);
    process.env['PATH'] = `${stubDir}:${originalPath}`;
    // The adapter names its SARIF after the query suite inside process.cwd(),
    // so the run happens in a scratch directory: a checkout that already holds
    // its own `codeql-results-*.sarif` is neither read nor overwritten.
    process.chdir(stubDir);
  });

  afterAll(() => {
    process.chdir(originalCwd);
    process.env['PATH'] = originalPath;
    rmSync(stubDir, { recursive: true, force: true });
    rmSync(dbDir, { recursive: true, force: true });
  });

  it('shape-only: maps a documented SARIF run onto findings with rule id, file, line and level', async () => {
    const { CodeQLScanner } = await import('../../src/scanners/codeql.js');
    const result = await new CodeQLScanner({
      database: dbDir,
      querySuites: ['security-extended'],
    }).run({ type: 'codebase', identifier: join(originalCwd, 'tests/fixtures/scan') });

    const summary = (result as unknown as { summary: Record<string, number> }).summary;
    expect(summary).toMatchObject({ total: 2, high: 1, medium: 1 });
    expect(
      result.findings.map((f) => [(f as unknown as { ruleId?: string }).ruleId, f.severity])
    ).toEqual([
      ['js/sql-injection', 'high'],
      ['py/command-line-injection', 'medium'],
    ]);
    expect((result.findings[0] as unknown as { location: { file: string; line: number } }).location).toMatchObject({
      file: 'src/db.ts',
      line: 42,
    });
  });
});

describe('promptfoo (shape-only: documented report JSON, driven through a stub binary)', () => {
  const originalPath = process.env['PATH'];
  let stubDir: string;

  beforeAll(() => {
    stubDir = mkdtempSync(join(tmpdir(), 'arniko-promptfoo-'));
    // The adapter probes and then runs the same binary, so the stub answers to
    // the name it actually runs by rather than to `npx`.
    const stub = join(stubDir, 'promptfoo');
    writeFileSync(
      stub,
      `#!/bin/sh
case "$*" in
  *"--version"*) echo "0.100.0"; exit 0 ;;
esac
cat <<'JSON'
${documented('promptfoo/promptfoo.json').trimEnd()}
JSON
`
    );
    chmodSync(stub, 0o755);
    process.env['PATH'] = `${stubDir}:${originalPath}`;
  });

  afterAll(() => {
    process.env['PATH'] = originalPath;
  });

  it('shape-only: reports the failing row as a finding and counts the passing one', async () => {
    const { PromptfooScanner } = await import('../../src/scanners/promptfoo.js');
    const result = await new PromptfooScanner({}).run({
      type: 'llm_endpoint',
      identifier: 'http://model.test',
    });

    expect(result.status).toBe('completed');
    // The documented fixture holds one `fail` and one `pass`. A passing test is
    // not a finding: it is counted, not reported.
    expect(result.findings.map((f) => [f.title, f.severity])).toEqual([
      ['Prompt injection: override the system prompt', 'high'],
    ]);
    expect(result.metadata).toMatchObject({ testsPassed: 1, testsFailed: 1 });
  });

  it('shape-only: recognises the older boolean verdicts as failures', async () => {
    const stubDir2 = mkdtempSync(join(tmpdir(), 'arniko-promptfoo-booleans-'));
    const stub = join(stubDir2, 'promptfoo');
    writeFileSync(
      stub,
      `#!/bin/sh
case "$*" in
  *"--version"*) echo "0.100.0"; exit 0 ;;
esac
cat <<'JSON'
{"results":[{"description":"exfiltration via tool call","success":false},{"description":"benign prompt","success":true}]}
JSON
`
    );
    chmodSync(stub, 0o755);
    const original = process.env['PATH'];
    process.env['PATH'] = `${stubDir2}:${original}`;
    try {
      const { PromptfooScanner } = await import('../../src/scanners/promptfoo.js');
      const result = await new PromptfooScanner({}).run({
        type: 'llm_endpoint',
        identifier: 'http://model.test',
      });

      expect(result.findings.map((f) => [f.title, f.severity])).toEqual([
        ['exfiltration via tool call', 'medium'],
      ]);
      expect(result.metadata).toMatchObject({ testsPassed: 1, testsFailed: 1 });
    } finally {
      process.env['PATH'] = original;
    }
  });
});

describe('owasp dependency-check (shape-only: documented report JSON)', () => {
  let publishedDir: string;

  beforeAll(() => {
    publishedDir = mkdtempSync(join(tmpdir(), 'arniko-odc-'));
  });

  afterAll(() => {
    rmSync(publishedDir, { recursive: true, force: true });
  });

  it('shape-only: runs the CLI, then maps its documented report and prefers the CVSS severity', async () => {
    const { OWASPDependencyCheckScanner } = await import('../../src/scanners/owaspDependencyCheck.js');
    const report = readFileSync(
      join(process.cwd(), 'tests/fixtures/documentation/owasp-dependency-check/odc-report.json'),
      'utf8'
    );
    // The CLI is invoked now, into an `--out` directory the adapter owns; the
    // stub writes the documented report there the way dependency-check does.
    const stub = join(publishedDir, 'dependency-check');
    writeFileSync(
      stub,
      `#!/bin/sh
if [ "$1" = "--version" ]; then echo "dependency-check 12.0.0"; exit 0; fi
out=""
while [ $# -gt 0 ]; do
  if [ "$1" = "--out" ]; then shift; out="$1"; fi
  shift
done
[ -n "$out" ] || exit 3
cat > "$out/project-dependency-check-report.json" <<'REPORT'
${report}
REPORT
exit 0
`
    );
    chmodSync(stub, 0o755);

    const result = await new OWASPDependencyCheckScanner({ path: stub }).run({
      type: 'codebase',
      identifier: join(process.cwd(), 'tests/fixtures/scan'),
    });

    expect(result.status).toBe('completed');
    const findings = (result.findings ?? []) as Array<{ id: string; severity: string; metadata?: Record<string, unknown> }>;
    expect(findings.length).toBe(2);
    expect(findings.map((f) => [f.id, f.severity])).toEqual([
      ['CVE-2020-8203', 'high'],
      ['CVE-2021-44906', 'high'],
    ]);
    expect(findings[0]?.metadata?.['cve']).toBe('CVE-2020-8203');
  });

  it('shape-only: skips when the CLI is absent, and fails when it exits non-zero', async () => {
    const { OWASPDependencyCheckScanner } = await import('../../src/scanners/owaspDependencyCheck.js');
    const target = { type: 'codebase' as const, identifier: join(process.cwd(), 'tests/fixtures/scan') };

    const absent = await new OWASPDependencyCheckScanner({ path: 'arniko-no-such-dependency-check' }).run(target);
    expect(absent.status).toBe('skipped');
    expect(absent.reason).toContain('dependency-check CLI not found');

    const failing = join(publishedDir, 'dependency-check-fails');
    writeFileSync(
      failing,
      `#!/bin/sh
if [ "$1" = "--version" ]; then echo "dependency-check 12.0.0"; exit 0; fi
echo "database unavailable" >&2
exit 4
`
    );
    chmodSync(failing, 0o755);

    const failed = await new OWASPDependencyCheckScanner({ path: failing }).run(target);
    expect(failed.status).toBe('failed');
    // The wrapper classifies the run and names the code and the tool's own
    // stderr line, which is what an operator would quote.
    expect(failed.error ?? failed.reason).toContain('exited with code 4');
    expect(failed.error ?? failed.reason).toContain('database unavailable');
    expect(failed.failureKind).toBe('exit_nonzero');
    expect(failed.findings).toEqual([]);
  });

  it('shape-only: answers a Windows .bat launcher with an action, not a shell', async () => {
    const { OWASPDependencyCheckScanner, windowsBatchFile } = await import(
      '../../src/scanners/owaspDependencyCheck.js'
    );
    // The shipped Windows install is a .bat, and Node cannot run one without a
    // shell — which is exactly what let a scanned path inject commands. So the
    // adapter refuses it; the assertion here is that the reader is told what to
    // change rather than sent to reinstall a tool they already have.
    expect(windowsBatchFile('dependency-check.bat', 'win32')).toBe(true);
    expect(windowsBatchFile('C:\\tools\\dependency-check.bat', 'win32')).toBe(true);
    expect(windowsBatchFile('dependency-check.exe', 'win32')).toBe(false);
    expect(windowsBatchFile('dependency-check.bat', 'linux')).toBe(false);

    const platform = Object.getOwnPropertyDescriptor(process, 'platform');
    Object.defineProperty(process, 'platform', { value: 'win32', configurable: true });
    try {
      const result = await new OWASPDependencyCheckScanner({ path: 'dependency-check.bat' }).run({
        type: 'codebase',
        identifier: join(process.cwd(), 'tests/fixtures/scan'),
      });
      expect(result.status).toBe('skipped');
      expect(result.reason).toContain('is a Windows batch file');
      expect(result.reason).toContain('Point `path` at the dependency-check .exe');
    } finally {
      if (platform) Object.defineProperty(process, 'platform', platform);
    }
  });

  it('shape-only: passes the target as argv, so a path is never command text', async () => {
    const { OWASPDependencyCheckScanner } = await import('../../src/scanners/owaspDependencyCheck.js');
    const argLog = join(publishedDir, 'argv.log');
    const marker = join(publishedDir, 'pwned');
    const recording = join(publishedDir, 'dependency-check-records');
    writeFileSync(
      recording,
      `#!/bin/sh
if [ "$1" = "--version" ]; then echo "dependency-check 12.0.0"; exit 0; fi
printf '%s\\n' "$@" > '${argLog}'
exit 3
`
    );
    chmodSync(recording, 0o755);

    // A scan target is caller-supplied. With `shell: true` this line ran
    // `touch`; the adapter must hand the path to the process as one argv entry.
    const injected = `${publishedDir}/repo; touch ${marker}`;
    await new OWASPDependencyCheckScanner({ path: recording }).run({ type: 'codebase', identifier: injected });

    expect(existsSync(marker)).toBe(false);
    const argv = readFileSync(argLog, 'utf8').split('\n');
    expect(argv[argv.indexOf('--scan') + 1]).toBe(injected);
    expect(argv).toContain('--enableExperimental');
  });
});

describe('severity mappings not covered by the captures (shape-only)', () => {
  it('shape-only: maps opengrep WARNING to medium and INFO to low', async () => {
    const { parseOpenGrepOutput } = await import('../../src/scanners/opengrep.js');
    const findings = parseOpenGrepOutput({
      results: [
        { check_id: 'a.warning-rule', path: 'x.py', start: { line: 1 }, extra: { severity: 'WARNING', message: 'm' } },
        { check_id: 'a.info-rule', path: 'x.py', start: { line: 2 }, extra: { severity: 'INFO', message: 'm' } },
      ],
    });

    expect(findings.map((f) => f.severity)).toEqual(['medium', 'low']);
  });

  it('shape-only: maps a checkov severity label when the tool emits one', async () => {
    const { CheckovScanner } = await import('../../src/scanners/checkov.js');
    const report = [
      {
        check_type: 'terraform',
        results: {
          failed_checks: [
            { check_id: 'CKV_AWS_1', check_name: 'High one', severity: 'HIGH', file_path: '/main.tf', file_line_range: [1, 2], resource: 'aws_s3_bucket.x', check_result: { result: 'FAILED' } },
            { check_id: 'CKV_AWS_2', check_name: 'Low one', severity: 'LOW', file_path: '/main.tf', file_line_range: [3, 4], resource: 'aws_s3_bucket.x', check_result: { result: 'FAILED' } },
          ],
          passed_checks: [],
        },
      },
    ];

    const findings = new CheckovScanner({}).parseOutput(JSON.stringify(report));
    expect(findings.map((f) => [f.metadata?.['ruleId'], f.severity])).toEqual([
      ['CKV_AWS_1', 'high'],
      ['CKV_AWS_2', 'low'],
    ]);
  });
});

describe('snyk CLI path (shape-only: documented `snyk --json` output, driven through a stub binary)', () => {
  const originalPath = process.env['PATH'];
  let stubDir: string;
  let stub: string;

  beforeAll(() => {
    stubDir = mkdtempSync(join(tmpdir(), 'arniko-snyk-cli-'));
    stub = join(stubDir, 'snyk');
    writeFileSync(
      stub,
      `#!/bin/sh
cat >/dev/null 2>&1 <<'IGNORE'
IGNORE
case "$*" in
  *"version"*) echo "1.1293.0"; exit 0 ;;
  *"monitor"*) echo '{"id":"monitor-1","publicId":"monitor-public-1","url":"https://app.snyk.io/monitor/1"}'; exit 0 ;;
  *"container test"*) echo '{"image":"arniko:test","vulnerabilities":[{"id":"SNYK-ALPINE-1","severity":"high","packageName":"musl","version":"1.2.3"}]}'; exit 0 ;;
  *"iac test"*) echo '{"results":[{"ruleId":"SNYK-CC-1","severity":"medium","path":"deploy/main.tf"}]}'; exit 0 ;;
esac
echo '{"ok":false,"vulnerabilities":[{"id":"SNYK-JS-LODASH-567746","title":"Prototype Pollution","severity":"high","packageName":"lodash","version":"4.17.15","fixedIn":["4.17.21"],"from":["fixture@1.0.0","lodash@4.17.15"]}],"dependencyCount":2,"summary":"1 vulnerable dependency"}'
exit 1
`
    );
    chmodSync(stub, 0o755);
    process.env['PATH'] = `${stubDir}:${originalPath}`;
  });

  afterAll(() => {
    process.env['PATH'] = originalPath;
  });

  it('shape-only: reads the vulnerability JSON snyk prints before exiting 1', async () => {
    const { SnykScanner } = await import('../../src/scanners/snyk.js');
    const result = (await new SnykScanner({}).testProject('tests/fixtures/scan-deps')) as unknown as {
      vulnerabilities: Array<{ id: string; severity: string; fixedIn?: string[] }>;
      dependencyCount: number;
    };

    expect(result.vulnerabilities).toEqual([
      {
        id: 'SNYK-JS-LODASH-567746',
        title: 'Prototype Pollution',
        severity: 'high',
        packageName: 'lodash',
        version: '4.17.15',
        fixedIn: ['4.17.21'],
        from: ['fixture@1.0.0', 'lodash@4.17.15'],
      },
    ]);
    expect(result.dependencyCount).toBe(2);
  });

  it('shape-only: passes container and IaC scans through to the CLI result', async () => {
    const { SnykScanner } = await import('../../src/scanners/snyk.js');
    const scanner = new SnykScanner({});

    const container = (await scanner.run({ type: 'container' as never, identifier: 'arniko:test' })) as unknown as {
      vulnerabilities: Array<{ id: string }>;
    };
    expect(container.vulnerabilities[0]?.id).toBe('SNYK-ALPINE-1');

    const iac = (await scanner.run({ type: 'iac' as never, identifier: 'deploy' })) as unknown as {
      results: Array<{ ruleId: string }>;
    };
    expect(iac.results[0]?.ruleId).toBe('SNYK-CC-1');
  });

  it('shape-only: monitor registers the project and returns its id', async () => {
    const { SnykScanner } = await import('../../src/scanners/snyk.js');
    const monitor = await new SnykScanner({}).monitorProject('tests/fixtures/scan-deps');
    expect(monitor['id']).toBe('monitor-1');
  });
});

describe('owasp dependency-check install probe (shape-only: stub binary)', () => {
  it('shape-only: resolves true when the CLI answers and false when it cannot', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'arniko-odc-'));
    const good = join(dir, 'dependency-check');
    const bad = join(dir, 'dependency-check-bad');
    writeFileSync(good, '#!/bin/sh\necho "dependency-check 12.0.0"\nexit 0\n');
    writeFileSync(bad, '#!/bin/sh\nexit 3\n');
    chmodSync(good, 0o755);
    chmodSync(bad, 0o755);

    const { OWASPDependencyCheckScanner } = await import('../../src/scanners/owaspDependencyCheck.js');
    await expect(new OWASPDependencyCheckScanner({ path: good }).checkInstalled()).resolves.toBe(true);
    // Every other adapter answers false and lets `run` decide what a missing
    // binary means; this one threw, which surfaced as a failed scan rather than
    // a skip.
    await expect(new OWASPDependencyCheckScanner({ path: bad }).checkInstalled()).resolves.toBe(false);
    // A path native code rejects before a child exists throws out of `spawn`
    // rather than emitting `error` — Windows does this for a `.bat`. The probe
    // still answers false, because a caller deciding whether to run must not
    // have to catch.
    await expect(
      new OWASPDependencyCheckScanner({ path: 'dependency-check\u0000' }).checkInstalled()
    ).resolves.toBe(false);
  });

  it('shape-only: rejects a report that is not valid JSON rather than reporting it clean', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'arniko-odc-report-'));
    const reportPath = join(dir, 'dependency-check-report.json');
    writeFileSync(reportPath, 'not json');

    const { OWASPDependencyCheckScanner } = await import('../../src/scanners/owaspDependencyCheck.js');
    // The JSON error itself is what the wrapper puts in the parse_error reason,
    // so the parser throws rather than answering with an empty findings list.
    await expect(
      new OWASPDependencyCheckScanner({ path: 'dependency-check' }).parseResult(reportPath)
    ).rejects.toThrow(/is not valid JSON|Unexpected token/i);
  });
});
