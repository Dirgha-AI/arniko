/**
 * A report that names its own failures is not a clean report.
 *
 * bandit's `errors` was one instance of a shape three other adapters have:
 *
 * - checkov records unreadable files in `results.parsing_errors`, and exits 0
 *   unless `CHECKOV_PARSE_ERROR_FAIL` says otherwise (`checkov/common/output/
 *   report.py`, `get_exit_code`).
 * - a SARIF run says the same thing twice — `invocations[].executionSuccessful`
 *   (SARIF 2.1.0 §3.20.14) and error-level `toolExecutionNotifications`
 *   (§3.20.21) — and a query suite that exits 0 can still carry either.
 * - dependency-check lists files it could not analyse under
 *   `scanInfo.analysisExceptions` (`dependency-check.2.5.xsd`).
 *
 * Each of those, with no findings beside it, used to read as `completed` with
 * nothing found. The rule they now share is `failedForReportedErrors`: opinions
 * about what a tool could not do outrank the absence of results, and findings
 * that did arrive are kept.
 */

import { chmodSync, mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { CheckovScanner } from '../../src/scanners/checkov.js';
import { CodeQLScanner } from '../../src/scanners/codeql.js';
import { OWASPDependencyCheckScanner } from '../../src/scanners/owaspDependencyCheck.js';

/**
 * A stand-in tool: answers `--version`, then runs the shell body the test writes.
 *
 * The body reads its argv and writes the report where the real tool would, so the
 * adapter is exercised end to end through the shared wrapper rather than through
 * a parser called with a string.
 */
function stubTool(body: string): { bin: string; tree: string; dir: string } {
  const dir = mkdtempSync(join(tmpdir(), 'arniko-stub-'));
  const bin = join(dir, 'tool');
  writeFileSync(bin, `#!/bin/sh\nif [ "$1" = "--version" ]; then echo "stub 12.0.0"; exit 0; fi\n${body}`);
  chmodSync(bin, 0o755);
  const tree = join(dir, 'tree');
  mkdirSync(tree, { recursive: true });
  return { bin, tree, dir };
}

/** The value after a flag in the stub's argv, for the two file-report tools. */
const ARGV_VALUE = (flag: string): string => `out=""
prev=""
for a in "$@"; do
  if [ "$prev" = "${flag}" ]; then out="$a"; fi
  prev="$a"
done
if [ -z "$out" ]; then echo "stub: no ${flag} argument" >&2; exit 2; fi`;

function stdoutStub(payload: string): { bin: string; tree: string } {
  const { bin, tree } = stubTool(`cat <<'AR_NI_KO_REPORT'\n${payload}\nAR_NI_KO_REPORT\nexit 0`);
  return { bin, tree };
}

describe('checkov: a file it could not parse is not a clean framework', () => {
  const PARSING_ONLY = JSON.stringify([
    {
      check_type: 'terraform',
      results: { passed_checks: [], failed_checks: [], parsing_errors: ['/deploy/main.tf'] },
      summary: { passed: 0, failed: 0, skipped: 0, parsing_errors: 1 },
    },
  ]);

  it('fails on parsing errors with no failed checks, naming the file', async () => {
    const { bin, tree } = stdoutStub(PARSING_ONLY);
    const result = await new CheckovScanner({ binary: bin }).run({ type: 'codebase', identifier: tree });

    expect(result.status).toBe('failed');
    expect(result.failureKind).toBe('parse_error');
    expect(result.reason).toContain('deploy/main.tf');
    expect(result.reason).toContain('could not parse');
  });

  it('keeps the failed checks when parsing errors sit beside them', async () => {
    const mixed = JSON.stringify([
      {
        check_type: 'terraform',
        results: {
          passed_checks: [],
          failed_checks: [
            {
              check_id: 'CKV_AWS_18',
              check_name: 'Ensure S3 bucket logging is enabled',
              check_result: { result: 'FAILED' },
              file_path: '/main.tf',
              repo_file_path: 'main.tf',
              file_line_range: [4, 6],
              resource: 'aws_s3_bucket.b',
            },
          ],
          parsing_errors: ['/deploy/broken.tf'],
        },
        summary: { passed: 0, failed: 1, skipped: 0, parsing_errors: 1 },
      },
    ]);
    const { bin, tree } = stdoutStub(mixed);
    const result = await new CheckovScanner({ binary: bin }).run({ type: 'codebase', identifier: tree });

    expect(result.status).toBe('completed');
    expect(result.findings).toHaveLength(1);
    expect(result.metadata?.['parsingErrors']).toBe(1);
  });

  it('fails on a count with no paths, because a count is still a failure', async () => {
    const counted = JSON.stringify([
      {
        check_type: 'terraform',
        results: { passed_checks: [], failed_checks: [] },
        summary: { passed: 0, failed: 0, skipped: 0, parsing_errors: 2 },
      },
    ]);
    const { bin, tree } = stdoutStub(counted);
    const result = await new CheckovScanner({ binary: bin }).run({ type: 'codebase', identifier: tree });

    expect(result.status).toBe('failed');
    expect(result.reason).toContain('parsing error');
  });

  it('stays completed on a report with no parsing errors at all', async () => {
    const clean = JSON.stringify([
      {
        check_type: 'terraform',
        results: { passed_checks: [], failed_checks: [], parsing_errors: [] },
        summary: { passed: 0, failed: 0, skipped: 0, parsing_errors: 0 },
      },
    ]);
    const { bin, tree } = stdoutStub(clean);
    const result = await new CheckovScanner({ binary: bin }).run({ type: 'codebase', identifier: tree });

    expect(result.status).toBe('completed');
    expect(result.findings).toHaveLength(0);
  });
});

/** A codeql stand-in: the database step does nothing, the analyse step writes SARIF. */
function stubCodeQL(sarif: string): { bin: string; tree: string; dir: string } {
  const { bin, tree, dir } = stubTool(`if [ "$1" = "database" ]; then
  if [ "$2" = "create" ]; then exit 0; fi
  ${ARGV_VALUE('--output')}
  cat <<'AR_NI_KO_SARIF' > "$out"
${sarif}
AR_NI_KO_SARIF
  exit 0
fi
echo "stub: unexpected command" >&2
exit 2`);
  return { bin, tree, dir };
}

describe('codeql: a SARIF run that failed is not a run that found nothing', () => {
  const sarif = (runs: unknown): string => JSON.stringify({ runs: [runs] });

  it('fails when the invocation says it did not succeed', async () => {
    const { bin, tree, dir } = stubCodeQL(
      sarif({
        tool: { driver: { rules: [] } },
        results: [],
        invocations: [
          {
            executionSuccessful: false,
            exitCode: 2,
            exitCodeDescription: 'CodeQL exited with non-zero exit code 2 while running queries.',
          },
        ],
      })
    );
    const scanner = new CodeQLScanner({ binary: bin, querySuites: ['security-extended'], outputDir: dir });
    const result = await scanner.run({ type: 'codebase', identifier: tree });

    expect(result.status).toBe('failed');
    expect(result.failureKind).toBe('parse_error');
    expect(result.reason).toContain('non-zero exit code 2');
  });

  it('fails on an error-level notification even when the run says it succeeded', async () => {
    const { bin, tree, dir } = stubCodeQL(
      sarif({
        tool: { driver: { rules: [] } },
        results: [],
        invocations: [
          {
            executionSuccessful: true,
            toolExecutionNotifications: [
              {
                level: 'error',
                message: { text: 'A fatal error occurred while extracting src/x.js' },
                locations: [{ physicalLocation: { artifactLocation: { uri: 'src/x.js' } } }],
              },
            ],
          },
        ],
      })
    );
    const scanner = new CodeQLScanner({ binary: bin, querySuites: ['security-extended'], outputDir: dir });
    const result = await scanner.run({ type: 'codebase', identifier: tree });

    expect(result.status).toBe('failed');
    expect(result.reason).toContain('fatal error occurred while extracting');
    expect(result.reason).toContain('src/x.js');
  });

  it('keeps real results beside an error notification', async () => {
    const { bin, tree, dir } = stubCodeQL(
      sarif({
        tool: { driver: { rules: [] } },
        results: [{ ruleId: 'js/sql-injection', level: 'error', message: { text: 'SQL injection' } }],
        invocations: [
          {
            executionSuccessful: true,
            toolExecutionNotifications: [
              { level: 'error', message: { text: 'A fatal error occurred while extracting src/y.js' } },
            ],
          },
        ],
      })
    );
    const scanner = new CodeQLScanner({ binary: bin, querySuites: ['security-extended'], outputDir: dir });
    const result = await scanner.run({ type: 'codebase', identifier: tree });

    expect(result.status).toBe('completed');
    expect(result.findings).toHaveLength(1);
    expect(result.metadata?.['analysisErrors']).toBe(1);
  });

  it('does not fail on extraction warnings, which most real scans carry', async () => {
    const { bin, tree, dir } = stubCodeQL(
      sarif({
        tool: { driver: { rules: [] } },
        results: [],
        invocations: [
          {
            executionSuccessful: true,
            toolExecutionNotifications: [
              { level: 'warning', message: { text: 'Extraction finished with 3 warnings' } },
            ],
          },
        ],
      })
    );
    const scanner = new CodeQLScanner({ binary: bin, querySuites: ['security-extended'], outputDir: dir });
    const result = await scanner.run({ type: 'codebase', identifier: tree });

    expect(result.status).toBe('completed');
    expect(result.findings).toHaveLength(0);
  });
});

describe('dependency-check: an analysis exception is not a clean dependency', () => {
  function stubDependencyCheck(report: string): { bin: string; tree: string } {
    const { bin, tree } = stubTool(`${ARGV_VALUE('--out')}
mkdir -p "$out"
cat <<'AR_NI_KO_REPORT' > "$out/probe-dependency-check-report.json"
${report}
AR_NI_KO_REPORT
exit 0`);
    return { bin, tree };
  }

  const base = {
    reportSchema: '1.1',
    projectInfo: { name: 'tree', reportDate: '2026-11-24', credits: {} },
  };

  it('fails when it analysed nothing and recorded why', async () => {
    const { bin, tree } = stubDependencyCheck(
      JSON.stringify({
        ...base,
        scanInfo: {
          engineVersion: '10.0.4',
          dataSource: [],
          analysisExceptions: [{ message: ['Unable to open zip: /src/vendor/lib.jar'] }],
        },
        dependencies: [],
      })
    );
    const result = await new OWASPDependencyCheckScanner({ path: bin }).run({
      type: 'codebase',
      identifier: tree,
    });

    expect(result.status).toBe('failed');
    expect(result.failureKind).toBe('parse_error');
    expect(result.reason).toContain('Unable to open zip');
  });

  it('keeps findings beside exceptions, with the count in the metadata', async () => {
    const { bin, tree } = stubDependencyCheck(
      JSON.stringify({
        ...base,
        scanInfo: {
          engineVersion: '10.0.4',
          dataSource: [],
          analysisExceptions: [{ message: ['Unable to open zip: /src/vendor/lib.jar'] }],
        },
        dependencies: [
          {
            fileName: 'lodash-4.17.20.jar',
            filePath: '/src/node_modules/lodash.jar',
            vulnerabilities: [
              {
                source: 'NVD',
                name: 'CVE-2021-23337',
                severity: 'HIGH',
                cvssv3: { baseScore: 7.2, baseSeverity: 'HIGH' },
                description: 'Prototype pollution in lodash',
              },
            ],
          },
        ],
      })
    );
    const result = await new OWASPDependencyCheckScanner({ path: bin }).run({
      type: 'codebase',
      identifier: tree,
    });

    expect(result.status).toBe('completed');
    expect(result.findings).toHaveLength(1);
    expect(result.metadata?.['analysisExceptions']).toBe(1);
  });

  // Not part of this fix: the wrapper's own `empty` check already rejects a
  // document with no `dependencies` array. The case is here because the adapter
  // used to answer it with an empty finding list, and a reader of this file should
  // not have to go looking for which layer catches it.
  it('fails on a document with no dependencies array instead of reading it as clean', async () => {
    const { bin, tree } = stubDependencyCheck(
      JSON.stringify({
        ...base,
        scanInfo: { engineVersion: '10.0.4', dataSource: [] },
      })
    );
    const result = await new OWASPDependencyCheckScanner({ path: bin }).run({
      type: 'codebase',
      identifier: tree,
    });

    expect(result.status).toBe('failed');
    expect(result.failureKind).toBe('parse_error');
    expect(result.reason).toContain('no `dependencies` array');
  });
});
