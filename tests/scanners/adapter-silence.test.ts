/**
 * Two adapter defects from Makalu's corpus: tools that ran and said nothing
 * useful.
 *
 * SAL-103 — bandit writes its progress output where it can corrupt the report,
 * and it records per-file failures in `errors` while still returning a document.
 * A tree it could not read came back as "completed, nothing found".
 *
 * SAL-104 — bearer refuses a repository owned by another uid, and the reason
 * Arniko reported was git's delimiter, `-- end git output --`, instead of the
 * line that names the problem and the fix.
 */

import { chmodSync, mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { BanditScanner } from '../../src/scanners/bandit.js';
import { toolErrorLine } from '../../src/scanners/execution.js';

/** A stand-in `bandit` that writes the given stdout and records its own argv. */
function stubBandit(stdout: string, exitCode = 0): { bin: string; argsFile: string } {
  const dir = mkdtempSync(join(tmpdir(), 'arniko-bandit-'));
  const bin = join(dir, 'bandit');
  const argsFile = join(dir, 'argv.txt');
  writeFileSync(
    bin,
    `#!/bin/sh
if [ "$1" = "--version" ]; then echo "bandit 1.9.4"; exit 0; fi
printf '%s\\n' "$@" > ${JSON.stringify(argsFile)}
cat <<'AR_NI_KO_JSON'
${stdout}
AR_NI_KO_JSON
exit ${exitCode}
`,
  );
  chmodSync(bin, 0o755);
  mkdirSync(join(dir, 'tree'), { recursive: true });
  return { bin, argsFile };
}

const CLEAN = '{"results":[],"errors":[],"metrics":{"_totals":{"loc":1,"nosec":0,"skipped_tests":0}}}';
const FILE_ERRORS =
  '{"results":[],"errors":[{"filename":"./broken.py","reason":"syntax error while parsing AST from file"}],"metrics":{"_totals":{"loc":1,"nosec":0,"skipped_tests":0}}}';

describe('SAL-103: bandit', () => {
  it('asks bandit for its quiet output, so a progress bar cannot corrupt the report', async () => {
    const { bin, argsFile } = stubBandit(CLEAN);
    const scanner = new BanditScanner({ binary: bin });
    const result = await scanner.run({ type: 'codebase', identifier: join(bin, '..', 'tree') });

    expect(result.status).toBe('completed');
    const args = (await import('node:fs')).readFileSync(argsFile, 'utf8').split('\n');
    expect(args).toContain('-q');
  });

  it('does not report a tree it could not read as completed with no findings', async () => {
    const { bin } = stubBandit(FILE_ERRORS, 1);
    const scanner = new BanditScanner({ binary: bin });
    const result = await scanner.run({ type: 'codebase', identifier: join(bin, '..', 'tree') });

    expect(result.status).toBe('failed');
    expect(result.failureKind).toBe('parse_error');
    // The tool's own words, with the file that failed.
    expect(result.reason).toContain('broken.py');
    expect(result.reason).toContain('syntax error while parsing AST from file');
  });

  it('keeps findings when bandit reports file errors beside them', async () => {
    const mixed =
      '{"results":[{"test_id":"B608","test_name":"sql","issue_severity":"HIGH","issue_confidence":"HIGH","issue_text":"sql","filename":"app.py","line_number":3}],"errors":[{"filename":"./broken.py","reason":"syntax error while parsing AST from file"}],"metrics":{"_totals":{"loc":1,"nosec":0,"skipped_tests":0}}}';
    const { bin } = stubBandit(mixed, 1);
    const scanner = new BanditScanner({ binary: bin });
    const result = await scanner.run({ type: 'codebase', identifier: join(bin, '..', 'tree') });

    // A partial failure is still a report: the findings that were produced are
    // real, and the reader sees the error count in the metadata.
    expect(result.status).toBe('completed');
    expect(result.findings).toHaveLength(1);
    expect(result.metadata?.['totalErrors']).toBe(1);
  });

  it('still fails loudly on output that is not a report at all', async () => {
    const { bin } = stubBandit('  [main]  INFO  profile include tests: None\nscanning…', 0);
    const scanner = new BanditScanner({ binary: bin });
    const result = await scanner.run({ type: 'codebase', identifier: join(bin, '..', 'tree') });

    expect(result.status).toBe('failed');
    expect(result.failureKind).toBe('parse_error');
  });
});

describe('SAL-104: the tool’s own error line reaches the reason', () => {
  it('skips a delimiter printed after the error', () => {
    const stderr = [
      'Scanning target...',
      'fatal: detected dubious ownership in repository at /src/tree',
      'To add an exception for this directory, call:',
      '  git config --global --add safe.directory /src/tree',
      '-- end git output --',
    ].join('\n');

    const line = toolErrorLine(stderr);
    expect(line).toContain('dubious ownership');
    expect(line).not.toContain('end git output');
  });

  it('falls back to the last real line when nothing names an error', () => {
    expect(toolErrorLine('loading rules\n100 files scanned\n')).toBe('100 files scanned');
  });

  it('keeps the last line when the whole stream is delimiters', () => {
    expect(toolErrorLine('-- begin output --\n-- end output --')).toBe('-- end output --');
  });
});
