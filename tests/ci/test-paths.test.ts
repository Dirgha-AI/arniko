/**
 * `arniko ci` reports the test-path exclusions it made.
 *
 * The findings stay in the head document as `not_applicable`; the count line
 * tells a reader of the job log that they were excluded by path and how to
 * judge them (`--include-tests`).
 */

import { spawnSync } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));
const cli = join(repoRoot, 'dist', 'cli.js');

describe('arniko ci and the test-path filter', () => {
  let repo: string;
  let bin: string;

  const git = (cwd: string, args: string[]) => {
    const result = spawnSync('git', args, { cwd, encoding: 'utf8' });
    if (result.status !== 0) throw new Error(`git ${args.join(' ')}: ${result.stderr}`);
    return (result.stdout ?? '').trim();
  };

  beforeAll(() => {
    repo = mkdtempSync(join(tmpdir(), 'arniko-ci-testpaths-'));
    bin = mkdtempSync(join(tmpdir(), 'arniko-ci-testpaths-bin-'));
    writeFileSync(
      join(bin, 'opengrep'),
      `#!/bin/sh
if [ "$1" = "--version" ]; then echo "2.0.0"; exit 0; fi
cat <<'JSON'
{"version":"2.0.0","results":[{"check_id":"generic.secrets.security.detected-stripe-api-key.detected-stripe-api-key","path":"tests/a.test.ts","start":{"line":1,"col":1,"offset":0},"end":{"line":1,"col":10,"offset":9},"extra":{"metavars":{},"message":"Stripe API Key detected","metadata":{"cwe":["CWE-798: Use of Hard-coded Credentials"],"category":"security"},"severity":"ERROR","lines":"export const key = \\"sk_test_1234567890abcdefghijklmnop\\";"}}],"errors":[],"paths":{"scanned":["tests/a.test.ts"]}}
JSON
exit 0
`
    );
    chmodSync(join(bin, 'opengrep'), 0o755);
    git(repo, ['init', '-q', '-b', 'main']);
    git(repo, ['config', 'user.email', 'ci@example.invalid']);
    git(repo, ['config', 'user.name', 'CI']);
    mkdirSync(join(repo, 'src'), { recursive: true });
    writeFileSync(join(repo, 'src', 'a.ts'), 'export const a = 1;\n');
    git(repo, ['add', '.']);
    git(repo, ['commit', '-qm', 'base']);
    git(repo, ['update-ref', 'refs/remotes/origin/main', git(repo, ['rev-parse', 'HEAD'])]);
    mkdirSync(join(repo, 'tests'), { recursive: true });
    writeFileSync(join(repo, 'tests', 'a.test.ts'), 'export const key = "sk_test_1234567890abcdefghijklmnop";\n');
    git(repo, ['add', '.']);
    git(repo, ['commit', '-qm', 'head']);
  });

  afterAll(() => {
    rmSync(repo, { recursive: true, force: true });
    rmSync(bin, { recursive: true, force: true });
  });

  function runCi(args: string[]) {
    const result = spawnSync(process.execPath, [cli, 'ci', ...args], {
      cwd: repo,
      encoding: 'utf8',
      maxBuffer: 32 * 1024 * 1024,
      env: {
        ...process.env,
        PATH: `${bin}:${process.env['PATH'] ?? ''}`,
        ARNIKO_DATABASE_URL: '',
        DATABASE_URL: '',
        ARNIKO_LOG_LEVEL: 'error',
        ARNIKO_GRAPH: 'off',
      },
    });
    if (result.error) throw result.error;
    return { status: result.status, stdout: result.stdout ?? '', stderr: result.stderr ?? '' };
  }

  it('prints the count of findings excluded by path', () => {
    const result = runCi(['--base', 'origin/main', '--head', 'HEAD', '--tools', 'opengrep', '--fail-on', 'none']);
    expect(result.stderr).toContain('Test paths: 1 finding excluded (--include-tests to judge them).');
  });

  it('judges the finding when --include-tests is passed', () => {
    const result = runCi([
      '--base',
      'origin/main',
      '--head',
      'HEAD',
      '--tools',
      'opengrep',
      '--fail-on',
      'none',
      '--include-tests',
    ]);
    expect(result.stderr).not.toContain('Test paths:');
  });
});
