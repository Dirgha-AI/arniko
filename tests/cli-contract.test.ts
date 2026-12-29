/**
 * The CLI contract around invocation, error suppression, log-list truncation
 * and the automatic version check.
 *
 * - A bare `arniko` prints a welcome screen and exits 0; `--help` lists the
 *   commands and exits 0.
 * - `--max-log-list-entries` caps the entries a log list prints (the failing
 *   rules of `arniko rules test`), zero or negative disables the filter, and
 *   findings are never cut.
 * - `--suppress-errors` / `--no-suppress-errors` and SEMGREP_SUPPRESS_ERRORS
 *   decide whether an inconclusive `arniko ci` run exits 0; the default is
 *   fail-closed.
 * - SEMGREP_ENABLE_VERSION_CHECK=0 turns off the automatic version check.
 *
 * `pnpm build` must run before this file: it spawns `dist/cli.js`.
 */

import { spawnSync } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';

const repoRoot = fileURLToPath(new URL('..', import.meta.url));
const cli = join(repoRoot, 'dist', 'cli.js');

interface Run {
  status: number | null;
  stdout: string;
  stderr: string;
  output: string;
}

function run(args: string[], cwd: string, env: NodeJS.ProcessEnv = {}): Run {
  const result = spawnSync(process.execPath, [cli, ...args], {
    cwd,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
    env: { ...process.env, ARNIKO_DATABASE_URL: '', DATABASE_URL: '', ARNIKO_LOG_LEVEL: 'error', ...env },
  });
  const stdout = result.stdout ?? '';
  const stderr = result.stderr ?? '';
  return { status: result.status, stdout, stderr, output: `${stdout}${stderr}` };
}

const dirs: string[] = [];
afterEach(() => {
  while (dirs.length > 0) rmSync(dirs.pop()!, { recursive: true, force: true });
});

function scratch(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  dirs.push(dir);
  return dir;
}

function writeExecutable(path: string, body: string): void {
  writeFileSync(path, body);
  chmodSync(path, 0o755);
}

describe('a bare invocation prints a welcome screen and exits 0', () => {
  it('names the tool and how to start, and runs no scan', () => {
    const root = scratch('arniko-bare-');
    const result = run([], root);
    expect(result.status, result.output).toBe(0);
    expect(result.stdout).toContain('@dirgha/arniko');
    expect(result.stdout).toContain('arniko --help'); expect(result.stdout).toContain('arniko scan --target .');
    expect(result.output).not.toMatch(/Coverage:/); expect(result.output).not.toContain('SCANNER');
  });

  it('--help lists the commands and exits 0', () => {
    const root = scratch('arniko-bare-');
    const result = run(['--help'], root);
    expect(result.status, result.output).toBe(0);
    expect(result.stdout).toContain('USAGE:'); expect(result.stdout).toContain('scan      Run security scanners against target');
    expect(result.stdout).toContain('ci        Check a pull request'); expect(result.stdout).toContain('rules     Rule packs');
  });
});

describe('--max-log-list-entries caps a log list and never cuts findings', () => {
  function packWithFailingRules(count: number): { root: string; engine: string } {
    const root = scratch('arniko-loglist-');
    const lines = ['# pack: many', '# version: 1.0.0', 'rules:'];
    for (let index = 0; index < count; index++) {
      const name = `rule${String(index).padStart(3, '0')}`;
      lines.push(`  - id: example.${name}`, '    languages: [python]', '    severity: ERROR', '    message: A rule.', '    pattern: open($X)');
      for (const [kind, body] of [
        ['vulnerable', 'open(x)\n'],
        ['safe', 'open(safe(x))\n'],
        ['negative', '# note\n'],
      ] as const) {
        const dir = join(root, 'rules', 'fixtures', name, kind);
        mkdirSync(dir, { recursive: true });
        writeFileSync(join(dir, 'a.py'), body);
      }
    }
    mkdirSync(join(root, 'rules'), { recursive: true });
    writeFileSync(join(root, 'rules', 'pack.yml'), `${lines.join('\n')}\n`);
    const engine = join(root, 'engine.sh');
    writeExecutable(
      engine,
      `#!/bin/sh
if [ "$1" = "--version" ]; then printf '2.0.0\\n'; exit 0; fi
target=""
for a in "$@"; do target="$a"; done
printf '{"version":"2.0.0","results":[],"errors":[],"paths":{"scanned":['
first=1
for f in $(find "$target" -type f | sort); do
  if [ $first -eq 0 ]; then printf ','; fi; first=0
  printf '"%s"' "$f"
done
printf ']}}\\n'
`
    );
    return { root, engine };
  }

  it('prints 100 entries by default and says how many it left out', () => {
    const { root, engine } = packWithFailingRules(150);
    const result = run(['rules', 'test', join(root, 'rules', 'pack.yml'), '--engine', engine], root);
    expect(result.status, result.output).toBe(1);
    expect(result.stdout.match(/^ {2}example\.rule\d+ /gm)?.length).toBe(100);
    expect(result.stdout).toContain('… and 50 more (--max-log-list-entries 0 shows all)');
  });

  it('honours an explicit positive cap', () => {
    const { root, engine } = packWithFailingRules(150);
    const result = run(['rules', 'test', join(root, 'rules', 'pack.yml'), '--engine', engine, '--max-log-list-entries', '5'], root);
    expect(result.status, result.output).toBe(1);
    expect(result.stdout.match(/^ {2}example\.rule\d+ /gm)?.length).toBe(5);
    expect(result.stdout).toContain('… and 145 more (--max-log-list-entries 0 shows all)');
  });

  it('prints every entry when the cap is zero or negative', () => {
    const { root, engine } = packWithFailingRules(150);
    for (const value of ['0', '-3']) {
      const result = run(['rules', 'test', join(root, 'rules', 'pack.yml'), '--engine', engine, '--max-log-list-entries', value], root);
      expect(result.status, result.output).toBe(1);
      expect(result.stdout.match(/^ {2}example\.rule\d+ /gm)?.length).toBe(150);
      expect(result.stdout).not.toContain('more (--max-log-list-entries');
    }
  });

  it('caps the not-tested rule pack list with the same flag', () => {
    const root = scratch('arniko-not-tested-');
    for (let index = 1; index <= 5; index += 1) {
      writeFileSync(join(root, `pack-${index}.yml`), `# pack: pack-${index}\nchecks:\n  - id: check-${index}\n`);
    }
    const result = run(['rules', 'test', root, '--max-log-list-entries', '1'], root);
    expect(result.stdout).toContain('5 packs hold another format and were not tested: pack-1.yml (checks) … and 4 more (--max-log-list-entries 0 shows all).');
    expect(result.stdout).not.toContain('pack-2.yml');
  });

  it('refuses a non-integer value as a usage error', () => {
    const { root, engine } = packWithFailingRules(2);
    const result = run(['rules', 'test', join(root, 'rules', 'pack.yml'), '--engine', engine, '--max-log-list-entries', 'abc'], root);
    expect(result.status).toBe(3);
    expect(result.stderr).toContain("--max-log-list-entries needs an integer, got 'abc'");
  });

  it('never truncates findings, even with a cap of 1', () => {
    const root = scratch('arniko-loglist-findings-');
    const bin = scratch('arniko-loglist-bin-');
    const report = {
      version: '2.0.0',
      results: [1, 2, 3].map((line) => ({
        check_id: 'test.rule',
        path: 'src/config.ts',
        start: { line, col: 1 },
        end: { line, col: 5 },
        extra: { severity: 'ERROR', message: `finding ${line}`, lines: 'x', metadata: {} },
      })),
      errors: [],
      paths: { scanned: ['src/config.ts'] },
    };
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(join(root, 'src', 'config.ts'), 'export const x = 1;\n');
    const script = `process.stdout.write(${JSON.stringify(JSON.stringify(report))});\n`;
    writeFileSync(join(bin, 'opengrep-stub.cjs'), script);
    writeExecutable(join(bin, 'opengrep'), `#!/usr/bin/env node\n${script}`);
    const result = run(
      ['scan', '--target', root, '--tools', 'opengrep', '--no-graph', '--fail-on', 'none', '--format', 'json', '--max-log-list-entries', '1'],
      root,
      { PATH: `${bin}:${process.env['PATH'] ?? ''}` }
    );
    expect(result.status, result.output).toBe(0);
    expect((JSON.parse(result.stdout) as { findings: unknown[] }).findings.length).toBe(3);
  });

  it('truncates a list in the helper and formats the remainder', async () => {
    const { formatLogList, parseMaxLogListEntries, truncateLogList } = await import('../src/cli/logList.js');
    expect(truncateLogList(['a', 'b', 'c'], 2)).toEqual({ shown: ['a', 'b'], hidden: 1 });
    expect(truncateLogList(['a', 'b'], 0)).toEqual({ shown: ['a', 'b'], hidden: 0 });
    expect(formatLogList(['a', 'b', 'c'], 2)).toBe('a, b, … and 1 more (--max-log-list-entries 0 shows all)');
    expect(parseMaxLogListEntries('10')).toEqual({ value: 10 });
    expect(parseMaxLogListEntries('-1')).toEqual({ value: -1 });
    expect('error' in parseMaxLogListEntries('x')).toBe(true);
  });
});

describe('--suppress-errors and SEMGREP_SUPPRESS_ERRORS decide the inconclusive exit', () => {
  function inconclusiveCi(): { base: string; head: string; bin: string } {
    const root = scratch('arniko-suppress-');
    const base = join(root, 'base'); const head = join(root, 'head');
    mkdirSync(join(base, 'src'), { recursive: true }); mkdirSync(join(head, 'src'), { recursive: true });
    writeFileSync(join(base, 'src', 'a.ts'), 'export const a = 1;\n'); writeFileSync(join(head, 'src', 'a.ts'), 'export const a = 2;\n');
    const bin = join(root, 'bin');
    mkdirSync(bin, { recursive: true });
    writeExecutable(join(bin, 'opengrep'), '#!/usr/bin/env node\nprocess.exit(1);\n');
    return { base, head, bin };
  }

  const ciArgs = (base: string, head: string, extra: string[] = []): string[] => [
    'ci', '--base', base, '--head', head, '--tools', 'opengrep', '--no-graph', '--fail-on', 'reachable:critical', ...extra,
  ];

  it('exits 2 by default, 0 with --suppress-errors, and still reports inconclusive', () => {
    const { base, head, bin } = inconclusiveCi();
    const env = { PATH: `${bin}:${process.env['PATH'] ?? ''}` };
    const plain = run(ciArgs(base, head), base, env);
    expect(plain.status, plain.output).toBe(2);
    expect(plain.output).toContain('inconclusive');

    const summaryPath = join(base, 'summary.json');
    const suppressed = run(ciArgs(base, head, ['--suppress-errors', '--summary', summaryPath]), base, env);
    expect(suppressed.status, suppressed.output).toBe(0); expect(suppressed.output).toContain('Errors suppressed: the gate is inconclusive (exit 2)');
    expect(suppressed.stdout).toContain('inconclusive');
    const summary = JSON.parse(readFileSync(summaryPath, 'utf8')) as { verdict: { outcome: string; exitCode: number; errorsSuppressed?: boolean; processExitCode?: number } };
    expect(summary.verdict.outcome).toBe('inconclusive'); expect(summary.verdict.exitCode).toBe(2);
    expect(summary.verdict.errorsSuppressed).toBe(true); expect(summary.verdict.processExitCode).toBe(0);
  });

  it('reads SEMGREP_SUPPRESS_ERRORS as the default and lets the flag win', () => {
    const { base, head, bin } = inconclusiveCi();
    const env = { PATH: `${bin}:${process.env['PATH'] ?? ''}` };
    const fromEnv = run(ciArgs(base, head), base, { ...env, SEMGREP_SUPPRESS_ERRORS: 'true' });
    expect(fromEnv.status, fromEnv.output).toBe(0); expect(fromEnv.output).toContain('Errors suppressed');

    const flagWins = run(ciArgs(base, head, ['--no-suppress-errors']), base, { ...env, SEMGREP_SUPPRESS_ERRORS: 'true' });
    expect(flagWins.status, flagWins.output).toBe(2);

    const off = run(ciArgs(base, head), base, { ...env, SEMGREP_SUPPRESS_ERRORS: 'false' });
    expect(off.status, off.output).toBe(2);

    const bad = run(ciArgs(base, head), base, { ...env, SEMGREP_SUPPRESS_ERRORS: 'maybe' });
    expect(bad.status).toBe(3);
    expect(bad.stderr).toContain("SEMGREP_SUPPRESS_ERRORS must be true or false, got 'maybe'");
  });
});

describe('SEMGREP_ENABLE_VERSION_CHECK=0 turns off the automatic version check', () => {
  function homeWithFreshCache(latest: string): string {
    const home = scratch('arniko-home-');
    mkdirSync(join(home, '.arniko'), { recursive: true });
    writeFileSync(join(home, '.arniko', 'version-check.json'), JSON.stringify({ checkedAt: Date.now(), latest }));
    return home;
  }

  it('prints one notice to stderr when a newer release is cached, and none when disabled', () => {
    const home = homeWithFreshCache('9.9.9');
    const root = scratch('arniko-version-');
    writeFileSync(join(root, 'a.ts'), 'export const a = 1;\n');
    const args = ['scan', '--target', root, '--tools', 'arniko-secrets', '--no-graph', '--fail-on', 'none', '--format', 'json'];
    const env = { HOME: home, NODE_ENV: 'production', VITEST: '', NODE_TEST_CONTEXT: '', JEST_WORKER_ID: '' };

    const enabled = run(args, root, env);
    expect(enabled.status, enabled.output).toBe(0);
    expect(enabled.stderr).toContain('A newer version of arniko is available: 9.9.9 (you have');

    const underRunner = run(args, root, { ...env, NODE_TEST_CONTEXT: 'child-v8' });
    expect(underRunner.status, underRunner.output).toBe(0);
    expect(underRunner.stderr).not.toContain('A newer version of arniko is available');

    const disabled = run(args, root, { ...env, SEMGREP_ENABLE_VERSION_CHECK: '0' });
    expect(disabled.status, disabled.output).toBe(0);
    expect(disabled.stderr).not.toContain('A newer version of arniko is available');

    const disabledByNativeName = run(args, root, { ...env, ARNIKO_ENABLE_VERSION_CHECK: '0' });
    expect(disabledByNativeName.status, disabledByNativeName.output).toBe(0);
    expect(disabledByNativeName.stderr).not.toContain('A newer version of arniko is available');
  });

  it('never prints a notice when the cached release is not newer', () => {
    const home = homeWithFreshCache('0.0.1');
    const root = scratch('arniko-version-');
    writeFileSync(join(root, 'a.ts'), 'export const a = 1;\n');
    const result = run(['scan', '--target', root, '--tools', 'arniko-secrets', '--no-graph', '--fail-on', 'none', '--format', 'json'], root, {
      HOME: home,
      NODE_ENV: 'production',
      VITEST: '',
      NODE_TEST_CONTEXT: '',
      JEST_WORKER_ID: '',
    });
    expect(result.status, result.output).toBe(0); expect(result.stderr).not.toContain('A newer version of arniko is available');
  });

  it('reads the env toggle, compares versions, and never throws on a failed fetch', async () => {
    const { checkForNewerVersion, compareVersions, underTestRunner, versionCheckEnabled } = await import('../src/versionCheck.js');
    expect(underTestRunner({ NODE_ENV: 'test' })).toBe(true); expect(underTestRunner({ NODE_TEST_CONTEXT: 'child-v8' })).toBe(true);
    expect(underTestRunner({ VITEST: 'true' })).toBe(true); expect(underTestRunner({ JEST_WORKER_ID: '1' })).toBe(true);
    expect(underTestRunner({ NODE_ENV: 'production' })).toBe(false);
    expect(versionCheckEnabled({})).toBe(true);
    expect(versionCheckEnabled({ SEMGREP_ENABLE_VERSION_CHECK: '0' })).toBe(false);
    expect(versionCheckEnabled({ SEMGREP_ENABLE_VERSION_CHECK: 'false' })).toBe(false);
    expect(versionCheckEnabled({ ARNIKO_ENABLE_VERSION_CHECK: 'off' })).toBe(false);
    expect(versionCheckEnabled({ SEMGREP_ENABLE_VERSION_CHECK: '1' })).toBe(true);
    expect(compareVersions('0.4.0', '0.3.1')).toBe(1);
    expect(compareVersions('0.3.1', '0.3.1')).toBe(0);
    expect(compareVersions('0.3.1', '0.3.2')).toBe(-1);
    expect(compareVersions('1.0.0-rc.1', '1.0.0')).toBe(-1);

    const cachePath = join(scratch('arniko-vc-'), 'version-check.json');
    let calls = 0;
    const newer = await checkForNewerVersion({
      current: '0.3.1',
      cachePath,
      fetchImpl: (async () => {
        calls += 1;
        return new Response(JSON.stringify({ version: '0.4.0' }), { status: 200 });
      }) as typeof fetch,
    });
    expect(newer.notice).toContain('0.4.0');
    expect(calls).toBe(1);

    const cached = await checkForNewerVersion({
      current: '0.3.1',
      cachePath,
      fetchImpl: (async () => {
        calls += 1;
        return new Response(JSON.stringify({ version: '0.5.0' }), { status: 200 });
      }) as typeof fetch,
    });
    expect(cached.notice).toContain('0.4.0');
    expect(calls).toBe(1);

    const offline = await checkForNewerVersion({
      current: '0.3.1',
      cachePath: join(scratch('arniko-vc-'), 'version-check.json'),
      fetchImpl: (async () => {
        throw new Error('offline');
      }) as typeof fetch,
    });
    expect(offline.notice).toBeNull();

    const disabled = await checkForNewerVersion({
      current: '0.3.1',
      env: { SEMGREP_ENABLE_VERSION_CHECK: '0' },
      fetchImpl: (async () => {
        throw new Error('must not be called');
      }) as typeof fetch,
    });
    expect(disabled.notice).toBeNull();
  });
});
