/**
 * A flag the command does not know must stop the run, not change it.
 *
 * SAL-142: `arniko scan --targt ./src` — one letter wrong — scanned the
 * repository root, reported `"status":"completed"` and exited 0. The typo was
 * dropped by a parser with a `default: break`, so the scan that ran was a
 * different scan from the one asked for, and the exit code said it succeeded.
 * That is a false clean produced by argument parsing, and no scanner needs to be
 * installed to see it.
 *
 * The case that matters is the last one: a directory with nothing in it, scanned
 * with a typo, must fail. Scanning the repository root instead would pass.
 *
 * `pnpm build` must run before this file: it spawns `dist/cli.js`, the thing a
 * user actually runs.
 */

import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import { cmdCommandLine, quoteForCmd } from '../src/scanners/toolProcess.js';
import { fakeOpenGrep, scannerPathEnv } from './support/fake-opengrep.js';

const repoRoot = fileURLToPath(new URL('..', import.meta.url));
const cli = join(repoRoot, 'dist', 'cli.js');

interface Run {
  status: number | null;
  stdout: string;
  stderr: string;
}

function run(args: string[], cwd: string, env: NodeJS.ProcessEnv = {}): Run {
  const result = spawnSync(process.execPath, [cli, ...args], {
    cwd,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
    env: { ...process.env, ARNIKO_DATABASE_URL: '', DATABASE_URL: '', ARNIKO_LOG_LEVEL: 'error', ...env },
  });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

const dirs: string[] = [];
afterEach(() => {
  while (dirs.length > 0) rmSync(dirs.pop()!, { recursive: true, force: true });
});

/** A repository whose only source file is clean, so nothing else can fail it. */
function cleanRepository(): string {
  const root = mkdtempSync(join(tmpdir(), 'arniko-flags-'));
  dirs.push(root);
  mkdirSync(join(root, 'src', 'clean'), { recursive: true });
  writeFileSync(join(root, 'src', 'clean', 'sum.ts'), 'export const sum = (a: number, b: number): number => a + b;\n');
  writeFileSync(join(root, 'package.json'), '{"name":"clean","version":"1.0.0"}');
  return root;
}

/**
 * A stand-in opengrep that ran and found nothing.
 *
 * "Still runs when the flags are right" has to mean the same thing on a laptop
 * with the scanner installed and on a runner without it, so the completed scan
 * it asserts is one this test provides rather than one the host happens to.
 */
function fakeCleanScanner(): string {
  const directory = fakeOpenGrep({ results: [], errors: [], paths: { scanned: ['src/clean/sum.ts'] } });
  dirs.push(directory);
  return directory;
}

describe('an unknown option is refused before anything runs', () => {
  it('rejects a misspelled --target instead of scanning the working directory', () => {
    const root = cleanRepository();
    const runWithTypo = run(['scan', '--targt', './src/clean', '--tools', 'opengrep'], root);

    expect(runWithTypo.status, 'a typo exited successfully').toBe(2);
    expect(runWithTypo.stderr).toContain('Unknown option: --targt');
    // Nothing ran: no scan summary, no coverage line claiming a scan happened.
    expect(runWithTypo.stdout).not.toMatch(/Coverage:/);
  });

  it('rejects a bundle-only flag on a scan instead of dropping it', () => {
    const root = cleanRepository();
    for (const flag of ['--json', '--public-key']) {
      const result = run(['scan', '--target', root, flag], root);
      expect(result.status, `${flag} was accepted by scan`).toBe(2);
      expect(result.stderr).toContain(`Unknown option: ${flag}`);
    }
  });

  it('rejects an unknown option on graph, loop and benchmark too', () => {
    const root = cleanRepository();
    expect(run(['graph', 'build', '--targt', './src'], root).status).toBe(2);
    expect(run(['graph', 'build', '--targt', './src'], root).stderr).toContain("unknown option '--targt'");
    expect(run(['loop', 'report', '--journals', 'x'], root).status).toBe(2);
    expect(run(['benchmark', '--corpuss', 'benchmark'], root).status).toBe(2);
  });

  it('still runs when the options it knows are the ones given', () => {
    const root = cleanRepository();
    const bin = fakeCleanScanner();
    const clean = run(['scan', '--target', './src/clean', '--no-graph', '--tools', 'opengrep'], root, {
      ...scannerPathEnv(bin),
    });
    expect(clean.status, clean.stderr).toBe(0);
  });

  it('accepts every flag the graph command documents, including --graph-index', () => {
    const root = cleanRepository();
    // The inventory the check reads has to match the flags the command reads and
    // its usage text names; missing one turns a documented command into an error.
    const built = run(['graph', 'build', '--target', './src/clean', '--graph-index', './.arniko'], root);

    expect(built.stderr).not.toContain('unknown option');
    expect(built.status).not.toBe(2);
  });

  it('treats a bare -- as the end of options, not as a mistyped flag', () => {
    const root = cleanRepository();
    const bin = fakeCleanScanner();
    const result = run(['scan', '--target', './src/clean', '--no-graph', '--tools', 'opengrep', '--'], root, {
      ...scannerPathEnv(bin),
    });

    expect(result.stderr).not.toContain('Unknown option');
    expect(result.status).toBe(0);
  });

  it('does not turn --help into an error, because help is how a user finds the real flag', () => {
    const root = cleanRepository();
    const helped = run(['scan', '--targt', './src', '--help'], root);
    expect(helped.status).toBe(0);
    expect(helped.stdout).toContain('USAGE');
  });
});

describe('the Windows shim the scanner stubs rely on', () => {
  it('keeps shell metacharacters literal in every argument', () => {
    // `&`, `|`, `<`, `>` and quotes are syntax to cmd.exe unless the argument is
    // quoted; `%NAME%` is expanded even inside quotes. Each is neutralised here
    // so a target path chosen by the caller cannot become another command.
    expect(quoteForCmd('a & b < c > d | e')).toBe('"a & b < c > d | e"');
    expect(quoteForCmd('say "hi"')).toBe('"say ""hi"""');
    expect(quoteForCmd('%PATH%')).toBe('""^%"PATH"^%""');
    expect(cmdCommandLine('C:\\bin\\opengrep.cmd', ['--config', 'a&b', 'x%PATH%'])).toBe(
      '""C:\\bin\\opengrep.cmd" "--config" "a&b" "x"^%"PATH"^%"""',
    );
    expect(() => quoteForCmd('line\nbreak')).toThrow('line break');
  });
});
