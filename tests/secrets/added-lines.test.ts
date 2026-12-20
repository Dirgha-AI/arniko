/**
 * Git-history added-lines mode.
 *
 * The fixture is a real throwaway git repository. The scan must report a
 * credential on a line a commit added even after the working tree no longer
 * holds it, name the commit, ignore lines a diff only removed, stop at its
 * commit bound and say it stopped, and surface a git failure instead of an
 * empty result. The injectable runner proves the parser and the options without
 * a repository and with no network command in the argument list.
 */

import { execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { parseAddedLinesLog, scanAddedLines, type GitRunner } from '../../src/secrets/addedLines.js';
import { loadSecretPack } from '../../src/secrets/pack.js';
import { SecretsScanner } from '../../src/secrets/index.js';

const TOKEN_A = 'ghp_' + 'K3f9mQ2xW7bN5vR8tY1pL4cZ6hJ0gD9sA2eU';
const TOKEN_B = 'ghp_' + 'Z9x8cV7bN6mM5lK4jH3gF2dS1aQ0wE9rT8yU';
const pack = loadSecretPack();
const fixtures: string[] = [];

afterAll(() => {
  for (const directory of fixtures) rmSync(directory, { recursive: true, force: true });
});

function repository(): string {
  const directory = mkdtempSync(join(tmpdir(), 'arniko-added-lines-'));
  fixtures.push(directory);
  run(directory, ['init', '-q', '-b', 'main']);
  run(directory, ['config', 'user.name', 'Fixture Author']);
  run(directory, ['config', 'user.email', 'fixture@example.test']);
  run(directory, ['config', 'commit.gpgsign', 'false']);
  return directory;
}

function run(directory: string, args: string[]): string {
  return execFileSync('git', args, {
    cwd: directory,
    encoding: 'utf8',
    env: {
      ...process.env,
      GIT_CONFIG_GLOBAL: '/dev/null',
      GIT_CONFIG_SYSTEM: '/dev/null',
      GIT_TERMINAL_PROMPT: '0',
    },
  });
}

function write(directory: string, files: Record<string, string>): void {
  for (const [name, content] of Object.entries(files)) {
    const path = join(directory, name);
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, content);
  }
}

function commit(directory: string, message: string): string {
  run(directory, ['add', '-A']);
  run(directory, ['commit', '-q', '-m', message]);
  return run(directory, ['rev-parse', 'HEAD']).trim();
}

describe('added-lines history over a fixture repository', () => {
  it('reports a deleted credential at the line the commit added and names the commit', async () => {
    const directory = repository();
    write(directory, { 'README.md': '# fixture\n' });
    commit(directory, 'first');
    write(directory, { 'config/app.env': `# line one\nGITHUB_TOKEN=${TOKEN_A}\n` });
    const introduced = commit(directory, 'add the deployment token');
    rmSync(join(directory, 'config/app.env'));
    write(directory, { 'config/app.env': 'GITHUB_TOKEN=\n' });
    commit(directory, 'remove the token');

    const result = await new SecretsScanner({ history: { mode: 'added-lines' } }).run({
      type: 'codebase',
      identifier: directory,
    });
    expect(result.status).toBe('completed');
    expect(result.findings).toHaveLength(1);
    const [finding] = result.findings;
    expect(finding?.ruleId).toBe('arniko.secret.github-token');
    expect(finding?.location).toMatchObject({ file: 'config/app.env', line: 2 });
    expect(finding?.metadata?.['commit']).toMatchObject({ sha: introduced, author: 'Fixture Author' });
    expect(result.metadata?.['history']).toMatchObject({
      mode: 'added-lines',
      commits: 3,
      truncated: false,
      shallow: false,
    });
    const history = result.metadata?.['history'] as { addedLines?: number } | undefined;
    expect(history?.addedLines).toBeGreaterThanOrEqual(1);
  });

  it('redacts a credential pasted into the commit subject it copies', async () => {
    const directory = repository();
    write(directory, { 'config/app.env': `GITHUB_TOKEN=${TOKEN_A}\n` });
    commit(directory, `add the token GITHUB_TOKEN=${TOKEN_A}`);
    rmSync(join(directory, 'config/app.env'));
    commit(directory, 'remove it');

    const result = await new SecretsScanner({ history: { mode: 'added-lines' } }).run({
      type: 'codebase',
      identifier: directory,
    });
    expect(result.findings).toHaveLength(1);
    expect(JSON.stringify(result.findings.map((finding) => finding.metadata))).not.toContain(TOKEN_A);
    expect(result.findings[0]?.metadata?.['commit']).toMatchObject({ author: 'Fixture Author' });
  });

  it('stops at the commit bound and says it stopped', async () => {
    const directory = repository();
    write(directory, { 'a.env': `GITHUB_TOKEN=${TOKEN_A}\n` });
    const first = commit(directory, 'add token a');
    write(directory, { 'b.env': `GITHUB_TOKEN=${TOKEN_B}\n` });
    commit(directory, 'add token b');
    // Make the working tree clean so the only findings come from the bounded
    // added-lines history pass.
    rmSync(join(directory, 'a.env'));
    rmSync(join(directory, 'b.env'));

    const result = await new SecretsScanner({ history: { mode: 'added-lines', maxCommits: 1 } }).run({
      type: 'codebase',
      identifier: directory,
    });
    expect(result.status).toBe('completed');
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]?.metadata?.['commit']).toMatchObject({ sha: first });
    expect(result.metadata?.['history']).toMatchObject({ mode: 'added-lines', truncated: true });
    const skipped = result.metadata?.['skipped'] as Array<{ reason: string }>;
    expect(skipped.some((entry) => /commits were not read/.test(entry.reason))).toBe(true);
  });

  it('fails rather than reporting clean when the target is not a repository', async () => {
    const directory = mkdtempSync(join(tmpdir(), 'arniko-added-lines-not-repo-'));
    fixtures.push(directory);
    writeFileSync(join(directory, 'notes.txt'), 'not a repository\n');
    const result = await new SecretsScanner({ history: { mode: 'added-lines' } }).run({
      type: 'codebase',
      identifier: directory,
    });
    expect(result.status).toBe('failed');
    expect(result.findings).toEqual([]);
    expect(result.error).toMatch(/history could not be read/);
  });
});

describe('the added-lines parser and injectable runner', () => {
  it('parses added blocks with their new-file line numbers and ignores removed lines', () => {
    const output = [
      '\u001eabc123\u001f1700000000\u001f2023-11-14T00:00:00Z\u001fFixture\u001fadd a key\n',
      'diff --git a/app.env b/app.env\n',
      '--- a/app.env\n',
      '+++ b/app.env\n',
      '@@ -1,0 +3,2 @@\n',
      '+GITHUB_TOKEN=' + TOKEN_A + '\n',
      '+++ not a file header, an added line starting with plus-plus\n',
      'diff --git a/old.env b/old.env\n',
      '--- a/old.env\n',
      '+++ b/old.env\n',
      '@@ -1,1 +0,0 @@\n',
      '-GITHUB_TOKEN=' + TOKEN_B + '\n',
    ].join('');
    const commits = parseAddedLinesLog(output);
    expect(commits).toHaveLength(1);
    expect(commits[0]?.ref).toMatchObject({ sha: 'abc123', author: 'Fixture', subject: 'add a key' });
    expect(commits[0]?.chunks).toEqual([
      { file: 'app.env', startLine: 3, lines: ['GITHUB_TOKEN=' + TOKEN_A, '++ not a file header, an added line starting with plus-plus'] },
    ]);
  });

  it('reports only lines a diff added, even when a removed line holds a secret', () => {
    const runner: GitRunner = (args, options) => {
      expect(options.timeoutMs).toBe(4321);
      if (args[0] === 'rev-parse') return 'false\n';
      expect(args).toContain('log');
      expect(args).toContain('--all');
      expect(args).toContain('-p');
      expect(args).toContain('-U0');
      expect(args.join(' ')).not.toMatch(/clone|fetch|pull|remote/);
      return [
        '\u001edeadbeef\u001f1700000000\u001f2023-11-14T00:00:00Z\u001fFixture\u001fremove a key\n',
        'diff --git a/app.env b/app.env\n',
        '--- a/app.env\n',
        '+++ b/app.env\n',
        '@@ -1,1 +0,0 @@\n',
        '-GITHUB_TOKEN=' + TOKEN_A + '\n',
      ].join('');
    };
    const scan = scanAddedLines('/fixture/repo', pack, { gitRunner: runner, timeoutMs: 4321 });
    expect(scan.matches).toHaveLength(0);
    expect(scan.commits).toBe(1);
    expect(scan.addedLines).toBe(0);
  });

  it('turns a runner failure into a thrown error rather than an empty result', () => {
    const runner: GitRunner = () => {
      throw new Error('git log timed out after 1 ms');
    };
    expect(() => scanAddedLines('/fixture/repo', pack, { gitRunner: runner })).toThrow(/timed out/);
  });
});
