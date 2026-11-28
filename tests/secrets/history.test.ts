/**
 * Reading a repository's history.
 *
 * The defect each test names is the one this feature exists to close: a
 * credential that was committed and then deleted is a live leak that a
 * working-tree scan reports as clean. So the first test builds exactly that
 * repository and asserts both halves — the tree scan is clean, the history scan
 * is not.
 *
 * The fixtures are real repositories under `tmpdir()`, made with git. Nothing
 * here reaches a network: a "remote" is a `file://` URL to a fixture.
 */

import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { scrubUrl } from '../../src/secrets/git.js';
import { commitsTouching } from '../../src/secrets/history.js';
import { SecretsScanner } from '../../src/secrets/index.js';

const KEY_ID = 'AKIA' + 'Q7XZ2M4PNB6TLK3D';
const SECRET_KEY = 'vJ9kQ2mX7pLr4TsW8yBn6HcD3fGa1ZeU0iRo5PqK';
const PAIR = `AWS_ACCESS_KEY_ID=${KEY_ID}\nAWS_SECRET_ACCESS_KEY=${SECRET_KEY}\n`;

const fixtures: string[] = [];

afterAll(() => {
  for (const directory of fixtures) rmSync(directory, { recursive: true, force: true });
});

/** A throwaway repository with an identity of its own, set in its own config. */
function repository(): string {
  const directory = mkdtempSync(join(tmpdir(), 'arniko-history-'));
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

/** A repository whose only credential was committed and then deleted. */
function repositoryWithDeletedCredential(): { directory: string; introduced: string } {
  const directory = repository();
  write(directory, { '.env': PAIR, 'README.md': '# fixture\n' });
  const introduced = commit(directory, 'add the deployment configuration');
  rmSync(join(directory, '.env'));
  write(directory, { '.env.example': 'AWS_ACCESS_KEY_ID=\nAWS_SECRET_ACCESS_KEY=\n' });
  commit(directory, 'stop committing the deployment configuration');
  return { directory, introduced };
}

describe('a history scan finds what the tree no longer holds', () => {
  it('reports a deleted credential, and the commit that introduced it', async () => {
    const { directory, introduced } = repositoryWithDeletedCredential();
    expect(existsSync(join(directory, '.env'))).toBe(false);

    // The control: the same scanner, over the same repository, without history.
    // It is right about the tree and wrong about the leak.
    const tree = await new SecretsScanner().run({ type: 'codebase', identifier: directory });
    expect(tree.status).toBe('completed');
    expect(tree.findings).toHaveLength(0);

    const history = await new SecretsScanner({ history: true }).run({ type: 'codebase', identifier: directory });
    expect(history.status).toBe('completed');
    expect(history.findings).toHaveLength(1);
    const [finding] = history.findings;
    expect(finding?.ruleId).toBe('arniko.secret.aws-access-key-id');
    expect(finding?.metadata?.['commit']).toMatchObject({ sha: introduced, author: 'Fixture Author' });
    expect(finding?.description).toContain(introduced.slice(0, 12));
    expect(finding?.description).toContain('Fixture Author');
    expect(history.metadata?.['history']).toMatchObject({ truncated: false, shallow: false, remote: null });
  });

  it('reports the history it read when the history holds no credential', async () => {
    const directory = repository();
    write(directory, { 'README.md': '# clean\n' });
    commit(directory, 'first');
    write(directory, { 'src/app.ts': 'export const port = 8080;\n' });
    commit(directory, 'second');

    const result = await new SecretsScanner({ history: true }).run({ type: 'codebase', identifier: directory });
    expect(result.status).toBe('completed');
    expect(result.findings).toHaveLength(0);
    // "No findings" and "read nothing" must not look the same. The counts are
    // the evidence that this scan walked the history it says it walked.
    expect(result.metadata?.['history']).toMatchObject({ commits: 2, blobs: 2, truncated: false });
  });

  it('reads the working tree as well, so an uncommitted credential is found', async () => {
    // The flag is additive. A history scan that replaced the tree pass would
    // report this repository clean, because nothing in it was ever committed.
    const directory = repository();
    write(directory, { 'README.md': '# fixture\n' });
    commit(directory, 'first');
    write(directory, { '.env': PAIR });

    const result = await new SecretsScanner({ history: true }).run({ type: 'codebase', identifier: directory });
    expect(result.status).toBe('completed');
    expect(result.findings).toHaveLength(1);
    // No commit carried it, because nobody committed it.
    expect(result.findings[0]?.metadata?.['commit']).toBeUndefined();
    expect(result.metadata?.['filesScanned']).toBeGreaterThan(0);
  });

  it('reports a credential the tree still holds once, and keeps its commit', async () => {
    const directory = repository();
    write(directory, { '.env': PAIR });
    const first = commit(directory, 'add the credentials');
    // A second between the commits, so "the earliest" is a fact and not a tie the
    // walk order decides.
    execFileSync('sleep', ['1.1']);
    write(directory, { '.env': `${PAIR}# rotated on the next deploy\n` });
    commit(directory, 'annotate the credentials');

    const result = await new SecretsScanner({ history: true }).run({ type: 'codebase', identifier: directory });
    expect(result.findings).toHaveLength(1);
    // One row, from the tree, because that is where it can be deleted now — and
    // it still names the commit, which is the other thing a reader needs.
    expect(result.metadata?.['filesScanned']).toBeGreaterThan(0);
    expect(result.findings[0]?.metadata?.['commit']).toMatchObject({ sha: first });
    expect(result.findings[0]?.description).toContain(first.slice(0, 12));
  });

  it('reports every deleted blob that carried the value, with its own commit', async () => {
    const directory = repository();
    write(directory, { '.env': PAIR });
    const first = commit(directory, 'add the credentials');
    write(directory, { '.env': `${PAIR}# rotated on the next deploy\n` });
    const second = commit(directory, 'annotate the credentials');
    rmSync(join(directory, '.env'));
    commit(directory, 'remove the credentials');

    const result = await new SecretsScanner({ history: true }).run({ type: 'codebase', identifier: directory });
    expect(result.findings).toHaveLength(2);
    expect(new Set(result.findings.map((finding) => finding.id)).size).toBe(2);
    const commits = result.findings.map(
      (finding) => (finding.metadata?.['commit'] as { sha: string } | undefined)?.sha
    );
    expect(new Set(commits)).toEqual(new Set([first, second]));
  });
});

describe('a history scan fails instead of reporting clean', () => {
  it('fails when the target is not a repository', async () => {
    const directory = mkdtempSync(join(tmpdir(), 'arniko-not-a-repo-'));
    fixtures.push(directory);
    writeFileSync(join(directory, 'notes.txt'), 'nothing committed here\n');

    const result = await new SecretsScanner({ history: true }).run({ type: 'codebase', identifier: directory });
    expect(result.status).toBe('failed');
    expect(result.findings).toHaveLength(0);
    expect(result.error).toMatch(/not a git repository/);
  });

  it('blames the missing target rather than a missing git', async () => {
    // Node reports a missing working directory as ENOENT, the same code a missing
    // binary gives. Telling them apart matters: one is a typo, the other is a
    // machine that cannot scan at all.
    const result = await new SecretsScanner({ history: true }).run({
      type: 'codebase',
      identifier: join(tmpdir(), 'arniko-no-such-repository-please'),
    });
    expect(result.status).toBe('failed');
    expect(result.error).toMatch(/does not exist/);
    expect(result.error).not.toMatch(/git is not installed/);
  });

  it('keeps a credential out of the commit subject it copies', async () => {
    const directory = repository();
    write(directory, { '.env': PAIR });
    // People paste keys into commit messages. The subject is copied into the
    // finding, and the finding is stored, so the same pack reads it.
    commit(directory, `rotate the deployment key AWS_SECRET_ACCESS_KEY=${SECRET_KEY}`);
    rmSync(join(directory, '.env'));
    commit(directory, 'stop committing the deployment configuration');

    const result = await new SecretsScanner({ history: true }).run({ type: 'codebase', identifier: directory });
    expect(result.findings).toHaveLength(1);
    expect(JSON.stringify(result.findings.map((finding) => finding.metadata))).not.toContain(SECRET_KEY);
    expect(result.findings[0]?.metadata?.['commit']).toMatchObject({ author: 'Fixture Author' });
  });

  it('says a shallow clone is not the whole history', async () => {
    const { directory } = repositoryWithDeletedCredential();
    const shallow = mkdtempSync(join(tmpdir(), 'arniko-shallow-'));
    fixtures.push(shallow);
    run(tmpdir(), ['clone', '-q', '--depth', '1', `file://${directory}`, join(shallow, 'copy')]);

    const result = await new SecretsScanner({ history: true }).run({
      type: 'codebase',
      identifier: join(shallow, 'copy'),
    });
    expect(result.status).toBe('completed');
    // The deleted credential is one commit behind the shallow boundary, so the
    // scan cannot see it. What it must not do is call that a clean history.
    expect(result.findings).toHaveLength(0);
    expect(result.metadata?.['history']).toMatchObject({ shallow: true });
    const skipped = result.metadata?.['skipped'] as Array<{ reason: string }>;
    expect(skipped.some((entry) => /shallow/.test(entry.reason))).toBe(true);
  });

  it('stops at the blob limit and says how much it did not read', async () => {
    const { directory } = repositoryWithDeletedCredential();
    const result = await new SecretsScanner({ history: { maxBlobs: 1 } }).run({
      type: 'codebase',
      identifier: directory,
    });
    expect(result.status).toBe('completed');
    expect(result.metadata?.['history']).toMatchObject({ truncated: true });
    const skipped = result.metadata?.['skipped'] as Array<{ reason: string }>;
    expect(skipped.some((entry) => /not read/.test(entry.reason))).toBe(true);
  });
});

describe('the two passes report their coverage once', () => {
  it('counts a file both passes skipped once', async () => {
    const directory = repository();
    write(directory, { 'big.env': `AWS_ACCESS_KEY_ID=${KEY_ID}\n${'#'.repeat(600)}\n` });
    commit(directory, 'add a large file');

    // Both passes must skip the file, or this measures nothing: the tree pass
    // reads file sizes and the history pass reads blob sizes.
    const result = await new SecretsScanner({
      history: { maxBlobBytes: 64 },
      maxFileBytes: 64,
    }).run({ type: 'codebase', identifier: directory });
    expect(result.status).toBe('completed');
    const skipped = result.metadata?.['skipped'] as Array<{ file: string; reason: string }>;
    const mentions = skipped.filter((entry) => entry.file.endsWith('big.env'));
    expect(mentions).toHaveLength(1);
    expect(result.metadata?.['skippedFiles']).toBe(1);
  });

});

describe('a history scan reads the target it was given', () => {
  it('ignores a git directory the caller inherited', async () => {
    // A scan started from a git hook inherits GIT_DIR, and git would answer about
    // that repository rather than the one the scan named. The finding has to come
    // from the target, wherever the caller was standing.
    const { directory } = repositoryWithDeletedCredential();
    const decoy = repository();
    write(decoy, { 'README.md': '# nothing to see\n' });
    commit(decoy, 'decoy');

    const previous = process.env['GIT_DIR'];
    process.env['GIT_DIR'] = join(decoy, '.git');
    try {
      const result = await new SecretsScanner({ history: true }).run({ type: 'codebase', identifier: directory });
      expect(result.status).toBe('completed');
      expect(result.findings).toHaveLength(1);
    } finally {
      if (previous === undefined) delete process.env['GIT_DIR'];
      else process.env['GIT_DIR'] = previous;
    }
  });

  it('fails when the object database cannot return a blob it lists', async () => {
    // A repository with a missing object cannot be walked. The scan says so and
    // names the object; a count of blobs read over a history with a hole in it
    // would be a claim about content nobody looked at.
    const { directory } = repositoryWithDeletedCredential();
    const oid = run(directory, ['rev-parse', 'HEAD~1:.env']).trim();
    rmSync(join(directory, '.git', 'objects', oid.slice(0, 2), oid.slice(2)));

    const result = await new SecretsScanner({ history: true }).run({ type: 'codebase', identifier: directory });
    expect(result.status).toBe('failed');
    expect(result.error).toContain(oid);
  });
});

describe('a remote target is read by cloning it', () => {
  it('reads the history of a repository named by URL', async () => {
    const { directory, introduced } = repositoryWithDeletedCredential();
    const url = `file://${directory}`;

    const result = await new SecretsScanner({ history: true }).run({ type: 'codebase', identifier: url });
    expect(result.status).toBe('completed');
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]?.metadata?.['commit']).toMatchObject({ sha: introduced });
    expect(result.metadata?.['history']).toMatchObject({ remote: url });
  });

  it('refuses a remote target that was not asked to be read as history', async () => {
    const result = await new SecretsScanner().run({
      type: 'codebase',
      identifier: 'https://example.invalid/team/repo.git',
    });
    expect(result.status).toBe('failed');
    expect(result.error).toMatch(/enable history/);
  });

  it('fails, rather than scanning nothing, when the remote cannot be cloned', async () => {
    const result = await new SecretsScanner({ history: true }).run({
      type: 'codebase',
      identifier: 'file:///nonexistent/arniko-fixture/repo.git',
    });
    expect(result.status).toBe('failed');
    expect(result.error).toMatch(/could not be cloned/);
  });

  it('keeps a credential out of a URL it repeats back', () => {
    expect(scrubUrl('https://oauth2:ghp_abcdefghijklmnop@github.com/team/repo.git')).toBe(
      'https://[REDACTED]@github.com/team/repo.git'
    );
    expect(scrubUrl('remote: Repository not found. https://x-access-token:abc123@github.com/a/b')).toBe(
      'remote: Repository not found. https://[REDACTED]@github.com/a/b'
    );
  });
});

describe('the commit a blob came from', () => {
  it('counts every commit that touched the blob, and keeps the oldest first', () => {
    const directory = repository();
    write(directory, { '.env': PAIR });
    commit(directory, 'add the credentials');
    execFileSync('sleep', ['1.1']);
    rmSync(join(directory, '.env'));
    commit(directory, 'remove the credentials');

    const oid = run(directory, ['rev-parse', 'HEAD~1:.env']).trim();
    // A cap below the true count: the list stops at it and the total does not,
    // which is the difference between "we kept one" and "only one exists".
    const touched = commitsTouching(directory, oid, { max: 1 });
    expect(touched.total).toBe(2);
    expect(touched.commits).toHaveLength(1);
    expect(touched.commits[0]?.subject).toBe('add the credentials');
  });
});

describe('history and decoding together', () => {
  it('finds a value that was committed encoded and later deleted', async () => {
    const directory = repository();
    const encoded = Buffer.from(PAIR, 'utf8').toString('base64');
    write(directory, { '.env.ci': `ENV_BLOB='${encoded}'\n` });
    const introduced = commit(directory, 'add the pipeline blob');
    rmSync(join(directory, '.env.ci'));
    commit(directory, 'remove the pipeline blob');

    const result = await new SecretsScanner({ history: true }).run({ type: 'codebase', identifier: directory });
    expect(result.findings).toHaveLength(1);
    const [finding] = result.findings;
    expect(finding?.metadata?.['decodeSteps']).toEqual(['base64']);
    expect(finding?.metadata?.['commit']).toMatchObject({ sha: introduced });
    expect(finding?.description).toContain('base64-encoded');
  });
});
