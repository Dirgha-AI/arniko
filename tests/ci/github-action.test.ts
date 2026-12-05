/**
 * The generated workflow snippets.
 *
 * The point of these is that they name a command that exists and a flag that
 * command has: the pull request job has to run `arniko ci`, because `arniko scan`
 * has no `--fail-on` and compares nothing.
 */

import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { generateGitHubAction, generateGitLabCI } from '../../src/ci/github-action.js';
import { parseFailOn } from '../../src/ci/gate.js';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));
const cli = join(repoRoot, 'dist', 'cli.js');

describe('the generated workflows', () => {
  const github = generateGitHubAction();

  it('checks the pull request with arniko ci between the base and head commits', () => {
    expect(github).toContain('arniko ci');
    expect(github).toContain('--base origin/${{ github.base_ref }}');
    expect(github).toContain('--head HEAD');
    expect(github).toContain('fetch-depth: 0');
  });

  it('gates on a policy arniko ci actually has', () => {
    const spec = /--fail-on (\S+)/.exec(github)?.[1] ?? '';
    expect(spec.length).toBeGreaterThan(0);
    expect(() => parseFailOn(spec)).not.toThrow();
  });

  it('uploads SARIF and the summary whatever the exit code', () => {
    expect(github).toContain('github/codeql-action/upload-sarif@v3');
    expect(github).toContain('if: always()');
    expect(github).toContain('arniko-ci.json');
  });

  it('passes the tools and the schedule through when given', () => {
    const custom = generateGitHubAction({
      tools: ['opengrep', 'betterleaks'],
      failOn: 'exploitable',
      schedule: '0 3 * * *',
    });
    expect(custom).toContain('--tools opengrep,betterleaks');
    expect(custom).toContain('--fail-on exploitable');
    expect(custom).toContain("cron: '0 3 * * *'");
  });

  it('writes a merge request job for gitlab that reads the same policy', () => {
    const gitlab = generateGitLabCI({ failOn: 'reachable:critical' });
    expect(gitlab).toContain('arniko ci');
    expect(gitlab).toContain('--fail-on reachable:critical');
    expect(gitlab).toContain('merge_request_event');
  });
});

/**
 * The templates executed as written.
 *
 * A generated workflow nobody runs is a claim, not a feature. The install step
 * pinned the registry's `latest` — a moving reference to a package no registry
 * serves — and nothing in this repository had ever executed the command line the
 * customer's runner receives. Both templates are generated here, the `arniko ci`
 * command is lifted out of the generated text exactly as a runner would fold it,
 * and the shipped binary runs with that argv against a git repository with the
 * base and head the workflow names.
 */
describe('the generated workflows, run with their own argv', () => {
  let repo: string;
  let bin: string;

  const git = (cwd: string, args: string[]) => {
    const result = spawnSync('git', args, { cwd, encoding: 'utf8' });
    if (result.status !== 0) throw new Error(`git ${args.join(' ')}: ${result.stderr}`);
    return (result.stdout ?? '').trim();
  };

  beforeAll(() => {
    repo = mkdtempSync(join(tmpdir(), 'arniko-ci-repo-'));
    bin = mkdtempSync(join(tmpdir(), 'arniko-ci-bin-'));

    // A completed scan that found nothing, so the gate has a verdict to report
    // and the job's exit code does not depend on what this machine installed.
    writeFileSync(
      join(bin, 'opengrep'),
      `#!/bin/sh
if [ "$1" = "--version" ]; then echo "1.186.0"; exit 0; fi
echo '{"results":[],"errors":[],"paths":{"scanned":["src/a.ts"]}}'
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
    // The workflow compares against `origin/${{ github.base_ref }}`, so the base
    // commit has to be reachable under that name without a network fetch.
    git(repo, ['update-ref', 'refs/remotes/origin/main', git(repo, ['rev-parse', 'HEAD'])]);
    writeFileSync(join(repo, 'src', 'b.ts'), 'export const b = 2;\n');
    git(repo, ['add', '.']);
    git(repo, ['commit', '-qm', 'head']);
  });

  afterAll(() => {
    rmSync(repo, { recursive: true, force: true });
    rmSync(bin, { recursive: true, force: true });
  });

  function runCi(argv: string[]) {
    const result = spawnSync(process.execPath, [cli, ...argv], {
      cwd: repo,
      encoding: 'utf8',
      maxBuffer: 32 * 1024 * 1024,
      env: {
        ...process.env,
        PATH: `${bin}:${process.env['PATH'] ?? ''}`,
        ARNIKO_DATABASE_URL: '',
        DATABASE_URL: '',
        ARNIKO_LOG_LEVEL: 'error',
      },
    });
    if (result.error) throw result.error;
    return { status: result.status, output: `${result.stdout ?? ''}${result.stderr ?? ''}` };
  }

  /** The argv of the GitHub job's `run: >` block, with the runner's expression substituted. */
  function githubArgv(workflow: string): string[] {
    const lines = workflow.split('\n');
    const start = lines.findIndex((line) => line.includes('run: >'));
    expect(start, 'the GitHub workflow has no folded run block').toBeGreaterThan(-1);
    const args: string[] = [];
    for (const line of lines.slice(start + 1)) {
      const text = line.trim();
      if (text === '' || !/^\s{10,}/.test(line)) break;
      args.push(...text.replace('${{ github.base_ref }}', 'main').split(/\s+/));
    }
    expect(args[0]).toBe('arniko');
    return args.slice(1);
  }

  /** The argv of the GitLab job's `script: - |` block, with its CI variable substituted. */
  function gitlabArgv(pipeline: string): string[] {
    const lines = pipeline.split('\n');
    const start = lines.findIndex((line) => line.trim() === 'script:');
    expect(start, 'the GitLab pipeline has no script block').toBeGreaterThan(-1);

    const block: string[] = [];
    for (const line of lines.slice(start + 1)) {
      if (line.trim() === '') continue;
      // The block scalar's own marker, then the command at the deeper indent.
      if (/^\s{4}-\s*\|$/.test(line)) continue;
      if (/^\s{6}/.test(line)) {
        block.push(line.trim().replace(/\\$/, ''));
        continue;
      }
      break;
    }

    const args = block.join(' ').replace('$CI_MERGE_REQUEST_TARGET_BRANCH_NAME', 'main').split(/\s+/);
    expect(args[0]).toBe('arniko');
    return args.slice(1);
  }

  it('runs the command the GitHub job runs, and writes the three files the next steps read', () => {
    const workflow = generateGitHubAction({ tools: ['opengrep'] });
    const argv = githubArgv(workflow);

    // `arniko ci` parses every one of these; a flag it did not know is refused
    // before any work starts, which is what the unknown-option assertion covers.
    expect(argv).toContain('--base');
    expect(argv).toContain('--fail-on');
    expect(argv).toContain('--sarif');
    expect(argv).toContain('--summary');
    expect(argv).toContain('--output');

    const result = runCi(argv);

    expect(result.output).not.toMatch(/Unknown option/);
    expect(result.output).not.toMatch(/arniko ci needs --base/);
    for (const file of ['arniko.sarif', 'arniko-ci.json', 'comment.md']) {
      const written = join(repo, file);
      expect(existsSync(written), `${file} was not written:\n${result.output}`).toBe(true);
      expect(readFileSync(written, 'utf8').length).toBeGreaterThan(0);
    }
    const sarif = JSON.parse(readFileSync(join(repo, 'arniko.sarif'), 'utf8')) as { runs: unknown[] };
    expect(Array.isArray(sarif.runs)).toBe(true);
  });

  it('runs the command the GitLab job runs', () => {
    const pipeline = generateGitLabCI({ tools: ['opengrep'] });
    const argv = gitlabArgv(pipeline);

    const result = runCi(argv);

    expect(result.output).not.toMatch(/Unknown option/);
    expect(existsSync(join(repo, 'arniko.sarif'))).toBe(true);
  });

  it('pins the install to a version and a hash instead of the registry\'s latest', () => {
    const workflow = generateGitHubAction();
    const pipeline = generateGitLabCI();
    // The version is package.json's, read the same way the template reads it, so
    // bumping the manifest moves the pin and this expectation together.
    const releaseVersion = (JSON.parse(readFileSync(join(repoRoot, 'package.json'), 'utf8')) as { version: string }).version;

    expect(workflow).not.toMatch(/npm i -g @dirgha\/arniko\s*$/m);
    expect(workflow).toContain(`ARNIKO_TARBALL: dirgha-arniko-${releaseVersion}.tgz`);
    expect(pipeline).toContain(`ARNIKO_TARBALL: dirgha-arniko-${releaseVersion}.tgz`);
    expect(workflow).toContain(`Install Arniko ${releaseVersion}`);
    // The hash is checked before npm sees the file, and it is the customer's
    // value rather than a constant here: this template ships inside the tarball
    // that hash names, so any constant written into it would describe different
    // bytes than the ones it is inside. A missing hash is a named refusal, not
    // an install that runs without evidence.
    expect(workflow).toContain('ARNIKO_SHA256: ${{ vars.ARNIKO_TARBALL_SHA256 }}');
    expect(workflow).toContain('ARNIKO_SHA256:?');
    expect(pipeline).toContain('ARNIKO_SHA256:?');
    expect(workflow).not.toMatch(/^ {10}ARNIKO_SHA256: [0-9a-f]{64}$/m);
    expect(pipeline).not.toMatch(/^ {4}ARNIKO_SHA256: [0-9a-f]{64}$/m);
    expect(workflow).toMatch(/sha256sum -c -/);
    expect(workflow).not.toMatch(/\|\s*sh\b/);
  });

  it('takes the artifact URL from the customer, because no release is published yet', () => {
    const workflow = generateGitHubAction();
    const pipeline = generateGitLabCI();

    // v0.2.4 is not published yet, so a hardcoded download URL would be a link
    // to nothing. The step names the variable it needs and refuses to run without
    // it, rather than fetching whatever answers at a guessed address.
    expect(workflow).toContain('ARNIKO_TARBALL_URL: ${{ vars.ARNIKO_TARBALL_URL }}');
    expect(workflow).toContain('ARNIKO_TARBALL_URL:?');
    expect(pipeline).toContain('ARNIKO_TARBALL_URL:?');
    expect(pipeline).toContain('process.env.ARNIKO_TARBALL_URL');
    expect(workflow).not.toMatch(/releases\/download\/v[0-9.]+\/?\$?\{?ARNIKO/);
  });
});
