/**
 * CI templates for Bitbucket Pipelines, Azure Pipelines, Jenkins and CircleCI,
 * and the `arniko ci --template <provider>` command that prints any of them.
 *
 * Every template runs `arniko ci` against the pull request's base and head and
 * installs the pinned tarball checked against its sha256. A template that ran an
 * unpinned install, or a gate that could not fail, would pass this test only if
 * the assertions were missing.
 */

import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeAll, describe, expect, it } from 'vitest';
import { parse } from 'yaml';
import {
  CI_PROVIDERS,
  generateAzurePipelines,
  generateBitbucketPipelines,
  generateCircleCIConfig,
  generateGitHubAction,
  generateGitLabCI,
  generateJenkinsfile,
} from '../../src/ci/index.js';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));
const cli = join(repoRoot, 'dist', 'cli.js');

const generators: Record<string, (options?: { tools?: string[]; failOn?: string }) => string> = {
  github: generateGitHubAction,
  gitlab: generateGitLabCI,
  bitbucket: generateBitbucketPipelines,
  azure: generateAzurePipelines,
  jenkins: generateJenkinsfile,
  circleci: generateCircleCIConfig,
};

beforeAll(() => {
  if (!existsSync(cli)) {
    throw new Error(`No built CLI at ${cli}. The integration tests run the shipped binary; run \`pnpm build\` first.`);
  }
});

describe('the CI templates', () => {
  it('covers every provider the CLI names', () => {
    expect(Object.keys(generators).sort()).toEqual([...CI_PROVIDERS].sort());
  });

  for (const provider of CI_PROVIDERS) {
    it(`${provider} runs arniko ci against base and head and pins the install`, () => {
      const template = generators[provider]!();
      expect(template).toContain('arniko ci');
      expect(template).toContain('--base');
      expect(template).toContain('--head');
      expect(template).toContain('--fail-on exploitable:critical,reachable:critical');
      expect(template).toContain('--sarif arniko.sarif');
      expect(template).toContain('--summary arniko-ci.json');
      expect(template).toContain('--output comment.md');
      expect(template).toMatch(/ARNIKO_TARBALL\s*[:=]\s*'?dirgha-arniko-0\.3\.0\.tgz'?/);
      expect(template).toMatch(
        /ARNIKO_SHA256\s*[:=]\s*'?d101b36c14b5cceab080966437b5b688b71925bf9148ed519c8be25f7803639e'?/
      );
      expect(template).toContain('sha256sum -c -');
      expect(template).toContain('ARNIKO_TARBALL_URL:?');
      expect(template).not.toMatch(/npm i -g @dirgha\/arniko/);
    });

    it(`${provider} carries the tools and fail policy it was given`, () => {
      const template = generators[provider]!({ tools: ['opengrep', 'arniko-secrets'], failOn: 'reachable:high' });
      expect(template).toContain('--tools opengrep,arniko-secrets');
      expect(template).toContain('--fail-on reachable:high');
    });
  }

  it('quotes a fail policy or tool list that is not a bare shell word', () => {
    const template = generateAzurePipelines({ tools: ['opengrep; rm -rf /'], failOn: 'reachable:high; echo x' });
    expect(template).toContain("--fail-on 'reachable:high; echo x'");
    expect(template).toContain("--tools 'opengrep; rm -rf /'");
  });

  it('parses as YAML for the providers whose config is YAML', () => {
    for (const template of [generateBitbucketPipelines(), generateAzurePipelines(), generateCircleCIConfig()]) {
      expect(() => parse(template)).not.toThrow();
    }
  });

  it('writes a Jenkinsfile with a pipeline, the gate and archived artifacts', () => {
    const jenkins = generateJenkinsfile();
    expect(jenkins).toContain('pipeline {');
    expect(jenkins).toContain('archiveArtifacts');
    expect(jenkins).toContain('origin/${CHANGE_TARGET}');
  });

  it('uses each provider own base ref and artifact mechanism', () => {
    expect(generateBitbucketPipelines()).toContain('origin/$BITBUCKET_PR_DESTINATION_BRANCH');
    const azure = generateAzurePipelines();
    expect(azure).toContain('SYSTEM_PULLREQUEST_TARGETBRANCH: $(System.PullRequest.TargetBranch)');
    expect(azure).toContain('origin/${SYSTEM_PULLREQUEST_TARGETBRANCH#refs/heads/}');
    expect(azure).toContain('publish:');
    expect(azure).not.toContain('\ntrigger:');
    expect(azure).toContain("ARNIKO_TARBALL_URL: ''");
    expect(generateCircleCIConfig()).toContain('origin/<< pipeline.parameters.base >>');
    expect(generateCircleCIConfig()).toContain('store_artifacts:');
  });
});

describe('arniko ci --template', () => {
  it('prints the template for every provider and exits 0', () => {
    for (const provider of CI_PROVIDERS) {
      const run = spawnSync(process.execPath, [cli, 'ci', '--template', provider], { encoding: 'utf8' });
      expect({ provider, status: run.status }).toEqual({ provider, status: 0 });
      expect(run.stdout).toContain('arniko ci');
      expect(run.stdout).toContain('--base');
    }
  }, 120_000);

  it('refuses an invalid --fail-on policy before printing a template', () => {
    const run = spawnSync(process.execPath, [cli, 'ci', '--template', 'github', '--fail-on', 'bogus'], {
      encoding: 'utf8',
    });
    expect(run.status).toBe(3);
    expect(`${run.stdout}${run.stderr}`).toContain('is not a finding state');
  });

  it('passes --tools and --fail-on through to the template', () => {
    const run = spawnSync(
      process.execPath,
      [cli, 'ci', '--template', 'gitlab', '--tools', 'opengrep', '--fail-on', 'reachable:high'],
      { encoding: 'utf8' }
    );
    expect(run.status).toBe(0);
    expect(run.stdout).toContain('--tools opengrep');
    expect(run.stdout).toContain('--fail-on reachable:high');
  }, 120_000);

  it('refuses an unknown provider and a missing value', () => {
    const unknown = spawnSync(process.execPath, [cli, 'ci', '--template', 'travis'], { encoding: 'utf8' });
    expect(unknown.status).toBe(3);
    expect(`${unknown.stdout}${unknown.stderr}`).toContain('--template travis is not a CI provider');
    const missing = spawnSync(process.execPath, [cli, 'ci', '--template'], { encoding: 'utf8' });
    expect(missing.status).toBe(3);
    expect(`${missing.stdout}${missing.stderr}`).toContain('--template needs a provider');
  }, 120_000);
});
