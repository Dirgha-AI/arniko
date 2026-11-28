/**
 * `arniko iac` through the built CLI.
 *
 * The unit tests drive the engine; this drives the command a person types, which
 * is where the exit code and the JSON shape live. Three outcomes matter and each
 * gets a case: a failed check exits 1, a tree with no infrastructure file exits 2
 * with the reason on stderr, and a tree whose only file does not parse exits 2
 * rather than passing quietly.
 */
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { REPO_ROOT, runCli } from './helpers.js';

const FIXTURES = join(REPO_ROOT, 'tests', 'fixtures', 'iac');

interface IacDocument {
  counts: { resources: number; checks: number; failed: number; unknown: number; files: number; needsCredentials: number };
  frameworks: Array<{ framework: string; files: number; resources: number; failed: number }>;
  sources: Array<{ path: string; framework: string; resources: number; origin?: string }>;
  unreadable: Array<{ path: string; reason: string }>;
  results: Array<{ checkId: string; status: string; resource?: { address: string; file: string; line: number }; reason?: string }>;
  probes: Array<{ id: string; status: string; provider: string; api: string; triggeredBy: string }>;
  probesConsidered: number;
}

describe('arniko iac', () => {
  it('reports the Terraform violations and exits 1', () => {
    const result = runCli(['iac', '--target', join(FIXTURES, 'terraform'), '--format', 'json'], { timeoutMs: 120_000 });
    expect(result.status, result.stderr).toBe(1);
    const document = JSON.parse(result.stdout) as IacDocument;
    expect(document.sources).toEqual([{ path: 'main.tf', framework: 'terraform', resources: 6 }]);
    expect(document.counts.failed).toBeGreaterThan(0);
    expect(document.counts.unknown).toBe(1);
    const publicBucket = document.results.find((entry) => entry.checkId === 'ARNIKO_TF_S3_PUBLIC_ACL' && entry.status === 'failed');
    expect(publicBucket?.resource?.file).toBe('main.tf');
    expect(publicBucket?.resource?.address).toBe('aws_s3_bucket.public');
  });

  it('exits 0 and names the frameworks when every check passes', () => {
    const result = runCli(['iac', '--target', join(FIXTURES, 'compliant'), '--format', 'json'], { timeoutMs: 120_000 });
    expect(result.status, result.stderr).toBe(0);
    const document = JSON.parse(result.stdout) as IacDocument;
    expect(document.counts.failed).toBe(0);
    expect(document.frameworks.map((entry) => entry.framework).sort()).toEqual(['cloudformation', 'dockerfile', 'kubernetes', 'terraform']);
  });

  it('exits 2 with a reason when there is no infrastructure file', () => {
    const result = runCli(['iac', '--target', join(REPO_ROOT, 'src', 'iac')], { timeoutMs: 120_000 });
    // That directory holds no .tf/.yaml/Dockerfile, so nothing was analysed.
    expect(result.status).toBe(2);
    expect(result.stderr).toContain('Nothing analysed');
  });

  it('exits 2 when the only infrastructure file does not parse, and names it', () => {
    const result = runCli(['iac', '--target', join(FIXTURES, 'unreadable')], { timeoutMs: 120_000 });
    expect(result.status).toBe(2);
    expect(result.stdout).toContain('broken.yaml');
    expect(result.stderr).toContain('every infrastructure file failed to parse');
  });

  it('judges an exported state file with the Terraform pack and exits 1', () => {
    const result = runCli(['iac', '--target', join(FIXTURES, 'tfstate'), '--format', 'json'], { timeoutMs: 120_000 });
    expect(result.status, result.stderr).toBe(1);
    const document = JSON.parse(result.stdout) as IacDocument;
    expect(document.sources).toEqual([{ path: 'terraform.tfstate', framework: 'terraform', resources: 5, origin: 'deployed' }]);
    const failure = document.results.find((entry) => entry.checkId === 'ARNIKO_TF_S3_PUBLIC_ACL' && entry.status === 'failed');
    expect(failure?.resource).toMatchObject({ address: 'aws_s3_bucket.logs', file: 'terraform.tfstate' });
  });

  it('states the live probes it could not answer, with the call for each', () => {
    const result = runCli(['iac', '--target', join(FIXTURES, 'tfstate'), '--format', 'json'], { timeoutMs: 120_000 });
    const document = JSON.parse(result.stdout) as IacDocument;
    expect(document.counts.needsCredentials).toBe(document.probes.length);
    expect(document.probes.length).toBeGreaterThan(0);
    expect(document.probesConsidered).toBeGreaterThan(document.probes.length);
    expect(document.probes.every((probe) => probe.status === 'needs_credentials' && probe.api !== '' && probe.triggeredBy !== '')).toBe(true);
    // The probes are in no verdict, so nothing downstream can read them as a pass.
    expect(document.results.some((entry) => entry.status === 'needs_credentials' || entry.checkId.startsWith('ARNIKO_PROBE_'))).toBe(false);
  });

  it('says on the console how many live probes it could not answer', () => {
    const result = runCli(['iac', '--target', join(FIXTURES, 'tfstate')], { timeoutMs: 120_000 });
    expect(result.stdout).toContain('live probes need a cloud credential and were not answered');
    expect(result.stdout).toContain('NO CREDENTIAL');
    expect(result.stdout).toContain('aws s3api get-bucket-versioning');
    expect(result.stdout).toContain('so the question is live');
  });

  it('restricts the scan to IAM policy documents when asked, and does not drop the flag', () => {
    const directory = mkdtempSync(join(tmpdir(), 'arniko-iam-only-'));
    writeFileSync(
      join(directory, 'admin.json'),
      JSON.stringify({ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: '*', Resource: '*' }] }),
    );
    writeFileSync(join(directory, 'main.tf'), 'resource "aws_s3_bucket" "public" {\n  bucket = "x"\n  acl    = "public-read"\n}\n');
    const result = runCli(['iac', '--target', directory, '--framework', 'iam', '--format', 'json'], { timeoutMs: 120_000 });
    const document = JSON.parse(result.stdout) as IacDocument;
    expect(document.frameworks.map((entry) => entry.framework)).toEqual(['iam']);
    expect(document.results.every((entry) => entry.checkId.startsWith('ARNIKO_IAM_'))).toBe(true);
  });

  it('exits 0 when every check passed, and still states the probes it could not answer', () => {
    // The decision, pinned: an unanswered probe is not a failure. It is in the
    // document and on the console, and a CI gate reading only the exit status
    // does not see it.
    const directory = mkdtempSync(join(tmpdir(), 'arniko-probes-only-'));
    writeFileSync(
      join(directory, 'readonly.json'),
      JSON.stringify({ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: 's3:GetObject', Resource: 'arn:aws:s3:::logs/*' }] }),
    );
    const result = runCli(['iac', '--target', directory, '--format', 'json'], { timeoutMs: 120_000 });
    expect(result.status, result.stderr).toBe(0);
    const document = JSON.parse(result.stdout) as IacDocument;
    expect(document.counts.failed).toBe(0);
    expect(document.counts.needsCredentials).toBeGreaterThan(0);
  });

  it('restricts the scan to one framework when asked', () => {
    const result = runCli(['iac', '--target', FIXTURES, '--framework', 'dockerfile', '--format', 'json'], { timeoutMs: 120_000 });
    const document = JSON.parse(result.stdout) as IacDocument;
    expect(document.frameworks.map((entry) => entry.framework)).toEqual(['dockerfile']);
    expect(document.results.every((entry) => entry.checkId.startsWith('ARNIKO_DOCKER'))).toBe(true);
  });
});
