/**
 * The defects an independent review found, each with the tree that shows it.
 *
 * Every case here reported the safe answer before the fix: a wildcard policy read
 * as no wildcard, a missing encryption attribute read as encryption, an ingress
 * rule correlated across two different rules, a bucket policy judged against a
 * setting a bucket policy cannot hold, a manifest in JSON dropped without a word,
 * and a guess at a Go import recorded as a direct edge. The tree is committed
 * because the point of each case is the shape of the file, not the shape of a
 * string built in the test.
 */

import fs from 'node:fs';
import os from 'node:os';
import path, { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { scanInfrastructure } from '../../src/iac/index.js';
import { ArnikoIacScanner } from '../../src/scanners/arnikoIac.js';

const REVIEW = join(__dirname, '..', 'fixtures', 'iac', 'review');

function results(target: string): ReturnType<typeof scanInfrastructure>['results'] {
  return scanInfrastructure({ target }).results;
}

function outcomes(target: string, checkId: string): string[] {
  return results(target)
    .filter((entry) => entry.checkId === checkId)
    .map((entry) => entry.status);
}

describe('a wildcard policy is a finding, however the document is written', () => {
  const ID = 'ARNIKO_TF_IAM_WILDCARD_ACTION';

  it('reads a policy written as an HCL object', () => {
    expect(outcomes(join(REVIEW, 'iam-object'), ID)).toEqual(['failed']);
  });

  it('reads a policy written with jsonencode', () => {
    expect(outcomes(join(REVIEW, 'iam-jsonencode'), ID)).toEqual(['failed']);
  });

  it('reads a policy written as a heredoc of JSON', () => {
    expect(outcomes(join(REVIEW, 'iam-heredoc'), ID)).toEqual(['failed']);
  });

  it('reads the file when the document is an expression, and answers unknown', () => {
    // `jsonencode(var.policy_document)` is the common form for a document built
    // elsewhere. The reader cannot see inside it, so the resource must still be
    // read and the check must answer unknown. A resource missing from the graph
    // is a whole file of checks lost, which is what a stray `expect(')')` did.
    const tree = join(REVIEW, 'iam-jsonencode-dynamic');
    const result = scanInfrastructure({ target: tree });
    expect(result.graph.resources.map((entry) => entry.address).sort()).toEqual([
      'aws_iam_policy.from_local',
      'aws_iam_policy.from_variable',
    ]);
    expect(result.graph.unreadable).toEqual([]);
    const outcomes = result.results.filter((entry) => entry.checkId === ID);
    expect(outcomes.map((entry) => entry.status).sort()).toEqual(['unknown', 'unknown']);
    expect(outcomes[0]?.reason).toContain('jsonencode');
  });
});

describe('an attribute whose default is the vulnerability is not a pass', () => {
  it('fails a Kinesis stream that sets no encryption type', () => {
    expect(outcomes(join(REVIEW, 'defaults-absent'), 'ARNIKO_TF_KINESIS_ENCRYPTED')).toEqual(['failed']);
  });

  it('fails a GCP firewall that sets no source ranges', () => {
    expect(outcomes(join(REVIEW, 'defaults-absent'), 'ARNIKO_TF_GCP_FIREWALL_OPEN')).toEqual(['failed']);
  });
});

describe('a CloudFormation ingress rule is judged as one rule', () => {
  it('passes a group whose SSH range is private while HTTP is open to the world', () => {
    expect(outcomes(join(REVIEW, 'sg-mixed'), 'ARNIKO_CFN_SG_OPEN_SSH')).toEqual(['passed']);
  });

  it('still finds the rule that is open to the world', () => {
    // The same tree, a different check: a pass on one rule is not a pass on the
    // group, and a check that stopped firing here would look green.
    expect(outcomes(join(REVIEW, 'sg-mixed'), 'ARNIKO_CFN_SG_OPEN_TO_WORLD')).toEqual(['failed']);
  });
});

describe('a check is not run against a resource type that cannot hold its attribute', () => {
  it('does not judge a bucket policy on the bucket public-access setting', () => {
    expect(outcomes(join(REVIEW, 'bucket-policy-only'), 'ARNIKO_CFN_S3_BLOCK_PUBLIC')).toEqual([]);
  });
});

describe('every infrastructure file lands in the accounting', () => {
  it('reads a Kubernetes manifest written as JSON', () => {
    const result = scanInfrastructure({ target: join(REVIEW, 'json-manifest') });
    expect(result.graph.sources.map((entry) => entry.path).sort()).toEqual(['pod.json']);
    expect(result.results.some((entry) => entry.checkId === 'ARNIKO_K8S_PRIVILEGED_CONTAINER' && entry.status === 'failed')).toBe(true);
  });

  it('names an unrendered template instead of walking past it', () => {
    const result = scanInfrastructure({ target: join(REVIEW, 'json-manifest') });
    const template = result.graph.excluded.find((entry) => entry.path === 'charts/app/templates/deploy.yaml');
    expect(template?.framework).toBe('kubernetes');
    expect(template?.reason).toContain('template');
  });

  it('reads a manifest whose JSON is on one line', () => {
    // `frameworkOf` matched `apiVersion` only at the start of a line, so a
    // minified manifest was set aside while every indented one was read.
    const result = scanInfrastructure({ target: join(REVIEW, 'minified-manifest') });
    expect(result.graph.sources.map((entry) => entry.path)).toEqual(['pod.json']);
    expect(result.graph.excluded).toEqual([]);
    expect(result.results.some((entry) => entry.checkId === 'ARNIKO_K8S_PRIVILEGED_CONTAINER' && entry.status === 'failed')).toBe(true);
  });

  it('names a Terraform JSON file instead of counting it and dropping it', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-tf-json-'));
    try {
      fs.writeFileSync(path.join(dir, 'main.tf.json'), JSON.stringify({ resource: { aws_s3_bucket: { b: {} } } }));
      const result = scanInfrastructure({ target: dir });
      expect(result.counts.files).toBe(1);
      expect(result.graph.excluded.map((entry) => entry.path)).toEqual(['main.tf.json']);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('does not read a file that is not infrastructure as an unreadable one', () => {
    const result = scanInfrastructure({ target: join(REVIEW, 'json-manifest') });
    expect(result.graph.unreadable).toEqual([]);
  });
});

describe('nothing analysed is not a clean scan', () => {
  it('skips, rather than completes, a tree whose Terraform declares no resource', async () => {
    const scanner = new ArnikoIacScanner();
    const outcome = await scanner.scan({ type: 'config', identifier: join(REVIEW, 'variables-only') });
    expect(outcome.status).toBe('skipped');
    expect(outcome.reason).toContain('no resource');
  });
});
