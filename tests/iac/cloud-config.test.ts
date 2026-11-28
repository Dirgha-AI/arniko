/**
 * Exported configuration: Terraform state, IAM policy documents, and the probes
 * that need a credential.
 *
 * The three are one feature. A scan with no credential can judge what a file
 * says; it cannot ask what the account holds. State and policy documents widen
 * what a file can tell us, and the probe catalogue states the rest out loud so an
 * empty result is never mistaken for a clean account.
 *
 * Each case here is written to fail against the code before this change: the
 * readers did not exist, so a `.tfstate` was excluded from the walk and an IAM
 * document was a JSON file matching no framework.
 */

import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { loadChecks } from '../../src/iac/checks.js';
import { readFileSync } from 'node:fs';
import { isPolicyDocument, parsePolicyDocument } from '../../src/iac/iamPolicy.js';
import { iacPackDirectory, scanInfrastructure, shippedProbes } from '../../src/iac/index.js';
import { parseTerraformState } from '../../src/iac/tfstate.js';
import { frameworkOf } from '../../src/iac/parse.js';
import { providerServiceOf } from '../../src/iac/probes.js';
import { runCheck } from '../../src/iac/policy.js';
import type { IacResource } from '../../src/iac/types.js';
import { ArnikoIacScanner } from '../../src/scanners/arnikoIac.js';

const FIXTURES = join(__dirname, '..', 'fixtures', 'iac');
const PACK = loadChecks(iacPackDirectory());

function scan(target: string) {
  return scanInfrastructure({ target, pack: PACK });
}

function failedFor(result: ReturnType<typeof scan>, checkId: string) {
  return result.results.filter((entry) => entry.checkId === checkId && entry.status === 'failed');
}

describe('a Terraform state file is the deployed record', () => {
  it('reads every instance, with the module path and the index in its address', () => {
    const result = scan(join(FIXTURES, 'tfstate'));
    expect(result.graph.resources.map((entry) => entry.address).sort()).toEqual([
      'aws_kms_key.logs',
      'aws_s3_bucket.logs',
      'data.aws_caller_identity.current',
      'module.assets.aws_s3_bucket.assets["eu"]',
      'module.assets.aws_s3_bucket.assets[0]',
    ]);
  });

  it('marks the resources as deployed rather than declared, and the source with them', () => {
    const result = scan(join(FIXTURES, 'tfstate'));
    expect(result.graph.resources.every((entry) => entry.origin === 'deployed')).toBe(true);
    expect(result.graph.sources).toEqual([{ path: 'terraform.tfstate', framework: 'terraform', resources: 5, origin: 'deployed' }]);
  });

  it('drops a deposed instance, which is the object a replace already destroyed', () => {
    const result = scan(join(FIXTURES, 'tfstate'));
    // The deposed instance of `module.assets.aws_s3_bucket.assets[1]` has the
    // public-read-write ACL, and the public-ACL check must not see it.
    expect(result.graph.resources.some((entry) => entry.address.includes('assets[1]'))).toBe(false);
  });

  it('points each resource at the line its entry starts on, not at the top of the file', () => {
    // State is JSON. A finding that names line 1 names the opening brace, which
    // is a pointer to nothing; every resource here must land on the line that
    // declares its own type.
    const source = readFileSync(join(FIXTURES, 'tfstate', 'terraform.tfstate'), 'utf8').split('\n');
    const result = scan(join(FIXTURES, 'tfstate'));
    for (const resource of result.graph.resources) {
      const type = resource.type.replace(/^data\./, '');
      expect(source[resource.line - 1], `${resource.address} points at line ${resource.line}`).toContain(`"type": "${type}"`);
    }
    // The two instances of one `for_each` resource share the entry that holds
    // them, so neither falls back to a line it does not own.
    const instances = result.graph.resources.filter((entry) => entry.address.startsWith('module.assets.aws_s3_bucket.assets'));
    expect(instances).toHaveLength(2);
    expect(new Set(instances.map((entry) => entry.line)).size).toBe(1);
  });

  it('keeps a data source as a data source, the way the HCL reader does', () => {
    const result = scan(join(FIXTURES, 'tfstate'));
    const caller = result.graph.resources.find((entry) => entry.address === 'data.aws_caller_identity.current');
    expect(caller?.type).toBe('data.aws_caller_identity');
  });

  it('turns the state dependencies into edges a connection check can follow', () => {
    const result = scan(join(FIXTURES, 'tfstate'));
    expect(result.graph.edges.some((edge) => edge.from === 'aws_s3_bucket.logs' && edge.to === 'aws_kms_key.logs')).toBe(true);
  });

  it('judges state with the shipped Terraform pack, so no check had to be rewritten', () => {
    const result = scan(join(FIXTURES, 'tfstate'));
    const failures = failedFor(result, 'ARNIKO_TF_S3_PUBLIC_ACL');
    expect(failures).toHaveLength(1);
    expect(failures[0]?.resource).toMatchObject({ address: 'aws_s3_bucket.logs', file: 'terraform.tfstate' });
    // The module instances hold `acl = "private"`, so the same check passes on
    // them. Without this pair the case above would pass on a check that fired on
    // every bucket.
    expect(result.results.filter((entry) => entry.checkId === 'ARNIKO_TF_S3_PUBLIC_ACL' && entry.status === 'passed')).toHaveLength(2);
  });

  it('reads `terraform show -json` output, including a child module', () => {
    const result = scan(join(FIXTURES, 'tfstate-show'));
    expect(result.graph.resources.map((entry) => entry.address).sort()).toEqual([
      'aws_kms_key.exports',
      'aws_s3_bucket.exports',
      'module.network.aws_s3_bucket.flow',
    ]);
    expect(failedFor(result, 'ARNIKO_TF_S3_PUBLIC_ACL')).toHaveLength(1);
  });

  it('includes a state file in the walk, which no extension of the other readers claims', () => {
    const result = scan(join(FIXTURES, 'tfstate'));
    expect(result.counts.files).toBe(1);
    expect(result.graph.excluded).toEqual([]);
  });

  it('reads a state file past the configuration size limit, because a real one is large', () => {
    // One account's state passes a megabyte: every attribute of every resource,
    // with the provider's defaults filled in. A reader that refused it would
    // report the one input describing a deployed account as unreadable.
    const directory = mkdtempSync(join(tmpdir(), 'arniko-bigstate-'));
    const filler = 'x'.repeat(1_300_000);
    writeFileSync(
      join(directory, 'terraform.tfstate'),
      JSON.stringify({
        version: 4,
        terraform_version: '1.9.5',
        serial: 7,
        resources: [{ mode: 'managed', type: 'aws_s3_bucket', name: 'big', instances: [{ attributes: { id: 'big', bucket: 'big', acl: 'private', tags: { filler } } }] }],
      }),
    );
    const result = scan(directory);
    expect(result.graph.unreadable).toEqual([]);
    expect(result.graph.resources.map((entry) => entry.address)).toEqual(['aws_s3_bucket.big']);
  });

  it('parses a policy the provider stores as a JSON string, so the IAM checks judge it', () => {
    // AWS keeps an IAM policy as a JSON *string* in state. Left as a string, the
    // path `policy.Statement.*.Action` descends into a scalar and the check
    // answers `unknown` on the document a deployed-account scan most wants read.
    const directory = mkdtempSync(join(tmpdir(), 'arniko-policy-state-'));
    writeFileSync(
      join(directory, 'terraform.tfstate'),
      JSON.stringify({
        version: 4,
        terraform_version: '1.9.5',
        serial: 3,
        resources: [
          {
            mode: 'managed',
            type: 'aws_iam_policy',
            name: 'deploy',
            instances: [
              {
                attributes: {
                  id: 'arn:aws:iam::111122223333:policy/deploy',
                  name: 'deploy',
                  policy: JSON.stringify({ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: '*', Resource: '*' }] }),
                },
              },
            ],
          },
        ],
      }),
    );
    const result = scan(directory);
    const wildcard = result.results.filter((entry) => entry.checkId === 'ARNIKO_TF_IAM_WILDCARD_ACTION');
    expect(wildcard.map((entry) => entry.status)).toEqual(['failed']);
    expect(wildcard[0]?.reason ?? '').toContain('policy.');
  });

  it('leaves a policy string that is not JSON alone, so the check answers unknown rather than inventing one', () => {
    const directory = mkdtempSync(join(tmpdir(), 'arniko-badpolicy-state-'));
    writeFileSync(
      join(directory, 'terraform.tfstate'),
      JSON.stringify({
        version: 4,
        terraform_version: '1.9.5',
        serial: 3,
        resources: [{ mode: 'managed', type: 'aws_iam_policy', name: 'odd', instances: [{ attributes: { id: 'x', policy: 'not json at all' } }] }],
      }),
    );
    const result = scan(directory);
    const wildcard = result.results.filter((entry) => entry.checkId === 'ARNIKO_TF_IAM_WILDCARD_ACTION');
    expect(wildcard.map((entry) => entry.status)).toEqual(['unknown']);
  });

  it('names a resource entry that lost its type or its name', () => {
    const parsed = parseTerraformState(
      'terraform.tfstate',
      JSON.stringify({ version: 4, terraform_version: '1.9.5', serial: 1, resources: [{ mode: 'managed', name: 'orphan', instances: [{ attributes: {} }] }] }),
    );
    expect(parsed.resources).toEqual([]);
    expect(parsed.unreadable?.reason).toContain('no type or no name');
  });

  it('resolves a line per resource in one pass, not one pass per resource', () => {
    // Counting newlines from the top of the file for each entry is quadratic, and
    // a state file is the one input large enough for that to read as a hang: 2000
    // entries took 3.8 seconds to parse before this was a single forward pass.
    // The reader is measured on its own, because the policy engine's own cost over
    // 2000 resources is not what this test is about. The check is a ratio, so a
    // slower machine moves both numbers.
    const parseFor = (count: number): { elapsed: number; lastLine: number } => {
      const resources = Array.from({ length: count }, (_unused, index) => ({
        mode: 'managed',
        type: 'aws_s3_bucket',
        name: `bucket_${index}`,
        instances: [{ attributes: { id: `b${index}`, bucket: `b${index}`, acl: 'private', tags: { pad: 'x'.repeat(400) } } }],
      }));
      // Terraform writes state with a newline per key, so the fixture is laid out
      // the same way. On one line every resource is on line 1 and the cost being
      // measured would not exist.
      const text = JSON.stringify({ version: 4, terraform_version: '1.9.5', serial: 1, resources }, null, 2);
      const started = Date.now();
      const parsed = parseTerraformState('terraform.tfstate', text);
      const elapsed = Date.now() - started;
      expect(parsed.resources).toHaveLength(count);
      return { elapsed, lastLine: parsed.resources.at(-1)?.line ?? 0 };
    };

    // Best of two on the small side: at millisecond resolution a single 2 ms
    // sample turns the ratio into noise.
    const small = Math.max(parseFor(500).elapsed, parseFor(500).elapsed);
    const large = parseFor(2000);
    // Four times the resources. Linear work is four times the cost; the quadratic
    // version measured fifteen. Twelve sits between them with room for a slower
    // machine, which moves both numbers together.
    expect(large.elapsed / Math.max(small, 1), `500 entries ${small} ms, 2000 entries ${large.elapsed} ms`).toBeLessThan(12);
    expect(large.lastLine).toBeGreaterThan(1000);
  });

  it('reads `terraform show -json` output over the configuration limit, under a name of the operator\'s choosing', () => {
    // The shape is recognised by content, so the file name cannot carry the
    // larger limit. An operator who writes `state.json` gets the same reading as
    // one who writes `terraform.tfstate`.
    const directory = mkdtempSync(join(tmpdir(), 'arniko-bigshow-'));
    const resources = Array.from({ length: 300 }, (_unused, index) => ({
      address: `aws_s3_bucket.b${index}`,
      mode: 'managed',
      type: 'aws_s3_bucket',
      name: `b${index}`,
      values: { id: `b${index}`, bucket: `b${index}`, acl: 'private', tags: { pad: 'x'.repeat(4000) } },
    }));
    writeFileSync(
      join(directory, 'state.json'),
      JSON.stringify({ format_version: '1.0', terraform_version: '1.9.5', values: { root_module: { resources } } }, null, 2),
    );
    const result = scan(directory);
    expect(result.graph.unreadable).toEqual([]);
    expect(result.graph.resources).toHaveLength(300);
  });

  it('reads an oversized state file whose outputs push the resource list past the head', () => {
    // Terraform writes `outputs` before `resources`. A head that has to see the
    // resource list inside its window refuses a real account.
    const directory = mkdtempSync(join(tmpdir(), 'arniko-outputs-state-'));
    const outputs = Object.fromEntries(Array.from({ length: 7_000 }, (_unused, index) => [`out_${index}`, { value: `${index}`.padEnd(200, 'x') }]));
    writeFileSync(
      join(directory, 'state.json'),
      JSON.stringify({ version: 4, terraform_version: '1.9.5', serial: 1, outputs, resources: [{ mode: 'managed', type: 'aws_s3_bucket', name: 'big', instances: [{ attributes: { id: 'big', bucket: 'big', acl: 'private' } }] }] }),
    );
    const result = scan(directory);
    expect(result.graph.unreadable).toEqual([]);
    expect(result.graph.resources.map((entry) => entry.address)).toEqual(['aws_s3_bucket.big']);
  });

  it('names a state file it cannot read instead of returning no resource', () => {
    const parsed = parseTerraformState('terraform.tfstate', JSON.stringify({ version: 3, modules: [] }));
    expect(parsed.resources).toEqual([]);
    expect(parsed.unreadable?.reason).toContain('neither a version-4 state');
  });

  it('names a state file that is not JSON at all', () => {
    const parsed = parseTerraformState('terraform.tfstate', 'version 4\n');
    expect(parsed.unreadable?.reason).toContain('not valid JSON');
  });
});

describe('an exported Kubernetes RBAC document is read as a list', () => {
  it('flattens `kubectl get -o yaml` output and judges each role on its own rules', () => {
    const result = scan(join(FIXTURES, 'k8s-rbac'));
    expect(result.graph.resources.map((entry) => entry.address).sort()).toEqual([
      'ClusterRole/log-reader',
      'ClusterRole/platform-admin',
      'ClusterRoleBinding/platform-admins',
    ]);
    // One wildcard ClusterRole in the list, and the read-only role beside it is
    // left alone. A reader that took the first item would judge one and not the
    // other.
    expect(failedFor(result, 'ARNIKO_K8S_WILDCARD_ROLE').map((entry) => entry.resource?.address)).toEqual(['ClusterRole/platform-admin']);
    expect(failedFor(result, 'ARNIKO_K8S_BINDING_CLUSTER_ADMIN').map((entry) => entry.resource?.address)).toEqual(['ClusterRoleBinding/platform-admins']);
  });
});

describe('an IAM policy document is judged statement by statement', () => {
  it('makes one resource per statement, named by its Sid', () => {
    const parsed = parsePolicyDocument('admin.json', readFileSync(join(FIXTURES, 'iam-document', 'admin.json'), 'utf8'));
    expect(parsed.resources.map((entry) => entry.address)).toEqual([
      'PolicyStatement/admin.json#ReadTheLogs',
      'PolicyStatement/admin.json#DeployEverything',
      'PolicyStatement/admin.json#TrustTheVendor',
    ]);
    expect(parsed.resources.every((entry) => entry.type === 'PolicyStatement' && entry.framework === 'iam')).toBe(true);
  });

  it('finds the administration, the wildcard action and the public trust in one document', () => {
    const result = scan(join(FIXTURES, 'iam-document'));
    expect(failedFor(result, 'ARNIKO_IAM_ADMIN_ALLOW_ALL').map((entry) => entry.resource?.address)).toEqual(['PolicyStatement/admin.json#DeployEverything']);
    expect(failedFor(result, 'ARNIKO_IAM_FULL_ACTION_WILDCARD').map((entry) => entry.resource?.address)).toEqual(['PolicyStatement/admin.json#DeployEverything']);
    expect(failedFor(result, 'ARNIKO_IAM_PUBLIC_PRINCIPAL').map((entry) => entry.resource?.address)).toEqual(['PolicyStatement/admin.json#TrustTheVendor']);
  });

  it('points each statement at its own line, not at the document', () => {
    const document = [
      'Version: "2012-10-17"',
      'Statement:',
      '  - Effect: Allow',
      '    Action: s3:GetObject',
      '    Resource: "*"',
      '  - Effect: Allow',
      '    Action: "*"',
      '    Resource: "*"',
      '  - Action: s3:PutObject',
      '    Resource: "*"',
    ].join('\n');
    const parsed = parsePolicyDocument('policy.yaml', document);
    expect(parsed.resources.map((entry) => entry.line)).toEqual([3, 6, 2]);
  });

  it('leaves the read-only statement alone', () => {
    const result = scan(join(FIXTURES, 'iam-document'));
    const judged = result.results.filter((entry) => entry.resource?.address === 'PolicyStatement/admin.json#ReadTheLogs');
    expect(judged.length).toBeGreaterThan(0);
    expect(judged.every((entry) => entry.status === 'passed')).toBe(true);
  });

  it('does not take a CloudFormation template holding a policy for a policy document', () => {
    // A template may hold a policy, and it carries `Version` inside one. Reading
    // the file as a document would judge the template's inner statements and
    // leave the rest of the template unread.
    const directory = mkdtempSync(join(tmpdir(), 'arniko-cfn-'));
    writeFileSync(
      join(directory, 'template.json'),
      JSON.stringify({
        AWSTemplateFormatVersion: '2010-09-09',
        Resources: {
          AdminPolicy: {
            Type: 'AWS::IAM::Policy',
            Properties: { PolicyDocument: { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: '*', Resource: '*' }] } },
          },
        },
      }),
    );
    const result = scan(directory);
    expect(result.graph.sources.map((entry) => entry.framework)).toEqual(['cloudformation']);
    expect(result.graph.resources.map((entry) => entry.type)).toEqual(['AWS::IAM::Policy']);
  });

  it('reads the document through the wrapper `aws iam get-policy-version` writes', () => {
    const wrapped = JSON.stringify({
      PolicyVersion: { VersionId: 'v3', IsDefaultVersion: true, Document: { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: '*', Resource: '*' }] } },
    });
    const parsed = parsePolicyDocument('version.json', wrapped);
    expect(parsed.resources).toHaveLength(1);
  });

  it('reads a document with no Version, which is optional in the policy format', () => {
    const parsed = parsePolicyDocument('admin.json', JSON.stringify({ Statement: [{ Effect: 'Allow', Action: '*', Resource: '*' }] }));
    expect(parsed.unreadable).toBeUndefined();
    expect(parsed.resources).toHaveLength(1);
    // And the whole scan judges it, rather than counting the file and saying
    // nothing about it.
    const directory = mkdtempSync(join(tmpdir(), 'arniko-noversion-'));
    writeFileSync(join(directory, 'admin.json'), JSON.stringify({ Statement: [{ Effect: 'Allow', Action: '*', Resource: '*' }] }));
    const result = scan(directory);
    expect(result.counts.files).toBe(1);
    expect(result.graph.unreadable).toEqual([]);
    expect(failedFor(result, 'ARNIKO_IAM_ADMIN_ALLOW_ALL')).toHaveLength(1);
  });

  it('reads the trust policy `aws iam get-role` writes', () => {
    const role = JSON.stringify({
      Role: {
        RoleName: 'deploy',
        AssumeRolePolicyDocument: { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { AWS: '*' }, Action: 'sts:AssumeRole' }] },
      },
    });
    const parsed = parsePolicyDocument('role.json', role);
    expect(parsed.unreadable).toBeUndefined();
    expect(parsed.resources).toHaveLength(1);
    expect(parsed.resources[0]?.config._derived).toMatchObject({ public_principal: true });
  });

  it('reads a CloudFormation template that omits the format version as a template', () => {
    const template = ['Resources:', '  Policy:', '    Type: AWS::IAM::Policy', '    Properties:', '      PolicyDocument:', '        Version: "2012-10-17"', '        Statement: []', ''].join('\n');
    // The file holds a document, but it is a template. Reading it as a document
    // would judge the inner policy and leave every other resource unread; naming
    // no framework at all would drop it from the inventory unmentioned.
    expect(frameworkOf('template.yaml', template)).toBe('cloudformation');
    const directory = mkdtempSync(join(tmpdir(), 'arniko-cfn2-'));
    writeFileSync(join(directory, 'template.yaml'), template);
    const result = scan(directory);
    expect(result.graph.sources.map((entry) => entry.framework)).toEqual(['cloudformation']);
    expect(result.graph.resources.map((entry) => entry.type)).toEqual(['AWS::IAM::Policy']);
  });

  it('is not defeated by the word Resources in a Sid or a comment', () => {
    // An unanchored `Resources` text gate refused each of these and named nothing,
    // so a real document disappeared from the scan.
    const sid = JSON.stringify({ Version: '2012-10-17', Statement: [{ Sid: 'Resources: see runbook', Effect: 'Allow', Action: '*', Resource: '*' }] });
    expect(parsePolicyDocument('sid.json', sid).resources).toHaveLength(1);
    const comment = ['Version: "2012-10-17"', '# Resources: none outside this document', 'Statement:', '  - Effect: Allow', '    Action: "*"', '    Resource: "*"', ''].join('\n');
    expect(parsePolicyDocument('comment.yaml', comment).resources).toHaveLength(1);
    const keyed = JSON.stringify({ Version: '2012-10-17', Resources: { note: 'unrelated' }, Statement: [{ Effect: 'Allow', Action: '*', Resource: '*' }] });
    expect(isPolicyDocument(keyed)).toBe(true);
  });

  it('reads a YAML document too, because the policy format is not a JSON format', () => {
    const parsed = parsePolicyDocument('policy.yaml', 'Version: "2012-10-17"\nStatement:\n  - Effect: Allow\n    Action: s3:GetObject\n    Resource: "arn:aws:s3:::logs/*"\n');
    expect(parsed.resources).toHaveLength(1);
  });

  it('names a document that declares no statement, rather than reporting it clean', () => {
    const result = scan(join(FIXTURES, 'iam-document'));
    const named = result.graph.unreadable.map((entry) => entry.path);
    expect(named).toContain('not-a-policy.json');
    expect(result.graph.unreadable.find((entry) => entry.path === 'not-a-policy.json')?.reason).toContain('no Statement');
  });

  it('reports a statement with no Effect as a finding, because a reader that assumed one would judge another policy', () => {
    const parsed = parsePolicyDocument('no-effect.json', JSON.stringify({ Version: '2012-10-17', Statement: [{ Action: 's3:GetObject', Resource: '*' }] }));
    const graph = { resources: parsed.resources, sources: [], unreadable: [], excluded: [], edges: [] };
    const check = PACK.checks.find((entry) => entry.id === 'ARNIKO_IAM_STATEMENT_EFFECT_DECLARED')!;
    const results = runCheck(check, graph);
    expect(results).toHaveLength(1);
    expect(results[0]?.status).toBe('failed');
  });
});

describe('a probe is answered with needs_credentials, never with a verdict', () => {
  it('marks every probe this tree makes relevant, with the call that would answer it', () => {
    const result = scan(join(FIXTURES, 'tfstate'));
    expect(result.probes.length).toBeGreaterThan(0);
    for (const probe of result.probes) {
      expect(probe.status).toBe('needs_credentials');
      expect(probe.provider).toBe('aws');
      expect(probe.api.length).toBeGreaterThan(5);
      expect(probe.triggeredBy).not.toBe('');
      expect(probe.why.length).toBeGreaterThan(20);
    }
    expect(result.probes.map((entry) => entry.id)).toContain('ARNIKO_PROBE_AWS_S3_MFA_DELETE');
    expect(result.probes.map((entry) => entry.id)).toContain('ARNIKO_PROBE_AWS_ROOT_MFA');
  });

  it('never reports a probe as a check result, passed or failed', () => {
    const result = scan(join(FIXTURES, 'tfstate'));
    const statuses = new Set(result.results.map((entry) => entry.status));
    expect(statuses.has('needs_credentials' as never)).toBe(false);
    expect(result.results.some((entry) => entry.checkId.startsWith('ARNIKO_PROBE_'))).toBe(false);
  });

  it('counts the probes apart from the passes, and states the catalogue size', () => {
    const result = scan(join(FIXTURES, 'tfstate'));
    expect(result.counts.needsCredentials).toBe(result.probes.length);
    expect(result.probesConsidered).toBe(shippedProbes().length);
    expect(result.probesConsidered).toBeGreaterThan(10);
    // A probe is in no verdict count, so a reader can add up the four and get
    // every check outcome the scan produced.
    expect(result.counts.passed + result.counts.failed + result.counts.unknown + result.counts.skipped).toBe(result.results.length);
  });

  it('keeps a probe quiet when the tree holds no resource of its provider', () => {
    const result = scan(join(FIXTURES, 'kubernetes'));
    expect(result.probes).toEqual([]);
    // Zero relevant, not zero considered: the scan says how many it asked about.
    expect(result.probesConsidered).toBeGreaterThan(0);
  });

  it('scopes a service probe to that service, and a whole-account probe to the provider', () => {
    const result = scan(join(FIXTURES, 'probes-gcp'));
    const fired = result.probes.map((entry) => entry.id);
    expect(fired).toContain('ARNIKO_PROBE_GCP_OSLOGIN');
    expect(fired).not.toContain('ARNIKO_PROBE_GCP_DEFAULT_NETWORK');
    expect(fired.some((id) => id.startsWith('ARNIKO_PROBE_AWS_'))).toBe(false);
  });

  it('holds a probe for every provider and service the catalogue names', () => {
    // A probe over a service no resource type maps to can never fire. This is the
    // guard: one example resource per (provider, service), and every probe in the
    // catalogue has to match one of them.
    const examples: Array<{ provider: 'aws' | 'gcp' | 'azure'; service: string; type: string }> = [
      { provider: 'aws', service: 's3', type: 'aws_s3_bucket' },
      { provider: 'aws', service: 'iam', type: 'aws_iam_role' },
      { provider: 'aws', service: 'kms', type: 'aws_kms_key' },
      { provider: 'aws', service: 'cloudtrail', type: 'aws_cloudtrail' },
      { provider: 'aws', service: 'ec2', type: 'aws_instance' },
      { provider: 'gcp', service: 'compute', type: 'google_compute_network' },
      { provider: 'gcp', service: 'storage', type: 'google_storage_bucket' },
      { provider: 'gcp', service: 'kms', type: 'google_kms_crypto_key' },
      { provider: 'azure', service: 'storage', type: 'azurerm_storage_account' },
      { provider: 'azure', service: 'keyvault', type: 'azurerm_key_vault' },
    ];
    // The examples double as the mapping check: each type has to resolve to the
    // service it is listed under, or the probe it serves would never fire.
    for (const example of examples) {
      expect(providerServiceOf({ framework: 'terraform', type: example.type } as IacResource)).toEqual({ provider: example.provider, service: example.service });
    }
    const reachable = new Set(examples.map((entry) => `${entry.provider}/${entry.service}`));
    // A probe and a check that shared an id would make one finding
    // indistinguishable from one unanswered question.
    const checkIds = new Set(PACK.checks.map((check) => check.id));
    expect(shippedProbes().filter((probe) => checkIds.has(probe.id))).toEqual([]);
    const unreachable = shippedProbes()
      .filter((probe) => probe.service !== '*')
      .filter((probe) => !reachable.has(`${probe.provider}/${probe.service}`))
      .map((probe) => `${probe.id} (${probe.provider}/${probe.service})`);
    expect(unreachable).toEqual([]);
  });

  it('maps a CloudFormation type to its service without a table', () => {
    const resource = { framework: 'cloudformation', type: 'AWS::S3::Bucket' } as IacResource;
    expect(providerServiceOf(resource)).toEqual({ provider: 'aws', service: 's3' });
  });

  it('refuses to name a service for a resource type it cannot place', () => {
    const resource = { framework: 'terraform', type: 'aws_apigatewayv2_api' } as IacResource;
    // The provider is known, so a whole-account probe still applies; the service
    // is not, so a service probe must not claim it.
    expect(providerServiceOf(resource)).toEqual({ provider: 'aws', service: null });
  });
});

describe('the scan that uses them', () => {
  it('completes a scan of a state file, with findings and the unanswered probes in its metadata', async () => {
    const result = await new ArnikoIacScanner().scan({ type: 'codebase', identifier: join(FIXTURES, 'tfstate') });
    expect(result.status).toBe('completed');
    expect(result.findings.some((entry) => entry.ruleId === 'ARNIKO_TF_S3_PUBLIC_ACL')).toBe(true);
    expect(result.metadata?.needsCredentials).toBeGreaterThan(0);
    const probes = result.metadata?.probes as unknown[];
    expect(probes.length).toBe(result.metadata?.needsCredentials);
  });

  it('fails rather than skipping when the only file is a state file it cannot parse', async () => {
    const directory = mkdtempSync(join(tmpdir(), 'arniko-state-'));
    // The file is named like state and holds JSON of neither shape. A scan that
    // answered `completed` with no findings would report an unread account clean.
    writeFileSync(join(directory, 'terraform.tfstate'), JSON.stringify({ version: 3, modules: [] }));
    const result = await new ArnikoIacScanner().scan({ type: 'codebase', identifier: directory });
    expect(result.status).toBe('failed');
    expect(result.failureKind).toBe('parse_error');
    expect(result.error).toContain('terraform.tfstate');
  });
});
