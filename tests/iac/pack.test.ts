/**
 * The IaC check pack and the engine that runs it.
 *
 * Two kinds of claim are tested here.
 *
 * 1. The pack is data, and bad data cannot pass. An operator name the engine does
 *    not implement, a duplicate id, or a regex that does not compile is refused
 *    before any check runs — a check that silently matched nothing would be the
 *    false-clean defect wearing a new uniform.
 * 2. The three-valued model. An unresolved Terraform value is `unknown`, `and`
 *    fails only when a child failed, `or` passes only when a child passed, and
 *    `unknown` survives both. A missing attribute is a fact, not an unknown.
 */

import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { loadChecks } from '../../src/iac/checks.js';
import { attributeValues, compileRegex, runCheck, type CheckDefinition } from '../../src/iac/policy.js';
import { parseHcl, isUnresolved, referencesIn } from '../../src/iac/hcl.js';
import { iacPackDirectory } from '../../src/iac/index.js';
import { parseFile } from '../../src/iac/parse.js';
import type { IacGraph, IacResource } from '../../src/iac/types.js';

const PACK = iacPackDirectory();
const temporary: string[] = [];

afterEach(() => {
  for (const directory of temporary.splice(0)) rmSync(directory, { recursive: true, force: true });
});

function packWith(contents: string): string {
  const directory = mkdtempSync(join(tmpdir(), 'arniko-iac-pack-'));
  temporary.push(directory);
  writeFileSync(join(directory, 'checks.yml'), contents);
  return directory;
}

function resource(config: Record<string, unknown>, type = 'aws_s3_bucket'): IacResource {
  return {
    framework: 'terraform',
    type,
    name: 'x',
    address: `${type}.x`,
    file: 'main.tf',
    line: 1,
    config: config as IacResource['config'],
    refs: [],
  };
}

function graphOf(resources: IacResource[]): IacGraph {
  return { resources, sources: [], unreadable: [], excluded: [], edges: [] };
}

const CHECK = (definition: CheckDefinition['definition'], resourceTypes = ['aws_s3_bucket']): CheckDefinition => ({
  id: 'ARNIKO_TEST_S3',
  name: 'a test check over an S3 bucket',
  framework: 'terraform',
  severity: 'high',
  category: 'ENCRYPTION',
  resource_types: resourceTypes,
  definition,
});

describe('the shipped pack', () => {
  const pack = loadChecks(PACK);

  it('loads and covers every framework the pack declares a check for', () => {
    const frameworks = new Set(pack.checks.map((check) => check.framework));
    expect([...frameworks].sort()).toEqual(['arm', 'cloudformation', 'dockerfile', 'gcp-asset', 'iam', 'kubernetes', 'terraform']);
  });

  it('has unique ids and names that say what is judged', () => {
    const ids = pack.checks.map((check) => check.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const check of pack.checks) {
      expect(check.id).toMatch(/^ARNIKO_[A-Z0-9_]+$/);
      expect(check.name.length).toBeGreaterThan(10);
    }
  });

  it('names the Checkov check it reimplements, where it reimplements one', () => {
    const withProvenance = pack.checks.filter((check) => check.checkov);
    expect(withProvenance.length).toBeGreaterThan(40);
    for (const check of withProvenance) expect(check.checkov).toMatch(/^CKV/);
  });

  it('reports how many checks each framework holds, and the number is the pack’s', () => {
    const counts = pack.checks.reduce<Record<string, number>>((total, check) => {
      total[check.framework] = (total[check.framework] ?? 0) + 1;
      return total;
    }, {});
    // Each framework's share of the pack. Dockerfile is the whole of Checkov's
    // set for that framework, so it is the only one that reaches parity. `iam` is
    // the three clouds' authorization documents: eight AWS checks from Checkov's
    // policy document checks and Trivy's IAM rules, three GCP bindings and five
    // Azure RBAC checks from the providers' own permission models. `arm` and
    // `gcp-asset` judge configuration the provider exported.
    expect(counts).toEqual({ arm: 14, cloudformation: 54, dockerfile: 16, 'gcp-asset': 15, iam: 16, kubernetes: 84, terraform: 250 });
  });
});

describe('a pack that does not validate is refused', () => {
  const header = 'framework: terraform\n    severity: high\n    category: ENCRYPTION\n    resource_types: [aws_s3_bucket]\n';

  it('refuses an operator the engine does not implement', () => {
    const directory = packWith(`checks:
  - id: ARNIKO_BAD_OPERATOR
    name: an operator that does not exist
    ${header}    definition:
      cond_type: attribute
      attribute: acl
      operator: starts_with_everything
      value: x
`);
    expect(() => loadChecks(directory)).toThrow(/does not validate/);
  });

  it('refuses two checks with the same id', () => {
    const duplicate = `checks:
  - id: ARNIKO_SAME
    name: the first check with this id
    ${header}    definition: { cond_type: attribute, attribute: acl, operator: exists }
  - id: ARNIKO_SAME
    name: the second check with this id
    ${header}    definition: { cond_type: attribute, attribute: acl, operator: exists }
`;
    expect(() => loadChecks(packWith(duplicate))).toThrow(/duplicate IaC check id/);
  });

  it('refuses a regular expression that does not compile, naming the check', () => {
    const broken = `checks:
  - id: ARNIKO_BAD_REGEX
    name: a check whose pattern is not a pattern
    ${header}    definition:
      cond_type: attribute
      attribute: acl
      operator: regex_match
      value: "(unclosed"
`;
    expect(() => loadChecks(packWith(broken))).toThrow(/ARNIKO_BAD_REGEX/);
  });
});

describe('the three-valued engine', () => {
  it('answers a plain comparison', () => {
    const results = runCheck(CHECK({ cond_type: 'attribute', attribute: 'acl', operator: 'equals', value: 'private' }), graphOf([resource({ acl: 'private' }), resource({ acl: 'public-read' })]));
    expect(results.map((entry) => entry.status)).toEqual(['passed', 'failed']);
  });

  it('reports unknown, not failed, when the value is a Terraform expression', () => {
    const unresolvedValue = parseHcl('resource "aws_s3_bucket" "x" {\n  acl = var.bucket_acl\n}\n')[0]?.attributes.acl;
    expect(isUnresolved(unresolvedValue)).toBe(true);
    const bucket = resource({ acl: unresolvedValue });
    const [result] = runCheck(CHECK({ cond_type: 'attribute', attribute: 'acl', operator: 'equals', value: 'private' }), graphOf([bucket]));
    expect(result?.status).toBe('unknown');
    expect(result?.reason).toContain('var.bucket_acl');
  });

  it('treats a missing attribute as a fact: exists fails, not_exists passes', () => {
    const [missing] = runCheck(CHECK({ cond_type: 'attribute', attribute: 'logging', operator: 'exists' }), graphOf([resource({})]));
    expect(missing?.status).toBe('failed');
    const [absent] = runCheck(CHECK({ cond_type: 'attribute', attribute: 'logging', operator: 'not_exists' }), graphOf([resource({})]));
    expect(absent?.status).toBe('passed');
  });

  it('keeps unknown through and and or, and lets a definite failure win', () => {
    const bucket = resource({ acl: parseHcl('resource "x" "y" {\n  a = var.x\n}\n')[0]?.attributes.a });
    const unknownLeaf: CheckDefinition['definition'] = { cond_type: 'attribute', attribute: 'acl', operator: 'equals', value: 'private' };
    const failedLeaf: CheckDefinition['definition'] = { cond_type: 'attribute', attribute: 'versioning', operator: 'exists' };

    const unresolved = parseHcl('resource "x" "y" {\n  a = var.x\n}\n')[0]?.attributes.a;
    const [andUnknown] = runCheck(
      CHECK({ and: [unknownLeaf, { cond_type: 'attribute', attribute: 'logging', operator: 'exists' }] }),
      graphOf([resource({ acl: unresolved, logging: {} })]),
    );
    expect(andUnknown?.status).toBe('unknown');

    const [andFailed] = runCheck(CHECK({ and: [unknownLeaf, failedLeaf] }), graphOf([bucket]));
    expect(andFailed?.status).toBe('failed');

    const [orPassed] = runCheck(CHECK({ or: [unknownLeaf, { cond_type: 'attribute', attribute: 'logging', operator: 'exists' }] }), graphOf([resource({ logging: {} })]));
    expect(orPassed?.status).toBe('passed');
  });

  it('skips a resource whose count is zero, rather than judging a resource that is not created', () => {
    const [result] = runCheck(CHECK({ cond_type: 'attribute', attribute: 'acl', operator: 'not_within', value: ['public-read'] }), graphOf([resource({ count: 0 })]));
    expect(result?.status).toBe('skipped');
    expect(result?.reason).toContain('count = 0');
  });

  it('reads a repeated nested block as a list, so every instance is judged', () => {
    const parsed = parseFile(
      'main.tf',
      `resource "aws_security_group" "x" {
  ingress {
    from_port = 22
  }
  ingress {
    from_port = 443
  }
}
`,
      'terraform',
    );
    const [securityGroup] = parsed.resources;
    expect(Array.isArray(securityGroup?.config.ingress)).toBe(true);
    const values = attributeValues(securityGroup!, 'ingress.*.from_port');
    expect(values.values).toEqual([22, 443]);
  });

  it('follows a reference from either end of an edge', () => {
    const bucket: IacResource = { ...resource({ bucket: 'x' }), address: 'aws_s3_bucket.assets', refs: [] };
    const versioning: IacResource = {
      framework: 'terraform',
      type: 'aws_s3_bucket_versioning',
      name: 'assets',
      address: 'aws_s3_bucket_versioning.assets',
      file: 'main.tf',
      line: 10,
      config: { bucket: 'aws_s3_bucket.assets.id' },
      refs: ['aws_s3_bucket.assets'],
    };
    const graph: IacGraph = {
      resources: [bucket, versioning],
      sources: [],
      unreadable: [],
      excluded: [],
      edges: [{ from: 'aws_s3_bucket_versioning.assets', to: 'aws_s3_bucket.assets', attribute: 'bucket' }],
    };
    const [result] = runCheck(
      CHECK({ cond_type: 'connection', connected_resource_types: ['aws_s3_bucket_versioning'], operator: 'exists' }),
      graph,
    );
    expect(result?.status).toBe('passed');
  });

  it('names the attributes it read, so a pass carries evidence', () => {
    const [result] = runCheck(CHECK({ cond_type: 'attribute', attribute: 'acl', operator: 'equals', value: 'private' }), graphOf([resource({ acl: 'private' })]));
    expect(result?.evaluatedKeys).toEqual(['acl']);
  });
});

describe('the graph index a scan builds once', () => {
  /** Resources of one type, in the order a walk finds them. */
  function graphOf(resources: IacResource[], edges: IacGraph['edges'] = []): IacGraph {
    return { resources, sources: [], unreadable: [], excluded: [], edges };
  }

  it('reports a check that names several types in document order, as the filter did', () => {
    // The index buckets resources by type, so a check naming Role and ClusterRole
    // reads two buckets. The order it reports them in is the order the reader
    // found them, which is what the result list and every consumer already expect.
    const resources: IacResource[] = [
      resource({ rules: [{ verbs: ['*'], resources: ['*'] }], kind: 'Role' }, 'Role'),
      resource({ rules: [{ verbs: ['*'], resources: ['*'] }], kind: 'ClusterRole' }, 'ClusterRole'),
      resource({ rules: [{ verbs: ['get'] }], kind: 'Role' }, 'Role'),
    ].map((entry, at) => ({ ...entry, address: `${entry.type}/r${at}`, name: `r${at}` }));

    const check: CheckDefinition = {
      id: 'ARNIKO_TEST_MULTI_TYPE',
      name: 'a check that judges two types at once',
      framework: 'kubernetes',
      severity: 'high',
      category: 'IAM',
      resource_types: ['Role', 'ClusterRole'],
      definition: { cond_type: 'attribute', attribute: 'rules.*.verbs', operator: 'not_contains', value: '*' },
    };

    const results = runCheck(check, graphOf(resources));
    expect(results.map((entry) => entry.resource?.address)).toEqual(['Role/r0', 'ClusterRole/r1', 'Role/r2']);
    expect(results.map((entry) => entry.status)).toEqual(['failed', 'failed', 'passed']);
  });

  it('follows an edge in either direction from the index, without scanning the edge list', () => {
    const bucket = resource({ bucket: 'logs' }, 'aws_s3_bucket');
    const versioning = resource({}, 'aws_s3_bucket_versioning');
    const graph = graphOf(
      [{ ...bucket, address: 'aws_s3_bucket.logs', name: 'logs' }, { ...versioning, address: 'aws_s3_bucket_versioning.logs', name: 'logs' }],
      [{ from: 'aws_s3_bucket_versioning.logs', to: 'aws_s3_bucket.logs', attribute: 'bucket' }],
    );
    const check: CheckDefinition = {
      id: 'ARNIKO_TEST_CONNECTION',
      name: 'a bucket has a versioning resource',
      framework: 'terraform',
      severity: 'medium',
      category: 'BACKUP_AND_RECOVERY',
      resource_types: ['aws_s3_bucket'],
      definition: { cond_type: 'connection', connected_resource_types: ['aws_s3_bucket_versioning'], operator: 'exists' },
    };
    // The edge points at the bucket, and a check on the bucket has to see it.
    expect(runCheck(check, graph).map((entry) => entry.status)).toEqual(['passed']);
  });
});

describe('HCL reading', () => {
  it('ends an attribute at the end of its line, so the block after it survives', () => {
    const parsed = parseHcl(`resource "aws_security_group" "x" {
  vpc_id = var.vpc_id
  ingress {
    from_port = 22
  }
}
`);
    expect(parsed[0]?.blocks.map((block) => block.type)).toEqual(['ingress']);
  });

  it('finds the resources an expression refers to', () => {
    const parsed = parseHcl(`resource "aws_volume_attachment" "x" {
  volume_id   = aws_ebs_volume.data.id
  instance_id = aws_instance.db.id
}
`);
    const refs = Object.values(parsed[0]?.attributes ?? {}).flatMap((value) => referencesIn(value));
    expect([...new Set(refs)].sort()).toEqual(['aws_ebs_volume.data', 'aws_instance.db']);
  });

  it('compiles a Python-style inline flag instead of failing on it', () => {
    expect(compileRegex('(?i)secret').test('SECRET')).toBe(true);
    expect(compileRegex(':latest$').test('node:latest')).toBe(true);
  });
});
