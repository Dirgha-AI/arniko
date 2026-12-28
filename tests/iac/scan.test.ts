/**
 * IaC scanning end to end: the walk, the four readers, the accounting, and the
 * adapter that puts it in a scan.
 *
 * The fixture tree is committed and covers one directory per framework plus a
 * compliant tree and a file that does not parse. Every assertion about a check
 * firing is paired with the same check staying quiet on the compliant twin, so a
 * check that fired on everything would fail here rather than look thorough.
 */

import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { scanInfrastructure } from '../../src/iac/index.js';
import { ArnikoIacScanner } from '../../src/scanners/arnikoIac.js';

const FIXTURES = join(__dirname, '..', 'fixtures', 'iac');
const CORPUS = join(__dirname, '..', '..', 'benchmark', 'corpus', 'iac');

function failedChecks(target: string, framework?: 'terraform' | 'kubernetes' | 'dockerfile' | 'cloudformation'): string[] {
  const result = scanInfrastructure({ target, ...(framework ? { framework } : {}) });
  return result.results.filter((entry) => entry.status === 'failed').map((entry) => entry.checkId);
}

describe('each framework is read', () => {
  it('reads Terraform resources, with the line each one starts on', () => {
    const result = scanInfrastructure({ target: join(FIXTURES, 'terraform') });
    const bucket = result.graph.resources.find((entry) => entry.address === 'aws_s3_bucket.public');
    expect(bucket?.line).toBe(1);
    expect(bucket?.framework).toBe('terraform');
    expect(result.graph.sources).toEqual([{ path: 'main.tf', framework: 'terraform', resources: 6 }]);
  });

  it('reads every document in one Kubernetes file', () => {
    const result = scanInfrastructure({ target: join(FIXTURES, 'kubernetes') });
    expect(result.graph.resources.map((entry) => entry.address).sort()).toEqual(['Deployment/metrics-agent', 'Service/metrics']);
  });

  it('reads a Dockerfile as one resource holding its instructions', () => {
    const result = scanInfrastructure({ target: join(FIXTURES, 'dockerfile') });
    const [dockerfile] = result.graph.resources;
    expect(dockerfile?.type).toBe('Dockerfile');
    const instructions = dockerfile?.config.instructions as Array<{ instruction: string }>;
    expect(instructions.map((entry) => entry.instruction)).toContain('RUN');
    expect(instructions.length).toBe(7);
  });

  it('reads CloudFormation, including the shorthand tags', () => {
    const result = scanInfrastructure({ target: join(FIXTURES, 'cloudformation') });
    expect(result.graph.resources.map((entry) => entry.address).sort()).toEqual([
      'AWS::CloudTrail::Trail.Trail',
      'AWS::EC2::Volume.Volume',
      'AWS::S3::Bucket.Bucket',
      'AWS::SSM::Parameter.BucketArn',
    ]);
    // `!GetAtt Bucket.Arn` is a reference to the bucket, and it survives the tag.
    const parameter = result.graph.resources.find((entry) => entry.name === 'BucketArn');
    expect(parameter?.refs).toContain('AWS::S3::Bucket.Bucket');
    expect(result.graph.edges.some((edge) => edge.from === 'AWS::SSM::Parameter.BucketArn' && edge.to === 'AWS::S3::Bucket.Bucket')).toBe(true);
  });
});

describe('the checks fire on the violating tree and stay quiet on the compliant one', () => {
  const VIOLATING: Array<[string, string]> = [
    ['ARNIKO_TF_S3_PUBLIC_ACL', 'terraform'],
    ['ARNIKO_TF_SG_OPEN_SSH', 'terraform'],
    ['ARNIKO_TF_RDS_PUBLIC', 'terraform'],
    ['ARNIKO_TF_RDS_ENCRYPTED', 'terraform'],
    ['ARNIKO_K8S_PRIVILEGED_CONTAINER', 'kubernetes'],
    ['ARNIKO_K8S_HOST_NETWORK', 'kubernetes'],
    ['ARNIKO_K8S_IMAGE_LATEST', 'kubernetes'],
    ['ARNIKO_DOCKER_LAST_USER_NOT_ROOT', 'dockerfile'],
    ['ARNIKO_DOCKER_NO_CURL_PIPE_SHELL', 'dockerfile'],
    ['ARNIKO_DOCKER_NO_SECRET_LITERAL', 'dockerfile'],
    ['ARNIKO_DOCKER_BASE_IMAGE_TAGGED', 'dockerfile'],
    ['ARNIKO_CFN_S3_PUBLIC_ACL', 'cloudformation'],
    ['ARNIKO_CFN_EBS_ENCRYPTED', 'cloudformation'],
    ['ARNIKO_CFN_CLOUDTRAIL_MULTI_REGION', 'cloudformation'],
  ];

  for (const [checkId, framework] of VIOLATING) {
    it(`${checkId} reports the violation and not the compliant twin`, () => {
      const violating = failedChecks(join(FIXTURES, framework), framework as 'terraform');
      const compliant = failedChecks(join(FIXTURES, 'compliant'), framework as 'terraform');
      expect(violating, `${checkId} did not fire on the violating ${framework} fixture`).toContain(checkId);
      expect(compliant, `${checkId} fired on the compliant ${framework} fixture`).not.toContain(checkId);
    });
  }

  it('finds nothing at all on the compliant tree', () => {
    const result = scanInfrastructure({ target: join(FIXTURES, 'compliant') });
    const failed = result.results.filter((entry) => entry.status === 'failed').map((entry) => `${entry.checkId} ${entry.resource?.address}`);
    expect(failed).toEqual([]);
    expect(result.counts.resources).toBe(13);
  });

  it('agrees with the committed IaC corpus on its target class', () => {
    // The benchmark corpus states one class per case. These are the checks that
    // class is about, so a disagreement here is a detection regression.
    const cases: Array<[string, string[]]> = [
      ['terraform-public-bucket', ['ARNIKO_TF_S3_PUBLIC_ACL']],
      ['terraform-open-security-group', ['ARNIKO_TF_SG_OPEN_SSH']],
      ['terraform-unencrypted-volume', ['ARNIKO_TF_EBS_ENCRYPTED']],
      ['kubernetes-privileged-pod', ['ARNIKO_K8S_PRIVILEGED_CONTAINER']],
      ['dockerfile-root-latest', ['ARNIKO_DOCKER_LAST_USER_NOT_ROOT']],
    ];
    for (const [name, checks] of cases) {
      const vulnerable = failedChecks(join(CORPUS, name, 'vulnerable'));
      const safe = failedChecks(join(CORPUS, name, 'safe'));
      for (const check of checks) {
        expect(vulnerable, `${name}/vulnerable did not produce ${check}`).toContain(check);
        expect(safe, `${name}/safe produced ${check}`).not.toContain(check);
      }
    }
  });
});

describe('what the scan could not decide is recorded, not hidden', () => {
  it('reports an unresolved Terraform value as unknown with the expression named', () => {
    const result = scanInfrastructure({ target: join(FIXTURES, 'terraform') });
    const rotation = result.results.find((entry) => entry.checkId === 'ARNIKO_TF_KMS_ROTATION');
    expect(rotation?.status).toBe('unknown');
    expect(rotation?.reason).toContain('var.rotation');
    expect(result.counts.unknown).toBe(1);
  });

  it('skips a resource whose count is 0 rather than judging it', () => {
    const result = scanInfrastructure({ target: join(FIXTURES, 'terraform') });
    const skipped = result.results.filter((entry) => entry.status === 'skipped');
    expect(skipped.length).toBeGreaterThan(0);
    expect(skipped.every((entry) => entry.resource?.address === 'aws_s3_bucket.disabled')).toBe(true);
  });

  it('names a file it could not parse, with the parser’s own message', () => {
    const result = scanInfrastructure({ target: join(FIXTURES, 'unreadable') });
    expect(result.counts.resources).toBe(0);
    expect(result.graph.unreadable).toHaveLength(1);
    expect(result.graph.unreadable[0]?.path).toBe('broken.yaml');
    expect(result.graph.unreadable[0]?.framework).toBe('kubernetes');
    expect(result.graph.unreadable[0]?.reason ?? '').toContain('line 6');
  });

  it('counts only files that could be infrastructure, not every YAML in the tree', () => {
    const result = scanInfrastructure({ target: join(FIXTURES, 'terraform') });
    expect(result.counts.files).toBe(1);
  });
});

describe('the cost of a scan over a large tree', () => {
  /** A tree of `count` S3 buckets, each with a versioning resource that points at it. */
  const tree = (count: number): string => {
    const directory = mkdtempSync(join(tmpdir(), 'arniko-scan-cost-'));
    const blocks: string[] = [];
    for (let index = 0; index < count; index++) {
      blocks.push(`resource "aws_s3_bucket" "b${index}" {\n  bucket = "b${index}"\n  acl    = "private"\n}\n`);
      blocks.push(`resource "aws_s3_bucket_versioning" "v${index}" {\n  bucket = aws_s3_bucket.b${index}.id\n}\n`);
    }
    writeFileSync(join(directory, 'main.tf'), blocks.join('\n'));
    return directory;
  };

  /** One timed scan of a prepared tree; asserts the tree was really scanned. */
  const timeScan = (directory: string, count: number, verdicts: number[]): number => {
    const started = process.cpuUsage();
    const result = scanInfrastructure({ target: directory, probes: [] });
    const spent = process.cpuUsage(started);
    const elapsed = (spent.user + spent.system) / 1000;
    expect(result.counts.resources).toBe(count * 2);
    expect(result.counts.failed).toBeGreaterThan(0);
    verdicts.push(result.counts.failed);
    return elapsed;
  };

  it('grows with the tree, not with the square of it', () => {
    // Before the graph index, this test measured 192 ms for 500 resources and
    // 1,837 ms for 2,000: a ratio of 9.6 for four times the work. Judging alone,
    // with the tree already parsed, the walk cost 31 ms at 500 and 10,372 ms at
    // 8,000 — sixteen times the resources for three hundred times the time.
    //
    // The assertion is a ratio, because an absolute millisecond count belongs
    // to the machine. Four times the resources is four times the work; the old
    // walk measured 9.6, and eight is the line between them. The node 22
    // runner measured 6.1 and 7.2 on commits whose node 24 run passed, so six
    // was inside the runner's spread.
    //
    // The two sizes are 1,250 and 5,000 resources: the smaller measurement is
    // about 25 ms of CPU here, above the timer's noise floor, and the larger
    // file is 800 KB, under the scanner's 1 MB limit. They are measured
    // alternately, five times each, and the fastest run of each is compared, so
    // a collection pause lands on both sides of the ratio rather than on one.
    // The measurement is process CPU time (user + system), not wall clock: on a
    // shared runner the larger scan competes for memory bandwidth with the
    // other vitest workers and its wall time inflates to 6.9x on a linear scan,
    // while its CPU time stays at 4.2x. The earlier 500/2,000 pair measured
    // 13 ms on the small side on a loaded runner and failed at 6.0.
    timeScan(tree(250), 250, []);
    const smallTree = tree(1_250);
    const largeTree = tree(5_000);
    const smallTimes: number[] = [];
    const largeTimes: number[] = [];
    const smallVerdicts: number[] = [];
    const largeVerdicts: number[] = [];
    for (let run = 0; run < 5; run++) {
      smallTimes.push(timeScan(smallTree, 1_250, smallVerdicts));
      largeTimes.push(timeScan(largeTree, 5_000, largeVerdicts));
    }
    // The same tree gets the same verdict every time, so the timing is the cost
    // of real work rather than of a scan that short-circuited.
    expect(new Set(smallVerdicts).size).toBe(1);
    expect(new Set(largeVerdicts).size).toBe(1);
    const small = Math.min(...smallTimes);
    const large = Math.min(...largeTimes);
    expect(large / Math.max(small, 1), `1,250 resources ${small} ms, 5,000 resources ${large} ms`).toBeLessThan(8);
  }, 120_000);
});

describe('the adapter', () => {
  it('completes a scan with findings and the counts a consumer needs', async () => {
    const result = await new ArnikoIacScanner().scan({ type: 'codebase', identifier: join(FIXTURES, 'terraform') });
    expect(result.status).toBe('completed');
    expect(result.findings.length).toBeGreaterThan(0);
    const finding = result.findings.find((entry) => entry.ruleId === 'ARNIKO_TF_RDS_PUBLIC');
    expect(finding?.severity).toBe('critical');
    expect(finding?.location?.file).toBe('main.tf');
    expect(finding?.evidence).toMatchObject({ resource: 'aws_db_instance.reporting', checkovId: 'CKV_AWS_17' });
    expect(result.metadata?.unknown).toBe(1);
  });

  it('skips a target with no infrastructure file, and says so', async () => {
    const result = await new ArnikoIacScanner().scan({ type: 'codebase', identifier: join(FIXTURES, 'unreadable') });
    expect(result.status).toBe('failed');
    expect(result.failureKind).toBe('parse_error');
    expect(result.findings).toEqual([]);
  });

  it('skips, not completes, when there is nothing to look at', async () => {
    const result = await new ArnikoIacScanner().scan({ type: 'codebase', identifier: join(__dirname, '..', 'fixtures', 'sbom', 'go') });
    expect(result.status).toBe('skipped');
    expect(result.reason).toContain('no Terraform');
  });
});
