/**
 * Terraform language boundary (SEM-LANG-027).
 *
 * The claim this file checks is the declared infrastructure boundary: the
 * identity maps `.tf` and state names to the IaC reader, the maturity record
 * claims parsing and nothing executable, and a corpus proves the reader gives
 * grammar and source and span identity plus explicit unreadable and unresolved
 * states. It does not claim cloud-resource execution or a Terraform grammar.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import { identityForFile, languageIdentity } from '../../../src/graph/language-identity.js';
import { languageReport, languageStatus } from '../../../src/graph/language-maturity.js';
import { frameworkOf } from '../../../src/iac/parse.js';
import { scanInfrastructure } from '../../../src/iac/index.js';

const repoRoot = fileURLToPath(new URL('../../../', import.meta.url));
const dirs: string[] = [];

function workspace(files: Record<string, string>): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-terraform-'));
  dirs.push(root);
  for (const [name, content] of Object.entries(files)) {
    const file = path.join(root, name);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, content);
  }
  return root;
}

afterEach(() => {
  while (dirs.length > 0) fs.rmSync(dirs.pop()!, { recursive: true, force: true });
});

describe('the Terraform identity and maturity declaration', () => {
  it('maps Terraform files to the infrastructure reader and nothing else', () => {
    const identity = languageIdentity('terraform');
    expect(identity?.id).toBe('terraform');
    expect(identity?.reader).toBe('infrastructure');
    expect(identity?.lang).toBeNull();
    expect(identity?.grammar).toBeNull();
    expect(identity?.extensions).toEqual(['.tf', '.tfstate']);
    expect(languageIdentity('tf')?.id).toBe('terraform');
    expect(identityForFile('infra/main.tf')?.id).toBe('terraform');
    expect(identityForFile('terraform.tfstate')?.id).toBe('terraform');
    expect(identityForFile('terraform.tfstate.backup')?.id).toBe('terraform');
    expect(identityForFile('main.tf.json')?.id).toBe('json');
    expect(identityForFile('notes.txt')).toBeNull();
  });

  it('agrees with the IaC reader on which files are Terraform', () => {
    for (const file of ['infra/main.tf', 'terraform.tfstate', 'terraform.tfstate.backup']) {
      expect(frameworkOf(file, ''), file).toBe('terraform');
      expect(identityForFile(file)?.id, file).toBe('terraform');
    }
    expect(frameworkOf('main.tf.json', '{}')).toBeNull();
  });

  it('declares parsing only, with its limits named', () => {
    const status = languageStatus('terraform');
    expect(status?.maturity?.state).toBe('declared');
    expect(status?.maturity?.lifecycle).toBe('infrastructure');
    expect(status?.maturity?.capabilities).toEqual({
      parse: true,
      functions: false,
      classes: false,
      calls: false,
      imports: false,
      entries: false,
      sinks: false,
      sources: false,
      taint: false,
      crossFile: false,
    });
    expect(status?.undeclaredReason).toBeNull();
    const limits = status?.maturity?.limits.join(' ') ?? '';
    expect(limits).toContain('not cloud-resource execution');
    expect(limits).toContain('.tf.json');
    expect(limits).toContain('unreadable');
    expect(status?.maturity?.conformance).toContain('tests/graph/languages/terraform.test.ts');
    expect(fs.existsSync(path.join(repoRoot, 'tests/graph/languages/terraform.test.ts'))).toBe(true);
    expect(languageReport().languages.find((language) => language.id === 'terraform')?.maturity).toBe('declared');
  });
});

describe('the Terraform corpus through the IaC reader', () => {
  it('reads a resource with its source, file and line and fails the public-ACL check', () => {
    const root = workspace({
      'main.tf': 'resource "aws_s3_bucket" "public" {\n  bucket = "example-public"\n  acl    = "public-read"\n}\n',
    });
    const result = scanInfrastructure({ target: root, framework: 'terraform' });
    const bucket = result.graph.resources.find((resource) => resource.address === 'aws_s3_bucket.public');
    expect(bucket?.framework).toBe('terraform');
    expect(bucket?.file).toBe('main.tf');
    expect(bucket?.line).toBe(1);
    expect(result.graph.sources).toEqual([{ path: 'main.tf', framework: 'terraform', resources: 1 }]);
    const failed = result.results.filter((entry) => entry.status === 'failed').map((entry) => entry.checkId);
    expect(failed).toContain('ARNIKO_TF_S3_PUBLIC_ACL');
  });

  it('records malformed HCL as unreadable with the parser reason, never clean', () => {
    const root = workspace({ 'broken.tf': 'resource "aws_s3_bucket" "x" {\n  bucket = "a"\n' });
    const result = scanInfrastructure({ target: root, framework: 'terraform' });
    expect(result.counts.resources).toBe(0);
    expect(result.graph.unreadable).toHaveLength(1);
    expect(result.graph.unreadable[0]?.path).toBe('broken.tf');
    expect(result.graph.unreadable[0]?.framework).toBe('terraform');
    expect(result.graph.unreadable[0]?.reason ?? '').toContain("expected '}'");
  });

  it('names Terraform JSON as excluded rather than reading it as HCL', () => {
    const root = workspace({ 'main.tf.json': '{"resource": {}}\n' });
    const result = scanInfrastructure({ target: root, framework: 'terraform' });
    expect(result.graph.resources).toEqual([]);
    expect(result.graph.sources).toEqual([]);
    expect(result.graph.excluded.map((entry) => entry.path)).toContain('main.tf.json');
    expect(result.graph.excluded.find((entry) => entry.path === 'main.tf.json')?.reason).toContain('not read');
  });

  it('reports an unresolved value as unknown with the expression named', () => {
    const root = workspace({
      'main.tf': 'resource "aws_kms_key" "k" {\n  enable_key_rotation = var.rotation\n}\n',
    });
    const result = scanInfrastructure({ target: root, framework: 'terraform' });
    const rotation = result.results.find((entry) => entry.checkId === 'ARNIKO_TF_KMS_ROTATION');
    expect(rotation?.status).toBe('unknown');
    expect(rotation?.reason).toContain('var.rotation');
  });
});
