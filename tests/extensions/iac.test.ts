/**
 * Infrastructure checks written by a customer.
 *
 * The point of these tests is that the extension adds no vocabulary: a customer
 * pack is read with the schema the shipped pack is held to, and judged by the
 * engine that already knows what an unresolved Terraform value means.
 */

import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { loadIacFile, runIacPack } from '../../src/extensions/iac.js';
import { PUBLIC_ACL_PACK } from './fixtures.js';

const temporary: string[] = [];

async function tree(files: Readonly<Record<string, string>>): Promise<string> {
  const directory = await mkdtemp(path.join(tmpdir(), 'arniko-iac-'));
  temporary.push(directory);
  for (const [relative, content] of Object.entries(files)) {
    const target = path.join(directory, relative);
    await mkdir(path.dirname(target), { recursive: true });
    await writeFile(target, content, 'utf8');
  }
  return directory;
}

function pack(document = PUBLIC_ACL_PACK) {
  const loaded = loadIacFile(document, 'buckets.iac.yaml');
  if (!loaded.file) throw new Error(`the fixture does not parse: ${JSON.stringify(loaded.issues)}`);
  return loaded.file;
}

afterEach(async () => {
  await Promise.all(temporary.splice(0).map((directory) => rm(directory, { recursive: true, force: true })));
});

describe('loading a customer pack', () => {
  it('reads the checks and the examples beside them', () => {
    const loaded = pack();
    expect(loaded.checks.map((check) => check.id)).toEqual(['ACME_PUBLIC_BUCKET_ACL']);
    expect(loaded.examples).toHaveLength(2);
  });

  it('refuses an operator the engine does not implement', () => {
    const broken = PUBLIC_ACL_PACK.replace('operator: not_equals', 'operator: sort_of_equals');
    expect(loadIacFile(broken, 'buckets.iac.yaml').file).toBeNull();
  });

  it('refuses an example that names a check the file does not declare', () => {
    const replaced = PUBLIC_ACL_PACK.replace('  - check: ACME_PUBLIC_BUCKET_ACL', '  - check: ACME_UNKNOWN');
    const loaded = loadIacFile(replaced, 'buckets.iac.yaml');
    expect(loaded.file).toBeNull();
    expect(loaded.issues.map((issue) => issue.message).join(' ')).toContain('ACME_UNKNOWN');
  });
});

describe('running a customer pack', () => {
  it('reports the bucket whose ACL grants public read', async () => {
    const target = await tree({ 'main.tf': 'resource "aws_s3_bucket" "logs" {\n  acl = "public-read"\n}\n' });
    const [outcome] = runIacPack(pack(), target);

    expect(outcome?.status).toBe('completed');
    expect(outcome?.findings).toHaveLength(1);
    expect(outcome?.findings[0]?.location).toEqual({ file: 'main.tf', line: 1 });
    expect(outcome?.findings[0]?.ruleId).toBe('ACME_PUBLIC_BUCKET_ACL');
    expect(outcome?.examined.files).toBe(1);
  });

  it('answers clean only after reading a candidate file', async () => {
    const target = await tree({ 'main.tf': 'resource "aws_s3_bucket" "logs" {\n  acl = "private"\n}\n' });
    const [outcome] = runIacPack(pack(), target);

    expect(outcome?.status).toBe('completed');
    expect(outcome?.findings).toEqual([]);
    expect(outcome?.examined.files).toBe(1);
  });

  it('skips when the tree holds no infrastructure the pack can read', async () => {
    const target = await tree({ 'notes.md': '# nothing here\n' });
    const [outcome] = runIacPack(pack(), target);

    expect(outcome?.status).toBe('skipped');
    expect(outcome?.reason).toContain('terraform');
    expect(outcome?.examined.files).toBe(0);
  });

  it('does not call an unresolved value a pass', async () => {
    const target = await tree({ 'main.tf': 'variable "acl" {}\nresource "aws_s3_bucket" "logs" {\n  acl = var.acl\n}\n' });
    const [outcome] = runIacPack(pack(), target);

    expect(outcome?.status).toBe('skipped');
    expect(outcome?.reason).toContain('unresolved');
    expect(outcome?.findings).toEqual([]);
  });

  it('names a file it could not read rather than dropping it from the denominator', async () => {
    const target = await tree({ 'main.tf': 'resource "aws_s3_bucket" "logs" {\n  acl = "public-read"\n}\n', 'bad.tf': 'resource "aws_s3_bucket" {\n' });
    const [outcome] = runIacPack(pack(), target);

    expect(outcome?.status).toBe('completed');
    expect(outcome?.findings).toHaveLength(1);
    expect(outcome?.skipped.map((entry) => entry.file)).toContain('bad.tf');
  });
});
