import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

/** A record shaped like `arniko.energy-repo/1`, for tests that need one. */
export function makeRecord(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    schema: 'arniko.energy-repo/1',
    id: 'acme/widget',
    name: 'widget',
    url: 'https://github.com/acme/widget',
    layer: 'ot-control',
    role: 'test role',
    functions: ['modbus-client'],
    licence: { spdx: 'MIT', file: 'LICENSE', sha256: null, fetched_from: null, state: 'verified' },
    language: { value: 'Python', basis: 'direct', source: 'pyproject.toml', rationale: null },
    operator_use: { value: 'test use', basis: 'documented', source: 'README.md:1', rationale: null },
    operator_deployed: { value: 'documented', basis: 'documented', source: 'README.md:1', rationale: null },
    standards: [{ key: 'modbus', occurrences: 3, example: 'a.py', basis: 'direct' }],
    trust_boundary: { value: 'field-device-to-control', basis: 'documented', source: 'docs/a.md:2', rationale: null },
    failure_consequence: { value: 'test consequence', basis: 'inferred', source: null, rationale: 'follows' },
    dependencies: null,
    aliases: [],
    head_sha: '0'.repeat(40),
    read_at: '2026-11-24',
    ...overrides,
  };
}

/** Write records into a fresh temporary graph directory. */
export function writeGraph(records: Record<string, unknown>[], extra: Record<string, string> = {}): string {
  const dir = mkdtempSync(join(tmpdir(), 'arniko-energy-'));
  for (const record of records) {
    const id = String(record.id).replace(/[^a-z0-9.-]+/gi, '-');
    writeFileSync(join(dir, `${id}.json`), JSON.stringify(record, null, 2));
  }
  for (const [name, body] of Object.entries(extra)) writeFileSync(join(dir, name), body);
  return dir;
}

/** Write a checkout whose `.git/config` names `remote`. Null writes no config. */
export function writeCheckout(remote: string | null): string {
  const dir = mkdtempSync(join(tmpdir(), 'arniko-checkout-'));
  if (remote === null) return dir;
  mkdirSync(join(dir, '.git'), { recursive: true });
  writeFileSync(
    join(dir, '.git', 'config'),
    `[core]\n\trepositoryformatversion = 0\n[remote "origin"]\n\turl = ${remote}\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n`,
  );
  return dir;
}
