/**
 * Six independent credential families, pinned by fixtures read from disk.
 *
 * Each family holds vulnerable application source that must report, safe
 * twins that must stay silent, and negative cases that reach a named filter.
 * The fixtures are read from disk so no credential-shaped literal sits in this
 * file, and each file is judged at a virtual `src/` path so the test-path
 * allowlist does not mask the rule under test.
 */

import { mkdirSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { detectText } from '../../src/secrets/detect.js';
import { SecretsScanner } from '../../src/secrets/index.js';
import { loadSecretPack } from '../../src/secrets/pack.js';

const FIXTURES = fileURLToPath(new URL('../fixtures/secrets', import.meta.url));
const FAMILIES = [
  'independent-generic',
  'independent-pem',
  'independent-uri',
  'independent-short-token',
  'independent-cloud',
  'independent-header',
] as const;

interface LabelFile {
  path: string;
  reported: string[];
  suppressed: string[];
}

interface Labels {
  schema: string;
  family: string;
  files: LabelFile[];
}

const pack = loadSecretPack();

// The synthetic credentials are assembled at runtime so the repository does not
// carry a literal that GitHub push protection blocks.
const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const SYNTHETIC: Record<string, string> = {
  __SYNTHETIC_SOURCEGRAPH_TOKEN__: ['sgp', '0123456789abcdef0123456789abcdef01234567'].join('_'),
  __SYNTHETIC_BEDROCK_KEY__: ['ABSK', Array.from({ length: 128 }, (_, i) => B64[(i * 13 + 7) % 64]).join('')].join(''),
  __SYNTHETIC_AZURE_KEY__: `${Array.from({ length: 86 }, (_, i) => B64[(i * 17 + 3) % 64]).join('')}==`,
};

function materialise(text: string): string {
  let out = text;
  for (const [placeholder, value] of Object.entries(SYNTHETIC)) out = out.replaceAll(placeholder, value);
  return out;
}

function walk(dir: string, prefix = ''): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const rel = prefix === '' ? entry.name : `${prefix}/${entry.name}`;
    if (entry.isDirectory()) out.push(...walk(join(dir, entry.name), rel));
    else if (entry.isFile() && entry.name !== 'labels.json') out.push(rel);
  }
  return out;
}

function outcome(family: string, file: string): { reported: string[]; suppressed: string[] } {
  const text = materialise(readFileSync(join(FIXTURES, family, file), 'utf8'));
  const matches = detectText(text, `src/${family}/${file}`, pack);
  return {
    reported: matches
      .filter((entry) => entry.suppressed === null)
      .map((entry) => entry.match.rule.id)
      .sort(),
    suppressed: matches
      .flatMap((entry) => (entry.suppressed === null ? [] : [entry.suppressed.id]))
      .sort(),
  };
}

describe('six independent credential families', () => {
  for (const family of FAMILIES) {
    const labels = JSON.parse(readFileSync(join(FIXTURES, family, 'labels.json'), 'utf8')) as Labels;

    describe(family, () => {
      it('labels every fixture file and no other', () => {
        expect(labels.family).toBe(family);
        expect(labels.files.map((file) => file.path).sort()).toEqual(walk(join(FIXTURES, family)).sort());
      });

      for (const file of labels.files) {
        it(`${file.path} reports ${file.reported.length} and suppresses ${file.suppressed.length}`, () => {
          const actual = outcome(family, file.path);
          expect(actual.reported).toEqual([...file.reported].sort());
          expect(actual.suppressed).toEqual([...file.suppressed].sort());
        });
      }
    });
  }
});

describe('a provider rule beats the generic shape on the same value', () => {
  it('files github-token, openai-key and sourcegraph-access-token instead of generic-api-key', () => {
    expect(outcome('independent-header', 'vulnerable/github.http').reported).toEqual(['arniko.secret.github-token']);
    expect(outcome('independent-short-token', 'vulnerable/openai.ts').reported).toEqual(['arniko.secret.openai-key']);
    expect(outcome('independent-short-token', 'vulnerable/sourcegraph.ts').reported).toEqual([
      'arniko.secret.sourcegraph-access-token',
    ]);
  });
});

describe('redaction of the independent fixtures', () => {
  it('redacts a short database password whole and masks a long token', async () => {
    const root = mkdtempSync(join(tmpdir(), 'arniko-secrets-independent-'));
    const shortPassword = 'X7kQ2m';
    writeFileSync(join(root, 'db.env'), `DATABASE_URL=postgres://app:${shortPassword}@db.internal/app\n`);
    mkdirSync(join(root, 'headers'));
    const headerFixture = readFileSync(join(FIXTURES, 'independent-header', 'vulnerable', 'github.http'), 'utf8');
    writeFileSync(join(root, 'headers', 'github.http'), headerFixture);
    const token = /ghp_[A-Za-z0-9]+/.exec(headerFixture)?.[0] ?? '';
    expect(token).not.toBe('');

    const result = await new SecretsScanner({}).run({ type: 'codebase', identifier: root });
    expect(result.status).toBe('completed');
    const byRule = new Map(result.findings.map((finding) => [finding.ruleId, finding]));
    expect(byRule.get('arniko.secret.database-uri-password')?.evidence).toBe('[REDACTED]');
    expect(byRule.get('arniko.secret.github-token')?.evidence).toBe('gh************eU');

    const serialised = JSON.stringify(result);
    expect(serialised).not.toContain(shortPassword);
    expect(serialised).not.toContain(token);
  });
});
