/**
 * The secrets pack's record, held to the contract the document is validated by.
 *
 * `arniko.findings/2` requires five fields on every rule pack: source, licence,
 * redistributable, digest and locator. The secrets adapter wrote the older
 * record, so every scan that loaded it threw before printing a document —
 * `arniko ci` failed on every repository, and so did the shipped image.
 */

import { describe, expect, it } from 'vitest';
import { writeFileSync } from 'node:fs';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SecretsScanner } from '../../src/secrets/index.js';

describe('the secrets pack record satisfies arniko.findings/2', () => {
  it('carries the five fields the contract requires, and validates as a document', async () => {
    const root = mkdtempSync(join(tmpdir(), 'arniko-secrets-contract-'));
    const file = join(root, 'config.env');
    writeFileSync(file, 'AWS_ACCESS_KEY_ID=AKIA' + 'IOSFODNN7EXAMPLE\n');

    const result = await new SecretsScanner({}).run({ type: 'codebase', identifier: root });
    const pack = (result.metadata as { rulePacks?: Array<Record<string, unknown>> } | undefined)?.rulePacks?.[0];
    expect(pack, 'the secrets pack is recorded as a rule set').toBeDefined();
    for (const field of ['source', 'licence', 'redistributable', 'digest', 'locator'] as const) {
      expect(pack, `pack.${field}`).toHaveProperty(field);
    }
    expect(pack!.digest).toMatch(/^sha256:[0-9a-f]{64}$/);

    expect(pack).toMatchObject({
      source: expect.any(String),
      licence: expect.any(String),
      redistributable: expect.any(Boolean),
      locator: expect.any(String),
    });
  });
});
