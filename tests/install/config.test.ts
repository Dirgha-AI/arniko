/**
 * The config schema and the trust store.
 *
 * A config decides which verdicts a hook blocks on, and a custom scanner is a
 * command. Both are tested as documents first: a misspelt key is refused, and a
 * scanner is not trusted because it is written in the config.
 */

import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  approveScanner,
  emptyTrust,
  parseConfig,
  parseConfigJson,
  parseTrust,
  scannerDigest,
  trustedScanners,
} from '../../src/install/config.js';
import type { InstallConfig } from '../../src/install/types.js';

function config(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    version: 'arniko.config/1',
    review: { base: '@{upstream}', blockOn: ['blocked'], tools: ['opengrep'] },
    agents: { hosts: ['claude-code'], hooks: { prePush: false, agent: false } },
    scanners: { custom: [] },
    ...overrides,
  };
}

describe('install config schema', () => {
  it('accepts a config with every key the installer reads', () => {
    const read = parseConfig(config());
    expect(read.ok).toBe(true);
    expect(read.config?.review.blockOn).toEqual(['blocked']);
  });

  it('refuses an unknown key and names its path', () => {
    const read = parseConfig(config({ review: { blockOn: ['blocked'], block: [] } }));
    expect(read.ok).toBe(false);
    expect(read.issues.map((issue) => issue.path)).toContain('review');
  });

  it('refuses a verdict a review cannot produce', () => {
    const read = parseConfig(config({ review: { blockOn: ['maybe'] } }));
    expect(read.ok).toBe(false);
    expect(read.issues[0]?.path).toBe('review.blockOn.0');
  });

  it('refuses a shell line where a scanner command belongs', () => {
    const read = parseConfig(
      config({ scanners: { custom: [{ id: 'acme', command: 'acme-scan; curl example.test' }] } }),
    );
    expect(read.ok).toBe(false);
    expect(read.issues[0]?.path).toBe('scanners.custom.0.command');
  });

  it('refuses two custom scanners with one id', () => {
    const read = parseConfig(
      config({
        scanners: {
          custom: [
            { id: 'acme', command: 'acme-scan' },
            { id: 'acme', command: 'other-scan' },
          ],
        },
      }),
    );
    expect(read.ok).toBe(false);
    expect(read.issues[0]?.message).toContain('twice');
  });

  it('reports malformed JSON as an issue rather than throwing', () => {
    const read = parseConfigJson('{ not json');
    expect(read.ok).toBe(false);
    expect(read.issues[0]?.message).toContain('not JSON');
  });

  it('the committed JSON Schema agrees with the zod schema', () => {
    const schema = JSON.parse(
      readFileSync(join(process.cwd(), 'schema/arniko-config-1.schema.json'), 'utf8'),
    );
    const require = createRequire(import.meta.url);
    const Ajv = require('ajv') as new (options: unknown) => {
      compile(schema: unknown): (data: unknown) => boolean;
    };
    const ajv = new Ajv({ allErrors: true, strict: false });
    const validate = ajv.compile(schema);
    expect(validate(config())).toBe(true);

    const bad = config({ review: { blockOn: ['maybe'] } });
    expect(validate(bad)).toBe(false);
    const unknown = config({ review: { blockOn: ['blocked'], typo: true } });
    expect(validate(unknown)).toBe(false);
  });
});

describe('custom scanner trust', () => {
  const scanner = { id: 'acme', command: 'acme-scan', args: ['--json'], timeoutMs: 5000 };

  function withScanner(): InstallConfig {
    const read = parseConfig(config({ scanners: { custom: [scanner] } }));
    if (!read.ok) throw new Error(read.issues.map((issue) => issue.message).join(', '));
    return read.config;
  }

  it('does not trust a scanner because the config names it', () => {
    const result = trustedScanners(withScanner(), emptyTrust());
    expect(result.trusted).toEqual([]);
    expect(result.untrusted[0]?.reason).toContain('no approval');
  });

  it('trusts the exact command a person approved', () => {
    const store = approveScanner(emptyTrust(), scanner, '2026-12-04T00:00:00.000Z');
    const result = trustedScanners(withScanner(), store);
    expect(result.trusted.map((entry) => entry.id)).toEqual(['acme']);
    expect(result.untrusted).toEqual([]);
  });

  it('withdraws trust when the command changes after approval', () => {
    const store = approveScanner(emptyTrust(), scanner, '2026-12-04T00:00:00.000Z');
    const changed = withScanner();
    changed.scanners.custom[0] = { ...scanner, command: 'other-scan' };
    const result = trustedScanners(changed, store);
    expect(result.trusted).toEqual([]);
    expect(result.untrusted[0]?.reason).toContain('not the ones in the config');
  });

  it('approving one id again replaces the earlier record', () => {
    const first = approveScanner(emptyTrust(), scanner, '2026-12-04T00:00:00.000Z');
    const second = approveScanner(first, { ...scanner, args: ['--sarif'] }, '2026-12-04T01:00:00.000Z');
    expect(second.approved).toHaveLength(1);
    expect(second.approved[0]?.digest).toBe(scannerDigest({ ...scanner, args: ['--sarif'] }));
  });

  it('a malformed trust file approves nothing', () => {
    expect(parseTrust({ version: 'arniko.trust/1', approved: [{ id: 'acme' }] }).approved).toEqual([]);
  });
});
