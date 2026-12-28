/**
 * The known-19 redacted ledger: every sampled external true positive carries a
 * per-row rule id, exact/file/value outcome and adjudication, and no secret
 * literal, matched substring, excerpt or context line.
 *
 * The ledger is recomputed by `scripts/secrets-known19.ts` from the pinned
 * public sources; this suite holds the committed file to the source metadata,
 * the adjudications and the redaction contract.
 */

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  buildLedger,
  coversLine,
  digestItemIds,
  forbiddenKeyPaths,
  locationKey,
  sourceMetadataDigest,
  validateLedger,
  type AdjudicationRow,
  type Ledger,
  type SourceRow,
} from '../../scripts/secrets-known19.js';

const REPO = fileURLToPath(new URL('../..', import.meta.url));
const DIR = join(REPO, 'benchmark', 'secrets-known19');
const source = (JSON.parse(readFileSync(join(DIR, 'source.json'), 'utf8')) as { rows: SourceRow[] }).rows;
const adjudications = (JSON.parse(readFileSync(join(DIR, 'adjudications.json'), 'utf8')) as { rows: AdjudicationRow[] }).rows;
const ledger = JSON.parse(readFileSync(join(DIR, 'ledger.json'), 'utf8')) as Ledger;

describe('the known-19 ledger is complete and redacted', () => {
  it('holds 19 rows over 16 unique physical locations', () => {
    expect(ledger.rows).toHaveLength(19);
    expect(ledger.summary.rows).toBe(19);
    expect(ledger.summary.unique_item_ids).toBe(19);
    expect(ledger.summary.unique_locations).toBe(16);
    expect(new Set(ledger.rows.map((row) => row.location)).size).toBe(16);
    expect(ledger.rows.filter((row) => !row.unique_location).map((row) => row.item_id)).toEqual([
      'FLEET-R0008-GL-0091',
      'FLEET-R0008-GL-0183',
      'FLEET-R0008-GL-0084',
      'FLEET-R0008-GL-0157',
      'FLEET-R0008-GL-0175',
    ]);
  });

  it('records the measured exact, file and value counts', () => {
    expect(ledger.summary.counts).toEqual({ exact: 7, file_hit: 18, value_covered: 16 });
    expect(ledger.rows.filter((row) => row.exact).map((row) => row.item_id)).toEqual([
      'SANC287-R0524-GL-0019',
      'SANC287-R0524-GL-0022',
      'SANC287-R0444-GL-0013',
      'FLEET-R0034-GL-0034',
      'SANC287-R0444-GL-0111',
      'FLEET-R0008-GL-0002',
      'SANC287-R0444-GL-0126',
    ]);
    expect(ledger.rows.filter((row) => !row.file_hit).map((row) => row.item_id)).toEqual(['SANC287-R0564-GL-0924']);
    expect(ledger.rows.filter((row) => !row.value_covered).map((row) => row.item_id)).toEqual([
      'SANC287-R0024-GL-0127',
      'SANC287-R0564-GL-0924',
      'FLEET-R0008-GL-0132',
    ]);
  });

  it('adjudicates 15 true positives, 2 public-client-key false positives and 2 contested rows', () => {
    expect(ledger.summary.adjudication).toEqual({ true_positive: 15, contested: 2, false_positive: 2 });
    expect(ledger.summary.subtypes).toEqual({
      'generic-api-key': 14,
      'linkedin-client-id': 1,
      'travisci-access-token': 1,
      jwt: 2,
      'private-key': 1,
    });
    expect(ledger.rows.filter((row) => row.adjudication === 'contested').map((row) => row.item_id)).toEqual([
      'SANC287-R0024-GL-0127',
      'SANC287-R0564-GL-0924',
    ]);
    expect(ledger.rows.filter((row) => row.adjudication === 'false_positive').map((row) => row.item_id)).toEqual([
      'SANC287-R0524-GL-0019',
      'SANC287-R0524-GL-0022',
    ]);
  });

  it('names the rule id and the honest outcome for each contested or uncovered row', () => {
    const byId = new Map(ledger.rows.map((row) => [row.item_id, row]));
    for (const id of ['SANC287-R0024-GL-0127', 'SANC287-R0564-GL-0924']) {
      expect(byId.get(id)?.ruleId, id).toBeNull();
      expect(byId.get(id)?.exact, id).toBe(false);
      expect(byId.get(id)?.adjudication, id).toBe('contested');
    }
    expect(byId.get('SANC287-R0564-GL-0924')?.file_hit).toBe(false);
    expect(byId.get('SANC287-R0024-GL-0127')?.file_hit).toBe(true);
    for (const id of ['SANC287-R0524-GL-0019', 'SANC287-R0524-GL-0022']) {
      expect(byId.get(id)?.ruleId, id).toBe('arniko.secret.jwt');
      expect(byId.get(id)?.reason, id).toMatch(/public client key/i);
      expect(byId.get(id)?.reason, id).toMatch(/two JWTs|more than one|exactly one JWT/i);
    }
    const legacy = byId.get('FLEET-R0008-GL-0132');
    expect(legacy?.ruleId).toBeNull();
    expect(legacy?.file_hit).toBe(true);
    expect(legacy?.value_covered).toBe(false);
    expect(legacy?.adjudication).toBe('true_positive');
    expect(legacy?.reason).toMatch(/LEGACY_TENANT_SECRET/);
    expect(byId.get('SANC287-R0444-GL-0126')?.ruleId).toBe('arniko.secret.private-key-block');
    for (const id of ['SANC287-R0444-GL-0013', 'FLEET-R0034-GL-0034', 'SANC287-R0444-GL-0111', 'FLEET-R0008-GL-0002']) {
      expect(byId.get(id)?.ruleId, id).toBe('arniko.secret.generic-api-key');
      expect(byId.get(id)?.exact, id).toBe(true);
    }
  });

  it('recomputes the item-id and source-metadata digests', () => {
    expect(ledger.summary.sorted_item_ids_sha256).toBe(digestItemIds(source.map((row) => row.item_id)));
    expect(ledger.summary.sorted_item_ids_sha256).toBe('21545008a65f9cd24bc1f59938559f457279fbb8abdd63682b35be74ee36aab9');
    expect(ledger.summary.source_metadata_sha256).toBe(sourceMetadataDigest(source));
    expect(sourceMetadataDigest(source)).toMatch(/^[0-9a-f]{64}$/);
  });

  it('passes the structural and redaction checks', () => {
    expect(validateLedger(ledger, source, adjudications)).toEqual([]);
    expect(forbiddenKeyPaths(ledger)).toEqual([]);
    expect(forbiddenKeyPaths(source)).toEqual([]);
    expect(forbiddenKeyPaths(adjudications)).toEqual([]);
    const raw = readFileSync(join(DIR, 'ledger.json'), 'utf8');
    for (const key of ['secret', 'match', 'matched', 'excerpt', 'context', 'value', 'raw', 'literal', 'credential', 'token', 'password']) {
      expect(raw, key).not.toMatch(new RegExp(`"${key}"\\s*:`));
    }
  });
});

describe('the ledger helpers reject a tampered or incomplete ledger', () => {
  it('flags a forbidden key, a missing reason and a broken summary', () => {
    const tampered = structuredClone(ledger) as Ledger & { rows: Array<Record<string, unknown>> };
    (tampered.rows[0] as Record<string, unknown>)['secret'] = 'not allowed';
    tampered.rows[1]!.reason = ' ';
    tampered.summary.counts.exact = 19;
    const problems = validateLedger(tampered as Ledger, source, adjudications);
    expect(problems.join('\n')).toMatch(/forbidden keys/);
    expect(problems.join('\n')).toMatch(/row 1 has no reason/);
    expect(problems.join('\n')).toMatch(/summary does not recompute/);
  });

  it('refuses inputs whose lengths disagree', () => {
    expect(() => buildLedger(source, adjudications.slice(1), ledger.rows)).toThrow(/disagree/);
  });

  it('covers a line only when the match and the line contain one another', () => {
    expect(coversLine('abcdef123456', 'API_KEY=abcdef123456')).toBe(true);
    expect(coversLine('abcdef123456', 'abcdef123456')).toBe(true);
    expect(coversLine('abcdef123456', 'API_KEY=zzzzzzzzzzzz')).toBe(false);
    expect(coversLine('', 'API_KEY=abcdef123456')).toBe(false);
    expect(coversLine(undefined, 'API_KEY=abcdef123456')).toBe(false);
  });

  it('builds a location key from repo, path and line', () => {
    expect(locationKey({ repo: 'a/b', path: 'src/x.ts', line: 7 })).toBe('a/b:src/x.ts:7');
  });
});
