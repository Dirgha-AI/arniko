/**
 * Publishing a bundle, and what verification catches afterwards.
 *
 * The half that matters is the second one: a bundle that verifies proves the bytes
 * are the bytes the issuer signed. These tests alter a published bundle in every way
 * a hostile mirror could — a changed record, a changed root, an extra file — and
 * assert that verification says so, about the right thing.
 */

import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { buildItem, candidateText, contentId, leafDigest, poolIssues, publish, queryBundle, unsealed, verifyBundle } from '../../src/pool/index.js';
import { copy, itemInput, validItem } from './factory.js';

const dirs: string[] = [];
function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), 'arniko-pool-'));
  dirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

const SEED = 'a-test-seed-that-is-long-enough';
const STRANGER_WRONG_KEY = '0'.repeat(64);

/** The published header, for tests that need the issuer key it was signed with. */
function manifestOf(out: string): { signature: { key: string } } {
  return JSON.parse(readFileSync(join(out, 'manifest.json'), 'utf8')) as { signature: { key: string } };
}

/** Writes candidates into a directory and returns it. */
function writeCandidates(dir: string, items: unknown[]): string {
  items.forEach((item, index) => {
    writeFileSync(join(dir, `${String(index).padStart(2, '0')}.json`), typeof item === 'string' ? item : candidateText(item as never));
  });
  return dir;
}

describe('a bundle published from valid candidates', () => {
  const items = [
    validItem(),
    validItem({
      vulnerability: 'CVE-2019-0708',
      scope: { kind: 'package', purl: 'pkg:npm/rdp@1.0.0' },
    }),
    buildItem(
      itemInput({
        vulnerability: 'CVE-2024-3094',
        state: 'not_applicable',
        support: { kind: 'vendor_vex', ref: 'sha256:' + 'b'.repeat(64) },
        scope: { kind: 'product', vendor: 'Red Hat', product: 'xz', version: '5.4.2-1.el9' },
        evidence: [
          {
            kind: 'csaf_document',
            ref: 'CVE-2024-3094.json',
            digest: 'sha256:' + 'a'.repeat(64),
            issuer: { name: 'Red Hat', identity: 'https://access.redhat.com' },
          },
        ],
        evidenceGrade: 'vendor_signed',
      })
    ),
  ];

  function publishItems(): { dir: string; out: string } {
    const dir = scratch();
    const from = join(dir, 'candidates');
    const out = join(dir, 'bundle');
    writeCandidates(awaitMkdir(from), items);
    const outcome = publish({ from, out, issuer: 'arniko-test', seed: SEED, now: Date.parse('2026-11-24T09:00:00.000Z') });
    expect(outcome.refused).toEqual([]);
    return { dir, out };
  }

  it('writes one signed header and one file per record', () => {
    const { out } = publishItems();
    const manifest = JSON.parse(readFileSync(join(out, 'manifest.json'), 'utf8')) as {
      schema: string;
      leaves: number;
      items: string[];
      signature: { alg: string; key: string; sig: string };
    };
    expect(manifest.schema).toBe('arniko.pool.bundle/1');
    expect(manifest.leaves).toBe(3);
    expect(manifest.signature.alg).toBe('ed25519');
    expect(manifest.signature.sig).toMatch(/^[0-9a-f]{128}$/);
    expect(readdirSync(join(out, 'items'))).toHaveLength(3);
  });

  it('verifies against the issuer key the reader pins: header signature, every leaf path, nothing unnamed', () => {
    const { out } = publishItems();
    const key = manifestOf(out).signature.key;
    const outcome = verifyBundle(out, { trustedKeys: [key] });
    expect(outcome.issues).toEqual([]);
    expect(outcome.ok).toBe(true);
    expect(outcome.signature.ok).toBe(true);
    expect(outcome.signature.pinned).toBe(true);
    expect(outcome.counted).toBe(3);
  });

  it('refuses to call an unpinned bundle verified, because a signature is not authorship', () => {
    const { out } = publishItems();
    const outcome = verifyBundle(out);
    expect(outcome.signature.ok).toBe(true);
    expect(outcome.signature.pinned).toBe(false);
    expect(outcome.ok).toBe(false);
    expect(outcome.issues.join('\n')).toMatch(/no issuer key was pinned/);
  });

  it('refuses a bundle signed by a key the reader does not trust, even though its arithmetic is sound', () => {
    const dir = scratch();
    const from = awaitMkdir(join(dir, 'candidates'));
    writeCandidates(from, [validItem()]);
    const out = join(dir, 'bundle');
    const stranger = publish({ from, out, issuer: 'arniko-test', seed: 'a-stranger-seed-000000001' });
    const outcome = verifyBundle(out, { trustedKeys: [STRANGER_WRONG_KEY] });
    expect(outcome.signature.ok).toBe(true);
    expect(outcome.signature.pinned).toBe(false);
    expect(outcome.ok).toBe(false);
    expect(outcome.issues.join('\n')).toMatch(/which is not one of the 1 key/);
    expect(stranger.manifest.signature.key).not.toBe(STRANGER_WRONG_KEY);
  });

  it('is deterministic: the same records produce the same root and the same ids', () => {
    const first = publishItems();
    const second = publishItems();
    const rootOf = (out: string) => JSON.parse(readFileSync(join(out, 'manifest.json'), 'utf8')).root;
    expect(rootOf(first.out)).toBe(rootOf(second.out));
  });

  it('records the measured cost of producing it beside the assumed review cost', () => {
    const { out } = publishItems();
    const manifest = JSON.parse(readFileSync(join(out, 'manifest.json'), 'utf8')) as {
      cost: { records: number; cpuMs: number; eurPerRecordCompute: number; eurPerRecordReview: number; basis: { source: string } };
    };
    expect(manifest.cost.records).toBe(3);
    expect(manifest.cost.cpuMs).toBeGreaterThan(0);
    expect(manifest.cost.eurPerRecordCompute).toBeGreaterThan(0);
    expect(manifest.cost.eurPerRecordCompute).toBeLessThan(manifest.cost.eurPerRecordReview);
    expect(manifest.cost.eurPerRecordReview).toBeCloseTo(9.23, 2);
    expect(manifest.cost.basis.source).toMatch(/measured/);
  });
});

describe('admission is what makes an item attested', () => {
  it('publishes an unattested repository candidate and verifies its own header', () => {
    const dir = scratch();
    const from = awaitMkdir(join(dir, 'candidates'));
    // The anonymous path: present, about the submitter's own tree. Admission stamps
    // `verified` before the leaves are computed, so the stored item is the item the
    // leaf covers — stamping it afterwards is exactly the bug this test exists for.
    const candidate = copy(validItem());
    candidate.provenance.attestation = 'unattested';
    candidate.provenance.seal = null;
    candidate.scope = { kind: 'repository', commit: 'sha256:' + '7'.repeat(64) };
    candidate.id = contentId(candidate);
    writeCandidates(from, [candidate]);

    const out = join(dir, 'bundle');
    const outcome = publish({ from, out, issuer: 'arniko-test', seed: SEED });
    expect(outcome.refused).toEqual([]);
    expect(outcome.published[0]?.provenance.attestation).toBe('verified');

    const verified = verifyBundle(out, { trustedKeys: [outcome.manifest.signature.key] });
    expect(verified.issues).toEqual([]);
    expect(verified.ok).toBe(true);
  });
});

describe('what the public tier refuses to publish', () => {
  function refuseOne(item: unknown): string[] {
    const dir = scratch();
    const from = awaitMkdir(join(dir, 'candidates'));
    writeCandidates(from, [item]);
    const outcome = publish({ from, out: join(dir, 'bundle'), issuer: 'arniko-test', seed: SEED });
    expect(outcome.published).toEqual([]);
    return outcome.refused.flatMap((entry) => entry.issues);
  }

  it('a record whose proof never ran', () => {
    const item = copy(validItem());
    item.proof.lastRun = null;
    // The id is over the claim, scope and issuer, so it survives this edit; the
    // gate has to fire on its own and not because the document became invalid.
    expect(poolIssues(item).filter((issue) => !issue.startsWith('/id:'))).toEqual([]);
    expect(refuseOne(item).join('\n')).toMatch(/published only after its proof ran/);
  });

  it('a record whose last run did not prove', () => {
    const item = copy(validItem());
    (item.proof.lastRun as { verdict: string }).verdict = 'inconclusive';
    expect(refuseOne(item).join('\n')).toMatch(/the last run was inconclusive, not proven/);
  });

  it('a licence that does not permit redistribution', () => {
    const item = copy(validItem());
    item.licence = { spdx: 'CC-BY-NC-ND-4.0', redistributable: false, notice: null };
    expect(refuseOne(item).join('\n')).toMatch(/is not redistributable/);
  });

  it('a licence outside the public tier, even when someone asserts it is redistributable', () => {
    const item = copy(validItem());
    item.licence = { spdx: 'EPSS-TERMS', redistributable: true, notice: null };
    expect(refuseOne(item).join('\n')).toMatch(/is not one of the public tier's licences/);
  });

  it('a record carrying invisible ranges, because it was not built over a cleaned form', () => {
    const item = copy(validItem());
    (item.evidence[0] as { note?: string }).note = 'benign text\u202E and then an override';
    expect(refuseOne(item).join('\n')).toMatch(/invisible characters/);
  });

  it('a directory that already holds a bundle, because a bundle is immutable', () => {
    const dir = scratch();
    const from = awaitMkdir(join(dir, 'candidates'));
    writeCandidates(from, [validItem()]);
    const out = join(dir, 'bundle');
    publish({ from, out, issuer: 'arniko-test', seed: SEED });
    expect(() => publish({ from, out, issuer: 'arniko-test', seed: SEED })).toThrow(/is not empty/);
  });

  it('a candidate whose attestation already failed, which admission must never upgrade', () => {
    const item = copy(validItem());
    item.provenance.attestation = 'failed';
    expect(refuseOne(item).join('\n')).toMatch(/a candidate whose attestation failed is not published/);
  });

  it('a body that is not JSON at all', () => {
    expect(refuseOne('{ not json').join('\n')).toMatch(/not JSON/);
  });

  it('a field nobody defined', () => {
    const item = copy(validItem()) as unknown as Record<string, unknown>;
    item['command'] = 'rm -rf /';
    expect(refuseOne(item).join('\n')).toMatch(/additionalProperties 'command'/);
  });

  it('an anonymous claim about a package, which invariant 3 confines to a repository', () => {
    const item = copy(validItem());
    item.provenance.attestation = 'unattested';
    item.provenance.seal = null;
    expect(refuseOne(item).join('\n')).toMatch(/scope\/kind|state/);
  });
});

describe('what verification catches in a published bundle', () => {
  function published(): string {
    const dir = scratch();
    const from = awaitMkdir(join(dir, 'candidates'));
    writeCandidates(from, [validItem(), validItem({ vulnerability: 'CVE-2019-0708', scope: { kind: 'package', purl: 'pkg:npm/rdp@1.0.0' } })]);
    const out = join(dir, 'bundle');
    publish({ from, out, issuer: 'arniko-test', seed: SEED });
    return out;
  }

  it('a record altered after signing fails its own leaf, and only its own', () => {
    const out = published();
    const [first] = readdirSync(join(out, 'items'));
    const path = join(out, 'items', first as string);
    const item = JSON.parse(readFileSync(path, 'utf8'));
    item.claim.state = 'not_applicable';
    writeFileSync(path, JSON.stringify(item));

    const outcome = verifyBundle(out, { trustedKeys: [manifestOf(out).signature.key] });
    expect(outcome.ok).toBe(false);
    expect(outcome.signature.ok).toBe(true);
    expect(outcome.items.filter((entry) => !entry.ok)).toHaveLength(1);
    expect(outcome.items.find((entry) => !entry.ok)?.issues.join('\n')).toMatch(/does not reach|is not the leaf|path/);
  });

  it('a changed root breaks the header signature rather than the leaves', () => {
    const out = published();
    const path = join(out, 'manifest.json');
    const manifest = JSON.parse(readFileSync(path, 'utf8'));
    manifest.root = 'sha256:' + 'b'.repeat(64);
    writeFileSync(path, JSON.stringify(manifest));
    const outcome = verifyBundle(out, { trustedKeys: [manifestOf(out).signature.key] });
    expect(outcome.ok).toBe(false);
    expect(outcome.signature.ok).toBe(false);
    expect(outcome.signature.reason).toMatch(/signature does not match its bytes/);
  });

  it('an extra record the header does not name is refused', () => {
    const out = published();
    writeFileSync(join(out, 'items', 'pli_1111111111111111.json'), JSON.stringify(validItem()));
    const outcome = verifyBundle(out, { trustedKeys: [manifestOf(out).signature.key] });
    expect(outcome.issues.join('\n')).toMatch(/an item the header does not name/);
  });

  it('a missing record is refused', () => {
    const out = published();
    const [first] = readdirSync(join(out, 'items'));
    rmSync(join(out, 'items', first as string));
    const outcome = verifyBundle(out, { trustedKeys: [manifestOf(out).signature.key] });
    expect(outcome.items.find((entry) => !entry.ok)?.issues.join('\n')).toMatch(/named by the header but not there/);
  });

  it('an unsealed record about somebody else\u2019s package is refused inside a bundle', () => {
    const out = published();
    const item = copy(validItem());
    item.provenance.attestation = 'unattested';
    // Recomputed so the id and the schema agree: the only thing wrong with the
    // document is that an anonymous submitter is asserting a package state.
    item.id = contentId(item);
    writeFileSync(join(out, 'items', `${item.id}.json`), JSON.stringify(item));
    const outcome = verifyBundle(out, { trustedKeys: [manifestOf(out).signature.key] });
    expect(outcome.ok).toBe(false);
    expect(JSON.stringify(outcome.items)).toMatch(/scope\/kind|additional/);
  });

  it('a directory with no manifest is not a bundle', () => {
    expect(verifyBundle(scratch()).issues.join('\n')).toMatch(/is not there, so this directory is not a bundle/);
  });
});

describe('what the seals preserve', () => {
  it('a query through a verified bundle still answers with the states that were stored', () => {
    const dir = scratch();
    const from = awaitMkdir(join(dir, 'candidates'));
    writeCandidates(from, [validItem()]);
    const out = join(dir, 'bundle');
    publish({ from, out, issuer: 'arniko-test', seed: SEED });
    const result = queryBundle(out, { vulnerability: 'CVE-2021-44228', verified: true, trustedKeys: [manifestOf(out).signature.key] });
    expect(result.items[0]?.state).toBe('present');
    expect(result.items[0]?.sealed).toBe(true);
  });

  it('the leaf is over the item without its own seal', () => {
    const item = validItem();
    const stored = { ...item, provenance: { ...item.provenance, seal: { bundle: 'x', leaf: 'sha256:' + 'c'.repeat(64), path: [] } } };
    expect(leafDigest(stored)).toBe(leafDigest(item));
    expect(unsealed(stored).provenance.seal).toBeNull();
  });
});

/** mkdir -p, spelled out so the helper reads as one line at the call site. */
function awaitMkdir(path: string): string {
  mkdirSync(path, { recursive: true });
  return path;
}
