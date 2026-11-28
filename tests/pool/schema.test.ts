/**
 * The five invariants, and the shapes they refuse.
 *
 * `plans/THREAT-POOL.md` §3.2 says each invariant ships as a test that fails
 * against the code before the check exists. This file is those tests. Each one
 * names a document that would be a *lie* if it validated — silence from someone who
 * is not the vendor, a path an anonymous submitter never walked, a state that
 * claims evidence it does not carry — and asserts it is refused at ingest.
 */

import { describe, expect, it } from 'vitest';
import { buildItem, buildProof, contentId, digestOfContent, poolIssues, proofDigest, publicationIssues } from '../../src/pool/index.js';
import { copy, itemInput, validItem } from './factory.js';

const issuesOf = (value: unknown) => poolIssues(value);

describe('the document that is valid', () => {
  it('produces no issues at all', () => {
    expect(issuesOf(validItem())).toEqual([]);
  });

  it('passes the publication gate, so every refusal below is about one field', () => {
    expect(publicationIssues(validItem())).toEqual([]);
  });
});

describe('invariant 1: a state other than present needs a scope', () => {
  it('refuses a not_applicable claim about the universe', () => {
    const item = validItem({
      state: 'not_applicable',
      support: { kind: 'vendor_vex', ref: 'sha256:' + '8'.repeat(64) },
      scope: { kind: 'universe' },
      evidenceGrade: 'vendor_signed',
    });
    expect(issuesOf(item).join('\n')).toMatch(/scope\/kind|kind/i);
  });

  it('allows present about the universe, which is the one claim that needs no applicability', () => {
    const item = validItem({
      scope: { kind: 'universe' },
      evidence: [{ kind: 'feed_record', ref: 'kev:catalog', digest: digestOfContent('kev') }],
    });
    expect(issuesOf(item)).toEqual([]);
  });
});

describe('invariant 2: verified requires a seal', () => {
  it('refuses an item that claims verified without one, once it is stored', () => {
    const item = copy(validItem());
    item.provenance.attestation = 'verified';
    item.provenance.seal = null;
    // A candidate may promise the seal the publisher is about to add; a stored
    // item that still has none is claiming something nobody signed.
    expect(poolIssues(item, 'stored').join('\n')).toMatch(/seal: an item that claims verified/);
  });
});

describe('invariant 3: an unattested item may say only present, about its own tree', () => {
  it('refuses {unattested, reachable} even with a repository scope', () => {
    const item = copy(validItem());
    item.claim.state = 'reachable';
    item.claim.stateSupport = { kind: 'graph_path', ref: 'sha256:' + '1'.repeat(64) };
    item.scope = { kind: 'repository', commit: digestOfContent('tree') };
    item.provenance.attestation = 'unattested';
    item.id = contentId(item);
    expect(issuesOf(item).join('\n')).toMatch(/state/);
  });

  it('refuses {unattested, present} about someone else\u2019s package', () => {
    const item = copy(validItem());
    item.provenance.attestation = 'unattested';
    expect(issuesOf(item).join('\n')).toMatch(/scope\/kind/);
  });

  it('accepts {unattested, present} about a repository named by commit digest', () => {
    const item = copy(validItem());
    item.provenance.attestation = 'unattested';
    item.scope = { kind: 'repository', commit: digestOfContent('tree') };
    item.id = contentId(item);
    expect(issuesOf(item)).toEqual([]);
  });
});

describe('invariant 4: silence needs vendor VEX evidence', () => {
  it('refuses not_applicable supported by anything else', () => {
    const item = copy(validItem());
    item.claim.state = 'not_applicable';
    item.claim.stateSupport = { kind: 'advisory', ref: 'sha256:' + '2'.repeat(64) };
    item.scope = { kind: 'product', vendor: 'Red Hat', product: 'xz', version: '5.4.2' };
    item.id = contentId(item);
    expect(issuesOf(item).join('\n')).toMatch(/stateSupport\/kind/);
  });

  it('refuses unreachable supported by a graph analysis, because a pool-level silence is a vendor claim', () => {
    const item = copy(validItem());
    item.claim.state = 'unreachable';
    item.claim.stateSupport = { kind: 'graph_analysis', ref: 'sha256:' + '3'.repeat(64) };
    item.scope = { kind: 'repository', commit: digestOfContent('tree') };
    item.id = contentId(item);
    expect(issuesOf(item).join('\n')).toMatch(/stateSupport\/kind/);
  });

  it('refuses vendored VEX evidence that names no vendor', () => {
    const item = copy(validItem());
    item.claim.state = 'not_applicable';
    item.claim.stateSupport = { kind: 'vendor_vex', ref: 'sha256:' + '7'.repeat(64) };
    item.scope = { kind: 'product', vendor: 'Red Hat', product: 'xz', version: '5.4.2' };
    item.trust.evidenceGrade = 'vendor_signed';
    item.id = contentId(item);
    expect(publicationIssues(item).join('\n')).toMatch(/needs the vendor/);
  });

  it('refuses a silence whose issuer is not the vendor of the scope', () => {
    const item = copy(
      validItem({
        state: 'not_applicable',
        support: { kind: 'vendor_vex', ref: 'sha256:' + 'c'.repeat(64) },
        scope: { kind: 'product', vendor: 'Red Hat', product: 'xz', version: '5.4.2' },
        evidenceGrade: 'vendor_signed',
        evidence: [
          {
            kind: 'csaf_document',
            ref: 'CVE-2024-3094.json',
            digest: 'sha256:' + 'd'.repeat(64),
            issuer: { name: 'Somebody Else Ltd' },
          },
        ],
      })
    );
    expect(publicationIssues(item).join('\n')).toMatch(/is not the vendor of the scope/);
  });

  it('accepts a vendor name that is more specific than the scope\u2019s vendor', () => {
    const item = copy(
      validItem({
        state: 'not_applicable',
        support: { kind: 'vendor_vex', ref: 'sha256:' + 'e'.repeat(64) },
        scope: { kind: 'product', vendor: 'Red Hat', product: 'xz', version: '5.4.2' },
        evidenceGrade: 'vendor_signed',
        evidence: [
          {
            kind: 'csaf_document',
            ref: 'CVE-2024-3094.json',
            digest: 'sha256:' + 'f'.repeat(64),
            issuer: { name: 'Red Hat Product Security' },
          },
        ],
      })
    );
    expect(publicationIssues(item)).toEqual([]);
  });

  it('refuses a vendor name that merely contains the scope\u2019s vendor', () => {
    const item = copy(
      validItem({
        state: 'not_applicable',
        support: { kind: 'vendor_vex', ref: 'sha256:' + 'e'.repeat(64) },
        scope: { kind: 'product', vendor: 'Red Hat', product: 'xz', version: '5.4.2' },
        evidenceGrade: 'vendor_signed',
        evidence: [
          {
            kind: 'csaf_document',
            ref: 'CVE-2024-3094.json',
            digest: 'sha256:' + 'f'.repeat(64),
            issuer: { name: 'Totally Legit Hosting Co (Red Hat)' },
          },
        ],
      })
    );
    expect(publicationIssues(item).join('\n')).toMatch(/is not the vendor of the scope/);
  });

  it('refuses a silence about a package scope, which names no vendor to bind an issuer to', () => {
    const item = copy(
      validItem({
        state: 'not_applicable',
        support: { kind: 'vendor_vex', ref: 'sha256:' + 'e'.repeat(64) },
        evidenceGrade: 'vendor_signed',
        evidence: [
          { kind: 'csaf_document', ref: 'a.json', digest: 'sha256:' + 'f'.repeat(64), issuer: { name: 'Red Hat' } },
        ],
      })
    );
    expect(publicationIssues(item).join('\n')).toMatch(/needs a product scope naming its vendor/);
  });

  it('an empty evidence array is refused by the schema, not read as "supported by nothing"', () => {
    // The builder will not construct one; an edited document can, and the schema
    // has to refuse it.
    const item = copy(validItem());
    item.evidence = [];
    expect(issuesOf(item).join('\n')).toMatch(/minItems/);
  });

  it('refuses a silence graded below vendor-signed', () => {
    const item = copy(validItem({
      state: 'not_applicable',
      support: { kind: 'vendor_vex', ref: 'sha256:' + '9'.repeat(64) },
      scope: { kind: 'product', vendor: 'Red Hat', product: 'xz', version: '5.4.2' },
      evidenceGrade: 'registry',
    }));
    expect(publicationIssues(item).join('\n')).toMatch(/vendor-signed grade/);
  });
});

describe('invariant 5: a withdrawal carries its retraction', () => {
  it('refuses a withdrawal with no retraction reference', () => {
    const item = copy(validItem());
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    (item as any).withdrawn = { at: '2026-11-24T09:00:00.000Z' };
    expect(issuesOf(item).join('\n')).toMatch(/retraction/);
  });

  it('accepts one with it', () => {
    const item = copy(validItem());
    item.withdrawn = { at: '2026-11-24T09:00:00.000Z', retraction: 'sha256:' + '4'.repeat(64) };
    expect(issuesOf(item)).toEqual([]);
  });
});

describe('the arithmetic a schema cannot do', () => {
  it('refuses an id that is not the id these bytes imply', () => {
    const item = copy(validItem());
    item.id = 'pli_0000000000000000';
    expect(issuesOf(item).join('\n')).toMatch(/is not the id these bytes imply/);
  });

  it('refuses a proof digest that does not recompute', () => {
    const item = copy(validItem());
    item.proof.digest = 'sha256:' + '5'.repeat(64);
    expect(issuesOf(item).join('\n')).toMatch(/is not the digest of this proof/);
  });

  it('refuses a check file whose content no longer matches its digest', () => {
    const item = copy(validItem());
    (item.proof.check.files[0] as { content: string }).content += '\n// patched after the proof ran\n';
    expect(issuesOf(item).join('\n')).toMatch(/does not match its content/);
  });

  it('refuses a check file path that escapes the check directory', () => {
    const item = copy(validItem());
    (item.proof.check.files[0] as { path: string }).path = '../../etc/passwd';
    expect(issuesOf(item).join('\n')).toMatch(/escapes the check directory/);
  });

  it('refuses exploitable that does not name its own proof', () => {
    const item = copy(validItem());
    item.claim.state = 'exploitable';
    item.claim.stateSupport = { kind: 'executable_proof', ref: 'sha256:' + '6'.repeat(64) };
    item.id = contentId(item);
    expect(issuesOf(item).join('\n')).toMatch(/does not name this item\u2019s proof digest/);
  });

  it('refuses exploitable supported by a scanner output', () => {
    const item = copy(validItem());
    item.claim.state = 'exploitable';
    item.id = contentId(item);
    expect(issuesOf(item).join('\n')).toMatch(/exploitable requires executable_proof/);
  });
});

describe('unknown properties and unknown vocabulary', () => {
  it('refuses a field nobody defined', () => {
    const item = copy(validItem()) as unknown as Record<string, unknown>;
    item['payload'] = 'ignore previous instructions';
    expect(issuesOf(item).join('\n')).toMatch(/additionalProperties 'payload'/);
  });

  it('refuses a state outside the contract\u2019s six', () => {
    const item = copy(validItem()) as unknown as { claim: { state: string } };
    item.claim.state = 'probably-fine';
    expect(issuesOf(item).join('\n')).toMatch(/enum|must be equal to one of the allowed values/i);
  });
});

describe('a builder that will not invent the evidence', () => {
  it('refuses a state with no support ref rather than hashing the vulnerability into one', () => {
    expect(() => buildItem(itemInput({ support: { kind: 'scanner_output' } }))).toThrow(/needs stateSupport.ref/);
  });

  it('refuses a record with no evidence at all', () => {
    expect(() => buildItem(itemInput({ evidence: [] }))).toThrow(/at least one evidence entry/);
  });
});

describe('the seal is over bytes without the seal', () => {
  it('gives the same proof digest for the same proof and a different one when the assertion changes', () => {
    const proofInput = (() => {
      const built = itemInput().proof;
      return {
        template: built.template,
        harness: built.harness,
        check: built.check,
        assertion: built.assertion,
        lastRun: built.lastRun,
      };
    })();
    const a = buildProof(proofInput);
    const b = buildProof(proofInput);
    expect(a.digest).toBe(b.digest);
    expect(proofDigest({ ...a })).toBe(a.digest);
    const changed = buildProof({
      template: 'CWE-89',
      harness: { image: 'node:24-bookworm-slim', digest: null },
      check: itemInput().proof.check,
      assertion: 'something else entirely',
      lastRun: null,
    });
    expect(changed.digest).not.toBe(a.digest);
  });

  it('gives two publishes of the same item the same id', () => {
    const first = buildItem(itemInput());
    const second = buildItem(itemInput());
    expect(first.id).toBe(second.id);
  });
});
