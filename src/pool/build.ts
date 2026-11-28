/**
 * Building an item, with the arithmetic done for you.
 *
 * Three digests decide whether an item is a record or an assertion: each check
 * file's digest over its content, the proof digest over the proof's identity, and
 * the content id over issuer, vulnerability, scope and state. Hand-assembling them
 * is how a producer ends up with an item that verifies locally and nowhere else, so
 * the constructor computes them and `publish` checks them again.
 */

import { createHash } from 'node:crypto';
import { canonicalJson } from '../contract/canonical.js';
import type { PoolEvidence, PoolItem, PoolProof, PoolScope, PoolState, PoolSupportKind } from './types.js';
import { contentId, proofDigest } from './validate.js';

export const POOL_TOOL = 'arniko-pool';

/** `sha256:` over the exact bytes. */
export function digestOfContent(text: string): string {
  return `sha256:${createHash('sha256').update(text, 'utf8').digest('hex')}`;
}

export interface CheckInput {
  language: 'javascript' | 'python';
  files: Array<{ path: string; content: string }>;
}

export interface ProofInput {
  template: string;
  harness: { image: string; digest?: string | null };
  check: CheckInput;
  assertion: string;
  lastRun?: { at: string; verdict: 'proven' | 'not-reproducible' | 'inconclusive'; container?: string } | null;
}

/** The proof with its per-file and whole-proof digests filled in. */
export function buildProof(input: ProofInput): PoolProof {
  const files = input.check.files.map((file) => ({ path: file.path, content: file.content, digest: digestOfContent(file.content) }));
  const bare = {
    kind: 'executable_proof' as const,
    template: input.template,
    harness: { image: input.harness.image, digest: input.harness.digest ?? null },
    check: { language: input.check.language, files },
    assertion: input.assertion,
  };
  return {
    ...bare,
    digest: proofDigest(bare),
    lastRun: input.lastRun === undefined ? null : input.lastRun,
  };
}

export interface ItemInput {
  issuer: string;
  vulnerability: string;
  aliases?: string[];
  state: PoolState;
  support: { kind: PoolSupportKind; ref?: string };
  scope: PoolScope;
  severity?: PoolItem['claim']['severity'];
  evidence: PoolEvidence[];
  proof: PoolProof;
  fetchedAt?: string;
  toolVersion?: string;
  rulesetHash?: string;
  origin?: PoolItem['trust']['origin'];
  evidenceGrade?: PoolItem['trust']['evidenceGrade'];
  licence?: PoolItem['licence'];
  withdrawn?: PoolItem['withdrawn'];
  attestation?: PoolItem['provenance']['attestation'];
}

/**
 * A valid, unattested item. The caller seals it by publishing, which is the only
 * thing that may set `attestation: verified`.
 */
export function buildItem(input: ItemInput): PoolItem {
  const rulesetHash = input.rulesetHash ?? digestOfContent('arniko-pool/1');
  // The support reference is the evidence a state rests on. Inventing one — a hash
  // of the vulnerability and the scope — would make every state look supported by a
  // digest of nothing, so a caller names it or the constructor refuses.
  if (input.support.kind !== 'executable_proof' && !input.support.ref) {
    throw new Error(
      `a ${input.state} record needs stateSupport.ref: the evidence the state rests on (${input.support.kind})`
    );
  }
  if (input.evidence.length === 0) {
    throw new Error('a record needs at least one evidence entry, or it asserts without support');
  }
  const item: PoolItem = {
    schema: 'arniko.pool/1',
    id: 'pli_0000000000000000',
    claim: {
      // A CVE is conventionally upper case; a GHSA id is conventionally lower
      // case, and upper-casing one produces an id no advisory database carries.
      vulnerability: {
        id: /^cve-/i.test(input.vulnerability) ? input.vulnerability.toUpperCase() : input.vulnerability.toLowerCase(),
        ...(input.aliases ? { aliases: input.aliases } : {}),
      },
      state: input.state,
      // An executable proof's support ref is the proof digest, always.
      stateSupport: {
        kind: input.support.kind,
        ref: input.support.kind === 'executable_proof' ? input.proof.digest : (input.support.ref as string),
      },
      ...(input.severity === undefined ? {} : { severity: input.severity }),
    },
    scope: input.scope,
    evidence: input.evidence,
    proof: input.proof,
    provenance: {
      issuer: input.issuer,
      fetchedAt: input.fetchedAt ?? new Date().toISOString(),
      normalisedBy: { tool: POOL_TOOL, version: input.toolVersion ?? '0.1.0', rulesetHash },
      seal: null,
      attestation: input.attestation ?? 'unattested',
    },
    trust: {
      origin: input.origin ?? 'direct',
      evidenceGrade: input.evidenceGrade ?? 'contributed',
    },
    licence: input.licence ?? { spdx: 'CC0-1.0', redistributable: true, notice: null },
    withdrawn: input.withdrawn ?? null,
  };
  return { ...item, id: contentId(item) };
}

/** The canonical document to write as a candidate file. */
export function candidateText(item: PoolItem): string {
  return `${canonicalJson(item)}\n`;
}
