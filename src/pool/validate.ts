/**
 * Validation: two stages and no repair.
 *
 * Syntax, then the `arniko.pool/1` schema, then the invariants a schema cannot
 * express. A document that fails is refused with the field path and never
 * repaired, because a document a consumer cannot parse is worse than a loud
 * failure — the same rule `assertContractDocument` applies to findings.
 *
 * The invariants that live here rather than in the schema are the ones that need
 * arithmetic or a key: the content id must be the id the bytes imply, the proof
 * digest must recompute, each check file's digest must match its content, and an
 * item claiming `verified` must carry a seal the verifier can walk.
 */

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { Ajv2020, type AnySchema, type ErrorObject, type ValidateFunction } from 'ajv/dist/2020.js';
import { canonicalJson } from '../contract/canonical.js';
import { leafDigest } from './seal.js';
import { CAPS, cleanPath } from './sanitise.js';
import type { PoolItem, PoolProof } from './types.js';

const SCHEMA_PATH = new URL('../../schema/pool-1.schema.json', import.meta.url);

/**
 * The licences the public tier may carry.
 *
 * The rule is settled and it is one field read in one place: a record whose
 * licence does not permit redistribution is not public, whatever the source is.
 * EPSS and EUVD are free to read and name no such permission, so a record derived
 * from them is refused here rather than by a per-source branch, and a source that
 * publishes terms later moves the boundary without touching this list's logic.
 */
export const PUBLIC_TIER_LICENCES: ReadonlySet<string> = new Set([
  'CC0-1.0',
  'CC-BY-4.0',
  'CC-BY-3.0',
  'MIT-0',
  '0BSD',
  'Unlicense',
  'US-PD',
]);

export class PoolValidationError extends Error {
  constructor(readonly issues: string[]) {
    super(`the document does not satisfy arniko.pool/1:\n- ${issues.join('\n- ')}`);
    this.name = 'PoolValidationError';
  }
}

let compiled: ValidateFunction | null = null;

function validator(): ValidateFunction {
  if (compiled) return compiled;
  const schema = JSON.parse(readFileSync(fileURLToPath(SCHEMA_PATH), 'utf8')) as AnySchema;
  // `strictRequired` is off on purpose: the conditional invariants in `allOf`
  // name properties their own subschema does not declare, because the property is
  // declared once on the parent. Every other strict check stays on, so a misspelt
  // keyword is still a compile error rather than a rule that silently never runs.
  const ajv = new Ajv2020({
    allErrors: true,
    strict: true,
    strictRequired: false,
    allowUnionTypes: true,
    validateFormats: false,
  });
  compiled = ajv.compile(schema);
  return compiled;
}

function describe(error: ErrorObject): string {
  const path = error.instancePath === '' ? '(root)' : error.instancePath;
  const params = error.params as { missingProperty?: string; allowedValue?: unknown; additionalProperty?: string };
  switch (error.keyword) {
    case 'required':
      return `${path}: missing '${params.missingProperty ?? ''}'`;
    case 'const':
      return `${path}: must be ${JSON.stringify(params.allowedValue)}`;
    case 'enum':
      return `${path}: ${error.message ?? error.keyword}`;
    case 'additionalProperties':
      return `${path}: additionalProperties '${params.additionalProperty ?? ''}' is not a field of arniko.pool/1`;
    case 'if':
      return `${path}: a conditional invariant failed (if)`;
    default:
      return `${path}: ${error.keyword}`;
  }
}

function sha256(text: string): string {
  return `sha256:${createHash('sha256').update(text, 'utf8').digest('hex')}`;
}

/** The id the bytes imply: `pli_` plus 16 hex over issuer, vulnerability, scope and state. */
export function contentId(item: Pick<PoolItem, 'claim' | 'scope' | 'provenance'>): string {
  const key = canonicalJson([
    item.provenance.issuer,
    item.claim.vulnerability.id,
    item.scope,
    item.claim.state,
  ]);
  return `pli_${createHash('sha256').update(key, 'utf8').digest('hex').slice(0, 16)}`;
}

/** The digest that makes a proof re-runnable: its template, harness, files and assertion. */
export function proofDigest(proof: Omit<PoolProof, 'digest' | 'lastRun'>): string {
  return sha256(
    canonicalJson({
      kind: proof.kind,
      template: proof.template,
      harness: proof.harness,
      check: {
        language: proof.check.language,
        files: proof.check.files.map((file) => ({ path: file.path, digest: file.digest })),
      },
      assertion: proof.assertion,
    })
  );
}

/**
 * The two stages a document is checked in.
 *
 * `candidate` is what arrives: an item the publisher is about to seal, so a
 * `verified` claim without a seal is a promise rather than a lie, and the
 * structural invariants are enforced exactly as they are for a stored item.
 * `stored` is what a consumer reads, and there a claim of verification has to be
 * backed by the seal that makes it checkable.
 */
export type ValidationStage = 'candidate' | 'stored';

/** Schema issues plus the semantic invariants, as one list. */
export function poolIssues(document: unknown, stage: ValidationStage = 'candidate'): string[] {
  const validate = validator();
  const issues: string[] = [];
  if (!validate(document)) issues.push(...(validate.errors ?? []).map(describe));
  if (issues.length > 0) return issues;

  const item = document as PoolItem;

  if (canonicalJson(item).length > CAPS.itemBytes) {
    issues.push(`(root): the canonical item is ${canonicalJson(item).length} bytes, over the ${CAPS.itemBytes} cap`);
  }

  const expected = contentId(item);
  if (item.id !== expected) issues.push(`/id: ${item.id} is not the id these bytes imply (${expected})`);

  const expectedProof = proofDigest(item.proof);
  if (item.proof.digest !== expectedProof) {
    issues.push(`/proof/digest: ${item.proof.digest} is not the digest of this proof (${expectedProof})`);
  }

  for (const [index, file] of item.proof.check.files.entries()) {
    try {
      cleanPath(file.path);
    } catch (error) {
      issues.push(`/proof/check/files/${index}/path: ${error instanceof Error ? error.message : String(error)}`);
    }
    const actual = sha256(file.content);
    if (file.digest !== actual) {
      issues.push(`/proof/check/files/${index}/digest: does not match its content (${actual})`);
    }
    if (Buffer.byteLength(file.content, 'utf8') > CAPS.checkFileBytes) {
      issues.push(`/proof/check/files/${index}/content: over the ${CAPS.checkFileBytes}-byte cap`);
    }
  }

  // A state that claims execution must point at the proof it claims, not at any
  // digest-shaped string.
  if (item.claim.state === 'exploitable') {
    if (item.claim.stateSupport.kind !== 'executable_proof') {
      issues.push('/claim/stateSupport/kind: exploitable requires executable_proof');
    } else if (item.claim.stateSupport.ref !== item.proof.digest) {
      issues.push('/claim/stateSupport/ref: does not name this item\u2019s proof digest');
    }
  }

  if (stage === 'stored' && item.provenance.attestation === 'verified' && !item.provenance.seal) {
    issues.push('/provenance/seal: an item that claims verified must carry the seal that makes it checkable');
  }
  if (
    stage === 'stored' &&
    item.provenance.attestation === 'unattested' &&
    !(item.claim.state === 'present' && item.scope.kind === 'repository')
  ) {
    issues.push('/provenance/attestation: an unattested item may say only present, about a repository scope');
  }
  if (item.provenance.attestation === 'verified' && item.provenance.seal) {
    const leaf = leafDigest(item);
    if (item.provenance.seal.leaf !== leaf) {
      issues.push(`/provenance/seal/leaf: ${item.provenance.seal.leaf} is not this item's leaf (${leaf})`);
    }
  }

  for (const [index, entry] of item.evidence.entries()) {
    if (entry.note !== undefined && entry.note.length > CAPS.note) {
      issues.push(`/evidence/${index}/note: over the ${CAPS.note}-character cap`);
    }
    if (entry.ref.length > CAPS.ref) issues.push(`/evidence/${index}/ref: over the ${CAPS.ref}-character cap`);
  }

  return issues;
}

/** Throws `PoolValidationError` unless the document is a valid item. */
export function assertPoolItem(document: unknown, stage: ValidationStage = 'candidate'): PoolItem {
  const issues = poolIssues(document, stage);
  if (issues.length > 0) throw new PoolValidationError(issues);
  return document as PoolItem;
}

/**
 * The public tier's admission rule, checked on publish rather than at read.
 *
 * Three things can be true of a valid item and still keep it out of the public
 * tier: its licence does not permit redistribution, its proof never ran (or ran
 * and did not prove), and its seal does not verify. The tiers exist so that none
 * of these is a judgement call at the edge.
 */
export function publicationIssues(item: PoolItem): string[] {
  const issues: string[] = [];
  if (!item.licence.redistributable) {
    issues.push(`/licence/redistributable: ${item.licence.spdx} is not redistributable, so it is not public-tier`);
  }
  if (!PUBLIC_TIER_LICENCES.has(item.licence.spdx)) {
    issues.push(
      `/licence/spdx: ${item.licence.spdx} is not one of the public tier's licences (${[...PUBLIC_TIER_LICENCES].join(', ')})`
    );
  }
  if (item.provenance.attestation === 'failed') {
    // A candidate whose attestation failed is a document the submitter could not
    // stand behind. Admission would stamp it `verified`, which is the one value it
    // must never become.
    issues.push('/provenance/attestation: a candidate whose attestation failed is not published');
  }
  if (item.proof.lastRun === null) {
    issues.push('/proof/lastRun: a record is published only after its proof ran; this one has no run recorded');
  } else if (item.proof.lastRun.verdict !== 'proven') {
    issues.push(`/proof/lastRun/verdict: the last run was ${item.proof.lastRun.verdict}, not proven`);
  }
  if (item.claim.state === 'exploitable' && item.proof.lastRun?.verdict !== 'proven') {
    issues.push('/claim/state: exploitable without a proven run');
  }

  // Invariant 4's second half, which JSON Schema cannot carry: a claim of silence
  // has to name the affected product's vendor in its evidence and be graded as a
  // vendor signature. Without that, an anonymous submitter could tell a customer
  // they are not affected — the one direction of error that causes harm.
  if ((item.claim.state === 'not_applicable' || item.claim.state === 'unreachable') && item.provenance.attestation !== 'unattested') {
    const issuers = item.evidence
      .filter((entry) => entry.kind === 'csaf_document')
      .map((entry) => entry.issuer?.name?.trim() ?? '')
      .filter((name) => name.length > 0);
    if (issuers.length === 0) {
      issues.push('/evidence: a claim of silence needs the vendor\u2019s own document named as its issuer');
    }
    if (item.trust.evidenceGrade !== 'vendor_signed') {
      issues.push('/trust/evidenceGrade: a claim of silence needs a vendor-signed grade');
    }
    // The issuer has to be the vendor of the thing the silence is about, and the
    // scope has to name a vendor at all. A package or repository scope names a purl
    // or a commit and no vendor, so nothing can be bound to it and the claim is
    // refused rather than taken on trust. This is the check a blob of vendor-shaped
    // text fails: any string is an issuer, but only the named product's vendor can
    // speak for the named product.
    if (item.scope.kind !== 'product' || !item.scope.vendor) {
      issues.push(
        `/scope/kind: a claim of silence needs a product scope naming its vendor; ${item.scope.kind} names no vendor to bind the issuer to`
      );
    } else if (issuers.length > 0) {
      const vendor = normaliseName(item.scope.vendor);
      const speaks = issuers.some((name) => namesMatch(normaliseName(name), vendor));
      if (!speaks) {
        issues.push(
          `/evidence/issuer/name: ${JSON.stringify(issuers[0])} is not the vendor of the scope (${JSON.stringify(item.scope.vendor)}), so it cannot assert the absence`
        );
      }
    }
  }
  return issues;
}

function normaliseName(name: string): string {
  return name.trim().toLowerCase().replace(/\s+/g, ' ');
}

/**
 * Whether an issuer's name is the vendor's, or a named part of it.
 *
 * Equality or a leading/trailing whole-name match, so "Red Hat Product Security"
 * speaks for "Red Hat" and "Totally Legit Hosting Co (Red Hat)" does not. A
 * substring test would accept the second and is how a vendor-shaped string gets in.
 */
function namesMatch(issuer: string, vendor: string): boolean {
  return issuer === vendor || issuer.startsWith(`${vendor} `) || vendor.startsWith(`${issuer} `);
}

/** The digest of the exact bytes that arrived, recorded before any cleaning. */
export function arrivalDigest(raw: string | Buffer): string {
  return `sha256:${createHash('sha256').update(raw).digest('hex')}`;
}
