/**
 * `arniko.pool/1` — one evidenced finding in one scope.
 *
 * The pool does not invent a vocabulary. It adopts the six finding states and the
 * `stateSupport` union from `src/contract/types.ts`, and adds the two things a
 * shared answer needs and a scan does not: a mandatory scope, and provenance that
 * a consumer can check offline.
 *
 * Nothing here is prose. Every field is an enum, an identifier, a digest or a
 * bounded string, because threat intelligence is attacker-controlled text and the
 * only defence that survives a rephrase is a shape a model can branch on rather
 * than a paragraph it must interpret.
 */

export const POOL_SCHEMA = 'arniko.pool/1';
export const BUNDLE_SCHEMA = 'arniko.pool.bundle/1';

/** The contract's six states, verbatim. */
export const POOL_STATES = [
  'exploitable',
  'reachable',
  'present',
  'unreachable',
  'not_applicable',
  'unknown',
] as const;
export type PoolState = (typeof POOL_STATES)[number];

export type PoolSupportKind =
  | 'executable_proof'
  | 'graph_path'
  | 'scanner_output'
  | 'graph_analysis'
  | 'exclusion_rule'
  | 'unanalysed'
  | 'vendor_vex'
  | 'advisory'
  | 'package_range'
  | 'exploitation_evidence';

export type ScopeKind = 'package' | 'product' | 'repository' | 'universe';

export interface PoolScope {
  kind: ScopeKind;
  purl?: string;
  range?: string | null;
  ecosystem?: string;
  vendor?: string;
  product?: string;
  version?: string;
  /** `sha256:` of the repository tree the claim is about. */
  commit?: string;
}

export interface PoolEvidence {
  kind: 'csaf_document' | 'vex_statement' | 'proof_run' | 'feed_record' | 'scanner_output' | 'repository_commit';
  ref: string;
  digest: string;
  issuer?: { name: string; key?: string; identity?: string };
  justification?: string;
  note?: string;
}

/** One file of the generated check, embedded so a consumer can re-run it. */
export interface ProofFile {
  path: string;
  digest: string;
  content: string;
}

/**
 * The re-runnable proof.
 *
 * The point of embedding the check is that a consumer does not need us to
 * reproduce the claim: the harness image, the template it was generated from, the
 * files, and the assertion are all here, and `digest` is the identity of that
 * combination. A record whose proof digest does not recompute is refused at
 * ingest, so "proof-carrying" is a property of the bytes rather than a promise.
 */
export interface PoolProof {
  kind: 'executable_proof';
  template: string;
  harness: { image: string; digest: string | null };
  check: { language: 'javascript' | 'python'; files: ProofFile[] };
  assertion: string;
  digest: string;
  lastRun: { at: string; verdict: 'proven' | 'not-reproducible' | 'inconclusive'; container?: string } | null;
}

export interface PoolSealStep {
  side: 'left' | 'right';
  digest: string;
}

export interface PoolItem {
  schema: typeof POOL_SCHEMA;
  id: string;
  claim: {
    vulnerability: { id: string; aliases?: string[] };
    state: PoolState;
    stateSupport: { kind: PoolSupportKind; ref: string };
    severity?: {
      cvss: { version: string; score: number; vector?: string };
      source?: 'vendor' | 'cna' | 'adp' | 'nvd' | 'registry' | 'unknown';
    } | null;
  };
  scope: PoolScope;
  evidence: PoolEvidence[];
  proof: PoolProof;
  provenance: {
    issuer: string;
    fetchedAt: string;
    normalisedBy: { tool: string; version: string; rulesetHash: string };
    seal?: { bundle: string; leaf: string; path: PoolSealStep[] } | null;
    attestation: 'verified' | 'unattested' | 'failed';
  };
  trust: {
    origin: 'direct' | 'registry' | 'syndicated' | 'contributed';
    evidenceGrade: 'vendor_signed' | 'registry' | 'syndicated' | 'contributed';
  };
  licence: { spdx: string; redistributable: boolean; notice?: string | null };
  withdrawn:
    | { at: string; retraction: string; reason?: string }
    | null;
}

/** What a published bundle's header says, and the one signature over all of it. */
export interface BundleManifest {
  schema: typeof BUNDLE_SCHEMA;
  bundle: string;
  createdAt: string;
  issuer: string;
  /** The Merkle root of the ordered leaves. */
  root: string;
  leaves: number;
  /** Item ids in leaf order, so a reader can address one item without walking the tree. */
  items: string[];
  signature: { alg: 'ed25519'; key: string; sig: string };
  /** What producing this bundle actually cost, measured while it ran. */
  cost?: BundleCost;
  withdrawn?: string[];
}

/** Measured, not modelled: the numbers this run observed while it ran. */
export interface BundleCost {
  records: number;
  wallMs: number;
  cpuMs: number;
  /** Euro per record from the declared €/vCPU-hour and the CPU this run used. */
  eurPerRecordCompute: number;
  /** The human review cost, carried as a labelled assumption and never mixed in. */
  eurPerRecordReview: number;
  basis: { eurPerVcpuHour: number; reviewMinutes: number; reviewEurPerHour: number; source: string };
}

/** A record the tier will not publish, with every reason at once. */
export class PoolRefusal extends Error {
  constructor(
    readonly id: string,
    readonly issues: string[]
  ) {
    super(`${id} is not publishable:\n- ${issues.join('\n- ')}`);
    this.name = 'PoolRefusal';
  }
}
