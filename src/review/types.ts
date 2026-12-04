/**
 * The vocabulary the review loop shares: a candidate, a quote, a verifier
 * decision, and the receipt an auditor keeps.
 *
 * The receipt is a document a second party can read with no network, so every
 * value in it is a name, a digest or a finite word. Nothing here is written by a
 * model: a model proposes a candidate, and the deterministic layer decides what
 * that candidate may become. `docs/decisions/0002` and `0003` apply to this
 * producer exactly as they apply to a scanner.
 */

import { z } from 'zod';
import { CONTRACT_VERSION, SEVERITIES, type Severity } from '../contract/types.js';

/** The receipt's own version. A reader keys on this string. */
export const REVIEW_RECEIPT_VERSION = 'arniko.receipt/1';

/**
 * One finding a model proposed.
 *
 * `strictObject` on purpose: a misspelt `severty` that was silently dropped
 * would produce a finding the verifier never sees, which is the same defect as
 * a scanner whose output nobody parsed.
 */
export const ModelFindingSchema = z.strictObject({
  title: z.string().min(1).max(240),
  message: z.string().max(4000).optional(),
  severity: z.enum(SEVERITIES),
  file: z.string().min(1).max(4096),
  line: z.number().int().positive(),
  /** The source text the claim rests on, copied verbatim. */
  quote: z.string().min(1).max(8000),
  cwe: z
    .string()
    .regex(/^CWE-\d+$/, 'a CWE is written CWE-<number>')
    .optional(),
});

export type ModelFinding = z.infer<typeof ModelFindingSchema>;

export const ModelAnswerSchema = z.strictObject({
  findings: z.array(ModelFindingSchema).max(200),
  summary: z.string().max(4000).optional(),
});

export type ModelAnswer = z.infer<typeof ModelAnswerSchema>;

/** A citation as a model wrote it: a file, a line, and the text it claims is there. */
export const QuoteClaimSchema = z.strictObject({
  file: z.string().min(1).max(4096),
  line: z.number().int().positive(),
  quote: z.string().max(20000),
});

export type QuoteClaim = z.infer<typeof QuoteClaimSchema>;

/** Which layer proposed a candidate. A scanner's claim and a model's claim are not the same claim. */
export type Producer = 'scanner' | 'model';

/**
 * One thing the review loop will try to verify.
 *
 * Every candidate carries a quote, including a scanner's: the verifier confirms
 * that the file and line a producer named are really in the snapshot, rather
 * than trusting the producer's own excerpt.
 */
export interface Candidate {
  id: string;
  producer: Producer;
  /** The scanner id for a scanner candidate, the reviewer id for a model one. */
  origin: string;
  title: string;
  message: string;
  severity: Severity;
  cwe: string | null;
  file: string;
  line: number;
  quote: string;
}

/**
 * The highest state a candidate may claim.
 *
 * A model finding is `present` at most. `reachable` needs the graph's recorded
 * path, and `exploitable` needs a proof record whose own state helper accepted
 * it. This type is deliberately narrower than the contract's six states: a
 * review produces evidence, never an exclusion or an absence it did not analyse.
 */
export type CandidateState = 'present' | 'reachable' | 'exploitable' | 'unknown';

/** What the graph answered for one candidate, restated so the receipt does not depend on a live provider. */
export interface GraphAnswer {
  provider: string;
  version: string;
  status: 'analysed' | 'inconclusive' | 'unavailable' | 'not_modelled' | 'not_located';
  analysisId: string | null;
  reachable: boolean;
  sinkConfirmed: boolean;
  path: Array<{
    qualifiedName: string;
    file: string;
    line: number;
    inference: 'static' | 'inferred';
    bindingId: string | null;
  }>;
  reason: string | null;
}

/** One verifier session's answer about one candidate. */
export type VerifierDecision = 'confirm' | 'refute' | 'unknown';

export interface VerifierRecord {
  candidateId: string;
  decision: VerifierDecision;
  /** Never empty: `unknown` and `refute` are sentences, not silences. */
  reason: string;
  quote: QuoteEvidence;
  graph: GraphAnswer | null;
}

/** The quote check's result, in the receipt. */
export interface QuoteEvidence {
  file: string;
  line: number;
  status: 'verified' | 'refuted' | 'unknown';
  /** Where the text was actually found, when it was found at another line. */
  locatedAt: number | null;
  lines: number;
  match: 'exact' | 'indentation' | 'none';
  syntax: 'aligned' | 'mid_token' | 'not_modelled' | 'parse_error' | 'not_checked';
  reason: string;
}

/** A candidate the deterministic layer accepted, with the state it may carry. */
export interface ReviewedFinding {
  candidateId: string;
  producer: Producer;
  origin: string;
  title: string;
  severity: Severity;
  cwe: string | null;
  file: string;
  line: number;
  state: CandidateState;
  decision: VerifierDecision;
  reason: string;
  evidence: {
    quote: QuoteEvidence;
    graph: GraphAnswer | null;
    proof: string | null;
  };
}

/** What the review loop did with one changed file. */
export interface ReviewUnit {
  path: string;
  language: string | null;
  /** `parsed` means a grammar read the file; `unparseable` means it tried and failed. */
  syntax: 'parsed' | 'unparseable' | 'not_modelled';
  lines: number;
  addedLines: number[];
  removedLines: number;
  symbols: string[];
  candidates: number;
}

export interface ReviewChange {
  base: string | null;
  head: string;
  /** True when the head side is a directory rather than a commit: a digest is not a commit. */
  dirty: boolean;
  files: number;
  added: number;
  removed: number;
  modified: number;
}

export interface ReviewScanRecord {
  document: typeof CONTRACT_VERSION;
  sha256: string;
  coverageComplete: boolean;
}

export interface ReviewGraphRecord {
  provider: string;
  version: string;
  status: string;
  analysisId: string | null;
  files: number;
  entries: number;
}

/** One OSV advisory or one package that OSV could not answer for. */
export interface ReviewDependencyFinding {
  id: string;
  advisoryIds: string[];
  aliases: string[];
  summary: string;
  severity: Severity;
  package: {
    ecosystem: string;
    name: string;
    version: string;
    purl: string;
  };
  fixedIn: string[];
  /** The database that supplied the record: `osv`, and the URL a reader can open. */
  source: string;
  sourceUrl: string | null;
  origin: { file: string; locator: string } | null;
  state: 'present' | 'unknown';
  reason: string;
}

/**
 * What the dependency pass did, as the receipt records it.
 *
 * `status` is the honest summary: only `complete` says every locked package was
 * asked about and OSV answered. `skipped` means no supported lockfile existed;
 * `failed` means OSV answered for nothing; `incomplete` means some package or
 * advisory question stayed unanswered. The three latter states are not clean.
 */
export interface ReviewDependencyRecord {
  status: 'complete' | 'incomplete' | 'skipped' | 'failed';
  source: 'osv';
  contract: { document: typeof CONTRACT_VERSION; sha256: string } | null;
  lockfiles: string[];
  packages: number;
  queried: number;
  answered: number;
  failed: number;
  skipped: number;
  findings: ReviewDependencyFinding[];
  unknown: ReviewDependencyFinding[];
  cache: {
    offline: boolean;
    dir: string | null;
    hits: number;
    misses: number;
    staleHits: number;
    rejected: number;
  };
  warnings: string[];
  reason: string | null;
}

/** One dependency result as a brief prints it. */
export interface BriefDependencyEntry {
  severity: Severity;
  text: string;
}

export interface BriefDependency {
  status: string;
  summary: string;
  findings: BriefDependencyEntry[];
  unknown: BriefDependencyEntry[];
}

export interface ReviewRecord {
  engine: string;
  available: boolean;
  /** Digest of the brief, so a reader can tie the receipt to what the reviewer saw. */
  brief: string;
  units: number;
  unitsUnreviewed: number;
}

export const REVIEW_VERDICTS = ['pass', 'blocked', 'advisory_unavailable', 'incomplete'] as const;
export type ReviewVerdict = (typeof REVIEW_VERDICTS)[number];

/** Exit codes, so a pipeline reads the verdict without parsing the receipt. */
export const REVIEW_EXIT = {
  pass: 0,
  blocked: 1,
  unavailable: 2,
  incomplete: 3,
} as const;

/** The hash chain: the receipt's own digest and the receipt it follows. */
export interface ReceiptChain {
  previous: string | null;
  digest: string;
}

export interface Receipt {
  version: typeof REVIEW_RECEIPT_VERSION;
  change: ReviewChange;
  scan: ReviewScanRecord | null;
  graph: ReviewGraphRecord | null;
  /** The OSV pass over the tree's lockfiles. Null only for a receipt written before it existed. */
  dependencies: ReviewDependencyRecord | null;
  review: ReviewRecord;
  findings: ReviewedFinding[];
  /** Candidates the verifier refuted. They are named, never silently dropped. */
  refuted: Array<{ candidateId: string; reason: string }>;
  verdict: ReviewVerdict;
  /** What the run could not establish, each with a cause. */
  incomplete: string[];
  chain: ReceiptChain;
}

const DigestSchema = z.string().regex(/^sha256:[0-9a-f]{64}$/, 'a digest is sha256:<64 hex>');

const QuoteEvidenceSchema = z.object({
  file: z.string(),
  line: z.number().int().positive(),
  status: z.enum(['verified', 'refuted', 'unknown']),
  locatedAt: z.number().int().positive().nullable(),
  lines: z.number().int().nonnegative(),
  match: z.enum(['exact', 'indentation', 'none']),
  syntax: z.enum(['aligned', 'mid_token', 'not_modelled', 'parse_error', 'not_checked']),
  reason: z.string().min(1),
});

const GraphAnswerSchema = z.object({
  provider: z.string(),
  version: z.string(),
  status: z.enum(['analysed', 'inconclusive', 'unavailable', 'not_modelled', 'not_located']),
  analysisId: z.string().nullable(),
  reachable: z.boolean(),
  sinkConfirmed: z.boolean(),
  path: z.array(
    z.object({
      qualifiedName: z.string(),
      file: z.string(),
      line: z.number(),
      inference: z.enum(['static', 'inferred']),
      bindingId: z.string().nullable(),
    }),
  ),
  reason: z.string().nullable(),
});

/** The OSV result as the receipt holds it: package, version, fix and source. */
const DependencyFindingSchema = z.object({
  id: z.string(),
  advisoryIds: z.array(z.string()),
  aliases: z.array(z.string()),
  summary: z.string(),
  severity: z.enum(SEVERITIES),
  package: z.object({
    ecosystem: z.string(),
    name: z.string(),
    version: z.string(),
    purl: z.string(),
  }),
  fixedIn: z.array(z.string()),
  source: z.string(),
  sourceUrl: z.string().nullable(),
  origin: z.object({ file: z.string(), locator: z.string() }).nullable(),
  state: z.enum(['present', 'unknown']),
  reason: z.string().min(1),
});

/**
 * The receipt's shape, parsed before a hash is trusted.
 *
 * A digest over an object that does not have the shape this build reads proves
 * nothing about the review: it proves the bytes were not edited. Both checks are
 * needed, so `verifyReceipt` parses first and hashes second.
 */
export const ReceiptSchema = z.object({
  version: z.literal(REVIEW_RECEIPT_VERSION),
  change: z.object({
    base: z.string().nullable(),
    head: z.string(),
    dirty: z.boolean(),
    files: z.number().int().nonnegative(),
    added: z.number().int().nonnegative(),
    removed: z.number().int().nonnegative(),
    modified: z.number().int().nonnegative(),
  }),
  scan: z
    .object({
      document: z.literal(CONTRACT_VERSION),
      sha256: DigestSchema,
      coverageComplete: z.boolean(),
    })
    .nullable(),
  graph: z
    .object({
      provider: z.string(),
      version: z.string(),
      status: z.string(),
      analysisId: z.string().nullable(),
      files: z.number().int().nonnegative(),
      entries: z.number().int().nonnegative(),
    })
    .nullable(),
  // Optional on read so a receipt written before the dependency pass still
  // verifies: the digest is over the body the writer produced, field or no field.
  dependencies: z
    .object({
      status: z.enum(['complete', 'incomplete', 'skipped', 'failed']),
      source: z.literal('osv'),
      contract: z
        .object({ document: z.literal(CONTRACT_VERSION), sha256: DigestSchema })
        .nullable(),
      lockfiles: z.array(z.string()),
      packages: z.number().int().nonnegative(),
      queried: z.number().int().nonnegative(),
      answered: z.number().int().nonnegative(),
      failed: z.number().int().nonnegative(),
      skipped: z.number().int().nonnegative(),
      findings: z.array(DependencyFindingSchema),
      unknown: z.array(DependencyFindingSchema),
      cache: z.object({
        offline: z.boolean(),
        dir: z.string().nullable(),
        hits: z.number().int().nonnegative(),
        misses: z.number().int().nonnegative(),
        staleHits: z.number().int().nonnegative(),
        rejected: z.number().int().nonnegative(),
      }),
      warnings: z.array(z.string()),
      reason: z.string().nullable(),
    })
    .nullable()
    .optional(),
  review: z.object({
    engine: z.string(),
    available: z.boolean(),
    brief: DigestSchema,
    units: z.number().int().nonnegative(),
    unitsUnreviewed: z.number().int().nonnegative(),
  }),
  findings: z.array(
    z.object({
      candidateId: z.string(),
      producer: z.enum(['scanner', 'model']),
      origin: z.string(),
      title: z.string(),
      severity: z.enum(SEVERITIES),
      cwe: z.string().nullable(),
      file: z.string(),
      line: z.number().int().positive(),
      state: z.enum(['present', 'reachable', 'exploitable', 'unknown']),
      decision: z.enum(['confirm', 'refute', 'unknown']),
      reason: z.string().min(1),
      evidence: z.object({
        quote: QuoteEvidenceSchema,
        graph: GraphAnswerSchema.nullable(),
        proof: z.string().nullable(),
      }),
    }),
  ),
  refuted: z.array(z.object({ candidateId: z.string(), reason: z.string().min(1) })),
  verdict: z.enum(REVIEW_VERDICTS),
  incomplete: z.array(z.string()),
  chain: z.object({ previous: DigestSchema.nullable(), digest: DigestSchema }),
});
