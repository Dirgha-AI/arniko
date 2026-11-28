/**
 * The energy knowledge graph, as Arniko reads it.
 *
 * The graph is data, not code: one JSON record per repository, produced from
 * the repository's own bytes and shipped under a data licence (CC0-1.0). This
 * file states the shape Arniko accepts and the annotation it produces from it.
 *
 * Two rules hold everywhere in this module, because both defects have shipped
 * in this tree before:
 *
 * 1. A field the graph could not establish says so. Every concluded field
 *    carries `basis` and, where the repository states it, the `source` the
 *    conclusion was read from. There is no default that reads as knowledge.
 * 2. A graph that did not load is never an empty graph. `loadCorpus` returns
 *    whether it loaded and why not, and every finding it could not annotate is
 *    named as unannotated with a reason, never silently dropped.
 */

/** The seven layers the corpus covers. */
export type EnergyLayer =
  | 'ot-control'
  | 'grid-analysis'
  | 'markets-operations'
  | 'metering-customer'
  | 'renewables-storage'
  | 'building-facilities'
  | 'telemetry-integration';

/**
 * Where a component sits relative to a security boundary.
 *
 * Energy records use the values below; a banking record uses the banking
 * vocabulary from `sector.ts`. The loader checks the value against the profile,
 * so the type stays open and the profile carries the closed set.
 */
export type EnergyTrustBoundary =
  | 'field-device-to-control'
  | 'control-to-supervisory'
  | 'inside-ot'
  | 'ot-to-it'
  | 'corporate-to-cloud'
  | 'vendor-supply-chain'
  | 'unknown';

export type TrustBoundary = string;

/** How a concluded field was reached. */
export type Basis = 'direct' | 'documented' | 'inferred' | 'unknown';

/** Whether operators are known to deploy the project. */
export type Deployment = 'documented' | 'likely' | 'no' | 'unknown';

/** One concluded field, with what it rests on. */
export interface Concluded<T> {
  value: T;
  basis: Basis;
  /** Repository-relative file and line, a URL, or the probe that produced it. */
  source: string | null;
  /** Why the conclusion follows, in one sentence. Empty when `basis` is `direct`. */
  rationale: string | null;
}

export interface LicenceField {
  /** SPDX identifier classified from the licence file's own text. */
  spdx: string | null;
  /** The file the classification was read from. */
  file: string | null;
  /** SHA-256 of that file's bytes, so a reader can re-fetch and compare. */
  sha256: string | null;
  /** How the file was fetched, e.g. the raw URL. */
  fetched_from: string | null;
  /** `verified`: read from a licence file. `manifest`: from a package manifest. `none`: neither. */
  state: 'verified' | 'manifest' | 'none';
  /**
   * What the file established when one identifier does not cover it: a REUSE
   * layout with several licences, a bespoke licence with no SPDX identifier, or
   * a licence file that governs documentation only.
   */
  note: string | null;
}

export interface DependencySet {
  /** Lockfile or manifest the set was read from. */
  file: string;
  kind: 'lockfile' | 'manifest';
  /** Number of distinct entries read. */
  count: number;
  /** The first entries, in the file's own order. */
  sample: string[];
  /** True when `count` exceeds the entries kept in `sample`. */
  truncated: boolean;
}

export interface StandardTouch {
  /** Token the corpus records, e.g. `iec-61850`. */
  key: string;
  /** Files in the repository that name it. */
  occurrences: number;
  /** Repository-relative file the token was found in first. */
  example: string;
  basis: Basis;
}

/** One repository, as the graph records it. */
export interface EnergyRepoRecord {
  /** `arniko.energy-repo/1` or `arniko.banking-repo/1`. Validated against the profile. */
  schema: string;
  /**
   * The sector the record belongs to. Optional in the energy schema, which
   * predates it; when present it must agree with the profile the loader was
   * given, so a banking record cannot be read as energy context.
   */
  sector?: 'energy' | 'banking';
  /** `owner/name`, the record's identity and its key. */
  id: string;
  name: string;
  url: string;
  /** One of the profile's layers. The loader validates it against the sector. */
  layer: string;
  /** What the project does in an energy workflow, in a few words. */
  role: string;
  /** Capabilities the project provides, e.g. `modbus-server`. */
  functions: string[];
  licence: LicenceField;
  language: Concluded<string>;
  /** 25-word statement of what an operator runs this for. */
  operator_use: Concluded<string>;
  operator_deployed: Concluded<Deployment>;
  standards: StandardTouch[];
  trust_boundary: Concluded<TrustBoundary>;
  /** What a compromise of this component would do in an energy environment. */
  failure_consequence: Concluded<string>;
  dependencies: DependencySet | null;
  /** `instance/scheme?` remote URLs the record answers to, normalised. */
  aliases: string[];
  /** The commit every fact above was read at. */
  head_sha: string;
  /** ISO date the repository was read. */
  read_at: string;
}

/** The corpus as a whole. */
export interface EnergyCorpus {
  /** `arniko.energy-corpus/1`. */
  schema: string;
  /** SHA-256 over every record id and its text, so a stale graph is detectable. */
  digest: string;
  records: Map<string, EnergyRepoRecord>;
  /** Every alias mapped to the record id that claims it. */
  byAlias: Map<string, string>;
  /** Files that failed to parse or validate, with the reason. */
  issues: CorpusIssue[];
  /** How many record files did not load. An alias collision is not one of them. */
  rejected: number;
}

export interface CorpusIssue {
  file: string;
  reason: string;
}

/** What the loader found. `loaded` is false when nothing could be read. */
export interface CorpusLoadResult {
  loaded: boolean;
  corpus: EnergyCorpus | null;
  /** Why the corpus did not load. Null when it did. */
  reason: string | null;
  issues: CorpusIssue[];
  /** Record files that did not load, as distinct from notes about records that did. */
  rejected: number;
}

/** How a scanned tree was identified as a corpus record. */
export type IdentityMatch = 'explicit' | 'remote-url' | 'none';

export interface RepoIdentity {
  /** `owner/name` when a record claims it, else null. */
  recordId: string | null;
  match: IdentityMatch;
  /** The `origin` remote actually read from `.git/config`, or null. */
  remote: string | null;
  /** Why identification failed, when it did. */
  reason: string | null;
}

/** The verdict classes Rama can return. Closed set. */
export type ImpactClass =
  | 'safety-function-compromise'
  | 'control-path-compromise'
  | 'market-settlement-integrity'
  | 'metering-integrity'
  | 'regulated-data-exposure'
  | 'ot-it-boundary-crossing'
  | 'supply-chain-into-operations'
  | 'operations-availability'
  | 'energy-context-only';

/** How much the evidence behind a verdict supports it. */
export type ImpactConfidence = 'high' | 'medium' | 'low';

/** One thing a verdict rests on. */
export interface ImpactEvidence {
  kind: 'graph-record' | 'corpus-label' | 'finding' | 'control';
  /** The record id, finding id, or control key. */
  ref: string;
  /** The field name, when the evidence is a record field. */
  field: string | null;
  /** The value read. */
  value: string;
  /** `direct`, `documented`, `inferred`, `unknown`, or `measured` for the finding. */
  basis: string;
  /** The file, URL, or probe the value came from. */
  source: string | null;
  /** What this evidence establishes. */
  note: string;
}

/** A control a verdict points the reader at. */
export interface ControlReference {
  key: string;
  ref: string;
  source: string;
}

/** The finding fields Rama reads. */
export interface FindingInput {
  id: string;
  cwe: string | null;
  category: string | null;
  severity: string;
  state: string;
  title: string;
  scanner: string;
}

/** What Rama returns for one finding. */
export interface ImpactVerdict {
  /** Closed-set class, or null when no class is supported. */
  impactClass: ImpactClass | null;
  confidence: ImpactConfidence | null;
  /** The rule that decided, e.g. `rama/1#R4`. Null when nothing decided. */
  rule: string | null;
  /** Every record field and finding field the verdict rests on. */
  evidence: ImpactEvidence[];
  controls: ControlReference[];
  /** Set when `impactClass` is null: exactly what was missing. */
  undeterminedReason: string | null;
  /** Set when a model was asked, naming the records it said it used. */
  model: ModelEscalation | null;
}

/** A model the caller may supply. It is asked only when rules cannot decide. */
export interface ImpactEscalator {
  readonly id: string;
  escalate(input: EscalationInput): Promise<EscalationAnswer>;
}

export interface EscalationInput {
  finding: FindingInput;
  /** The record's fields, as strings, with their basis. Never the whole corpus. */
  record: Record<string, string>;
  /** The classes a model may choose from. */
  classes: ImpactClass[];
  /** Why the rules could not decide. */
  reason: string;
}

export interface EscalationAnswer {
  impactClass: ImpactClass | null;
  confidence: ImpactConfidence | null;
  /** Record ids the model used. Must be a subset of what it was shown. */
  usedRecords: string[];
  rationale: string;
}

export interface ModelEscalation extends EscalationAnswer {
  model: string;
  /** False when the answer was discarded: an unknown record, or a class outside the set. */
  accepted: boolean;
  rejectedBecause: string | null;
}

/** The per-finding annotation that joins a scan to the graph. */
export interface FindingAnnotation {
  findingId: string;
  /** True only when a corpus record claimed the scanned repository. */
  recognised: boolean;
  recordId: string | null;
  /** Why the repository was not recognised. Null when it was. */
  unrecognisedReason: string | null;
  /** The role the record gives the project, when recognised. */
  energyRole: string | null;
  trustBoundary: TrustBoundary | null;
  standards: string[];
  impactClass: ImpactClass | null;
  confidence: ImpactConfidence | null;
  rule: string | null;
  evidence: ImpactEvidence[];
  controls: ControlReference[];
  undeterminedReason: string | null;
  model: ModelEscalation | null;
}

/** The document `arniko energy annotate` writes. */
export interface EnergyAnnotationDocument {
  $schema: string;
  schema: string;
  generatedAt: string;
  /**
   * The rule set that produced every verdict here. A class is only reproducible
   * against the rules named in it, and a rule change must move this string.
   */
  rules: string;
  /** Digest over the rule-to-class table, so a reader can tell which table ran. */
  rulesDigest: string;
  /** Where the graph came from and what it contains. */
  corpus: {
    loaded: boolean;
    digest: string | null;
    records: number;
    /** Files that failed to parse or validate. A graph that shrank says so here. */
    recordsRejected: number;
    source: string;
    /** Why the graph did not load. Null when it did. */
    reason: string | null;
  };
  repository: {
    recordId: string | null;
    match: IdentityMatch;
    remote: string | null;
    reason: string | null;
  };
  scan: { id: string | null; findingCount: number };
  findings: FindingAnnotation[];
  summary: {
    annotated: number;
    recognised: number;
    unrecognised: number;
    /** Findings that carry an impact class. */
    classified: number;
    /** Findings that do not, with why. A decline is a decision and is counted. */
    declined: number;
    declinedByReason: Record<string, number>;
    byImpact: Record<string, number>;
    byConfidence: Record<string, number>;
    /** Verdicts by the rule that decided them, so a dominant rule is visible. */
    byRule: Record<string, number>;
  };
}
