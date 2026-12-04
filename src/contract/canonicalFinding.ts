/**
 * Canonical findings: one de-duplicated list projected from `arniko.findings/2`.
 *
 * This is a projection, not a second output contract. A finding still carries
 * its state and the evidence that state requires; the canonical form adds the
 * finding's kind, the claims it was merged from, and an id that every scanner
 * and every run agrees on.
 *
 * Three rules make the merge honest:
 *
 * 1. **A merge never invents a combination.** A group is represented by one
 *    claim, chosen by state urgency and then severity. The canonical finding's
 *    state, severity, path and state support all come from that same claim.
 *    Other claims stay in `sources`, each with its own verdict.
 * 2. **Evidence is part of identity.** The merge key is kind, location, the
 *    normalised rule and the excerpt digest. Two reports with different
 *    evidence are two findings, even at the same line: Arniko does not guess
 *    that they are the same bug.
 * 3. **Nothing is dropped.** Every claim is recorded, so a reader can total
 *    the raw reports and see which ones became one finding.
 */

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { Ajv2020, type AnySchema, type ErrorObject, type ValidateFunction } from 'ajv/dist/2020.js';
import { severityRank } from '../scanners/contract.js';
import { canonicalJson, digest } from './canonical.js';
import { STATE_URGENCY } from './normalise.js';
import {
  FINDING_STATES,
  SEVERITIES,
  type ContractDocument,
  type ContractFinding,
  type FindingLocation,
  type FindingPath,
  type FindingState,
  type RuleProvenance,
  type Severity,
} from './types.js';

/** Where the canonical schema lives. A projection of `arniko.findings/2`. */
export const CANONICAL_SCHEMA_URI = 'urn:arniko:canonical-findings:1';

/** The canonical form's own version string, written into each document. */
export const CANONICAL_VERSION = 'arniko.canonical-findings/1';

/**
 * What the finding is about.
 *
 * `unclassified` is a real answer. A scanner this projection does not know is
 * not guessed into `code` from a file extension, because a wrong kind changes
 * which ranking rule applies.
 */
export const FINDING_KINDS = ['code', 'dependency', 'iac', 'secret', 'unclassified'] as const;
export type FindingKind = (typeof FINDING_KINDS)[number];

/** The claim kinds that identify a scanner's own family. Category wins first. */
const DEPENDENCY_SCANNERS = new Set(['dependencies', 'trivy', 'grype', 'snyk', 'socket', 'owasp-dependency-check']);
const SECRET_SCANNERS = new Set(['arniko-secrets', 'betterleaks', 'trufflehog']);
const IAC_SCANNERS = new Set(['arniko-iac', 'checkov']);
const CODE_SCANNERS = new Set(['opengrep', 'codeql', 'bandit', 'bearer', 'custom']);

type Citation = ContractFinding['stateSupport'];

/**
 * One scanner's claim, before any merge.
 *
 * The fields are exactly the ones the merge reads, so re-merging a canonical
 * finding's `sources` reproduces that finding byte for byte.
 */
export interface CanonicalSource {
  scanner: string;
  rule: string | null;
  title: string;
  message: string;
  severity: Severity;
  state: FindingState;
  stateSupport: Citation;
  path: FindingPath | null;
  location: FindingLocation | null;
  excerpt: string | null;
  cwe: string | null;
  owasp: string | null;
  category: string | null;
  remediation: string | null;
  ruleSources: RuleProvenance[] | null;
}

export interface CanonicalFinding {
  /** `cfnd_` and 16 hex characters derived from the merge key. */
  id: string;
  kind: FindingKind;
  rule: string | null;
  title: string;
  message: string;
  severity: Severity;
  state: FindingState;
  stateSupport: Citation;
  path: FindingPath | null;
  location: FindingLocation | null;
  excerpt: string | null;
  /** Digest of `excerpt`, so two claims can be compared without trusting text. */
  excerptDigest: string;
  /** Every CWE any claim named, sorted and unique. */
  cwe: string[];
  /** Every OWASP reference any claim named, sorted and unique. */
  owasp: string[];
  category: string | null;
  remediation: string | null;
  /** Every claim that merged into this finding, most actionable first. */
  sources: CanonicalSource[];
}

export interface CanonicalSummary {
  /** Canonical findings. */
  findings: number;
  /** Raw scanner claims before the merge. Never smaller than `findings`. */
  claims: number;
  /** Claims a merge absorbed: `claims - findings`. */
  merged: number;
  byKind: Record<FindingKind, number>;
  bySeverity: Record<Severity, number>;
  byState: Record<FindingState, number>;
}

export interface CanonicalDocument {
  $schema: typeof CANONICAL_SCHEMA_URI;
  schema: typeof CANONICAL_VERSION;
  scan: {
    id: string;
    status: ContractDocument['scan']['status'];
    target: ContractDocument['scan']['target'];
    startedAt: string | null;
    completedAt: string | null;
  };
  source: {
    contract: ContractDocument['schema'];
    engine: { name: 'arniko'; version: string };
  };
  summary: CanonicalSummary;
  findings: CanonicalFinding[];
}

/**
 * The finding's kind from declared signals only.
 *
 * The scanner's category is the most specific signal a finding carries, so it
 * wins: Trivy reports vulnerabilities, misconfigurations and secrets through one
 * adapter, and reading its scanner id alone would call a secret a dependency.
 * The scanner registry id is the second signal. Everything else is
 * `unclassified`, which a ranker can treat separately rather than mis-ranking a
 * finding under the wrong kind.
 */
export function findingKind(finding: Pick<ContractFinding, 'scanner' | 'category'>): FindingKind {
  const category = finding.category ?? '';
  if (category.startsWith('dependency_')) return 'dependency';
  if (category === 'secrets' || category === 'secret') return 'secret';
  if (category === 'misconfiguration' || category === 'config' || category === 'iac') return 'iac';
  if (category === 'sast' || category === 'code') return 'code';
  if (category === 'vulnerability') {
    return DEPENDENCY_SCANNERS.has(finding.scanner) ? 'dependency' : 'unclassified';
  }
  if (DEPENDENCY_SCANNERS.has(finding.scanner)) return 'dependency';
  if (SECRET_SCANNERS.has(finding.scanner)) return 'secret';
  if (IAC_SCANNERS.has(finding.scanner)) return 'iac';
  if (CODE_SCANNERS.has(finding.scanner)) return 'code';
  return 'unclassified';
}

/** One contract finding as a claim. The copy is field by field on purpose. */
export function claimOf(finding: ContractFinding): CanonicalSource {
  const ruleSources = finding.ruleSources ?? (finding.ruleSource ? [finding.ruleSource] : null);
  return {
    scanner: finding.scanner,
    rule: finding.rule,
    title: finding.title,
    message: finding.message,
    severity: finding.severity,
    state: finding.state,
    stateSupport: { kind: finding.stateSupport.kind, ref: finding.stateSupport.ref },
    path: finding.path ?? null,
    location: finding.location ? { ...finding.location } : null,
    excerpt: finding.excerpt,
    cwe: finding.cwe,
    owasp: finding.owasp,
    category: finding.category,
    remediation: finding.remediation,
    ruleSources: ruleSources ? ruleSources.map((source) => ({ ...source })) : null,
  };
}

/** The rule as the merge sees it: case and surrounding space do not matter. */
function normalisedRule(rule: string | null): string {
  return (rule ?? '').trim().toLowerCase();
}

/**
 * The merge key.
 *
 * JSON, not a delimiter join, so a file name or rule containing the delimiter
 * cannot make two different keys collide.
 */
function mergeKey(kind: FindingKind, source: CanonicalSource): string {
  return JSON.stringify([
    kind,
    source.location?.file ?? null,
    source.location?.line ?? null,
    source.location?.column ?? null,
    normalisedRule(source.rule),
    digest(source.excerpt),
  ]);
}

/** `cfnd_` plus 16 hex characters of the merge key. */
export function canonicalFindingId(kind: FindingKind, source: CanonicalSource): string {
  const hex = createHash('sha256').update(mergeKey(kind, source), 'utf8').digest('hex');
  return `cfnd_${hex.slice(0, 16)}`;
}

/** The order claims are considered in: most actionable first. */
export function compareClaims(a: CanonicalSource, b: CanonicalSource): number {
  const byState = STATE_URGENCY[a.state] - STATE_URGENCY[b.state];
  if (byState !== 0) return byState;
  const bySeverity = severityRank(b.severity) - severityRank(a.severity);
  if (bySeverity !== 0) return bySeverity;
  const keys: [string, string][] = [
    [a.scanner, b.scanner],
    [a.rule ?? '', b.rule ?? ''],
    [a.title, b.title],
    [a.message, b.message],
    [a.excerpt ?? '', b.excerpt ?? ''],
  ];
  for (const [left, right] of keys) {
    if (left !== right) return left < right ? -1 : 1;
  }
  // Two claims can agree on every field above and differ only in provenance,
  // such as the packs that reported the rule. The canonical form of the claim
  // is the final tie-break, so the order never depends on arrival order.
  const left = canonicalJson(a);
  const right = canonicalJson(b);
  return left < right ? -1 : left > right ? 1 : 0;
}

function sortedUnique(values: Array<string | null>): string[] {
  return [...new Set(values.filter((value): value is string => typeof value === 'string' && value !== ''))].sort(
    (a, b) => (a < b ? -1 : a > b ? 1 : 0),
  );
}

/**
 * Merges claims for one kind into canonical findings.
 *
 * Idempotent: `mergeClaims(kind, finding.sources)` gives the same finding back,
 * because a claim carries every field the merge reads.
 */
export function mergeClaims(kind: FindingKind, claims: CanonicalSource[]): CanonicalFinding[] {
  const groups = new Map<string, CanonicalSource[]>();
  for (const claim of claims) {
    const key = mergeKey(kind, claim);
    const group = groups.get(key);
    if (group) group.push(claim);
    else groups.set(key, [claim]);
  }

  return [...groups.values()].map((group) => {
    const sources = [...group].sort(compareClaims);
    const lead = sources[0] as CanonicalSource;
    return {
      id: canonicalFindingId(kind, lead),
      kind,
      rule: lead.rule,
      title: lead.title,
      message: lead.message,
      severity: lead.severity,
      state: lead.state,
      stateSupport: { kind: lead.stateSupport.kind, ref: lead.stateSupport.ref },
      path: lead.path,
      location: lead.location,
      excerpt: lead.excerpt,
      excerptDigest: digest(lead.excerpt),
      cwe: sortedUnique(sources.map((source) => source.cwe)),
      owasp: sortedUnique(sources.map((source) => source.owasp)),
      category: lead.category,
      remediation: lead.remediation,
      sources,
    };
  });
}

/** Most actionable first, then location and identity. */
export function compareCanonicalFindings(a: CanonicalFinding, b: CanonicalFinding): number {
  const bySeverity = severityRank(b.severity) - severityRank(a.severity);
  if (bySeverity !== 0) return bySeverity;
  const byState = STATE_URGENCY[a.state] - STATE_URGENCY[b.state];
  if (byState !== 0) return byState;
  const keys: [string, string][] = [
    [a.location?.file ?? '', b.location?.file ?? ''],
    [String(a.location?.line ?? -1).padStart(10, '0'), String(b.location?.line ?? -1).padStart(10, '0')],
    [a.rule ?? '', b.rule ?? ''],
    [a.id, b.id],
  ];
  for (const [left, right] of keys) {
    if (left !== right) return left < right ? -1 : 1;
  }
  return 0;
}

function summaryOf(findings: CanonicalFinding[]): CanonicalSummary {
  const byKind = Object.fromEntries(FINDING_KINDS.map((kind) => [kind, 0])) as Record<FindingKind, number>;
  const bySeverity = Object.fromEntries(SEVERITIES.map((severity) => [severity, 0])) as Record<Severity, number>;
  const byState = Object.fromEntries(FINDING_STATES.map((state) => [state, 0])) as Record<FindingState, number>;
  let claims = 0;
  for (const finding of findings) {
    byKind[finding.kind] += 1;
    bySeverity[finding.severity] += 1;
    byState[finding.state] += 1;
    claims += finding.sources.length;
  }
  return {
    findings: findings.length,
    claims,
    merged: claims - findings.length,
    byKind,
    bySeverity,
    byState,
  };
}

/**
 * Projects one contract document into canonical findings.
 *
 * The input has already been validated as `arniko.findings/2`, so this does not
 * invent findings: every canonical finding is a claim from `document.findings`.
 */
export function canonicalFindings(document: ContractDocument): CanonicalDocument {
  const byKind = new Map<FindingKind, CanonicalSource[]>();
  for (const finding of document.findings) {
    const kind = findingKind(finding);
    const claims = byKind.get(kind);
    if (claims) claims.push(claimOf(finding));
    else byKind.set(kind, [claimOf(finding)]);
  }

  const findings = [...byKind.entries()]
    .flatMap(([kind, claims]) => mergeClaims(kind, claims))
    .sort(compareCanonicalFindings);

  return {
    $schema: CANONICAL_SCHEMA_URI,
    schema: CANONICAL_VERSION,
    scan: {
      id: document.scan.id,
      status: document.scan.status,
      target: { ...document.scan.target },
      startedAt: document.scan.startedAt,
      completedAt: document.scan.completedAt,
    },
    source: {
      contract: document.schema,
      engine: { name: document.engine.name, version: document.engine.version },
    },
    summary: summaryOf(findings),
    findings,
  };
}

const SCHEMA_PATH = new URL('../../schema/canonical-findings-1.schema.json', import.meta.url);

export class CanonicalValidationError extends Error {
  readonly issues: string[];

  constructor(issues: string[]) {
    super(`the document does not satisfy arniko.canonical-findings/1:\n- ${issues.join('\n- ')}`);
    this.name = 'CanonicalValidationError';
    this.issues = issues;
  }
}

let compiled: ValidateFunction | null = null;

function validator(): ValidateFunction {
  if (compiled) return compiled;
  const schema = JSON.parse(readFileSync(fileURLToPath(SCHEMA_PATH), 'utf8')) as AnySchema;
  const ajv = new Ajv2020({ allErrors: true, strict: true, allowUnionTypes: true });
  compiled = ajv.compile(schema);
  return compiled;
}

function describe(error: ErrorObject): string {
  const path = error.instancePath === '' ? '(root)' : error.instancePath;
  const extra =
    error.keyword === 'required'
      ? ` missing '${String((error.params as { missingProperty?: string }).missingProperty ?? '')}'`
      : error.keyword === 'enum' || error.keyword === 'const'
        ? ` ${error.message ?? ''}`
        : '';
  return `${path}: ${error.keyword}${extra}`;
}

/** Invariants JSON Schema cannot express: the counts and the derived ids. */
export function semanticCanonicalIssues(document: CanonicalDocument): string[] {
  const issues: string[] = [];
  const expected = summaryOf(document.findings);
  for (const key of ['findings', 'claims', 'merged'] as const) {
    if (document.summary[key] !== expected[key]) {
      issues.push(`/summary/${key}: ${document.summary[key]} does not match ${expected[key]}`);
    }
  }
  for (const key of FINDING_KINDS) {
    if (document.summary.byKind[key] !== expected.byKind[key]) {
      issues.push(`/summary/byKind/${key}: does not match the findings`);
    }
  }
  for (const key of SEVERITIES) {
    if (document.summary.bySeverity[key] !== expected.bySeverity[key]) {
      issues.push(`/summary/bySeverity/${key}: does not match the findings`);
    }
  }
  for (const key of FINDING_STATES) {
    if (document.summary.byState[key] !== expected.byState[key]) {
      issues.push(`/summary/byState/${key}: does not match the findings`);
    }
  }

  const ids = new Set<string>();
  for (const [index, finding] of document.findings.entries()) {
    if (ids.has(finding.id)) issues.push(`/findings/${index}/id: ${finding.id} is recorded twice`);
    ids.add(finding.id);
    const lead = finding.sources[0];
    if (!lead) {
      issues.push(`/findings/${index}/sources: a canonical finding needs at least one claim`);
      continue;
    }
    if (canonicalFindingId(finding.kind, lead) !== finding.id) {
      issues.push(`/findings/${index}/id: ${finding.id} is not derived from its merge key`);
    }
    const sorted = [...finding.sources].sort(compareClaims);
    if (canonicalJson(sorted) !== canonicalJson(finding.sources)) {
      issues.push(`/findings/${index}/sources: the claims are not in most-actionable-first order`);
    }
    if (digest(finding.excerpt) !== finding.excerptDigest) {
      issues.push(`/findings/${index}/excerptDigest: does not digest the recorded excerpt`);
    }
    const leadFields: [string, unknown, unknown][] = [
      ['rule', finding.rule, lead.rule],
      ['title', finding.title, lead.title],
      ['message', finding.message, lead.message],
      ['severity', finding.severity, lead.severity],
      ['state', finding.state, lead.state],
      ['stateSupport', finding.stateSupport, lead.stateSupport],
      ['path', finding.path, lead.path],
      ['location', finding.location, lead.location],
      ['excerpt', finding.excerpt, lead.excerpt],
      ['category', finding.category, lead.category],
      ['remediation', finding.remediation, lead.remediation],
    ];
    for (const [field, actual, wanted] of leadFields) {
      if (JSON.stringify(actual) !== JSON.stringify(wanted)) {
        issues.push(`/findings/${index}/${field}: does not match the representative claim`);
      }
    }
    // The CWE and OWASP lists are unions, not a claim's own value. A missing id
    // hides a claim; an extra one is an identifier no source reported.
    const claimedCwe = new Set(finding.sources.map((source) => source.cwe).filter((value) => value !== null));
    const claimedOwasp = new Set(finding.sources.map((source) => source.owasp).filter((value) => value !== null));
    if (finding.cwe.length !== claimedCwe.size || finding.cwe.some((value) => !claimedCwe.has(value))) {
      issues.push(`/findings/${index}/cwe: does not name exactly the identifiers its claims reported`);
    }
    if (finding.owasp.length !== claimedOwasp.size || finding.owasp.some((value) => !claimedOwasp.has(value))) {
      issues.push(`/findings/${index}/owasp: does not name exactly the identifiers its claims reported`);
    }
  }
  return issues;
}

/** Every way the document fails the canonical schema or its invariants. */
export function canonicalIssues(document: unknown): string[] {
  const validate = validator();
  if (!validate(document)) return (validate.errors ?? []).map(describe);
  return semanticCanonicalIssues(document as CanonicalDocument);
}

/** Validates and narrows, throwing `CanonicalValidationError` otherwise. */
export function assertCanonicalDocument(document: unknown): asserts document is CanonicalDocument {
  const issues = canonicalIssues(document);
  if (issues.length > 0) throw new CanonicalValidationError(issues);
}
