/**
 * Joining a scan to the banking graph.
 *
 * The three answers a caller must be able to tell apart, because they are
 * different facts and the crew has confused them before:
 *
 * - `recognised`: a record claimed this repository. The annotation carries the
 *   project's role, layer, boundary, the standards it touches and a verdict.
 * - `unrecognised`: the graph loaded and does not hold this repository. The
 *   annotation says so with the remote that failed to match, and no class is
 *   invented for it.
 * - `graph unavailable`: the graph did not load. Every finding carries that
 *   reason, which is not the same fact as an unrecognised repository. The CLI
 *   exits 2 on it and never prints an empty, clean-looking table.
 */

import { findingsFromScan } from './annotate.js';
import { BANKING_PROFILE } from './sector.js';
import { BRAMA_VERSION, evaluate } from './banking-rules.js';
import type { BankingImpactClass } from './banking-rules.js';
import type {
  ControlReference,
  CorpusIssue,
  EnergyCorpus,
  EnergyRepoRecord,
  FindingInput,
  ImpactConfidence,
  ImpactEvidence,
  RepoIdentity,
} from './types.js';

export const ANNOTATION_SCHEMA = BANKING_PROFILE.annotationSchema;
export const ANNOTATION_SCHEMA_URL = BANKING_PROFILE.annotationSchemaUrl;

/** One finding joined to the graph. */
export interface BankingFindingAnnotation {
  findingId: string;
  recognised: boolean;
  recordId: string | null;
  unrecognisedReason: string | null;
  role: string | null;
  layer: string | null;
  trustBoundary: string | null;
  standards: string[];
  impactClass: BankingImpactClass | null;
  confidence: ImpactConfidence | null;
  rule: string | null;
  evidence: ImpactEvidence[];
  controls: ControlReference[];
  undeterminedReason: string | null;
}

/** The document `arniko banking annotate` writes. */
export interface BankingAnnotationDocument {
  $schema: string;
  schema: string;
  generatedAt: string;
  /** The rule set that produced every verdict here. */
  rules: string;
  corpus: {
    loaded: boolean;
    digest: string | null;
    records: number;
    recordsRejected: number;
    source: string;
    reason: string | null;
    issues: CorpusIssue[];
  };
  repository: {
    recordId: string | null;
    match: string;
    remote: string | null;
    reason: string | null;
  };
  scan: { id: string | null; findingCount: number };
  findings: BankingFindingAnnotation[];
  summary: {
    annotated: number;
    recognised: number;
    unrecognised: number;
    byImpact: Record<string, number>;
    byConfidence: Record<string, number>;
  };
}

export interface AnnotateOptions {
  /** Directory the graph was read from, recorded in the document. */
  source: string;
  /** Injectable clock, so the output is reproducible in tests. */
  now?: () => Date;
  scanId?: string | null;
  /**
   * Why the graph did not load, as the loader reported it. Without this the
   * document would say "did not load" and drop the cause, which is the same
   * defect as a failed analysis reading as a clean one.
   */
  corpusReason?: string | null;
}

function asInput(finding: { id: string; cwe: string | null; severity: string; state: string; title: string; scanner: string; category: string | null }): FindingInput {
  return {
    id: finding.id,
    cwe: finding.cwe,
    category: finding.category,
    severity: finding.severity,
    state: finding.state,
    title: finding.title,
    scanner: finding.scanner,
  };
}

function unannotated(
  finding: { id: string },
  reason: string,
): BankingFindingAnnotation {
  return {
    findingId: finding.id,
    recognised: false,
    recordId: null,
    unrecognisedReason: reason,
    role: null,
    layer: null,
    trustBoundary: null,
    standards: [],
    impactClass: null,
    confidence: null,
    rule: null,
    evidence: [],
    controls: [],
    undeterminedReason: reason,
  };
}

function summarise(findings: BankingFindingAnnotation[]): BankingAnnotationDocument['summary'] {
  const summary: BankingAnnotationDocument['summary'] = {
    annotated: findings.length,
    recognised: 0,
    unrecognised: 0,
    byImpact: {},
    byConfidence: {},
  };
  for (const finding of findings) {
    if (finding.recognised) summary.recognised += 1;
    else summary.unrecognised += 1;
    if (finding.impactClass) {
      summary.byImpact[finding.impactClass] = (summary.byImpact[finding.impactClass] ?? 0) + 1;
    }
    if (finding.confidence) {
      summary.byConfidence[finding.confidence] = (summary.byConfidence[finding.confidence] ?? 0) + 1;
    }
  }
  return summary;
}

function annotateOne(
  finding: { id: string; cwe: string | null; severity: string; state: string; title: string; scanner: string; category: string | null },
  record: EnergyRepoRecord | null,
  corpusLoaded: boolean,
  corpusReason: string | null,
  identity: RepoIdentity,
  corpusIssues: CorpusIssue[],
): BankingFindingAnnotation {
  if (!corpusLoaded) {
    return unannotated(finding, `the banking graph did not load: ${corpusReason ?? 'no reason recorded'}`);
  }
  if (!record) {
    // A record that failed validation is not the same fact as a repository the
    // graph never held: the graph tried to hold it and refused it. Both are
    // unannotated, and the document says which one happened.
    const rejected = corpusIssues.slice(0, 3).map((issue) => `${issue.file}: ${issue.reason}`);
    const listed = rejected.length > 1 ? `; ${rejected.slice(1).join('; ')}` : '';
    const tail =
      corpusIssues.length > 0
        ? ` (${corpusIssues.length} record(s) in this graph failed validation: ${rejected[0]}${listed})`
        : '';
    return unannotated(
      finding,
      `the repository is not in the banking graph: ${identity.reason ?? 'no reason recorded'}${tail}`,
    );
  }
  const verdict = evaluate(asInput(finding), record);
  return {
    findingId: finding.id,
    recognised: true,
    recordId: record.id,
    unrecognisedReason: null,
    role: record.role,
    layer: record.layer,
    trustBoundary: record.trust_boundary.value,
    standards: record.standards.map((s) => s.key),
    impactClass: (verdict.impactClass as BankingImpactClass | null) ?? null,
    confidence: verdict.confidence,
    rule: verdict.rule,
    evidence: verdict.evidence,
    controls: verdict.controls,
    undeterminedReason: verdict.undeterminedReason,
  };
}

/** Annotate a scan against the banking graph. Deterministic: rules only. */
export function annotateScan(
  findings: ReturnType<typeof findingsFromScan>,
  corpus: EnergyCorpus | null,
  identity: RepoIdentity,
  options: AnnotateOptions,
): BankingAnnotationDocument {
  const loaded = corpus !== null;
  const reason = loaded ? null : (options.corpusReason ?? 'the banking graph did not load');
  const record = corpus && identity.recordId ? (corpus.records.get(identity.recordId) ?? null) : null;
  const issues = corpus?.issues ?? [];
  const annotations = findings.map((f) => annotateOne(f, record, loaded, reason, identity, issues));
  return {
    $schema: ANNOTATION_SCHEMA_URL,
    schema: ANNOTATION_SCHEMA,
    generatedAt: (options.now?.() ?? new Date()).toISOString(),
    rules: BRAMA_VERSION,
    corpus: {
      loaded,
      digest: corpus?.digest ?? null,
      records: corpus?.records.size ?? 0,
      recordsRejected: corpus?.issues.length ?? 0,
      source: options.source,
      reason: loaded ? null : reason,
      issues,
    },
    repository: {
      recordId: record?.id ?? null,
      match: identity.match,
      remote: identity.remote,
      reason: identity.reason,
    },
    scan: { id: options.scanId ?? null, findingCount: findings.length },
    findings: annotations,
    summary: summarise(annotations),
  };
}

/** The text `arniko banking annotate` prints when no `--out` is given. */
export function renderAnnotationText(doc: BankingAnnotationDocument): string {
  const lines: string[] = [];
  lines.push(`banking graph: ${doc.corpus.source}`);
  if (!doc.corpus.loaded) {
    lines.push(`  NOT LOADED: ${doc.corpus.reason ?? 'no reason recorded'}`);
  } else {
    lines.push(`  ${doc.corpus.records} records, ${doc.corpus.digest}`);
    if (doc.corpus.recordsRejected > 0) {
      lines.push(`  ${doc.corpus.recordsRejected} record(s) failed validation`);
    }
  }
  lines.push(
    doc.repository.recordId
      ? `repository: ${doc.repository.recordId} (matched by ${doc.repository.match})`
      : `repository: not recognised — ${doc.repository.reason ?? 'no reason recorded'}`,
  );
  lines.push(
    `findings: ${doc.summary.annotated}, recognised ${doc.summary.recognised}, unrecognised ${doc.summary.unrecognised}`,
  );
  for (const f of doc.findings) {
    const head = f.impactClass
      ? `${f.impactClass} (${f.confidence ?? 'no confidence'}) by ${f.rule}`
      : `no impact class — ${f.undeterminedReason}`;
    lines.push('');
    lines.push(`  ${f.findingId}  ${head}`);
    if (!f.recognised) continue;
    for (const e of f.evidence) {
      lines.push(
        `    ${e.kind}[${e.ref}] ${e.field ?? ''} = ${e.value} (${e.basis})${e.source ? ` <- ${e.source}` : ''}`,
      );
    }
    for (const c of f.controls) lines.push(`    control ${c.key}: ${c.ref}`);
  }
  return lines.join('\n');
}

export { findingsFromScan };
