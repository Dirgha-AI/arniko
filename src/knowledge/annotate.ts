/**
 * Joining a scan to the graph.
 *
 * Input: the findings of a scan, the repository they were found in, and the
 * corpus. Output: `arniko.energy/1`, one annotation per finding.
 *
 * The three answers a caller must be able to tell apart, and the reason this
 * module exists rather than a filter on a table:
 *
 * - `recognised`: a record claimed this repository. The annotation carries the
 *   energy role, the trust boundary, the standards and a Rama verdict.
 * - `unrecognised`: the graph loaded and does not hold this repository. Each
 *   finding says so with the remote that failed to match. No class is invented.
 * - `graph unavailable`: the graph did not load. Every finding carries that
 *   reason, which is not the same fact as an unrecognised repository, and the
 *   CLI exits non-zero on it rather than printing an empty, clean-looking list.
 */

import { RAMA_RULES_DIGEST, RAMA_VERSION, evaluate, evaluateWithEscalation } from './rama.js';
import type {
  EnergyAnnotationDocument,
  EnergyCorpus,
  EnergyRepoRecord,
  FindingAnnotation,
  FindingInput,
  ImpactEscalator,
  RepoIdentity,
} from './types.js';

export const ANNOTATION_SCHEMA = 'arniko.energy/1';
// A URN, like the findings contract: the identifier names the schema without
// claiming an address that does not resolve.
export const ANNOTATION_SCHEMA_URL = 'urn:arniko:energy:1';

/** The subset of a `arniko.findings/2` finding this module reads. */
export interface ContractFindingLike {
  id: string;
  cwe: string | null;
  category: string | null;
  severity: string;
  state: string;
  title: string;
  scanner: string;
}

/** Pull the fields Rama reads out of a scan document, or out of a bare list. */
export function findingsFromScan(input: unknown): ContractFindingLike[] {
  const list = Array.isArray(input)
    ? input
    : input && typeof input === 'object' && Array.isArray((input as { findings?: unknown }).findings)
      ? ((input as { findings: unknown[] }).findings)
      : null;
  if (!list) throw new Error('scan document has no findings array');
  return list.map((raw, i) => {
    if (!raw || typeof raw !== 'object') throw new Error(`findings[${i}] is not an object`);
    const f = raw as Record<string, unknown>;
    if (typeof f.id !== 'string' || f.id.length === 0) throw new Error(`findings[${i}] has no id`);
    if (typeof f.state !== 'string') throw new Error(`findings[${i}] has no state`);
    return {
      id: f.id,
      cwe: typeof f.cwe === 'string' ? f.cwe : null,
      category: typeof f.category === 'string' ? f.category : null,
      severity: typeof f.severity === 'string' ? f.severity : 'unknown',
      state: f.state,
      title: typeof f.title === 'string' ? f.title : '',
      scanner: typeof f.scanner === 'string' ? f.scanner : 'unknown',
    };
  });
}

function asInput(finding: ContractFindingLike): FindingInput {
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

function unannotated(finding: ContractFindingLike, reason: string): FindingAnnotation {
  return {
    findingId: finding.id,
    recognised: false,
    recordId: null,
    unrecognisedReason: reason,
    energyRole: null,
    trustBoundary: null,
    standards: [],
    impactClass: null,
    confidence: null,
    rule: null,
    evidence: [],
    controls: [],
    undeterminedReason: reason,
    model: null,
  };
}

function emptySummary(): EnergyAnnotationDocument['summary'] {
  return {
    annotated: 0,
    recognised: 0,
    unrecognised: 0,
    classified: 0,
    declined: 0,
    declinedByReason: {},
    byImpact: {},
    byConfidence: {},
    byRule: {},
  };
}

/** The reason a decline rests on, shortened to the sentence a reader needs. */
function reasonKey(reason: string | null): string {
  if (!reason) return 'no reason recorded';
  return (reason.split(';')[0] ?? reason).trim();
}

function summarise(findings: FindingAnnotation[]): EnergyAnnotationDocument['summary'] {
  const summary = emptySummary();
  summary.annotated = findings.length;
  for (const finding of findings) {
    if (finding.recognised) summary.recognised += 1;
    else summary.unrecognised += 1;
    if (finding.impactClass) {
      summary.classified += 1;
      summary.byImpact[finding.impactClass] = (summary.byImpact[finding.impactClass] ?? 0) + 1;
    } else {
      summary.declined += 1;
      const key = reasonKey(finding.undeterminedReason);
      summary.declinedByReason[key] = (summary.declinedByReason[key] ?? 0) + 1;
    }
    if (finding.confidence) summary.byConfidence[finding.confidence] = (summary.byConfidence[finding.confidence] ?? 0) + 1;
    if (finding.rule) summary.byRule[finding.rule] = (summary.byRule[finding.rule] ?? 0) + 1;
  }
  return summary;
}

export interface AnnotateOptions {
  /** Directory the graph was read from, recorded in the document. */
  source: string;
  /** The loader's own reason when it did not load. Recorded verbatim. */
  corpusReason?: string | null;
  /** How many record files the loader refused. */
  recordsRejected?: number;
  /** Injectable clock, so the output is reproducible in tests. */
  now?: () => Date;
  /** Scan id, when the document carries one. */
  scanId?: string | null;
  escalator?: ImpactEscalator;
  /** Used when no escalator is given but one is needed; ignored otherwise. */
  async?: boolean;
}

function recordOrNull(corpus: EnergyCorpus | null, identity: RepoIdentity): EnergyRepoRecord | null {
  if (!corpus || !identity.recordId) return null;
  return corpus.records.get(identity.recordId) ?? null;
}

function annotateOne(finding: ContractFindingLike, record: EnergyRepoRecord | null, identity: RepoIdentity, corpusLoaded: boolean, corpusReason: string | null): FindingAnnotation {
  if (!corpusLoaded) {
    return unannotated(finding, `the energy graph did not load: ${corpusReason ?? 'no reason recorded'}`);
  }
  if (!record) {
    return unannotated(finding, identity.reason ?? 'the repository is not in the energy graph');
  }
  const verdict = evaluate(asInput(finding), record);
  return {
    findingId: finding.id,
    recognised: true,
    recordId: record.id,
    unrecognisedReason: null,
    energyRole: record.role,
    trustBoundary: record.trust_boundary.value,
    standards: record.standards.map((s) => s.key),
    impactClass: verdict.impactClass,
    confidence: verdict.confidence,
    rule: verdict.rule,
    evidence: verdict.evidence,
    controls: verdict.controls,
    undeterminedReason: verdict.undeterminedReason,
    model: verdict.model,
  };
}

/** Annotate a scan synchronously. Deterministic: rules only. */
export function annotateScan(
  findings: ContractFindingLike[],
  corpus: EnergyCorpus | null,
  identity: RepoIdentity,
  options: AnnotateOptions,
): EnergyAnnotationDocument {
  const loaded = corpus !== null;
  const reason = loaded ? null : options.corpusReason ?? 'the energy graph did not load, and no reason was given';
  const record = recordOrNull(corpus, identity);
  const annotations = findings.map((f) => annotateOne(f, record, identity, loaded, reason));
  return {
    $schema: ANNOTATION_SCHEMA_URL,
    schema: ANNOTATION_SCHEMA,
    generatedAt: (options.now?.() ?? new Date()).toISOString(),
    rules: RAMA_VERSION,
    rulesDigest: RAMA_RULES_DIGEST,
    corpus: {
      loaded,
      digest: corpus?.digest ?? null,
      records: corpus?.records.size ?? 0,
      recordsRejected: loaded ? options.recordsRejected ?? corpus?.rejected ?? 0 : 0,
      source: options.source,
      reason: loaded ? null : reason,
    },
    repository: {
      recordId: record?.id ?? null,
      match: loaded ? identity.match : 'none',
      remote: identity.remote,
      // A repository cannot be "absent from the graph" when the graph did not
      // load. The two facts read differently on purpose.
      reason: loaded ? identity.reason : `the energy graph did not load: ${reason}`,
    },
    scan: { id: options.scanId ?? null, findingCount: findings.length },
    findings: annotations,
    summary: summarise(annotations),
  };
}

/**
 * Annotate a scan, asking a model where the rules could not decide.
 *
 * Identical to `annotateScan` except that the `undetermined` verdicts go to the
 * escalator, which sees one record and must name it back.
 */
export async function annotateScanAsync(
  findings: ContractFindingLike[],
  corpus: EnergyCorpus | null,
  identity: RepoIdentity,
  options: AnnotateOptions,
): Promise<EnergyAnnotationDocument> {
  const loaded = corpus !== null;
  const reason = loaded ? null : options.corpusReason ?? 'the energy graph did not load, and no reason was given';
  const record = recordOrNull(corpus, identity);
  const annotations: FindingAnnotation[] = [];
  for (const finding of findings) {
    if (!loaded || !record) {
      annotations.push(annotateOne(finding, record, identity, loaded, reason));
      continue;
    }
    const verdict = await evaluateWithEscalation(asInput(finding), record, options.escalator);
    annotations.push({
      findingId: finding.id,
      recognised: true,
      recordId: record.id,
      unrecognisedReason: null,
      energyRole: record.role,
      trustBoundary: record.trust_boundary.value,
      standards: record.standards.map((s) => s.key),
      impactClass: verdict.impactClass,
      confidence: verdict.confidence,
      rule: verdict.rule,
      evidence: verdict.evidence,
      controls: verdict.controls,
      undeterminedReason: verdict.undeterminedReason,
      model: verdict.model,
    });
  }
  return {
    $schema: ANNOTATION_SCHEMA_URL,
    schema: ANNOTATION_SCHEMA,
    generatedAt: (options.now?.() ?? new Date()).toISOString(),
    rules: RAMA_VERSION,
    rulesDigest: RAMA_RULES_DIGEST,
    corpus: {
      loaded,
      digest: corpus?.digest ?? null,
      records: corpus?.records.size ?? 0,
      recordsRejected: loaded ? options.recordsRejected ?? corpus?.rejected ?? 0 : 0,
      source: options.source,
      reason: loaded ? null : reason,
    },
    repository: {
      recordId: record?.id ?? null,
      match: loaded ? identity.match : 'none',
      remote: identity.remote,
      // A repository cannot be "absent from the graph" when the graph did not
      // load. The two facts read differently on purpose.
      reason: loaded ? identity.reason : `the energy graph did not load: ${reason}`,
    },
    scan: { id: options.scanId ?? null, findingCount: findings.length },
    findings: annotations,
    summary: summarise(annotations),
  };
}

/** The one line a terminal shows for an annotation, and the trace behind it. */
export function renderAnnotationText(doc: EnergyAnnotationDocument): string {
  const lines: string[] = [];
  lines.push(`energy graph: ${doc.corpus.source}`);
  if (!doc.corpus.loaded) {
    lines.push(`  NOT LOADED: ${doc.corpus.reason ?? 'no reason recorded'}`);
  } else {
    lines.push(`  ${doc.corpus.records} records, ${doc.corpus.digest}`);
  }
  lines.push(
    doc.repository.recordId
      ? `repository: ${doc.repository.recordId} (matched by ${doc.repository.match})`
      : `repository: not recognised — ${doc.repository.reason ?? 'no reason recorded'}`,
  );
  lines.push(
    `findings: ${doc.summary.annotated}, recognised ${doc.summary.recognised}, unrecognised ${doc.summary.unrecognised}`,
  );
  // A scan that produces thousands of findings and a handful of judgements is
  // not a scan with a handful of findings. Both numbers and the reason for the
  // difference are printed, so neither is left to be inferred.
  const contextOnly = doc.summary.byImpact['energy-context-only'] ?? 0;
  const operational = doc.summary.classified - contextOnly;
  const compiledOut = doc.summary.byRule['rama/1#R4'] ?? 0;
  lines.push(
    `  ${operational} with an operational class, ${contextOnly} energy-context-only` +
      (compiledOut > 0 ? ` (${compiledOut} of them compiled-out checks)` : '') +
      `, ${doc.summary.declined} declined`,
  );
  if (doc.summary.declined > 0) {
    lines.push('  A decline is a decision, not a silence. The reasons:');
  }
  for (const [reason, count] of Object.entries(doc.summary.declinedByReason).sort((a, b) => b[1] - a[1]).slice(0, 5)) {
    lines.push(`    ${count} x ${reason}`);
  }
  for (const f of doc.findings) {
    const head = f.impactClass
      ? `${f.impactClass} (${f.confidence ?? 'no confidence'}) by ${f.rule}`
      : `no impact class — ${f.undeterminedReason}`;
    lines.push('');
    lines.push(`  ${f.findingId}  ${head}`);
    if (!f.recognised) continue;
    for (const e of f.evidence) {
      lines.push(`    ${e.kind === 'graph-record' ? 'record' : e.kind}[${e.ref}] ${e.field ?? ''} = ${e.value} (${e.basis})${e.source ? ` <- ${e.source}` : ''}`);
    }
    for (const c of f.controls) lines.push(`    control ${c.key}: ${c.ref}`);
    if (f.model) {
      lines.push(
        `    model ${f.model.model}: ${f.model.accepted ? 'accepted' : 'discarded'}, cited ${f.model.usedRecords.join(', ') || 'nothing'}`,
      );
    }
  }
  return lines.join('\n');
}
