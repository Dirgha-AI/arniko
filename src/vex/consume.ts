/**
 * Reading VEX: the documents a supplier or an auditor hands us.
 *
 * Three shapes are accepted, because they are the three that reach a customer
 * pipeline:
 *
 * - **OpenVEX** (`@context` on the openvex.dev namespace). One statement per
 *   vulnerability, with a status and, for `not_affected`, a justification.
 * - **CycloneDX** (a BOM carrying a `vulnerabilities` array, each with an
 *   `analysis.state`).
 * - **Arniko's own CSAF 2.0 attestation**, as `generateVexAttestation` writes it:
 *   signed, with `vex_statements`.
 *
 * A full CSAF 2.0 advisory is refused rather than half-read. Its statements live
 * in `product_status` keyed by product ids that only `product_tree` resolves, and
 * applying a statement to the wrong product would mark a real finding as not
 * affected. The refusal names what is missing.
 *
 * This module reads. It does not decide which findings a statement covers, and
 * it never changes a finding: `contract/suppress.ts` does both, and only for the
 * states a VEX assertion can overturn.
 */

export type VexStatus = 'not_affected' | 'affected' | 'fixed' | 'under_investigation';

export type VexDocumentFormat = 'openvex' | 'cyclonedx' | 'arniko-csaf';

/** One assertion, flattened out of whichever document carried it. */
export interface VexStatement {
  /** `<format>:<document id>/<index>`, so a reader can find the sentence in the file. */
  source: string;
  /** Every identifier the statement uses for the vulnerability: its name and any aliases. */
  vulnerabilityIds: string[];
  status: VexStatus;
  /** The machine-readable justification, in the document's own vocabulary. */
  justification: string | null;
  /** The document's prose for why, when it gives one. */
  note: string | null;
  /** Product PURLs or bom-refs the statement names. Empty means it restricts nothing. */
  products: string[];
  /** The statement's own timestamp, when it has one. */
  timestamp: string | null;
}

export interface VexReading {
  format: VexDocumentFormat;
  path: string;
  documentId: string | null;
  author: string | null;
  timestamp: string | null;
  statements: VexStatement[];
  /** What the reader refused to take at face value, in sentences a user can act on. */
  issues: string[];
}

/** A VEX document a reader cannot use at all. */
export class VexDocumentError extends Error {
  readonly issues: string[];

  constructor(path: string, issues: string[]) {
    super(`the VEX document at ${path} cannot be read:\n- ${issues.join('\n- ')}`);
    this.name = 'VexDocumentError';
    this.issues = issues;
  }
}

const OPENVEX_CONTEXT = 'openvex.dev';

const STATUSES: readonly string[] = ['not_affected', 'affected', 'fixed', 'under_investigation'];

function asRecord(value: unknown): Record<string, unknown> | null {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function asArray(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

function asString(value: unknown): string | null {
  return typeof value === 'string' && value.length > 0 ? value : null;
}

function statusOf(value: unknown): VexStatus | null {
  return typeof value === 'string' && STATUSES.includes(value) ? (value as VexStatus) : null;
}

/**
 * CycloneDX names the same four verdicts differently in `analysis.state`.
 *
 * The OpenVEX names are accepted too, because a BOM may carry a status it copied
 * from an OpenVEX document; everything else is unrecognised rather than guessed.
 */
const CYCLONEDX_STATES: Record<string, VexStatus> = {
  in_triage: 'under_investigation',
  exploitable: 'affected',
  false_positive: 'not_affected',
  not_affected: 'not_affected',
  resolved: 'fixed',
  resolved_with_pedigree: 'fixed',
};

function cyclonedxStatusOf(value: unknown): VexStatus | null {
  if (typeof value !== 'string') return null;
  const key = value.trim().toLowerCase();
  if (Object.hasOwn(CYCLONEDX_STATES, key)) return CYCLONEDX_STATES[key] ?? null;
  return statusOf(key);
}

function productIds(value: unknown): string[] {
  const ids: string[] = [];
  for (const entry of asArray(value)) {
    const record = asRecord(entry);
    if (!record) continue;
    const purl = asRecord(record.identifiers)?.purl;
    const id = asString(purl) ?? asString(record['@id']) ?? asString(record.ref);
    if (id) ids.push(id);
  }
  return ids;
}

function readOpenvex(source: Record<string, unknown>, path: string, format: VexDocumentFormat): VexReading {
  const documentId = asString(source['@id']);
  const document = documentId ?? path;
  const statements: VexStatement[] = [];
  const issues: string[] = [];

  for (const [index, value] of asArray(source.statements).entries()) {
    const statement = asRecord(value);
    if (!statement) {
      issues.push(`statement ${index} is not an object`);
      continue;
    }
    const vulnerability = asRecord(statement.vulnerability);
    const name = asString(vulnerability?.name);
    const status = statusOf(statement.status);
    if (!name) {
      issues.push(`statement ${index} names no vulnerability, so it can match nothing here`);
      continue;
    }
    if (!status) {
      issues.push(`statement ${index} for ${name} has no recognised status`);
      continue;
    }
    const aliases = asArray(vulnerability?.aliases).filter((alias): alias is string => typeof alias === 'string');
    const note =
      asString(statement.impact_statement) ??
      asString(statement.action_statement) ??
      asString(statement.status_notes);
    statements.push({
      source: `${format}:${document}/${index}`,
      vulnerabilityIds: [name, ...aliases],
      status,
      justification: asString(statement.justification),
      note,
      products: productIds(statement.products),
      timestamp: asString(statement.timestamp) ?? asString(source.timestamp),
    });
  }

  if (statements.length === 0) {
    throw new VexDocumentError(path, [
      issues.length > 0
        ? `no statement in it could be read: ${issues.join('; ')}`
        : 'it carries no statements, so it asserts nothing about any product',
    ]);
  }

  return {
    format,
    path,
    documentId,
    author: asString(source.author),
    timestamp: asString(source.timestamp),
    statements,
    issues,
  };
}

function readCyclonedx(source: Record<string, unknown>, path: string): VexReading {
  const documentId = asString(source.serialNumber);
  const document = documentId ?? path;
  const purlsByRef = new Map<string, string>();
  for (const component of asArray(source.components)) {
    const record = asRecord(component);
    const ref = asString(record?.['bom-ref']);
    const purl = asString(record?.purl);
    if (ref && purl) purlsByRef.set(ref, purl);
  }

  const statements: VexStatement[] = [];
  const issues: string[] = [];
  for (const [index, value] of asArray(source.vulnerabilities).entries()) {
    const vulnerability = asRecord(value);
    const id = asString(vulnerability?.id);
    const analysis = asRecord(vulnerability?.analysis);
    const status = cyclonedxStatusOf(analysis?.state);
    if (!id) {
      issues.push(`vulnerability ${index} has no id, so it can match nothing here`);
      continue;
    }
    if (!status) {
      // A CycloneDX BOM may list a vulnerability without an analysis at all.
      // That is a list of what is present, not a VEX statement about it.
      issues.push(`vulnerability ${index} (${id}) carries no analysis.state, so it asserts nothing about exploitability`);
      continue;
    }
    const affects = asArray(vulnerability?.affects)
      .map((entry) => asString(asRecord(entry)?.ref))
      .filter((ref): ref is string => Boolean(ref))
      .map((ref) => purlsByRef.get(ref) ?? ref);
    statements.push({
      source: `cyclonedx:${document}/${index}`,
      vulnerabilityIds: [id],
      status,
      justification: asString(analysis?.justification),
      note: asString(analysis?.detail),
      products: affects,
      timestamp: asString(analysis?.timestamp) ?? asString(source.metadata && asRecord(source.metadata)?.timestamp),
    });
  }

  if (statements.length === 0) {
    throw new VexDocumentError(path, [
      issues.length > 0
        ? `no vulnerability in it carries an analysis state that could be read: ${issues.join('; ')}`
        : 'it carries no vulnerabilities, so it asserts nothing about any product',
    ]);
  }

  return {
    format: 'cyclonedx',
    path,
    documentId,
    author: null,
    timestamp: asString(asRecord(source.metadata)?.timestamp),
    statements,
    issues,
  };
}

/** The `vex_statements` shape Arniko's signed attestation carries. */
function readArnikoCsaf(source: Record<string, unknown>, path: string): VexReading {
  const documentId = `${asString(source.project_name) ?? 'project'}@${asString(source.project_version) ?? 'unknown'}`;
  const statements: VexStatement[] = [];
  const issues: string[] = [];
  for (const [index, value] of asArray(source.vex_statements).entries()) {
    const statement = asRecord(value);
    const vulnerability = asString(statement?.vulnerability_id);
    const status = statusOf(statement?.status);
    if (!vulnerability || !status) {
      issues.push(`statement ${index} lacks a vulnerability id or a recognised status`);
      continue;
    }
    statements.push({
      source: `arniko-csaf:${documentId}/${index}`,
      vulnerabilityIds: [vulnerability],
      status,
      justification: asString(statement?.justification),
      note: asString(statement?.remediation_detail),
      products: asString(statement?.product_purl) ? [asString(statement?.product_purl) as string] : [],
      timestamp: null,
    });
  }
  if (statements.length === 0) {
    throw new VexDocumentError(path, [
      issues.length > 0
        ? `no statement in it could be read: ${issues.join('; ')}`
        : 'it carries no statements, so it asserts nothing about any project',
    ]);
  }

  return {
    format: 'arniko-csaf',
    path,
    documentId,
    author: asString(source.project_name),
    timestamp: null,
    statements,
    issues,
  };
}

/**
 * Reads one VEX document. Throws `VexDocumentError` when the shape is not one of
 * the three, rather than returning an empty reading that suppresses nothing and
 * looks like a document with no useful statements.
 */
export function readVexDocument(text: string, path = 'vex.json'): VexReading {
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch (error) {
    throw new VexDocumentError(path, [`not JSON: ${(error as Error).message}`]);
  }
  const source = asRecord(raw);
  if (!source) throw new VexDocumentError(path, ['the document is not a JSON object']);

  if (asString(source['@context'])?.includes(OPENVEX_CONTEXT)) return readOpenvex(source, path, 'openvex');
  // Arniko's own attestation carries `vex_statements` next to `csaf_version`.
  if (source.csaf_version !== undefined && Array.isArray(source.vex_statements)) {
    return readArnikoCsaf(source, path);
  }
  if (asString(source.bomFormat) === 'CycloneDX') {
    return readCyclonedx(source, path);
  }
  if (source.csaf_version !== undefined || source.document !== undefined) {
    throw new VexDocumentError(path, [
      'this is a CSAF 2.0 advisory, and its product_status entries are keyed by product ids that only product_tree resolves. ' +
        'Reading it without that resolution could mark a real finding as not affected, so Arniko refuses it. ' +
        'Convert it to OpenVEX or CycloneDX VEX, or supply the attestation Arniko signs.',
    ]);
  }
  if (Array.isArray(source.vulnerabilities)) return readCyclonedx(source, path);
  throw new VexDocumentError(path, [
    'no OpenVEX @context, no CycloneDX bomFormat and vulnerabilities, and no Arniko attestation were found',
  ]);
}
