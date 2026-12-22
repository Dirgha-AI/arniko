/**
 * VEX out: the six states as a document an auditor reads.
 *
 * OpenVEX 0.2.0, because it is the shape with a published schema that carries a
 * justification, and because the alternative paths cost more than they win:
 * CycloneDX VEX needs a whole BOM around the statements, and a signed CSAF
 * attestation needs the native engine, which `arniko vex --sign` still uses when
 * the addon is built.
 *
 * The mapping is the product's own honesty, written down:
 *
 * | state          | OpenVEX status      | why                                              |
 * | -------------- | ------------------- | ------------------------------------------------ |
 * | exploitable    | affected            | a proof ran, so the product is affected          |
 * | reachable      | affected            | a path from an entry point reaches the sink      |
 * | present        | affected            | reported, and nothing has contradicted it        |
 * | unknown        | under_investigation | the analysis did not finish; that is not a denial |
 * | unreachable    | not_affected        | `vulnerable_code_not_in_execute_path`            |
 * | not_applicable | not_affected        | the excluding rule is named in the impact text    |
 *
 * `present` maps to `affected` rather than to `under_investigation` because the
 * contract's `present` means a scanner reported it and nothing has refuted it:
 * the honest VEX statement for that is that the product is affected as far as
 * this run knows, with the evidence named in the statement. `unknown` is the one
 * state that is an absence of an answer.
 */

import type { ContractDocument, ContractFinding } from '../contract/types.js';

export interface OpenVexComponent {
  '@id'?: string;
  identifiers?: { purl?: string };
}

export interface OpenVexStatement {
  '@id'?: string;
  vulnerability: { name: string; aliases?: string[] };
  products: OpenVexComponent[];
  status: 'not_affected' | 'affected' | 'fixed' | 'under_investigation';
  justification?: string;
  impact_statement?: string;
  action_statement?: string;
  status_notes?: string;
  timestamp?: string;
}

export interface OpenVexDocument {
  '@context': string;
  '@id': string;
  author: string;
  role?: string;
  timestamp: string;
  version: number;
  tooling?: string;
  statements: OpenVexStatement[];
}

export const OPENVEX_CONTEXT = 'https://openvex.dev/ns/v0.2.0';

/**
 * The shapes `--emit-vex` can write: the OpenVEX document above, and the
 * CycloneDX one in `cyclonedx.ts`. The CLI and its completion both read this
 * list, so a format added here is offered and parsed together.
 */
export const VEX_FORMATS = ['openvex', 'cyclonedx'] as const;
export type VexFormat = (typeof VEX_FORMATS)[number];

export function isVexFormat(value: string | undefined): value is VexFormat {
  return value !== undefined && (VEX_FORMATS as readonly string[]).includes(value);
}

export interface EmitVexOptions {
  /** The product the statements are about: a PURL, or an IRI naming the artifact. */
  product: { purl?: string; id?: string };
  /** The document's IRI. Defaults to a per-scan URN derived from the scan id. */
  documentId?: string;
  author?: string;
  role?: string;
  version?: number;
  now?: Date;
}

/** Thrown when there is nothing a VEX document could honestly assert. */
export class EmptyVexError extends Error {
  constructor() {
    super(
      'this run has no findings, so a VEX document would assert nothing. Nothing was written: a document that states no position is worse than no document.',
    );
    this.name = 'EmptyVexError';
  }
}

/**
 * The identifier an auditor searches for: a CVE or GHSA when the finding has
 * one. Shared with the CycloneDX writer so the two documents name the same
 * vulnerability the same way.
 */
export function vulnerabilityName(finding: ContractFinding): string {
  for (const text of [finding.rule ?? '', finding.title, finding.message]) {
    const match = /\b(CVE-\d{4}-\d{4,}|GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4})\b/i.exec(text);
    if (match) return (match[1] as string).toUpperCase();
  }
  return finding.rule ?? finding.cwe ?? `${finding.scanner}-${finding.id}`;
}

function aliasesFor(finding: ContractFinding, name: string): string[] {
  const aliases = new Set<string>();
  if (finding.rule && finding.rule.toUpperCase() !== name) aliases.add(finding.rule);
  if (finding.cwe && finding.cwe.toUpperCase() !== name) aliases.add(finding.cwe);
  return [...aliases];
}

function statusFor(finding: ContractFinding): Pick<OpenVexStatement, 'status' | 'justification' | 'impact_statement'> {
  switch (finding.state) {
    case 'unreachable':
      return {
        status: 'not_affected',
        justification: 'vulnerable_code_not_in_execute_path',
        impact_statement: `No path from an entry point reaches this code: analysis ${finding.stateSupport.ref} completed and excluded every route.`,
      };
    case 'not_applicable':
      return {
        status: 'not_affected',
        impact_statement: `Excluded by ${finding.stateSupport.ref}.`,
      };
    case 'unknown':
      return {
        status: 'under_investigation',
        impact_statement: `Not analysed: ${finding.stateSupport.ref}. This is an absence of an answer, not a denial.`,
      };
    default:
      return {
        status: 'affected',
        impact_statement:
          finding.state === 'exploitable'
            ? `Demonstrated with executable proof ${finding.stateSupport.ref}.`
            : finding.state === 'reachable'
              ? `A path from an entry point reaches this code (${finding.stateSupport.ref}).`
              : `Reported by ${finding.scanner}, and nothing in this run refuted it.`,
      };
  }
}

function productFor(options: EmitVexOptions): OpenVexComponent {
  if (options.product.purl) return { identifiers: { purl: options.product.purl } };
  if (options.product.id) return { '@id': options.product.id };
  throw new Error('emitVex: a product PURL or IRI is required; a statement about no product is not a VEX statement');
}

/**
 * One OpenVEX document for a run. Throws `EmptyVexError` for a run with no
 * findings, rather than writing a document whose `statements` array is empty and
 * which therefore says nothing while looking authoritative.
 */
export function vexFromContract(document: ContractDocument, options: EmitVexOptions): OpenVexDocument {
  if (document.findings.length === 0) throw new EmptyVexError();
  const now = (options.now ?? new Date()).toISOString();
  const product = productFor(options);
  // A URN rather than a URL: OpenVEX wants an IRI, and a URL under a host that
  // does not resolve would put a dead link inside a document a customer keeps.
  const documentId = options.documentId ?? `urn:arniko:vex:${encodeURIComponent(document.scan.id)}`;

  const statements: OpenVexStatement[] = document.findings.map((finding, index) => {
    const name = vulnerabilityName(finding);
    const aliases = aliasesFor(finding, name);
    const status = statusFor(finding);
    const statement: OpenVexStatement = {
      // A path segment rather than a fragment: the OpenVEX schema states `iri`,
      // and the strict IRI check in the validator set used here refuses a
      // fragment, so a document that has to validate against the published
      // schema cannot use one.
      '@id': `${documentId.replace(/\/$/, '')}/statement-${index + 1}`,
      vulnerability: aliases.length > 0 ? { name, aliases } : { name },
      products: [product],
      status: status.status,
      timestamp: now,
    };
    if (status.justification) statement.justification = status.justification;
    if (status.impact_statement) statement.impact_statement = status.impact_statement;
    // An exclusion somebody recorded is part of what this document asserts: an
    // auditor reading `affected` for a finding the team accepted four months ago
    // would draw the wrong conclusion from a document that does not say so.
    if (finding.suppression) {
      const record = finding.suppression;
      const expiry = record.expires ? `, expires ${record.expires.slice(0, 10)}` : '';
      statement.status_notes = `Excluded by ${record.kind} ${record.source} on ${record.recordedAt.slice(0, 10)}${expiry}: ${record.reason}`;
    }
    if (finding.remediation) statement.action_statement = finding.remediation;
    else if (status.status === 'affected') {
      // The schema requires an action for an affected statement, and "affected"
      // without a next step is a dead end for the reader holding the document.
      statement.action_statement = finding.location
        ? `Review and fix the finding at ${finding.location.file}${
            finding.location.line === null ? '' : `:${finding.location.line}`
          }.`
        : 'Review and fix the finding; this run did not record a remediation.';
    } else if (!statement.status_notes && finding.location) {
      statement.status_notes = `${finding.title} at ${finding.location.file}${
        finding.location.line === null ? '' : `:${finding.location.line}`
      }`;
    }
    return statement;
  });

  return {
    '@context': OPENVEX_CONTEXT,
    '@id': documentId,
    author: options.author ?? 'arniko',
    ...(options.role ? { role: options.role } : {}),
    timestamp: now,
    version: options.version ?? 1,
    tooling: `arniko ${document.engine.version} (${document.schema})`,
    statements,
  };
}

export function serializeVexDocument(document: OpenVexDocument): string {
  return `${JSON.stringify(document, null, 2)}\n`;
}
