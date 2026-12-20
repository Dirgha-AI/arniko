/**
 * VEX out, in the shape a CycloneDX pipeline already reads.
 *
 * `consume.ts` accepts CycloneDX VEX, so Arniko can read a document it could
 * not write. This module closes that gap: the same six states, the same
 * evidence, in a BOM with a `vulnerabilities` array. CycloneDX 1.6 is the
 * version `compliance/sbom` already writes and the one whose published schema
 * the test validates against when the dev dependency ships it.
 *
 * The mapping is the product's own honesty, written down:
 *
 * | state          | analysis.state          | why                                                          |
 * | -------------- | ----------------------- | ------------------------------------------------------------ |
 * | exploitable    | exploitable             | a proof ran, so the product is affected                      |
 * | reachable      | exploitable             | a path from an entry point reaches the sink                  |
 * | present        | exploitable             | reported, and nothing has contradicted it                    |
 * | unknown        | in_triage               | an absence of an answer, not a denial                        |
 * | unreachable    | not_affected            | justification `code_not_reachable`                            |
 * | not_applicable | not_affected            | the excluding rule is named in `analysis.detail`               |
 *
 * `present` maps to `exploitable` for the same reason it maps to `affected` in
 * OpenVEX: the contract's `present` means a scanner reported it and nothing has
 * refuted it. `unknown` is the one state that is an absence of an answer, and
 * `in_triage` is CycloneDX's word for exactly that.
 */

import { createHash } from 'node:crypto';
import type { ContractDocument, ContractFinding, FindingSuppression } from '../contract/types.js';
import { EmptyVexError, vulnerabilityName, type EmitVexOptions } from './emit.js';

/** The CycloneDX version Arniko's SBOM writer also emits. */
export const CYCLONEDX_VEX_SPEC_VERSION = '1.6';

/** `analysis.state`, restricted to the values this mapping can produce. */
export type CycloneDxAnalysisState = 'exploitable' | 'in_triage' | 'not_affected' | 'resolved' | 'false_positive';

/** The machine-readable justification CycloneDX defines for `not_affected`. */
export type CycloneDxJustification =
  | 'code_not_present'
  | 'code_not_reachable'
  | 'requires_configuration'
  | 'requires_dependency'
  | 'requires_environment'
  | 'protected_by_compiler'
  | 'protected_at_runtime'
  | 'protected_at_perimeter'
  | 'protected_by_mitigating_control';

/** The actions CycloneDX defines for an analysis. */
export type CycloneDxResponse = 'can_not_fix' | 'will_not_fix' | 'update' | 'rollback' | 'workaround_available';

export interface CycloneDxAnalysis {
  state: CycloneDxAnalysisState;
  justification?: CycloneDxJustification;
  response?: CycloneDxResponse[];
  detail?: string;
}

export interface CycloneDxAffect {
  /** A `bom-ref` of a component in this document. */
  ref: string;
}

export interface CycloneDxVulnerability {
  'bom-ref': string;
  id: string;
  source: { name: string };
  affects: CycloneDxAffect[];
  analysis: CycloneDxAnalysis;
}

export interface CycloneDxComponent {
  type: 'application';
  'bom-ref': string;
  name: string;
  purl?: string;
}

export interface CycloneDxTool {
  type: 'application';
  name: string;
  version: string;
}

export interface CycloneDxVexDocument {
  bomFormat: 'CycloneDX';
  specVersion: string;
  serialNumber: string;
  version: number;
  metadata: {
    timestamp: string;
    tools: { components: CycloneDxTool[] };
  };
  components: CycloneDxComponent[];
  vulnerabilities: CycloneDxVulnerability[];
}

/**
 * A version-5-shaped UUID for the document's serial number, derived from the
 * scan id with SHA-256.
 *
 * The serial is the identity a reader uses to tell one document from another,
 * so it may never be random: the same scan emitted twice must produce the same
 * serial, and a different scan must not collide with it. A version 5 UUID is
 * normally SHA-1 over a namespace and a name; this one is SHA-256 over the scan
 * id, with the version and variant bits set the way RFC 4122 requires, so the
 * result is a well-formed UUID that any reader accepts. The formatting is local
 * because a UUID library for twelve characters of slicing is a dependency that
 * earns nothing.
 */
function serialNumberFor(scanId: string): string {
  const hex = createHash('sha256').update(scanId).digest('hex');
  const variant = ((Number.parseInt(hex.slice(16, 18), 16) & 0x3f) | 0x80).toString(16).padStart(2, '0');
  return `urn:uuid:${hex.slice(0, 8)}-${hex.slice(8, 12)}-5${hex.slice(13, 16)}-${variant}${hex.slice(18, 20)}-${hex.slice(20, 32)}`;
}

interface ProductRef {
  /** The `bom-ref` every `affects` entry names. */
  ref: string;
  component: CycloneDxComponent;
}

function productFor(options: EmitVexOptions): ProductRef {
  if (options.product.purl) {
    return {
      ref: options.product.purl,
      component: {
        type: 'application',
        'bom-ref': options.product.purl,
        name: 'arniko-target',
        purl: options.product.purl,
      },
    };
  }
  if (options.product.id) {
    return {
      ref: options.product.id,
      component: { type: 'application', 'bom-ref': options.product.id, name: 'arniko-target' },
    };
  }
  throw new Error(
    'vexToCycloneDx: a product PURL or IRI is required; a statement about no product is not a VEX statement',
  );
}

interface AnalysisDecision {
  state: CycloneDxAnalysisState;
  justification?: CycloneDxJustification;
  impact: string;
}

function decisionFor(finding: ContractFinding): AnalysisDecision {
  switch (finding.state) {
    case 'unreachable':
      return {
        state: 'not_affected',
        justification: 'code_not_reachable',
        impact: `No path from an entry point reaches this code: analysis ${finding.stateSupport.ref} completed and excluded every route.`,
      };
    case 'not_applicable':
      return {
        state: 'not_affected',
        impact: `Excluded by ${finding.stateSupport.ref}.`,
      };
    case 'unknown':
      return {
        state: 'in_triage',
        impact: `Not analysed: ${finding.stateSupport.ref}. This is an absence of an answer, not a denial.`,
      };
    default:
      return {
        state: 'exploitable',
        impact:
          finding.state === 'exploitable'
            ? `Demonstrated with executable proof ${finding.stateSupport.ref}.`
            : finding.state === 'reachable'
              ? `A path from an entry point reaches this code (${finding.stateSupport.ref}).`
              : `Reported by ${finding.scanner}, and nothing in this run refuted it.`,
      };
  }
}

function suppressionNote(suppression: FindingSuppression): string {
  const expiry = suppression.expires ? `, expires ${suppression.expires.slice(0, 10)}` : '';
  return `Excluded by ${suppression.kind} ${suppression.source} on ${suppression.recordedAt.slice(0, 10)}${expiry}: ${suppression.reason}`;
}

/**
 * The one prose field CycloneDX gives an analysis: what the state rests on,
 * then any recorded exclusion, then the remedy. An auditor reading `exploitable`
 * for a finding the team accepted months ago would draw the wrong conclusion
 * from a document that leaves the acceptance out.
 */
function detailFor(finding: ContractFinding, impact: string): string {
  const parts = [impact];
  if (finding.suppression) parts.push(suppressionNote(finding.suppression));
  if (finding.remediation) parts.push(`Remediation: ${finding.remediation}`);
  return parts.join(' ');
}

/**
 * One CycloneDX VEX document for a run. Throws `EmptyVexError` for a run with
 * no findings, exactly as the OpenVEX writer does: a document whose
 * `vulnerabilities` array is empty says nothing while looking authoritative.
 */
export function vexToCycloneDx(document: ContractDocument, options: EmitVexOptions): CycloneDxVexDocument {
  if (document.findings.length === 0) throw new EmptyVexError();
  const now = (options.now ?? new Date()).toISOString();
  const product = productFor(options);

  return {
    bomFormat: 'CycloneDX',
    specVersion: CYCLONEDX_VEX_SPEC_VERSION,
    serialNumber: serialNumberFor(document.scan.id),
    // One document per scan, never revised in place: the serial already
    // identifies the scan, so a revision counter would have nothing to count.
    version: 1,
    metadata: {
      timestamp: now,
      tools: {
        components: [{ type: 'application', name: 'arniko', version: document.engine.version }],
      },
    },
    components: [product.component],
    vulnerabilities: document.findings.map((finding, index) => {
      const decision = decisionFor(finding);
      const analysis: CycloneDxAnalysis = {
        state: decision.state,
        detail: detailFor(finding, decision.impact),
      };
      if (decision.justification) analysis.justification = decision.justification;
      return {
        'bom-ref': `urn:arniko:vex:${encodeURIComponent(document.scan.id)}/vulnerability-${index + 1}`,
        id: vulnerabilityName(finding),
        source: { name: 'arniko' },
        affects: [{ ref: product.ref }],
        analysis,
      };
    }),
  };
}

export function serializeCycloneDxVex(document: CycloneDxVexDocument): string {
  return `${JSON.stringify(document, null, 2)}\n`;
}
