/**
 * Brama: what a finding means in a bank.
 *
 * The same order of operations as Rama, applied to a bank's estate rather than
 * an operator's. Rules decide from named record fields, every field the rule
 * read is copied into the verdict's evidence, and a repository the graph does
 * not hold gets no class at all.
 *
 * The one place Brama differs from Rama is what a boundary means. An energy
 * boundary is a network segment. A banking boundary is a link in a transaction:
 * the card data going into an authorisation, the authorisation going into
 * clearing, the message crossing to another institution. A weakness on one of
 * those links is what the class names, which is why `trust_boundary` carries
 * most of the weight in the rule table.
 *
 * Brama never widens a claim. `banking-context-only` means the graph knows the
 * repository and nothing further follows from this finding; a null class with a
 * reason means Brama has no basis to say anything.
 */

import { CONTROLS, type ControlKey } from './banking-controls.js';
import { familyOf, type CweFamily } from './rama.js';
import type {
  ControlReference,
  EnergyRepoRecord,
  FindingInput,
  ImpactConfidence,
  ImpactEvidence,
} from './types.js';

/**
 * Brama's verdict. The same evidence and controls as an energy verdict, with
 * the banking class set, so a banking verdict cannot be mistaken for an energy
 * one by its type.
 */
export interface BankingVerdict {
  impactClass: BankingImpactClass | null;
  confidence: ImpactConfidence | null;
  rule: string | null;
  evidence: ImpactEvidence[];
  controls: ControlReference[];
  undeterminedReason: string | null;
  model: null;
}

/** The rule set's version. A change to any rule moves this string. */
export const BRAMA_VERSION = 'brama/1';

/** Closed set. A class outside this list is not a Brama verdict. */
export const BANKING_IMPACT_CLASSES = [
  'payment-authorisation-integrity',
  'clearing-and-settlement-integrity',
  'cardholder-data-exposure',
  'core-ledger-integrity',
  'market-order-integrity',
  'interbank-message-integrity',
  'open-banking-consent-bypass',
  'sanctions-screening-integrity',
  'customer-data-exposure',
  'financial-service-availability',
  'supply-chain-into-payments',
  'banking-context-only',
] as const;

export type BankingImpactClass = (typeof BANKING_IMPACT_CLASSES)[number];

/** Weakness families that let an attacker act, rather than merely read. */
const ACTION_FAMILIES = new Set<CweFamily>(['code-execution', 'authentication']);

/** Boundaries whose failure stops money moving. */
const MOVEMENT_BOUNDARIES = new Set([
  'authorisation-path',
  'clearing-and-settlement',
  'core-ledger',
  'interbank-messaging',
  'open-banking-edge',
]);

/** Which control keys a class points at. Evidence for a discussion, not a certification. */
const CONTROLS_BY_CLASS: Record<BankingImpactClass, readonly ControlKey[]> = {
  'payment-authorisation-integrity': ['pci-6.2.4', 'pci-6.3.2', 'soc2-cc8.1', 'psd2-art97'],
  'clearing-and-settlement-integrity': ['iso20022-pacs008', 'iso20022-camt', 'soc2-cc7.2', 'swift-csp-detect'],
  'cardholder-data-exposure': ['pci-3.5.1.2', 'pci-4.2.1', 'pci-6.4.1', 'soc2-cc6.1'],
  'core-ledger-integrity': ['iso20022-camt', 'soc2-cc7.2', 'soc2-cc8.1'],
  'market-order-integrity': ['soc2-cc7.1', 'soc2-cc8.1'],
  'interbank-message-integrity': ['iso20022-pacs009', 'swift-csp-attack-surface', 'soc2-cc6.6'],
  'open-banking-consent-bypass': ['obie-rw-v4', 'fapi-2', 'psd2-art97', 'fdx-api'],
  'sanctions-screening-integrity': ['swift-csp-detect', 'soc2-cc7.1'],
  'customer-data-exposure': ['soc2-cc6.1', 'soc2-cc6.6', 'pci-4.2.1'],
  'financial-service-availability': ['soc2-a1.2', 'swift-csp-segregate'],
  'supply-chain-into-payments': ['pci-6.3.2', 'soc2-cc8.1', 'swift-csp-attack-surface'],
  'banking-context-only': [],
};

const CONFIDENCE_ORDER: Record<ImpactConfidence, number> = { high: 3, medium: 2, low: 1 };

function lowerConfidence(a: ImpactConfidence, b: ImpactConfidence): ImpactConfidence {
  return CONFIDENCE_ORDER[a] <= CONFIDENCE_ORDER[b] ? a : b;
}

function recordEvidence(
  record: EnergyRepoRecord,
  field: keyof EnergyRepoRecord & string,
): ImpactEvidence {
  const concluded = record[field] as unknown as { value: unknown; basis: string; source: string | null };
  return {
    kind: 'graph-record',
    ref: record.id,
    field,
    value: String(concluded.value),
    basis: concluded.basis,
    source: concluded.source,
    note: `${field} as the graph records it for ${record.id}`,
  };
}

function labelEvidence(record: EnergyRepoRecord, field: string, value: string, note: string): ImpactEvidence {
  return { kind: 'corpus-label', ref: record.id, field, value, basis: 'direct', source: record.url, note };
}

function findingEvidence(finding: FindingInput, field: string, value: string, note: string): ImpactEvidence {
  return {
    kind: 'finding',
    ref: finding.id,
    field,
    value,
    basis: 'measured',
    source: null,
    note,
  };
}

function controlsFor(impact: BankingImpactClass): ControlReference[] {
  return CONTROLS_BY_CLASS[impact].map((key) => {
    const control = CONTROLS[key];
    return { key, ref: control.ref, source: control.source };
  });
}

/** A verdict that decided nothing, with the reason. */
export function undetermined(reason: string, evidence: ImpactEvidence[] = []): BankingVerdict {
  return {
    impactClass: null,
    confidence: null,
    rule: null,
    evidence,
    controls: [],
    undeterminedReason: reason,
    model: null,
  };
}

interface Decided {
  impact: BankingImpactClass;
  rule: string;
  because: string;
  evidence: ImpactEvidence[];
}

/**
 * The rule table, in evaluation order. The first rule whose condition holds
 * decides.
 */
function decide(finding: FindingInput, record: EnergyRepoRecord, family: CweFamily | null): Decided | null {
  const deployment = record.operator_deployed.value;
  const boundary = record.trust_boundary.value;
  const layer = record.layer;
  const base = [recordEvidence(record, 'operator_deployed'), recordEvidence(record, 'trust_boundary')];
  const weakness = findingEvidence(finding, 'cwe', String(finding.cwe), `weakness family ${family}`);
  const acted = family !== null && ACTION_FAMILIES.has(family);
  const read = family === 'disclosure';

  if (deployment === 'no') {
    return {
      impact: 'banking-context-only',
      rule: `${BRAMA_VERSION}#B1`,
      because: 'The graph records that no bank, PSP or exchange deploys this project, so nothing operational follows.',
      evidence: base,
    };
  }
  if (deployment === 'unknown') {
    return {
      impact: 'banking-context-only',
      rule: `${BRAMA_VERSION}#B2`,
      because: 'The graph cannot establish that a financial institution deploys this project, so no operational consequence is claimed.',
      evidence: base,
    };
  }

  if (boundary === 'cardholder-data-environment' && (acted || read)) {
    return {
      impact: 'cardholder-data-exposure',
      rule: `${BRAMA_VERSION}#B3`,
      because: `The project handles data inside the cardholder data environment, so a ${family} weakness reaches account data the PCI standard protects.`,
      evidence: [...base, labelEvidence(record, 'layer', layer, 'the layer the project runs in'), weakness],
    };
  }

  if (boundary === 'authorisation-path' && acted) {
    return {
      impact: 'payment-authorisation-integrity',
      rule: `${BRAMA_VERSION}#B4`,
      because: `A ${family} weakness on the authorisation path can change, replay or bypass a payment authorisation.`,
      evidence: [...base, labelEvidence(record, 'layer', layer, 'the layer the project runs in'), weakness],
    };
  }

  if (boundary === 'clearing-and-settlement' && acted) {
    return {
      impact: 'clearing-and-settlement-integrity',
      rule: `${BRAMA_VERSION}#B5`,
      because: `A ${family} weakness in clearing or settlement software can change what is settled or what reconciles.`,
      evidence: [...base, labelEvidence(record, 'layer', layer, 'the layer the project runs in'), weakness],
    };
  }

  if (boundary === 'core-ledger' && acted) {
    return {
      impact: 'core-ledger-integrity',
      rule: `${BRAMA_VERSION}#B6`,
      because: `A ${family} weakness in ledger software can write or reverse a posting the bank cannot distinguish from a real one.`,
      evidence: [...base, labelEvidence(record, 'layer', layer, 'the layer the project runs in'), weakness],
    };
  }

  if (boundary === 'market-connectivity' && acted) {
    return {
      impact: 'market-order-integrity',
      rule: `${BRAMA_VERSION}#B7`,
      because: `A ${family} weakness on the link to a venue or broker can change, replay or suppress an order.`,
      evidence: [...base, labelEvidence(record, 'layer', layer, 'the layer the project runs in'), weakness],
    };
  }

  if (boundary === 'interbank-messaging' && acted) {
    return {
      impact: 'interbank-message-integrity',
      rule: `${BRAMA_VERSION}#B8`,
      because: `A ${family} weakness in messaging software that faces another institution can change a message the counterparty acts on.`,
      evidence: [...base, labelEvidence(record, 'layer', layer, 'the layer the project runs in'), weakness],
    };
  }

  if (boundary === 'open-banking-edge' && (acted || read)) {
    return {
      impact: 'open-banking-consent-bypass',
      rule: `${BRAMA_VERSION}#B9`,
      because: `The project sits on the open banking edge, where a ${family} weakness can reach data a customer consented to share with a named third party and no one else.`,
      evidence: [...base, labelEvidence(record, 'layer', layer, 'the layer the project runs in'), weakness],
    };
  }

  if (layer === 'risk-and-compliance' && acted) {
    return {
      impact: 'sanctions-screening-integrity',
      rule: `${BRAMA_VERSION}#B10`,
      because: `A ${family} weakness in a screening or fraud component can let a payment clear that the control should have stopped.`,
      evidence: [...base, labelEvidence(record, 'layer', layer, 'the layer the project runs in'), weakness],
    };
  }

  if (family === 'supply-chain') {
    return {
      impact: 'supply-chain-into-payments',
      rule: `${BRAMA_VERSION}#B11`,
      because: 'A dependency or build-path weakness reaches the bank through its own build, with no network path required.',
      evidence: [
        ...base,
        record.dependencies
          ? {
              kind: 'graph-record' as const,
              ref: record.id,
              field: 'dependencies',
              value: `${record.dependencies.count} entries from ${record.dependencies.file}`,
              basis: 'direct',
              source: record.dependencies.file,
              note: 'the dependency set the graph read from this repository',
            }
          : {
              kind: 'graph-record' as const,
              ref: record.id,
              field: 'dependencies',
              value: 'none recorded',
              basis: 'unknown',
              source: null,
              note: 'the graph recorded no dependency set for this repository',
            },
        findingEvidence(finding, 'cwe', String(finding.cwe), 'weakness family supply-chain'),
      ],
    };
  }

  if (read && MOVEMENT_BOUNDARIES.has(boundary)) {
    return {
      impact: 'customer-data-exposure',
      rule: `${BRAMA_VERSION}#B12`,
      because: `A disclosure weakness on the ${boundary} boundary exposes account and payment data outside the institution.`,
      evidence: [...base, labelEvidence(record, 'layer', layer, 'the layer the project runs in'), weakness],
    };
  }

  if (family === 'availability' && MOVEMENT_BOUNDARIES.has(boundary)) {
    return {
      impact: 'financial-service-availability',
      rule: `${BRAMA_VERSION}#B13`,
      because: `An availability weakness on the ${boundary} boundary can stop payments or postings for as long as the component is down.`,
      evidence: [...base, weakness],
    };
  }

  if (family) {
    return {
      impact: 'banking-context-only',
      rule: `${BRAMA_VERSION}#B14`,
      because: 'The graph knows this repository and this weakness does not reach a payment, ledger, order or consent consequence.',
      evidence: [...base, weakness],
    };
  }
  return null;
}

/**
 * Derive the confidence for a verdict.
 *
 * High needs a finding state that required execution plus record fields that
 * were read rather than inferred. An inferred field caps at medium, an unknown
 * one at low, and a deployment the graph can only call likely caps at medium.
 */
export function deriveConfidence(
  finding: FindingInput,
  record: EnergyRepoRecord,
  evidence: readonly ImpactEvidence[],
): ImpactConfidence {
  const strongState = finding.state === 'exploitable' || finding.state === 'reachable';
  let confidence: ImpactConfidence = strongState ? 'high' : 'medium';

  for (const item of evidence) {
    if (item.kind !== 'graph-record') continue;
    if (item.basis === 'unknown') confidence = lowerConfidence(confidence, 'low');
    else if (item.basis === 'inferred') confidence = lowerConfidence(confidence, 'medium');
  }
  if (record.operator_deployed.value === 'likely') confidence = lowerConfidence(confidence, 'medium');
  return confidence;
}

/** Decide one finding. Synchronous and deterministic. */
export function evaluate(finding: FindingInput, record: EnergyRepoRecord | null): BankingVerdict {
  if (!record) {
    return undetermined('the repository is not in the banking graph, so no role, boundary or control follows');
  }
  const family = familyOf(finding.cwe);
  const decided = decide(finding, record, family);
  if (!decided) {
    return undetermined(
      finding.cwe
        ? `${finding.cwe} is not a weakness class Brama classifies, so no impact follows from the rules`
        : 'the finding carries no CWE, so no weakness class follows',
      [recordEvidence(record, 'role')],
    );
  }
  return {
    impactClass: decided.impact,
    confidence: deriveConfidence(finding, record, decided.evidence),
    rule: decided.rule,
    evidence: [
      ...decided.evidence,
      findingEvidence(finding, 'state', finding.state, `finding state as ${finding.scanner} reported it`),
    ],
    controls: controlsFor(decided.impact),
    undeterminedReason: null,
    model: null,
  };
}

/** A boundary a caller may ask about, for the doc and for tests. */
export function isMovementBoundary(boundary: string): boolean {
  return MOVEMENT_BOUNDARIES.has(boundary);
}
