/**
 * Rama: what a finding means in an energy environment.
 *
 * Rama is a decision layer, not a model. Its inputs are a finding, the graph
 * record for the repository it was found in, and the labels that record carries
 * (layer, trust boundary, deployment, standards). Its outputs are one impact
 * class from a closed set, a confidence derived by a stated rule, and the
 * evidence each verdict rests on.
 *
 * The order of operations is what makes it honest:
 *
 * 1. Rules decide. Every rule reads named fields off the record and copies them
 *    into the verdict's evidence, so a reader can walk from a verdict to the
 *    field to the file the field was read from.
 * 2. A field that was inferred caps the confidence. Nothing inferred is ever
 *    reported as high confidence.
 * 3. A repository the graph does not hold gets no class at all. It is not
 *    guessed at, and it is not quietly demoted to the generic class.
 * 4. A model is asked only where the rules could not decide, only with the one
 *    record in front of it, and only for an answer that names the records it
 *    used. An answer citing a record it was not shown is discarded.
 *
 * Rama never widens a claim. `energy-context-only` means the graph knows the
 * repository and nothing operational follows from this finding; `undetermined`
 * means Rama has no basis to say anything.
 */

import { createHash } from 'crypto';
import { CONTROLS, type ControlKey } from './controls.js';
import type {
  Basis,
  ControlReference,
  EnergyRepoRecord,
  EscalationAnswer,
  FindingInput,
  ImpactClass,
  ImpactConfidence,
  ImpactEscalator,
  ImpactEvidence,
  ImpactVerdict,
  ModelEscalation,
} from './types.js';

/** The rule set's version. A change here changes verdicts; say so in the digest. */
export const RAMA_VERSION = 'rama/1';

/** Closed set. A class outside this list is not a Rama verdict. */
export const IMPACT_CLASSES: readonly ImpactClass[] = [
  'safety-function-compromise',
  'control-path-compromise',
  'market-settlement-integrity',
  'metering-integrity',
  'regulated-data-exposure',
  'ot-it-boundary-crossing',
  'supply-chain-into-operations',
  'operations-availability',
  'energy-context-only',
];

/**
 * Weakness families, as CWE identifiers grouped for the rules below.
 *
 * The grouping is Rama's own, and it exists so a rule can say "code execution
 * in a component on the OT network" without listing thirty identifiers inline.
 * Each family is a list of CWEs, not a claim about them.
 */
export type CweFamily =
  | 'weak-check'
  | 'code-execution'
  | 'authentication'
  | 'cryptography'
  | 'availability'
  | 'disclosure'
  | 'supply-chain';

export const CWE_FAMILIES: Record<CweFamily, readonly string[]> = {
  /**
   * A check that disappears when it matters: an assert stripped under -O, a
   * pass in an except block. It is worth recording and it is not a security
   * boundary in an energy environment, so it gets a class of its own rather
   * than sitting in the decline list beside findings nobody looked at.
   */
  'weak-check': ['CWE-703'],
  'code-execution': [
    'CWE-78', 'CWE-77', 'CWE-74', 'CWE-89', 'CWE-94', 'CWE-95', 'CWE-502', 'CWE-611',
    'CWE-776', 'CWE-91', 'CWE-917', 'CWE-1321', 'CWE-787', 'CWE-125', 'CWE-119',
    'CWE-120', 'CWE-416', 'CWE-476', 'CWE-22', 'CWE-23', 'CWE-36', 'CWE-73', 'CWE-1333',
  ],
  authentication: [
    'CWE-287', 'CWE-306', 'CWE-288', 'CWE-862', 'CWE-863', 'CWE-639', 'CWE-798',
    'CWE-259', 'CWE-521', 'CWE-522', 'CWE-640', 'CWE-384', 'CWE-613',
  ],
  cryptography: [
    'CWE-295', 'CWE-319', 'CWE-327', 'CWE-328', 'CWE-330', 'CWE-338', 'CWE-347',
    'CWE-321', 'CWE-326', 'CWE-916',
  ],
  availability: ['CWE-400', 'CWE-770', 'CWE-835', 'CWE-674', 'CWE-1333', 'CWE-1088'],
  disclosure: ['CWE-200', 'CWE-209', 'CWE-312', 'CWE-359', 'CWE-532', 'CWE-538', 'CWE-117'],
  'supply-chain': ['CWE-1104', 'CWE-1395', 'CWE-829', 'CWE-494', 'CWE-937', 'CWE-1035'],
};

/** Boundaries where a component can act on plant or on operators. */
const OT_BOUNDARIES = new Set([
  'field-device-to-control',
  'control-to-supervisory',
  'inside-ot',
  'ot-to-it',
]);

/** Functions that make a component part of a safety or protection function. */
const SAFETY_FUNCTIONS = [
  'protection',
  'protection-coordination',
  'interlock',
  'safety',
  'safety-instrumented-system',
];

/** Weakness families that let an attacker act, rather than merely read. */
const ACTION_FAMILIES = new Set<CweFamily>(['code-execution', 'authentication']);

/** Which control keys a class points at. Evidence for a discussion, not a certification. */
const CONTROLS_BY_CLASS: Record<ImpactClass, readonly ControlKey[]> = {
  'safety-function-compromise': ['cfr73-54', 'iec62443-svv2', 'nist800-82'],
  'control-path-compromise': ['iec62443-cr1.1', 'iec62443-cr3.1', 'iec62351-3', 'nist800-82'],
  'market-settlement-integrity': ['nis2-21-2-e', 'cra-annex-i', 'caf-b4'],
  'metering-integrity': ['dlms-gb', 'nis2-21-2-e', 'cra-annex-i'],
  // CIP-007-4.1 (logins) and CIP-007-5.2 (accounts) are logging and account
  // clauses, and they were the wrong pointer here. The clause that governs BES
  // Cyber System Information is CIP-011 R1, which this graph has not read and
  // verified, so the class points only at clauses it holds and the gap is named
  // in docs/energy-kg.md rather than filled with a borrowed neighbour's.
  'regulated-data-exposure': ['nis2-23-4', 'caf-a2', 'iec62443-cr4.1'],
  'ot-it-boundary-crossing': ['nist800-82', 'iec62443-cr3.1', 'caf-b4'],
  'supply-chain-into-operations': ['cip013-1.2.5', 'cip013-1.2.4', 'nis2-21-2-d', 'cra-annex-i'],
  'operations-availability': ['nist800-82', 'caf-b4', 'cra-annex-i'],
  'energy-context-only': [],
};

/**
 * The rule table as data: rule id to the class it decides.
 *
 * `RAMA_RULES_DIGEST` is computed from this, so a consumer of an annotation can
 * see which table produced a verdict. A change to a rule's condition that leaves
 * its id and class alone does not move this digest, which is why `RAMA_VERSION`
 * is still hand-maintained and must move with any behavioural change.
 */
export const RULE_TABLE: Readonly<Record<string, ImpactClass>> = {
  'rama/1#R1': 'energy-context-only',
  'rama/1#R2': 'energy-context-only',
  'rama/1#R3': 'safety-function-compromise',
  'rama/1#R4': 'energy-context-only',
  'rama/1#R5': 'control-path-compromise',
  'rama/1#R6': 'ot-it-boundary-crossing',
  'rama/1#R7': 'market-settlement-integrity',
  'rama/1#R8': 'metering-integrity',
  'rama/1#R9': 'supply-chain-into-operations',
  'rama/1#R10': 'regulated-data-exposure',
  'rama/1#R11': 'operations-availability',
  'rama/1#R12': 'control-path-compromise',
  'rama/1#R13': 'energy-context-only',
};

const CONFIDENCE_ORDER: Record<ImpactConfidence, number> = { high: 3, medium: 2, low: 1 };

function lowerConfidence(a: ImpactConfidence, b: ImpactConfidence): ImpactConfidence {
  return CONFIDENCE_ORDER[a] <= CONFIDENCE_ORDER[b] ? a : b;
}

/** The weakness family a CWE belongs to, or null when the table has no entry. */
export function familyOf(cwe: string | null): CweFamily | null {
  if (!cwe) return null;
  const normal = cwe.trim().toUpperCase();
  for (const [family, cwes] of Object.entries(CWE_FAMILIES) as [CweFamily, readonly string[]][]) {
    if (cwes.includes(normal)) return family;
  }
  return null;
}

export function recordEvidence(record: EnergyRepoRecord, field: keyof EnergyRepoRecord & string): ImpactEvidence {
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

export function labelEvidence(
  record: EnergyRepoRecord,
  field: string,
  value: string,
  note: string,
  basis: Basis = 'direct',
  source: string | null = record.url,
): ImpactEvidence {
  return { kind: 'corpus-label', ref: record.id, field, value, basis, source, note };
}

/** Evidence for a record field that is a plain string rather than a concluded one. */
function plainEvidence(record: EnergyRepoRecord, field: string, value: string, note: string): ImpactEvidence {
  return { kind: 'graph-record', ref: record.id, field, value, basis: 'direct', source: record.url, note };
}

export function findingEvidence(finding: FindingInput, field: string, value: string, note: string): ImpactEvidence {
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

function controlsFor(impact: ImpactClass): ControlReference[] {
  return CONTROLS_BY_CLASS[impact].map((key) => {
    const control = CONTROLS[key];
    return { key, ref: control.ref, source: control.source };
  });
}

/** A verdict that decided nothing, with the reason. */
export function undetermined(reason: string, evidence: ImpactEvidence[] = []): ImpactVerdict {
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
  impact: ImpactClass;
  rule: string;
  because: string;
  evidence: ImpactEvidence[];
}

/**
 * The rule table, in evaluation order. The first rule whose condition holds
 * decides. Each condition reads only named record fields, and each rule names
 * the fields it read so the verdict can carry them.
 */
function decide(finding: FindingInput, record: EnergyRepoRecord, family: CweFamily | null): Decided | null {
  const deployment = record.operator_deployed.value;
  const boundary = record.trust_boundary.value;
  const layer = record.layer;
  const base = [recordEvidence(record, 'operator_deployed'), recordEvidence(record, 'trust_boundary')];

  if (deployment === 'no') {
    return {
      impact: 'energy-context-only',
      rule: `${RAMA_VERSION}#R1`,
      because: 'The graph records that operators do not deploy this project, so nothing operational follows.',
      evidence: base,
    };
  }
  if (deployment === 'unknown') {
    return {
      impact: 'energy-context-only',
      rule: `${RAMA_VERSION}#R2`,
      because: 'The graph cannot establish that operators deploy this project, so no operational consequence is claimed.',
      evidence: base,
    };
  }

  const safetyFunction = record.functions.find((f) => SAFETY_FUNCTIONS.includes(f));
  if (safetyFunction && OT_BOUNDARIES.has(boundary) && family && ACTION_FAMILIES.has(family)) {
    return {
      impact: 'safety-function-compromise',
      rule: `${RAMA_VERSION}#R3`,
      because: `The project provides ${safetyFunction} and sits on an OT boundary, so this weakness can reach a protection function.`,
      evidence: [
        ...base,
        labelEvidence(record, 'functions', safetyFunction, 'a function the project provides'),
        findingEvidence(finding, 'cwe', String(finding.cwe), `weakness family ${family}`),
      ],
    };
  }

  if (family === 'weak-check') {
    return {
      impact: 'energy-context-only',
      rule: `${RAMA_VERSION}#R4`,
      because: 'A check that is compiled out or swallowed is a code-quality weakness in library code, not a security boundary, so no operational consequence follows.',
      evidence: [
        ...base,
        findingEvidence(finding, 'cwe', String(finding.cwe), 'weakness family weak-check'),
      ],
    };
  }

  if (layer === 'ot-control' && OT_BOUNDARIES.has(boundary) && family && ACTION_FAMILIES.has(family)) {
    return {
      impact: 'control-path-compromise',
      rule: `${RAMA_VERSION}#R5`,
      because: `An ${family} weakness in an OT component on the ${boundary} boundary can reach a command path.`,
      evidence: [
        ...base,
        labelEvidence(record, 'layer', layer, 'the layer the project runs in'),
        findingEvidence(finding, 'cwe', String(finding.cwe), `weakness family ${family}`),
      ],
    };
  }

  if (boundary === 'ot-to-it' && family && (ACTION_FAMILIES.has(family) || family === 'disclosure')) {
    return {
      impact: 'ot-it-boundary-crossing',
      rule: `${RAMA_VERSION}#R6`,
      because: `The project sits on the OT-to-IT boundary, where an ${family} weakness is a route between the two networks.`,
      evidence: [
        ...base,
        findingEvidence(finding, 'cwe', String(finding.cwe), `weakness family ${family}`),
      ],
    };
  }

  if (layer === 'markets-operations' && family && ACTION_FAMILIES.has(family)) {
    return {
      impact: 'market-settlement-integrity',
      rule: `${RAMA_VERSION}#R7`,
      because: 'Market and settlement tools move quantities and prices, so an action weakness can alter what gets settled.',
      evidence: [
        ...base,
        labelEvidence(record, 'layer', layer, 'the layer the project runs in'),
        findingEvidence(finding, 'cwe', String(finding.cwe), `weakness family ${family}`),
      ],
    };
  }

  if (layer === 'metering-customer' && family && ACTION_FAMILIES.has(family)) {
    return {
      impact: 'metering-integrity',
      rule: `${RAMA_VERSION}#R8`,
      because: 'Metering and customer-side systems carry reads and charges, so an action weakness can alter either.',
      evidence: [
        ...base,
        labelEvidence(record, 'layer', layer, 'the layer the project runs in'),
        findingEvidence(finding, 'cwe', String(finding.cwe), `weakness family ${family}`),
      ],
    };
  }

  if (family === 'supply-chain') {
    return {
      impact: 'supply-chain-into-operations',
      rule: `${RAMA_VERSION}#R9`,
      because: 'A dependency or build-path weakness in a component operators deploy reaches the operator without a network path.',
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

  if (family === 'disclosure') {
    const standard = record.standards.find((s) => ['nerc-cip', 'iec-62443', 'iec-62351'].includes(s.key));
    if (standard) {
      return {
        impact: 'regulated-data-exposure',
        rule: `${RAMA_VERSION}#R10`,
        because: `A disclosure weakness in a component that touches ${standard.key} exposes information a regulated operator must protect.`,
        evidence: [
          ...base,
          labelEvidence(record, 'standards', standard.key, 'a standard the project touches', standard.basis, standard.example),
          findingEvidence(finding, 'cwe', String(finding.cwe), 'weakness family disclosure'),
        ],
      };
    }
  }

  if (family === 'availability' && OT_BOUNDARIES.has(boundary)) {
    return {
      impact: 'operations-availability',
      rule: `${RAMA_VERSION}#R11`,
      because: `An availability weakness in a component on the ${boundary} boundary can take an operational service down.`,
      evidence: [
        ...base,
        findingEvidence(finding, 'cwe', String(finding.cwe), 'weakness family availability'),
      ],
    };
  }

  if (
    (layer === 'renewables-storage' || layer === 'building-facilities') &&
    family &&
    ACTION_FAMILIES.has(family)
  ) {
    return {
      impact: 'control-path-compromise',
      rule: `${RAMA_VERSION}#R12`,
      because: `A ${layer} project drives setpoints and commands, so an ${family} weakness reaches a control path.`,
      evidence: [
        ...base,
        labelEvidence(record, 'layer', layer, 'the layer the project runs in'),
        findingEvidence(finding, 'cwe', String(finding.cwe), `weakness family ${family}`),
      ],
    };
  }

  if (family) {
    return {
      impact: 'energy-context-only',
      rule: `${RAMA_VERSION}#R13`,
      because: `The graph knows this repository and this circle does not reach a control, market or metering consequence.`,
      evidence: [...base, findingEvidence(finding, 'cwe', String(finding.cwe), `weakness family ${family}`)],
    };
  }
  return null;
}

/**
 * Derive the confidence for a verdict.
 *
 * High needs both a strong finding state and record fields that were read
 * rather than inferred. Anything inferred caps at medium, anything unknown caps
 * at low, and a deployment the graph can only call likely caps at medium.
 */
export function deriveConfidence(
  finding: FindingInput,
  record: EnergyRepoRecord,
  evidence: readonly ImpactEvidence[],
): ImpactConfidence {
  const strongState = finding.state === 'exploitable' || finding.state === 'reachable';
  let confidence: ImpactConfidence = strongState ? 'high' : 'medium';

  for (const item of evidence) {
    if (item.kind === 'finding') continue;
    if (item.basis === 'unknown') confidence = lowerConfidence(confidence, 'low');
    else if (item.basis === 'inferred') confidence = lowerConfidence(confidence, 'medium');
  }
  if (record.operator_deployed.value === 'likely') confidence = lowerConfidence(confidence, 'medium');
  return confidence;
}

/**
 * Decide one finding.
 *
 * Synchronous and deterministic. A verdict with `impactClass: null` says why.
 */
export function evaluate(finding: FindingInput, record: EnergyRepoRecord | null): ImpactVerdict {
  if (!record) {
    return undetermined(
      'the repository is not in the energy graph, so no energy role, boundary or control follows',
    );
  }
  const family = familyOf(finding.cwe);
  const decided = decide(finding, record, family);
  if (!decided) {
    return undetermined(
      finding.cwe
        ? `${finding.cwe} is not a weakness class Rama classifies, so no impact follows from the rules`
        : 'the finding carries no CWE, so no weakness class follows',
      [plainEvidence(record, 'role', record.role, 'the role the graph gives this project')],
    );
  }
  const basis = deriveConfidence(finding, record, decided.evidence);
  return {
    impactClass: decided.impact,
    confidence: basis,
    rule: decided.rule,
    evidence: [...decided.evidence, findingEvidence(finding, 'state', finding.state, `finding state as ${finding.scanner} reported it`)],
    controls: controlsFor(decided.impact),
    undeterminedReason: null,
    model: null,
  };
}

/**
 * Decide one finding, asking a model only where the rules returned nothing.
 *
 * The model is handed one record's fields and the closed class list. Its answer
 * is kept only when every record it cites was in front of it and the class is
 * in the set. Otherwise the verdict stays undetermined and records why the
 * model's answer was discarded.
 */
export async function evaluateWithEscalation(
  finding: FindingInput,
  record: EnergyRepoRecord | null,
  escalator?: ImpactEscalator,
): Promise<ImpactVerdict> {
  const ruled = evaluate(finding, record);
  if (ruled.impactClass !== null || !escalator || !record) return ruled;
  const shown: Record<string, string> = {
    id: record.id,
    layer: record.layer,
    role: record.role,
    functions: record.functions.join(','),
    trust_boundary: record.trust_boundary.value,
    operator_deployed: record.operator_deployed.value,
    standards: record.standards.map((s) => s.key).join(','),
    failure_consequence: record.failure_consequence.value,
  };
  let answer: EscalationAnswer;
  try {
    answer = await escalator.escalate({
      finding,
      record: shown,
      classes: [...IMPACT_CLASSES],
      reason: ruled.undeterminedReason ?? 'rules returned no class',
    });
  } catch (err) {
    return {
      ...ruled,
      model: {
        model: escalator.id,
        impactClass: null,
        confidence: null,
        usedRecords: [],
        rationale: '',
        accepted: false,
        rejectedBecause: `escalation failed: ${err instanceof Error ? err.message : String(err)}`,
      },
    };
  }

  const shownIds = new Set([record.id.toLowerCase()]);
  const unknown = answer.usedRecords.filter((r) => !shownIds.has(r.toLowerCase()));
  const classOk = answer.impactClass === null || IMPACT_CLASSES.includes(answer.impactClass);
  let rejectedBecause: string | null = null;
  if (unknown.length > 0) rejectedBecause = `cited records it was not shown: ${unknown.join(', ')}`;
  else if (!classOk) rejectedBecause = `${String(answer.impactClass)} is not a Rama impact class`;
  else if (answer.usedRecords.length === 0) rejectedBecause = 'cited no record';

  const model: ModelEscalation = {
    model: escalator.id,
    impactClass: answer.impactClass,
    confidence: answer.confidence,
    usedRecords: answer.usedRecords,
    rationale: answer.rationale,
    accepted: rejectedBecause === null && answer.impactClass !== null,
    rejectedBecause,
  };

  if (!model.accepted) {
    return { ...ruled, model, undeterminedReason: `${ruled.undeterminedReason}; the model answer was discarded: ${rejectedBecause}` };
  }

  const impact = answer.impactClass as ImpactClass;
  const confidence = answer.confidence ?? 'low';
  return {
    impactClass: impact,
    confidence: lowerConfidence(confidence, 'medium'),
    rule: `${RAMA_VERSION}#model`,
    evidence: [
      plainEvidence(record, 'role', record.role, 'the role the graph gives this project'),
      recordEvidence(record, 'failure_consequence'),
      findingEvidence(finding, 'cwe', String(finding.cwe), `weakness class ${finding.cwe ?? 'absent'}`),
    ],
    controls: controlsFor(impact),
    undeterminedReason: null,
    model,
  };
}

/** A digest over the rule table, so an annotation names the rules it used. */
export const RAMA_RULES_DIGEST = `sha256:${createHash('sha256')
  .update(JSON.stringify(Object.entries(RULE_TABLE).sort()))
  .digest('hex')}`;
