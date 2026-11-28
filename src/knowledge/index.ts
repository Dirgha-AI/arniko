/**
 * The energy knowledge graph and the Rama decision layer.
 *
 * ```ts
 * // The corpus ships with the package; a path here reads another one.
 * const { corpus, reason } = loadCorpus(bundledGraphDir('energy'));
 * const identity = identifyRepository(corpus, { root: '/path/to/checkout' });
 * const doc = annotateScan(findingsFromScan(scanJson), corpus, identity, {
 *   source: bundledGraphDir('energy'),
 * });
 * doc.findings[0]?.impactClass; // 'control-path-compromise'
 * ```
 *
 * The graph is data under CC0-1.0: one JSON record per repository, each field
 * carrying the file it was read from. Rama is the decisions over that data. It
 * returns a class from a closed set, a confidence derived by a stated rule, and
 * the evidence behind both. A repository the graph does not hold gets no class
 * at all.
 */

export { bundledGraphDir, resolveGraphDir } from './graph-location.js';
export type { GraphLocation, GraphSector } from './graph-location.js';
export { loadCorpus, parseRecord, normaliseRepoId, corpusDigest, RECORD_SCHEMA, CORPUS_SCHEMA } from './corpus.js';
export { identifyRepository, readOriginRemote } from './identity.js';
export {
  RAMA_VERSION,
  IMPACT_CLASSES,
  RULE_TABLE,
  CWE_FAMILIES,
  evaluate,
  evaluateWithEscalation,
  familyOf,
  deriveConfidence,
  undetermined,
} from './rama.js';
export { CONTROLS, CONTROL_KEYS } from './controls.js';
export {
  BANKING_PROFILE,
  ENERGY_PROFILE,
  PROFILES,
  profileForSchema,
  BANKING_LAYERS,
  BANKING_BOUNDARIES,
  ENERGY_LAYERS,
  ENERGY_BOUNDARIES,
} from './sector.js';
export type { Sector, SectorProfile } from './sector.js';
export {
  BRAMA_VERSION,
  BANKING_IMPACT_CLASSES,
  evaluate as evaluateBanking,
} from './banking-rules.js';
export type { BankingImpactClass } from './banking-rules.js';
export { CONTROLS as BANKING_CONTROLS, CONTROL_KEYS as BANKING_CONTROL_KEYS } from './banking-controls.js';
export type { ControlClause as BankingControlClause, ControlKey as BankingControlKey } from './banking-controls.js';
export {
  ANNOTATION_SCHEMA as BANKING_ANNOTATION_SCHEMA,
  ANNOTATION_SCHEMA_URL as BANKING_ANNOTATION_SCHEMA_URL,
  annotateScan as annotateBankingScan,
  renderAnnotationText as renderBankingAnnotationText,
} from './banking.js';
export type { BankingAnnotationDocument, BankingFindingAnnotation } from './banking.js';
export type { ControlClause, ControlKey } from './controls.js';
export {
  ANNOTATION_SCHEMA,
  ANNOTATION_SCHEMA_URL,
  annotateScan,
  annotateScanAsync,
  findingsFromScan,
  renderAnnotationText,
} from './annotate.js';
export type { AnnotateOptions, ContractFindingLike } from './annotate.js';
export type * from './types.js';
