/**
 * Scoring: decomposable finding risk, the SLA class it falls into, and the
 * providers that supply the context a score needs.
 *
 *   risk = base × reachability × exposure × exploitability × asset value
 *
 * Reachability arrives through a provider — the scan captures the code graph's
 * answers before scoring — and exposure from the deployment descriptors in the
 * target. Both report what they do not know as `unknown`, which is the 0.5
 * factor rather than a guess.
 */

export {
  ASSET_VALUE_BANDS,
  BASE_BANDS,
  EXPLOITABILITY_BANDS,
  EXPOSURE_BANDS,
  FACTOR_FLOOR,
  HIGH_BASE,
  INFORMATIONAL_BASE,
  MEDIUM_BASE,
  REACHABILITY_BANDS,
  UNKNOWN_FACTOR,
  assumedFactor,
  clampBase,
  clampFactor,
  readRiskContext,
  resolveFactor,
  stateToReachability,
} from './factors.js';
export type {
  Factor,
  FactorInput,
  FactorName,
  FactorSource,
  Provenance,
  RiskContext,
  RiskState,
} from './factors.js';

export { SLA_ORDER, SLA_POLICY, classify, slaDeadline, worstSla } from './sla.js';
export type { SlaClass, SlaTerms } from './sla.js';

export { findingRisk, rankFindings, scoreScan, trendSince } from './risk.js';
export type { FindingRisk, RiskInput, RiskScore, ScoringOptions } from './risk.js';

export {
  DEFAULT_RANKER,
  RANKER_SCHEMA,
  RankerConfigError,
  SEVERITY_PRIORITY,
  STATE_PRIORITY,
  parseRankerConfig,
  rankCanonicalFindings,
} from './rank.js';
export type { RankedFinding, RankerConfig, RankerRule, RankerWhen } from './rank.js';

export { UNKNOWN_REACHABILITY, fixedReachability } from './reachability.js';
export type { ReachabilityInput, ReachabilityProvider, ReachabilityVerdict } from './reachability.js';

export {
  captureReachability,
  capturedReachability,
  fromGraphAnswer,
  parseReachabilitySnapshot,
  stateFromStoredReachability,
} from './reachabilityCapture.js';
export type { ReachabilitySnapshot, StoredReachability } from './reachabilityCapture.js';

export {
  deployedServices,
  deserializeDeployment,
  exposureFor,
  readDeploymentInventory,
  serializeDeployment,
} from './exposure.js';
export type {
  DeploymentInventory,
  DeploymentService,
  ExposureBand,
  StoredDeployment,
} from './exposure.js';
