/**
 * Triage: one vocabulary for severity, identity and duplicates.
 *
 * The adapters report in their own dialects; this module is the single place
 * that decides what a severity means, what identifies a finding across runs,
 * and when two findings are one. It is pure and offline: no scanner runs, no
 * network, no clock.
 */

export * from './types.js';
export { parseCvss, scoreCvssV3, scoreCvssV4, cvssRating, severityFromCvssScore } from './cvss.js';
export {
  assessSeverity,
  canonicalSeverityRank,
  severityForScanModel,
  severityFromLabel,
  severityFromSarifLevel,
  severityFromScore,
} from './severity.js';
export {
  assignStableIds,
  classifyFinding,
  fingerprintFinding,
  normalisePath,
  normaliseRule,
  secretDigest,
  stableFindingId,
  type FingerprintOptions,
} from './fingerprint.js';
export { correlationId, deduplicate, type DedupOptions, type MergeMode } from './dedup.js';
export { excludeTestPathFindings, isTestPath, TEST_PATH_EXCLUSION, type TestPathCandidate } from './testPaths.js';
export { estimateFalseMerge, type FalseMergeEstimate, type LabelledPair } from './metrics.js';
export {
  CRYPTO_ROLE_EXCLUSION,
  classifyCryptoRole,
  enclosingBlock,
  excludeNonSecurityCryptoFindings,
  isWeakCryptoFinding,
  targetSourceReader,
  type CryptoRole,
  type CryptoRoleCandidate,
  type CryptoRoleVerdict,
  type CryptoSourceContext,
} from './cryptoRole.js';
export {
  FIREBASE_CLIENT_SIGNALS,
  PUBLIC_CLIENT_KEY_EXCLUSION,
  classifyPublicClientKey,
  excludePublicClientKeyFindings,
  isPublicClientKeyFinding,
  type PublicClientKeyCandidate,
  type PublicClientKeyKind,
  type PublicClientKeyRole,
  type PublicClientKeySourceContext,
  type PublicClientKeyVerdict,
} from './publicClientKeys.js';
export {
  DELIBERATION_ACTIONS,
  DELIBERATION_FAILURE_CODES,
  DELIBERATION_ROLES,
  DELIBERATION_STATUSES,
  DELIBERATION_TRUSTS,
  attachDeliberation,
  deliberate,
} from './deliberation.js';
export { checkDeliberationPermission } from './deliberationPolicy.js';
export * from './categoryFilter.js';
export * from './codeLifecycle.js';
export * from './confidenceFilter.js';
export * from './evidenceBoundary.js';
export * from './externalComments.js';
export * from './findingPresentation.js';
export * from './findingTime.js';
export * from './ruleFilter.js';
export * from './taintSuppressionLimit.js';
