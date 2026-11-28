/**
 * The public tier of the threat-intelligence pool.
 *
 * One item is one vulnerability in one scope in one state, with a re-runnable
 * proof and a seal. The tier only carries content whose licence permits
 * redistribution, so it is the half a competitor can fork and an air-gapped
 * customer can be handed.
 */

export * from './types.js';
export { POOL_TOOL, buildItem, buildProof, candidateText, digestOfContent } from './build.js';
export type { CheckInput, ItemInput, ProofInput } from './build.js';
export { CAPS, cleanPath, cleanText } from './sanitise.js';
export { containsInvisible, sanitiseItem, storedBytes } from './normalise.js';
export {
  PUBLIC_TIER_LICENCES,
  PoolValidationError,
  arrivalDigest,
  assertPoolItem,
  contentId,
  poolIssues,
  proofDigest,
  publicationIssues,
} from './validate.js';
export {
  bundleName,
  inclusionPath,
  leafDigest,
  merkleRoot,
  publicKeyHex,
  rootFromPath,
  signHeader,
  signingKey,
  unsealed,
  verifyHeader,
} from './seal.js';
export { dryRun, publish, type PublishOptions, type PublishOutcome, type Refused } from './publish.js';
export { itemSealed, queryBundle, type ProjectedItem, type QueryResult, type QuerySelector } from './query.js';
export { verifyBundle, type ItemVerification, type VerifyOptions, type VerifyOutcome } from './verify.js';
export { handlePoolRequest, type PoolRequest, type PoolResponse } from './serve.js';
export { costSummary, measureAdmission, type AdmissionMeasurement } from './cost.js';
