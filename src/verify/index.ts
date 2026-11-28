/**
 * Verification harness.
 *
 * Turns a reachable finding into an executable check and counts the verdict
 * only when that check ran. Public surface: `createVerifier().verify()` for
 * code, `verifyFinding()` for one call, and the state helper that refuses to
 * promote anything but a proof.
 */

export {
  SUPPORTED_CWES,
  type FindingRef,
  type FindingVerificationState,
  type FrameworkName,
  type GeneratedCheck,
  type ProofCwe,
  type ProofMechanism,
  type ProofRecord,
  type RequestProofDetail,
  type ReachabilityOutcome,
  type ReachabilityProbe,
  type ReachabilitySummary,
  type SupportedCwe,
  type VerificationRequest,
  type Verdict,
  type Verifier,
} from './types.js';
export { createVerifier, normaliseCwe, providerQuery, verifyFinding } from './verifier.js';
export { ExploitabilityRequiresProof, stateForRecord, stateForVerdict } from './state.js';
export { detectFramework } from './manifest.js';
export { probe } from './probe.js';
export { TEMPLATES } from './templates/index.js';
export {
  CANARIES,
  CHANNEL_ORDER,
  bootSpecFor,
  canaryRefusal,
  judge,
  proveByRequest,
  requestTarget,
  type Canary,
  type CanaryJudgement,
  type Observation,
  type RequestAttemptRecord,
  type RequestCandidate,
  type RequestChannel,
  type RequestCwe,
  type RequestRun,
  type RequestTarget,
} from './request/index.js';
