/**
 * `src/review/` — the review loop, phase 1.
 *
 * Public surface: the reviewer seam, the quote verifier, the state mapping and
 * the receipt, plus `runReview` and the CLI handler. The intermediate modules
 * are exported because each one is a rule about evidence that is worth testing
 * and reusing on its own.
 */

export {
  REVIEW_RECEIPT_VERSION,
  REVIEW_VERDICTS,
  REVIEW_EXIT,
  ModelAnswerSchema,
  ModelFindingSchema,
  QuoteClaimSchema,
  ReceiptSchema,
  type Candidate,
  type CandidateState,
  type GraphAnswer,
  type ModelAnswer,
  type ModelFinding,
  type Producer,
  type QuoteClaim,
  type QuoteEvidence,
  type Receipt,
  type ReceiptChain,
  type ReviewedFinding,
  type ReviewChange,
  type ReviewGraphRecord,
  type ReviewRecord,
  type ReviewScanRecord,
  type ReviewUnit,
  type ReviewVerdict,
  type VerifierDecision,
  type VerifierRecord,
} from './types.js';
export {
  REVIEW_TOOLS,
  ReviewUnavailableError,
  ReviewUsageError,
  createReviewer,
  extractJson,
  noneReviewer,
  parseReviewerSpec,
  providerReviewer,
  type Answer,
  type ProviderRequest,
  type ProviderResponse,
  type ProviderTransport,
  type Reviewer,
  type ReviewerSpec,
  type ReviewSession,
  type ReviewTool,
  type ReviewToolName,
  type Usage,
} from './reviewer.js';
export {
  DEFAULT_MAX_RESPONSE_BYTES,
  DEFAULT_TIMEOUT_MS,
  ProviderAbortError,
  ProviderHttpError,
  ProviderResponseError,
  ProviderTimeoutError,
  ProviderTransportError,
  chatCompletionsTransport,
  type ChatCompletionsTransportOptions,
} from './transport.js';
export { openSnapshot, snapshotFromFiles, refuseMissing, type Snapshot } from './snapshot.js';
export { checkQuote } from './evidence.js';
export { diffSnapshots, lineDelta, parseUnifiedZero, changedFilePaths, type SnapshotDelta } from './change.js';
export { buildBrief, lineRanges, DEFAULT_CAPS, REVIEW_CONVENTIONS, type BriefCaps, type BriefCandidate, type ReviewBrief } from './brief.js';
export { buildUnit, buildUnits, isReviewable, type BuildUnitsOptions } from './units.js';
export { askGraph, runVerifierSession, verifyCandidate, type VerifierSessionInput } from './verify.js';
export { outcomeFor, recordedPath, reviewedFinding, type Outcome, type OutcomeInput } from './outcome.js';
export {
  decideVerdict,
  decidesVerdict,
  exitCodeFor,
  receiptJson,
  receiptSarif,
  renderReceiptMarkdown,
  sealReceipt,
  verifyReceipt,
  type UnsealedReceipt,
  type VerdictInput,
  type VerifyReceiptResult,
} from './receipt.js';
export { runReview, type ReviewGraph, type ReviewGraphFactory, type ReviewRun, type ReviewScan, type ReviewScanInput, type ReviewScanResult, type RunReviewOptions } from './run.js';
export { handleReviewCommand } from './cli.js';
