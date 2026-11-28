/**
 * The judgement protocol's public surface.
 *
 * `JudgementProtocol` with no options is the default: J0 over a refusing graph
 * provider and no model judges. Every field it produces is in the contract, so
 * a consumer needs nothing from here beyond the seam the graph spike fills
 * (`ReachabilityProvider`) and the `Judge` interface a model adapter implements.
 */

export type {
  Judge,
  JudgeInput,
  JudgeVerdict,
  ReachabilityProvider,
  ReachabilityQuery,
  ReachabilityResult,
} from './types.js';
export { unavailableReachability } from './types.js';
export { DeterministicJudge, J0_ID, J0_PROMPT_HASH, j0Path, j0Verdict } from './j0.js';
export {
  deterministicVerdict,
  resolveJudgement,
  resolveModelLayer,
  type ModelRun,
  type Resolution,
} from './resolver.js';
export { JudgementProtocol, GRAPH_NOT_AVAILABLE, type ProtocolOptions } from './protocol.js';
export {
  isAmbiguous,
  bindingId,
  recordBinding,
  bindingsFile,
  binderSummary,
  type Binder,
  type BindingsFile,
  type CallTarget,
  type UnresolvedCallSite,
} from './binder.js';
