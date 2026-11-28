/**
 * Request-level verification.
 *
 * The public surface is one call: give it a tree and the findings in it, and it
 * starts the target once, drives every finding's route with a payload on the
 * channels the handler reads, and returns a proof record per finding with
 * `mechanism: 'http_request'`.
 */

export { proveByRequest, bootSpecFor, type RequestCandidate, type RequestAttemptRecord, type RequestRun } from './driver.js';
export { CHANNEL_ORDER, absoluteFor, requestTarget, type RequestChannel, type RequestTarget, type ChannelNames } from './target.js';
export { CANARIES, canaryRefusal, judge, type Canary, type CanaryJudgement, type Observation, type RequestCwe } from './canary.js';
export { REQUEST_DRIVER_SOURCE } from './pythonDriver.js';
