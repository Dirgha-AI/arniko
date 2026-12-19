/**
 * The session model: principals, roles, tenants, credential application and
 * attributable multi-actor replay.
 */

export {
  Actor,
  ROLES,
  SessionMatrix,
  createSessionMatrix,
  digestBody,
  multiActorReplay,
  sameResource,
} from './matrix.js';
export type {
  Action,
  ActorTranscript,
  Credential,
  Principal,
  ReplayOutcome,
  ReplayRequest,
  ReplayResponse,
  Resource,
  Role,
  SendRequest,
} from './matrix.js';
