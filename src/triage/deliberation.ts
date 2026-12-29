/**
 * Local deliberation over imported external findings.
 *
 * One action — accept, override or ignore — recorded by a local person or
 * policy over an external finding. The record is an observation: the native
 * finding keeps its own id and state, the external finding keeps its own id,
 * source, model and verdict, and the actor, purpose, rationale and time are
 * kept apart from both. A refusal is a record with a reason, and no failure,
 * cancellation or removed remote result closes a native finding.
 */
import { createHash } from 'node:crypto';
import type { FindingState } from '../contract/types.js';
import { checkDeliberationPermission } from './deliberationPolicy.js';
import {
  DELIBERATION_ACTIONS, DELIBERATION_FAILURE_CODES, DELIBERATION_ROLES, DELIBERATION_STATUSES, DELIBERATION_TRUSTS,
  type DeliberatedFinding, type DeliberationActor, type DeliberationFailureCode, type DeliberationOptions,
  type DeliberationPolicy, type DeliberationRecord, type DeliberationRequest, type DeliberationScope,
  type DeliberationStatus, type RecordedExternalIdentity,
} from './types.js';
export { DELIBERATION_ACTIONS, DELIBERATION_FAILURE_CODES, DELIBERATION_ROLES, DELIBERATION_STATUSES, DELIBERATION_TRUSTS };
function digest(...parts: string[]): string {
  const hash = createHash('sha256');
  for (const part of parts) hash.update(`${part.length}:${part}\u0000`, 'utf8');
  return hash.digest('hex');
}
function text(value: unknown): string {
  return typeof value === 'string' ? value : '';
}
function scopeOf(request: DeliberationRequest): DeliberationScope {
  const s = request.scope;
  return { tenantId: typeof s?.tenantId === 'string' ? s.tenantId : null, projectId: typeof s?.projectId === 'string' ? s.projectId : null, path: typeof s?.path === 'string' ? s.path : null };
}
function actorOf(request: DeliberationRequest): DeliberationActor {
  const actor = request.actor;
  return { id: text(actor?.id), role: actor?.role, trust: actor?.trust, tenantId: typeof actor?.tenantId === 'string' ? actor.tenantId : null };
}
function externalOf(request: DeliberationRequest): RecordedExternalIdentity {
  const e = request.target?.external;
  return {
    source: text(e?.source), model: typeof e?.model === 'string' ? e.model : null, externalId: text(e?.externalId),
    verdict: typeof e?.verdict === 'string' ? e.verdict : null, tenantId: typeof e?.tenantId === 'string' ? e.tenantId : null,
    originPath: typeof e?.originPath === 'string' ? e.originPath : null,
  };
}
function statusFor(code: DeliberationFailureCode): DeliberationStatus {
  if (code === 'cancelled') return 'cancelled';
  if (code === 'conflicting_identity') return 'conflict';
  return ['hook_unavailable', 'model_read_error', 'target_read_error', 'external_removed'].includes(code) ? 'failed' : 'rejected';
}
function recordId(request: DeliberationRequest, status: DeliberationStatus, failureCode: DeliberationFailureCode | null, reason: string | null, redactions: string[], hasRawSource: boolean): string {
  return `dlb_${digest(
    'deliberation', text(request.action), status, text(failureCode), text(reason), redactions.join(','),
    hasRawSource ? 'raw' : '', text(request.actor?.id), text(request.actor?.role),
    text(request.actor?.trust), text(request.actor?.tenantId), text(request.purpose), text(request.rationale),
    text(request.decidedAt), text(request.target?.nativeFindingId), text(request.target?.external?.source),
    text(request.target?.external?.externalId), text(request.target?.external?.verdict), text(request.target?.external?.model),
    text(request.localVerdict), text(request.sourceSnapshotHash), text(request.expiresAt), text(request.scope?.tenantId),
    text(request.scope?.projectId), text(request.scope?.path), text(request.supersedes),
  ).slice(0, 16)}`;
}
/** Record one local deliberation over an imported external finding. */
export function deliberate(request: DeliberationRequest, policy: DeliberationPolicy, options: DeliberationOptions = {}): DeliberationRecord {
  const recordedAt = options.now ?? new Date().toISOString();
  const failure = checkDeliberationPermission(request, policy);
  const status: DeliberationStatus = failure ? statusFor(failure.code) : 'recorded';
  const failureCode = failure ? failure.code : null;
  const reason = failure ? failure.reason : null;
  const scope = scopeOf(request);
  const actor = actorOf(request);
  const external = externalOf(request);
  const redactions: string[] = [];
  const rawSource = typeof request.rawSource === 'string' && request.rawSource.length > 0 ? request.rawSource : null;
  let storedRawSource: string | null = null;
  if (rawSource !== null) {
    const allowed = policy?.permission?.allowRawSource === true && failureCode !== 'cross_tenant' && failureCode !== 'unauthorized';
    if (allowed) storedRawSource = rawSource;
    else redactions.push('rawSource');
  }
  if (failureCode === 'cross_tenant') {
    if (external.verdict !== null) { external.verdict = null; redactions.push('external.verdict'); }
    if (external.externalId !== null && external.externalId !== '') { external.externalId = null; redactions.push('external.externalId'); }
  }
  let finalStatus = status;
  let finalReason = reason;
  if (status === 'recorded' && (external.model === null || external.verdict === null)) {
    finalStatus = 'partial';
    const missing = [external.model === null ? 'model' : null, external.verdict === null ? 'verdict' : null].filter((part): part is string => part !== null).join(' and ');
    finalReason = `the external observation carries no ${missing}; the deliberation is recorded as a partial observation`;
  }
  const nativeState: FindingState | null = request.target?.nativeState ?? null;
  const nativeFindingId = typeof request.target?.nativeFindingId === 'string' ? request.target.nativeFindingId : null;
  return {
    id: recordId(request, finalStatus, failureCode, finalReason, redactions, storedRawSource !== null),
    action: request.action, status: finalStatus, reason: finalReason, failureCode,
    actor, purpose: text(request.purpose), rationale: text(request.rationale), decidedAt: text(request.decidedAt),
    recordedAt, expiresAt: typeof request.expiresAt === 'string' ? request.expiresAt : null, scope,
    target: { nativeFindingId, nativeState, external: { ...external } }, nativeStateAfter: nativeState, external,
    localVerdict: typeof request.localVerdict === 'string' && request.localVerdict.trim().length > 0 ? request.localVerdict : null,
    sourceSnapshotHash: typeof request.sourceSnapshotHash === 'string' ? request.sourceSnapshotHash : null,
    rawSource: storedRawSource, redactions, supersedes: typeof request.supersedes === 'string' ? request.supersedes : null,
  };
}
/**
 * Attach a deliberation to a native finding as an observation. The native
 * finding is returned by reference and unchanged; a record that names no
 * native finding or a different one is refused.
 */
export function attachDeliberation<T extends { id: string; state: FindingState }>(finding: T, record: DeliberationRecord): DeliberatedFinding<T> {
  const targetId = record.target.nativeFindingId;
  if (targetId === null) throw new Error('the deliberation names no native finding, so it cannot be attached to one');
  if (targetId !== finding.id) {
    throw new Error(`the deliberation names native finding ${targetId}, not ${finding.id}; a deliberation cannot be attached to a different native finding`);
  }
  return { native: finding, external: record.external, deliberation: record };
}
