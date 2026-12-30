/**
 * The local permission check for a deliberation.
 *
 * Default deny: a deliberation needs an explicit local permission, and a
 * finding-gate decision is not one. The check returns the first failure with
 * the field that failed, so the caller records why nothing was decided. A
 * cancellation and a reported failure are their own states, not permission
 * failures, and neither closes a native finding. Permission is checked before
 * identity and history, so an unauthorized caller learns nothing about
 * existing records.
 */

import {
  DELIBERATION_ACTIONS, DELIBERATION_FAILURE_CODES, DELIBERATION_ROLES, DELIBERATION_TRUSTS,
  type DeliberationPermissionFailure, type DeliberationPolicy, type DeliberationRequest,
} from './types.js';

const ISO_INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;
const EXTERNAL_REQUIRED = ['source', 'externalId'] as const;
const EXTERNAL_NULLABLE = ['verdict', 'model', 'tenantId', 'originPath'] as const;

function nonEmpty(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0;
}
function fail(code: DeliberationPermissionFailure['code'], field: string, reason: string): DeliberationPermissionFailure {
  return { code, field, reason };
}

/** The first reason a request cannot be recorded, or null when it can. */
export function checkDeliberationPermission(
  request: DeliberationRequest,
  policy: DeliberationPolicy,
): DeliberationPermissionFailure | null {
  if (request.cancelled === true) return fail('cancelled', 'cancelled', 'the deliberation was cancelled before it was recorded');
  if (request.failure) {
    const code = request.failure.code;
    if (!(DELIBERATION_FAILURE_CODES as readonly string[]).includes(code)) {
      return fail('malformed_external', 'failure.code', `the failure code ${String(code)} is not a deliberation failure code`);
    }
    return fail(code, 'failure', nonEmpty(request.failure.detail) ? request.failure.detail.trim() : 'no detail was recorded');
  }

  const external = request.target?.external;
  if (!external || typeof external !== 'object') {
    return fail('malformed_external', 'target.external', 'the external finding identity is missing');
  }
  for (const field of EXTERNAL_REQUIRED) {
    if (!nonEmpty(external[field])) return fail('malformed_external', `external.${field}`, `the external ${field} is missing`);
  }
  for (const field of EXTERNAL_NULLABLE) {
    const value = external[field];
    if (value === null) continue;
    if (typeof value !== 'string' || value.trim().length === 0) {
      return fail('malformed_external', `external.${field}`, `the external ${field} is neither null nor a non-empty string`);
    }
  }

  const actor = request.actor;
  if (!actor || typeof actor !== 'object' || !nonEmpty(actor.id)) return fail('missing_context', 'actor.id', 'the actor is missing');
  if (!(DELIBERATION_ROLES as readonly string[]).includes(actor.role)) {
    return fail('missing_context', 'actor.role', `the role ${String(actor.role)} is not a deliberation role`);
  }
  if (!(DELIBERATION_TRUSTS as readonly string[]).includes(actor.trust)) {
    return fail('missing_context', 'actor.trust', `the trust ${String(actor.trust)} is not a deliberation trust`);
  }
  if (!nonEmpty(actor.tenantId)) return fail('missing_context', 'actor.tenantId', 'the actor has no tenant');
  if (!(DELIBERATION_ACTIONS as readonly string[]).includes(request.action)) {
    return fail('missing_context', 'action', `the action ${String(request.action)} is not a deliberation action`);
  }
  if (!nonEmpty(request.purpose)) return fail('missing_context', 'purpose', 'the deliberation has no purpose');
  if (!nonEmpty(request.rationale)) return fail('missing_context', 'rationale', 'the deliberation has no rationale');
  if (!nonEmpty(request.decidedAt) || !ISO_INSTANT.test(request.decidedAt) || Number.isNaN(Date.parse(request.decidedAt))) {
    return fail('missing_context', 'decidedAt', 'the decision time is missing or not an ISO instant');
  }
  if (!nonEmpty(request.sourceSnapshotHash)) return fail('missing_context', 'sourceSnapshotHash', 'the source snapshot hash is missing');
  if (request.action === 'override' && !nonEmpty(request.localVerdict)) {
    return fail('missing_context', 'localVerdict', 'an override needs a local verdict');
  }
  if (request.target.nativeFindingId !== null && request.target.nativeState === null) {
    return fail('missing_context', 'target.nativeState', 'a native finding id was given without its state');
  }
  if (request.expiresAt !== null && request.expiresAt !== undefined) {
    if (!nonEmpty(request.expiresAt) || !ISO_INSTANT.test(request.expiresAt) || Number.isNaN(Date.parse(request.expiresAt))) {
      return fail('missing_context', 'expiresAt', 'the expiry is not an ISO instant');
    }
    if (Date.parse(request.expiresAt) <= Date.parse(request.decidedAt)) {
      return fail('missing_context', 'expiresAt', 'the expiry is not after the decision');
    }
  }

  const permission = policy?.permission ?? null;
  if (!permission) return fail('unauthorized', 'permission', 'no local deliberation permission is configured, so the deliberation is denied');
  if (
    typeof permission !== 'object' ||
    !Array.isArray(permission.roles) ||
    !Array.isArray(permission.actions) ||
    (permission.tenants !== null && !Array.isArray(permission.tenants))
  ) {
    return fail('unauthorized', 'permission', 'the local deliberation permission is malformed: roles, actions and tenants must be arrays (tenants may be null)');
  }
  if (actor.trust === 'external-model') {
    return fail('unauthorized', 'actor.trust', 'an external model verdict is an observation, not a deliberation actor');
  }
  if (actor.role === 'policy' && !permission.allowPolicyActor) {
    return fail('unauthorized', 'actor.role', 'a policy actor needs allowPolicyActor in the local deliberation permission');
  }
  if (!permission.roles.includes(actor.role)) {
    return fail('unauthorized', 'actor.role', `the role ${actor.role} is not allowed to deliberate`);
  }
  if (!permission.actions.includes(request.action)) {
    return fail('unauthorized', 'action', `the action ${request.action} is not allowed by the local deliberation permission`);
  }

  if (request.target.nativeFindingId !== null && external.externalId === request.target.nativeFindingId) {
    return fail('conflicting_identity', 'external.externalId', 'the external finding id is the native finding id');
  }
  if (external.externalId.startsWith('fnd_')) {
    return fail('conflicting_identity', 'external.externalId', 'the external finding id is in the native fnd_ namespace');
  }

  const previous = request.previous ?? null;
  if (request.supersedes && (!previous || previous.id !== request.supersedes)) {
    return fail('conflicting_identity', 'supersedes', `supersedes names ${request.supersedes}, but no matching previous record was supplied`);
  }
  if (previous && previous.status === 'recorded') {
    if (previous.source && previous.source !== external.source) {
      return fail('conflicting_identity', 'previous.source', `the external finding id is already recorded from ${previous.source}`);
    }
    if (request.supersedes !== previous.id) {
      if (previous.action === request.action) {
        return fail('duplicate_deliberation', 'previous', `an identical ${request.action} deliberation is already recorded as ${previous.id}`);
      }
      return fail(
        'conflicting_identity', 'previous.action',
        `the external finding already has a recorded ${previous.action} deliberation (${previous.id}); name it in supersedes to replace it`,
      );
    }
  }

  const scopeTenant = request.scope?.tenantId ?? null;
  if (scopeTenant !== null && scopeTenant !== actor.tenantId) {
    return fail('cross_tenant', 'scope.tenantId', `the scope names tenant ${scopeTenant}, not the actor tenant ${actor.tenantId}`);
  }
  if (external.tenantId !== null && external.tenantId !== actor.tenantId) {
    const allowed = permission.tenants !== null && permission.tenants.includes(external.tenantId);
    if (!allowed) {
      return fail('cross_tenant', 'external.tenantId', `the external finding belongs to tenant ${external.tenantId}, not the actor tenant ${actor.tenantId}`);
    }
  }
  return null;
}
