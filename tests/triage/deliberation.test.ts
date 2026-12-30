/**
 * Local deliberation over imported external findings: an observation with its
 * own identity, never a native state change or a closure. Every refusal is a
 * record with a reason, and a failure never auto-closes anything.
 */
import { describe, expect, it } from 'vitest';
import {
  attachDeliberation, deliberate, DELIBERATION_ACTIONS, DELIBERATION_FAILURE_CODES, DELIBERATION_STATUSES,
  type DeliberationPolicy, type DeliberationRequest, type ExternalFindingIdentity,
} from '../../src/triage/index.js';
import { deliberationAuditInput, AuditService } from '../../src/audit/auditService.js';
import type { Principal } from '../../src/auth/types.js';
const NOW = '2026-12-29T03:40:00.000Z';
const DECIDED = '2026-12-29T03:39:00.000Z';
const NATIVE_ID = 'fnd_0123456789abcdef';
const PERMISSION: DeliberationPolicy = {
  permission: {
    roles: ['owner', 'admin', 'member'], actions: ['accept', 'override', 'ignore'],
    tenants: null, allowRawSource: false, allowPolicyActor: false,
  },
};
const external = (o: Partial<ExternalFindingIdentity> = {}): ExternalFindingIdentity => ({
  source: 'external-sast', model: 'external-engine/1.2.3', externalId: 'ext-0001',
  verdict: 'true_positive', tenantId: 'tenant-a', originPath: 'imports/external-sast.json', ...o,
});
const request = (o: Partial<DeliberationRequest> = {}): DeliberationRequest => ({
  action: 'accept', target: { nativeFindingId: NATIVE_ID, nativeState: 'present', external: external() },
  actor: { id: 'user_1', role: 'member', trust: 'human', tenantId: 'tenant-a' },
  purpose: 'triage the imported finding', rationale: 'the external observation matches the native evidence',
  localVerdict: null, sourceSnapshotHash: 'sha256:abc123', decidedAt: DECIDED, expiresAt: null,
  scope: { tenantId: 'tenant-a', projectId: 'proj_1', path: 'src/app.ts' },
  rawSource: null, cancelled: false, failure: null, previous: null, ...o,
});
const withExternal = (o: Partial<ExternalFindingIdentity>, rest: Partial<DeliberationRequest> = {}): DeliberationRequest =>
  request({ ...rest, target: { nativeFindingId: NATIVE_ID, nativeState: 'present', external: external(o) } });
const principal = (o: Partial<Principal> = {}): Principal => ({
  userId: 'user_1', userEmail: 'analyst@example.test', organisationId: 'tenant-a', organisationSlug: 'tenant-a',
  role: 'member', apiKeyId: null, defaultProjectId: 'proj_1', credential: 'api-key', ...o,
});
describe('vocabulary', () => {
  it('names the actions, statuses and failure codes', () => {
    expect(DELIBERATION_ACTIONS).toEqual(['accept', 'override', 'ignore']);
    expect(DELIBERATION_STATUSES).toEqual(['recorded', 'rejected', 'conflict', 'partial', 'cancelled', 'failed']);
    for (const code of ['unauthorized', 'missing_context', 'conflicting_identity', 'malformed_external', 'cross_tenant', 'cancelled', 'hook_unavailable', 'model_read_error', 'target_read_error', 'external_removed', 'duplicate_deliberation']) expect(DELIBERATION_FAILURE_CODES).toContain(code);
  });
});
describe('accept, override and ignore', () => {
  it('records each action as an observation and leaves the native state unchanged', () => {
    const accept = deliberate(request(), PERMISSION, { now: NOW });
    expect([accept.status, accept.action, accept.failureCode, accept.reason]).toEqual(['recorded', 'accept', null, null]);
    expect([accept.target.nativeState, accept.nativeStateAfter, accept.external.verdict, accept.external.model]).toEqual(['present', 'present', 'true_positive', 'external-engine/1.2.3']);
    expect(accept.actor).toEqual({ id: 'user_1', role: 'member', trust: 'human', tenantId: 'tenant-a' });
    expect([accept.purpose, accept.rationale, accept.decidedAt, accept.recordedAt, accept.sourceSnapshotHash]).toEqual(['triage the imported finding', 'the external observation matches the native evidence', DECIDED, NOW, 'sha256:abc123']);
    expect(accept.id).toMatch(/^dlb_[0-9a-f]{16}$/);
    const override = deliberate(withExternal({ verdict: 'true_positive' }, { action: 'override', localVerdict: 'false_positive' }), PERMISSION, { now: NOW });
    expect([override.status, override.action, override.localVerdict]).toEqual(['recorded', 'override', 'false_positive']);
    expect([override.target.nativeState, override.nativeStateAfter, override.external.verdict]).toEqual(['present', 'present', 'true_positive']);
    const ignore = deliberate(request({ action: 'ignore' }), PERMISSION, { now: NOW });
    expect([ignore.status, ignore.action, ignore.nativeStateAfter, ignore.target.nativeFindingId]).toEqual(['recorded', 'ignore', 'present', NATIVE_ID]);
    const externalOnly = deliberate(request({ target: { nativeFindingId: null, nativeState: null, external: external() } }), PERMISSION, { now: NOW });
    expect([externalOnly.status, externalOnly.target.nativeFindingId, externalOnly.nativeStateAfter]).toEqual(['recorded', null, null]);
  });
  it('is deterministic and does not mutate the request', () => {
    const input = request({ rawSource: 'const key = "secret"' });
    const snapshot = JSON.stringify(input);
    const first = deliberate(request(), PERMISSION, { now: NOW });
    const second = deliberate(request(), PERMISSION, { now: '2026-12-29T04:00:00.000Z' });
    const other = deliberate(request({ action: 'ignore' }), PERMISSION, { now: NOW });
    deliberate(input, PERMISSION, { now: NOW });
    expect(JSON.stringify(input)).toBe(snapshot);
    expect(first.id).toBe(second.id);
    expect(first.id).not.toBe(other.id);
    expect(first.recordedAt).not.toBe(second.recordedAt);
  });
});
describe('local permission and default deny', () => {
  it('denies when no local deliberation permission is configured', () => {
    const record = deliberate(request(), { permission: null }, { now: NOW });
    expect([record.status, record.failureCode, record.nativeStateAfter]).toEqual(['rejected', 'unauthorized', 'present']);
    expect(record.reason).toContain('no local deliberation permission');
  });
  it('denies a role, action, external model actor or unpermitted policy actor', () => {
    const role = deliberate(request({ actor: { id: 'user_2', role: 'viewer', trust: 'human', tenantId: 'tenant-a' } }), PERMISSION, { now: NOW });
    expect([role.status, role.failureCode]).toEqual(['rejected', 'unauthorized']);
    expect(role.reason).toContain('viewer');
    const action = deliberate(request({ action: 'ignore' }), { permission: { ...PERMISSION.permission!, actions: ['accept'] } }, { now: NOW });
    expect([action.status, action.failureCode]).toEqual(['rejected', 'unauthorized']);
    expect(action.reason).toContain('ignore');
    const model = deliberate(request({ actor: { id: 'model_1', role: 'member', trust: 'external-model', tenantId: 'tenant-a' } }), PERMISSION, { now: NOW });
    expect([model.status, model.failureCode]).toEqual(['rejected', 'unauthorized']);
    expect(model.reason).toContain('external model');
    const policyActor = request({ actor: { id: 'policy_1', role: 'policy', trust: 'policy', tenantId: 'tenant-a' } });
    const denied = deliberate(policyActor, PERMISSION, { now: NOW });
    expect([denied.status, denied.failureCode]).toEqual(['rejected', 'unauthorized']);
    const allowed = deliberate(policyActor, { permission: { ...PERMISSION.permission!, roles: ['policy'], allowPolicyActor: true } }, { now: NOW });
    expect([allowed.status, allowed.actor.trust]).toEqual(['recorded', 'policy']);
  });
});
describe('missing context and malformed external terms', () => {
  it('rejects a missing purpose, rationale, actor, decision time or snapshot hash', () => {
    const cases: Array<[string, Partial<DeliberationRequest>]> = [
      ['purpose', { purpose: '   ' }], ['rationale', { rationale: '' }],
      ['actor', { actor: { id: '', role: 'member', trust: 'human', tenantId: 'tenant-a' } }],
      ['decidedAt', { decidedAt: 'not-a-date' }], ['sourceSnapshotHash', { sourceSnapshotHash: null }],
    ];
    for (const [label, overrides] of cases) {
      const record = deliberate(request(overrides), PERMISSION, { now: NOW });
      expect([record.status, record.failureCode, record.nativeStateAfter], label).toEqual(['rejected', 'missing_context', 'present']);
    }
  });
  it('rejects an override with no local verdict, a native id with no state, and a non-future expiry', () => {
    const noVerdict = deliberate(request({ action: 'override', localVerdict: null }), PERMISSION, { now: NOW });
    expect([noVerdict.status, noVerdict.failureCode]).toEqual(['rejected', 'missing_context']);
    expect(noVerdict.reason).toContain('local verdict');
    const noState = deliberate(
      request({ target: { nativeFindingId: NATIVE_ID, nativeState: null, external: external() } }), PERMISSION, { now: NOW },
    );
    expect([noState.status, noState.failureCode]).toEqual(['rejected', 'missing_context']);
    const expiry = deliberate(request({ expiresAt: DECIDED }), PERMISSION, { now: NOW });
    expect([expiry.status, expiry.failureCode]).toEqual(['rejected', 'missing_context']);
    expect(expiry.reason).toContain('expiry');
    const looseExpiry = deliberate(request({ expiresAt: '2027-01-01' }), PERMISSION, { now: NOW });
    expect([looseExpiry.status, looseExpiry.failureCode]).toEqual(['rejected', 'missing_context']);
  });
  it('rejects malformed external terms instead of guessing', () => {
    const bad: Array<Partial<ExternalFindingIdentity>> = [
      { source: '' }, { externalId: '' }, { verdict: 42 as unknown as string },
      { model: { name: 'x' } as unknown as string }, { tenantId: 7 as unknown as string },
    ];
    for (const overrides of bad) {
      const record = deliberate(withExternal(overrides), PERMISSION, { now: NOW });
      expect([record.status, record.failureCode, record.nativeStateAfter]).toEqual(['rejected', 'malformed_external', 'present']);
    }
  });
  it('marks an incomplete external observation partial rather than inventing the missing terms', () => {
    const record = deliberate(withExternal({ model: null, verdict: null }), PERMISSION, { now: NOW });
    expect([record.status, record.failureCode, record.nativeStateAfter]).toEqual(['partial', null, 'present']);
    expect(record.reason).toContain('model');
    expect(record.reason).toContain('verdict');
    expect([record.external.model, record.external.verdict]).toEqual([null, null]);
  });
});
describe('identity separation and conflicts', () => {
  it('rejects an external id that is the native finding id or in the native fnd_ namespace', () => {
    for (const externalId of [NATIVE_ID, 'fnd_ffffffffffffffff']) {
      const record = deliberate(withExternal({ externalId }), PERMISSION, { now: NOW });
      expect([record.status, record.failureCode, record.nativeStateAfter]).toEqual(['conflict', 'conflicting_identity', 'present']);
      expect(record.reason).toContain('native');
    }
  });
  it('rejects a repeat, a conflicting action without supersedes, and a different recorded source', () => {
    const previous = { id: 'dlb_aaaaaaaaaaaaaaaa', action: 'accept' as const, status: 'recorded' as const };
    const repeat = deliberate(request({ previous }), PERMISSION, { now: NOW });
    expect([repeat.status, repeat.failureCode]).toEqual(['rejected', 'duplicate_deliberation']);
    const conflict = deliberate(request({ action: 'ignore', previous }), PERMISSION, { now: NOW });
    expect([conflict.status, conflict.failureCode]).toEqual(['conflict', 'conflicting_identity']);
    expect(conflict.reason).toContain('accept');
    const superseding = deliberate(request({ action: 'ignore', previous, supersedes: previous.id }), PERMISSION, { now: NOW });
    expect([superseding.status, superseding.supersedes]).toEqual(['recorded', previous.id]);
    const sameAction = deliberate(request({ previous, supersedes: previous.id }), PERMISSION, { now: NOW });
    expect(sameAction.status).toBe('recorded');
    const dangling = deliberate(request({ supersedes: 'dlb_bbbbbbbbbbbbbbbb' }), PERMISSION, { now: NOW });
    expect([dangling.status, dangling.failureCode]).toEqual(['conflict', 'conflicting_identity']);
    expect(dangling.reason).toContain('supersedes');
    const otherSource = deliberate(request({ previous: { ...previous, source: 'other-scanner' } }), PERMISSION, { now: NOW });
    expect([otherSource.status, otherSource.failureCode]).toEqual(['conflict', 'conflicting_identity']);
    expect(otherSource.reason).toContain('other-scanner');
  });
  it('attaches a deliberation without changing the native finding or sharing its identity', () => {
    const native = { id: NATIVE_ID, state: 'present' as const, title: 'SQL injection' };
    const record = deliberate(request({ action: 'override', localVerdict: 'false_positive' }), PERMISSION, { now: NOW });
    const attached = attachDeliberation(native, record);
    expect(attached.native).toBe(native);
    expect([attached.native.state, attached.native.id, attached.external?.externalId, attached.deliberation.id]).toEqual([
      'present', NATIVE_ID, 'ext-0001', record.id,
    ]);
    expect(attached.external?.externalId).not.toBe(attached.native.id);
    expect(() => attachDeliberation({ id: 'fnd_ffffffffffffffff', state: 'present' as const }, record)).toThrow(
      /different native finding/,
    );
    const externalOnly = deliberate(request({ target: { nativeFindingId: null, nativeState: null, external: external() } }), PERMISSION, { now: NOW });
    expect(() => attachDeliberation(native, externalOnly)).toThrow(/names no native finding/);
  });
});
describe('cross-tenant and raw-source redaction', () => {
  it('rejects a cross-tenant deliberation and redacts the other tenant fields', () => {
    const record = deliberate(
      withExternal({ tenantId: 'tenant-b', verdict: 'true_positive' }, { rawSource: 'const password = "hunter2"' }),
      PERMISSION, { now: NOW },
    );
    expect([record.status, record.failureCode, record.nativeStateAfter]).toEqual(['rejected', 'cross_tenant', 'present']);
    expect(record.reason).toContain('tenant-b');
    expect([record.rawSource, record.external.verdict, record.external.externalId]).toEqual([null, null, null]);
    expect(record.redactions).toEqual(expect.arrayContaining(['rawSource', 'external.verdict', 'external.externalId']));
  });
  it('rejects a malformed permission instead of crashing or substring-matching tenants', () => {
    const stringTenants = deliberate(
      withExternal({ tenantId: 'tenant' }),
      { permission: { ...PERMISSION.permission!, tenants: 'tenant-b' as unknown as string[] } }, { now: NOW },
    );
    expect([stringTenants.status, stringTenants.failureCode]).toEqual(['rejected', 'unauthorized']);
    const missingRoles = deliberate(
      request(),
      { permission: { ...PERMISSION.permission!, roles: undefined } as unknown as NonNullable<DeliberationPolicy['permission']> },
      { now: NOW },
    );
    expect([missingRoles.status, missingRoles.failureCode]).toEqual(['rejected', 'unauthorized']);
    const missingTenants = deliberate(
      withExternal({ tenantId: 'tenant-b' }),
      { permission: { ...PERMISSION.permission!, tenants: undefined as unknown as null } }, { now: NOW },
    );
    expect([missingTenants.status, missingTenants.failureCode]).toEqual(['rejected', 'unauthorized']);
  });
  it('rejects an empty-string tenant, verdict, model or origin path as malformed', () => {
    for (const fields of [{ tenantId: '' }, { verdict: '' }, { model: '' }, { originPath: '' }]) {
      const record = deliberate(withExternal(fields), PERMISSION, { now: NOW });
      expect([record.status, record.failureCode]).toEqual(['rejected', 'malformed_external']);
    }
  });
  it('allows a cross-tenant deliberation only when the permission names the tenant', () => {
    const record = deliberate(
      withExternal({ tenantId: 'tenant-b' }),
      { permission: { ...PERMISSION.permission!, tenants: ['tenant-b'] } }, { now: NOW },
    );
    expect([record.status, record.external.tenantId]).toEqual(['recorded', 'tenant-b']);
    const scope = deliberate(
      request({ scope: { tenantId: 'tenant-b', projectId: 'proj_1', path: 'src/app.ts' } }), PERMISSION, { now: NOW },
    );
    expect([scope.status, scope.failureCode]).toEqual(['rejected', 'cross_tenant']);
  });
  it('withholds raw source by default and keeps it only when the permission allows it', () => {
    const withheld = deliberate(request({ rawSource: 'const password = "hunter2"' }), PERMISSION, { now: NOW });
    expect([withheld.status, withheld.rawSource]).toEqual(['recorded', null]);
    expect(withheld.redactions).toContain('rawSource');
    const kept = deliberate(
      request({ rawSource: 'const password = "hunter2"' }),
      { permission: { ...PERMISSION.permission!, allowRawSource: true } }, { now: NOW },
    );
    expect([kept.status, kept.rawSource]).toEqual(['recorded', 'const password = "hunter2"']);
    expect(kept.redactions).not.toContain('rawSource');
  });
});
describe('failures cannot auto-close a native finding', () => {
  it('records a cancellation as cancelled with the native state intact', () => {
    const record = deliberate(request({ cancelled: true }), PERMISSION, { now: NOW });
    expect([record.status, record.failureCode, record.nativeStateAfter, record.target.nativeState]).toEqual([
      'cancelled', 'cancelled', 'present', 'present',
    ]);
  });
  it('records target, model, hook and removed-result failures as failed observations', () => {
    const cases: Array<['target_read_error' | 'model_read_error' | 'hook_unavailable' | 'external_removed', string]> = [
      ['target_read_error', 'the target file could not be read'], ['model_read_error', 'model refused'],
      ['hook_unavailable', 'hook unavailable'], ['external_removed', 'the remote result was deleted after import'],
    ];
    for (const [code, detail] of cases) {
      const record = deliberate(request({ failure: { code, detail } }), PERMISSION, { now: NOW });
      expect([record.status, record.failureCode, record.nativeStateAfter], code).toEqual(['failed', code, 'present']);
      expect(record.reason, code).toContain(detail);
    }
    const unknown = deliberate(
      request({ failure: { code: 'not_a_code' as never, detail: 'mystery' } }), PERMISSION, { now: NOW },
    );
    expect([unknown.status, unknown.failureCode, unknown.nativeStateAfter]).toEqual(['rejected', 'malformed_external', 'present']);
    const hook = deliberate(request({ failure: { code: 'hook_unavailable', detail: 'hook unavailable' } }), PERMISSION, { now: NOW });
    const target = deliberate(request({ failure: { code: 'target_read_error', detail: 'the target file could not be read' } }), PERMISSION, { now: NOW });
    expect(hook.id).not.toBe(target.id);
  });
  it('never changes a native finding when a failed record is attached', () => {
    const native = { id: NATIVE_ID, state: 'reachable' as const };
    const record = deliberate(
      request({ failure: { code: 'model_read_error', detail: 'model refused' } }), PERMISSION, { now: NOW },
    );
    const attached = attachDeliberation(native, record);
    expect(attached.native).toBe(native);
    expect([attached.native.state, attached.deliberation.status]).toEqual(['reachable', 'failed']);
  });
});
describe('audit record', () => {
  it('maps a recorded deliberation to one audit action with actor, purpose, role and trust', () => {
    const record = deliberate(request({ action: 'override', localVerdict: 'false_positive' }), PERMISSION, { now: NOW });
    const input = deliberationAuditInput(record, principal(), { sourceIp: '203.0.113.7', userAgent: 'arniko-cli/0.3.1' });
    expect([input.action, input.resourceType, input.resourceId, input.outcome, input.severity]).toEqual([
      'finding.deliberate', 'finding', NATIVE_ID, 'success', 'info',
    ]);
    expect(input.principal.organisationId).toBe('tenant-a');
    expect(input.details).toMatchObject({
      deliberationId: record.id, action: 'override', status: 'recorded',
      purpose: 'triage the imported finding', rationale: 'the external observation matches the native evidence',
      role: 'member', trust: 'human', actorId: 'user_1', nativeFindingId: NATIVE_ID,
      nativeStateBefore: 'present', nativeStateAfter: 'present',
      externalSource: 'external-sast', externalModel: 'external-engine/1.2.3',
      externalVerdict: 'true_positive', externalId: 'ext-0001', sourceSnapshotHash: 'sha256:abc123',
    });
    expect([input.sourceIp, input.userAgent]).toEqual(['203.0.113.7', 'arniko-cli/0.3.1']);
  });
  it('records a rejected deliberation as denied, a failed one as error, and never raw source', () => {
    const rejected = deliberate(request(), { permission: null }, { now: NOW });
    const denied = deliberationAuditInput(rejected, principal());
    expect([denied.outcome, denied.severity]).toEqual(['denied', 'medium']);
    expect(denied.details).toMatchObject({ status: 'rejected', failureCode: 'unauthorized' });
    const failed = deliberate(
      request({ failure: { code: 'target_read_error', detail: 'unreadable' } }), PERMISSION, { now: NOW },
    );
    const error = deliberationAuditInput(failed, principal());
    expect([error.outcome, error.severity]).toEqual(['error', 'medium']);
    expect(error.details).toMatchObject({ status: 'failed', failureCode: 'target_read_error' });
    const withRaw = deliberate(
      request({ rawSource: 'const password = "hunter2"' }),
      { permission: { ...PERMISSION.permission!, allowRawSource: true } }, { now: NOW },
    );
    const input = deliberationAuditInput(withRaw, principal());
    expect(JSON.stringify(input)).not.toContain('hunter2');
    expect(input.details).not.toHaveProperty('rawSource');
  });
  it('appends through AuditService without throwing when no database is configured', async () => {
    const service = new AuditService(null);
    const record = deliberate(request(), PERMISSION, { now: NOW });
    await expect(service.recordDeliberation(record, principal())).resolves.toBeUndefined();
    await service.flush();
  });
});
