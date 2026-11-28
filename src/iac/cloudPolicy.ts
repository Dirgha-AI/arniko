/**
 * The cloud authorization readers: a GCP IAM policy document, and Azure's RBAC
 * records.
 *
 * These are the Azure and GCP counterparts of `iamPolicy.ts`. That reader takes
 * an AWS document, which states one `Statement` per permission. Neither of the
 * other two providers writes a statement list, so neither is read by it:
 *
 * - A GCP policy is a list of `bindings`. Every binding names one role and the
 *   members that hold it, so one binding is one permission question and becomes
 *   one `IamBinding` resource.
 * - An Azure authorization export is a list of role definitions, which state
 *   `permissions[].actions`, or a list of role assignments, which name the role
 *   a principal holds at a scope. They are two shapes and two resource types,
 *   because a definition answers "what does this role grant" and an assignment
 *   answers "who holds it, and how far up".
 *
 * Nothing here resolves anything. Each reader derives the facts a single
 * attribute path cannot state, and names them `_derived.*`, the way
 * `derivePolicyFacts` does for an AWS statement.
 *
 * A file that holds one of these shapes and is read as neither would answer a
 * scan with nothing, which is the false-clean class. Each predicate below is
 * therefore asked before the file is dropped, and each parser reports a file it
 * cannot read as unreadable rather than empty.
 */

import type { HclValue } from './hcl.js';
import type { CloudProvider, IacResource } from './types.js';
import type { ParsedFile } from './parse.js';

/**
 * Whether a file is a GCP IAM policy document.
 *
 * The shape is `{"bindings": [{"role": …, "members": […]}]}`, optionally under
 * `policy` or `iamPolicy` when it came from an API wrapper. The members array is
 * part of the test: a Cloud Asset Inventory export also mentions bindings, and
 * the export carries an `assetType` this does not.
 */
export function isGcpPolicyDocument(text: string): boolean {
  if (!/"bindings"\s*:|\bbindings\s*:/m.test(text)) return false;
  let document: unknown;
  try {
    document = JSON.parse(text) as unknown;
  } catch {
    return false;
  }
  return bindingsOf(document) !== null;
}

/** The bindings, through the wrappers an API response writes. */
export function bindingsOf(value: unknown): unknown[] | null {
  const outer = firstObject(value);
  if (!outer) return null;
  if (Array.isArray(outer.bindings)) return outer.bindings;
  for (const key of ['policy', 'iamPolicy', 'iam_policy']) {
    const nested = firstObject(outer[key]);
    if (nested && Array.isArray(nested.bindings)) return nested.bindings;
  }
  return null;
}

export function parseGcpPolicyDocument(rel: string, text: string): ParsedFile {
  let document: unknown;
  try {
    document = JSON.parse(text) as unknown;
  } catch (error) {
    return unreadable(rel, 'gcp', `the policy document is not valid JSON: ${error instanceof Error ? error.message : String(error)}`);
  }
  const bindings = bindingsOf(document);
  if (bindings === null) return unreadable(rel, 'gcp', 'the file holds no `bindings` array, so it is not a GCP IAM policy');
  const resources = iamBindingResources(rel, text, bindings, `IamBinding/${rel}`);
  if (resources.length === 0) {
    return unreadable(rel, 'gcp', `the document's ${bindings.length} bindings are not objects, so none of them is a binding`);
  }
  return { resources };
}

/**
 * One resource per binding.
 *
 * The address carries the role and the position, because one role may hold two
 * bindings in a document and a finding has to point at the one it judged. The
 * members list stays on the resource; `_derived` answers the questions a single
 * attribute path cannot: whether the binding names everyone, and whether the
 * role is one of the two primitives that grant every permission in the project.
 */
export function iamBindingResources(rel: string, text: string, bindings: unknown[], addressPrefix: string): IacResource[] {
  const resources: IacResource[] = [];
  bindings.forEach((binding, index) => {
    if (!binding || typeof binding !== 'object' || Array.isArray(binding)) return;
    const entry = binding as Record<string, unknown>;
    const role = typeof entry.role === 'string' && entry.role !== '' ? entry.role : `binding-${index + 1}`;
    const config = toHclValue(entry) as Record<string, HclValue>;
    config._derived = deriveBindingFacts(entry) as HclValue;
    resources.push({
      framework: 'iam',
      type: 'IamBinding',
      name: role,
      address: `${addressPrefix}#${role}#${index + 1}`,
      file: rel,
      line: lineOfRole(text, role, index),
      config,
      refs: [],
      provider: 'gcp',
    });
  });
  return resources;
}

/**
 * What one binding grants, as facts a check can read one at a time.
 *
 * `public_member` is the question that matters most: `allUsers` and
 * `allAuthenticatedUsers` make the role world-readable, and they are written as
 * members rather than as a wildcard, so a check reading `role` alone cannot see
 * them. `primitive_role` is `roles/owner` or `roles/editor`, which grant every
 * permission in the project and cannot be condition-scoped usefully.
 */
export function deriveBindingFacts(binding: Record<string, unknown>): Record<string, HclValue> {
  const role = typeof binding.role === 'string' ? binding.role.trim() : '';
  const members = stringsOf(binding.members);
  const lower = role.toLowerCase();
  return {
    role: role === '' ? null : role,
    members: members as HclValue,
    member_count: members.length,
    public_member: members.some((member) => {
      const name = member.toLowerCase();
      return name === 'allusers' || name === 'allauthenticatedusers';
    }),
    primitive_role: lower === 'roles/owner' || lower === 'roles/editor',
    owner_role: lower === 'roles/owner',
    editor_role: lower === 'roles/editor',
    // A role that lets its holder mint credentials for a service account is an
    // escalation path even when it looks narrow.
    impersonation_role:
      lower === 'roles/iam.serviceaccountuser' ||
      lower === 'roles/iam.serviceaccounttokencreator' ||
      lower === 'roles/iam.workloadidentityuser',
    has_condition: binding.condition !== undefined && binding.condition !== null && typeof binding.condition === 'object',
    service_account_members: members.filter((member) => member.toLowerCase().startsWith('serviceaccount:')).length,
  };
}

/**
 * Whether a file is an Azure RBAC export.
 *
 * Two shapes, and each is recognised by the keys only it carries. A role
 * definition states `roleName` and `permissions`; a role assignment states
 * `roleDefinitionName` and `scope`. Both come out of `az role definition list`
 * and `az role assignment list`, or from `az rest` as `{"value": […]}`.
 */
export function isAzureRbacExport(text: string): boolean {
  if (!/"roleName"\s*:/.test(text) && !/"roleDefinitionName"\s*:/.test(text)) return false;
  let document: unknown;
  try {
    document = JSON.parse(text) as unknown;
  } catch {
    return false;
  }
  const records = rbacRecords(document);
  if (!records || records.length === 0) return false;
  return records.slice(0, 20).every(isRoleRecord);
}

function isRoleRecord(record: Record<string, unknown>): boolean {
  const definition = typeof record.roleName === 'string' && Array.isArray(record.permissions);
  const assignment = typeof record.roleDefinitionName === 'string' && typeof record.scope === 'string';
  return definition || assignment;
}

function rbacRecords(document: unknown): Record<string, unknown>[] | null {
  if (Array.isArray(document)) return document.filter((entry): entry is Record<string, unknown> => isObject(entry));
  if (!isObject(document)) return null;
  const nested = document.value ?? document.roleDefinitions ?? document.roleAssignments;
  if (Array.isArray(nested)) return nested.filter((entry): entry is Record<string, unknown> => isObject(entry));
  return isRoleRecord(document) ? [document] : null;
}

export function parseAzureRbacExport(rel: string, text: string): ParsedFile {
  let document: unknown;
  try {
    document = JSON.parse(text) as unknown;
  } catch (error) {
    return unreadable(rel, 'azure', `the RBAC export is not valid JSON: ${error instanceof Error ? error.message : String(error)}`);
  }
  const records = rbacRecords(document);
  if (!records) return unreadable(rel, 'azure', 'the file holds neither a role definition nor a role assignment');
  const resources: IacResource[] = [];
  for (const record of records) {
    if (typeof record.roleName === 'string' && Array.isArray(record.permissions)) {
      const name = record.roleName;
      const config = toHclValue(record) as Record<string, HclValue>;
      config._derived = deriveRoleDefinitionFacts(record) as HclValue;
      resources.push({
        framework: 'iam',
        type: 'RoleDefinition',
        name,
        address: `RoleDefinition/${rel}#${name}`,
        file: rel,
        line: lineOfValue(text, name, resources.length),
        config,
        refs: [],
        provider: 'azure',
      });
      continue;
    }
    if (typeof record.roleDefinitionName === 'string' && typeof record.scope === 'string') {
      const assigned = record.roleDefinitionName;
      const principal = typeof record.principalName === 'string' ? record.principalName : typeof record.principalId === 'string' ? record.principalId : `#${resources.length + 1}`;
      const config = toHclValue(record) as Record<string, HclValue>;
      config._derived = deriveRoleAssignmentFacts(record) as HclValue;
      resources.push({
        framework: 'iam',
        type: 'RoleAssignment',
        name: `${assigned}@${principal}`,
        address: `RoleAssignment/${rel}#${assigned}#${record.scope}#${principal}`,
        file: rel,
        line: lineOfValue(text, assigned, resources.length),
        config,
        refs: [],
        provider: 'azure',
      });
    }
  }
  if (resources.length === 0) return unreadable(rel, 'azure', 'the export lists no role definition and no role assignment');
  return { resources };
}

/**
 * What a role definition grants.
 *
 * `actions` is a list per permission block, and `*` inside it is every operation
 * in every provider namespace. `not_actions` is the subtraction, so a definition
 * that allows `*` and subtracts half of it is not the same fact as one that
 * allows `*` and subtracts nothing. Both are computed here, because a check on
 * `permissions.*.actions` cannot see `not_actions` beside it.
 */
export function deriveRoleDefinitionFacts(record: Record<string, unknown>): Record<string, HclValue> {
  const permissions = Array.isArray(record.permissions) ? record.permissions : [];
  const actions: string[] = [];
  const notActions: string[] = [];
  for (const block of permissions) {
    if (!isObject(block)) continue;
    actions.push(...stringsOf(block.actions));
    notActions.push(...stringsOf(block.notActions));
  }
  const assignable = stringsOf(record.assignableScopes);
  return {
    actions: actions as HclValue,
    not_actions: notActions as HclValue,
    action_count: actions.length,
    full_action_wildcard: actions.some((action) => action.trim() === '*'),
    wildcard_without_exclusion: actions.some((action) => action.trim() === '*') && notActions.length === 0,
    tenant_root_scope: assignable.some((scope) => scope.trim() === '/'),
    assignment_scope_count: assignable.length,
    custom_role: typeof record.roleType === 'string' && record.roleType.toLowerCase() === 'customrole',
  };
}

/** How far up an assignment reaches. A scope with no resource group in it is the subscription. */
export function deriveRoleAssignmentFacts(record: Record<string, unknown>): Record<string, HclValue> {
  const scope = typeof record.scope === 'string' ? record.scope.trim() : '';
  const role = typeof record.roleDefinitionName === 'string' ? record.roleDefinitionName.trim() : '';
  return {
    scope,
    role,
    subscription_scope: /^\/subscriptions\/[^/]+\/?$/i.test(scope) || /^\/subscriptions\/[^/]+$/i.test(scope),
    management_group_scope: /^\/providers\/microsoft\.management\/managementgroups\//i.test(scope),
    resource_group_scope: /\/resourcegroups\//i.test(scope),
    owner_role: role.toLowerCase() === 'owner',
    contributor_role: role.toLowerCase() === 'contributor',
    user_access_admin_role: role.toLowerCase() === 'user access administrator',
    delegated: record.canDelegate === true,
  };
}

function stringsOf(value: unknown): string[] {
  if (typeof value === 'string') return [value];
  if (!Array.isArray(value)) return [];
  return value.filter((entry): entry is string => typeof entry === 'string');
}

function firstObject(value: unknown): Record<string, unknown> | null {
  return isObject(value) ? value : null;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * The line a record starts on.
 *
 * A role name is written verbatim in the export, so its first occurrence is the
 * record's own position. A name that appears twice takes the next occurrence,
 * which keeps two assignments of the same role on two lines.
 */
function lineOfValue(text: string, value: string, index: number): number {
  const needle = `"${value}"`;
  let from = 0;
  let found = -1;
  for (let seen = 0; seen <= index; seen++) {
    const at = text.indexOf(needle, from);
    if (at === -1) break;
    found = at;
    from = at + needle.length;
  }
  if (found === -1) return 1;
  let line = 1;
  for (let position = 0; position < found; position++) if (text[position] === '\n') line += 1;
  return line;
}

/** The line a binding's role sits on, so a finding points at the binding. */
function lineOfRole(text: string, role: string, index: number): number {
  return lineOfValue(text, role, index);
}

function toHclValue(value: unknown): HclValue {
  if (value === null || value === undefined) return null;
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') return value;
  if (Array.isArray(value)) return value.map((entry) => toHclValue(entry));
  if (isObject(value)) {
    const out: Record<string, HclValue> = {};
    for (const [key, entry] of Object.entries(value)) out[key] = toHclValue(entry);
    return out;
  }
  return String(value);
}

function unreadable(rel: string, provider: CloudProvider, reason: string): ParsedFile {
  // The framework is `iam` for all three providers, so the reason names the
  // provider the reader was looking for.
  return { resources: [], unreadable: { path: rel, framework: 'iam', reason: `the ${provider} document could not be read: ${reason}` } };
}
