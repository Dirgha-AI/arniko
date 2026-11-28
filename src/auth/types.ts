/**
 * The identity types the API speaks in.
 *
 * An API key belongs to a person and to one organisation. Presenting it
 * resolves to a `Principal`: who you are, which tenant you are acting in, and
 * what role you hold there. Nothing else in the request can change that.
 */

export const ROLES = ['owner', 'admin', 'member', 'viewer'] as const;

export type Role = (typeof ROLES)[number];

export interface Principal {
  /** `arniko_users.id` of the person the credential belongs to. */
  userId: string;
  userEmail: string | null;
  organisationId: string;
  organisationSlug: string;
  role: Role;
  /** `arniko_api_keys.id`, or null for credentials that are not stored in the database. */
  apiKeyId: string | null;
  /** The project scans land in when a request names none. */
  defaultProjectId: string | null;
  /** Where the credential came from. Recorded on every audit row. */
  credential: CredentialSource;
}

export type CredentialSource = 'api-key' | 'env-allowlist' | 'development-key';

const ROLE_RANK: Record<Role, number> = { viewer: 1, member: 2, admin: 3, owner: 4 };

export function isRole(value: unknown): value is Role {
  return typeof value === 'string' && (ROLES as readonly string[]).includes(value);
}

/** Every role can read its own tenant's scans. */
export function canRead(_role: Role): boolean {
  return true;
}

/** A viewer is read-only: it may not start a scan. */
export function canScan(role: Role): boolean {
  return ROLE_RANK[role] >= ROLE_RANK.member;
}

/** Membership and key management. */
export function canAdminister(role: Role): boolean {
  return ROLE_RANK[role] >= ROLE_RANK.admin;
}

/**
 * The Hono environment every `/api/*` handler runs in once the authentication
 * middleware has resolved a credential.
 */
export type ApiEnv = {
  Variables: {
    principal: Principal;
  };
};
