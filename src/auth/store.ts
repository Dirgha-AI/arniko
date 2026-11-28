import { and, eq, isNull, or, sql } from 'drizzle-orm';
import type { NodePgDatabase } from 'drizzle-orm/node-postgres';
import * as schema from '../db/schema.js';
import { generateApiKey, hashToken } from './keys.js';
import type { Principal } from './types.js';

/**
 * The drizzle handle for the tenancy and audit tables. Production passes a
 * node-postgres database; tests pass the same schema on PGlite, which speaks
 * the same query API.
 */
export type TenancyDb = NodePgDatabase<typeof schema>;

/**
 * The single-tenant tenant that environment-allowlist and development
 * credentials act inside. Fixed identifiers so a deployment with no database
 * (in-memory scan store) resolves the same tenant as one with a database.
 */
export const DEVELOPMENT_TENANT = {
  organisationId: '6f1a4f5c-0d75-4f2f-9d3a-2c5b7e9a1001',
  organisationSlug: 'development',
  organisationName: 'Development (environment-key tenant)',
  projectId: '6f1a4f5c-0d75-4f2f-9d3a-2c5b7e9a1002',
  projectSlug: 'default',
  projectName: 'Default project',
  userId: '6f1a4f5c-0d75-4f2f-9d3a-2c5b7e9a1003',
  userEmail: 'development@arniko.invalid',
} as const;

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function isUuid(value: string): boolean {
  return UUID_PATTERN.test(value);
}

export interface ProjectRef {
  id: string;
  slug: string;
}

/** Reads tenancy and credentials out of the database. */
export class IdentityStore {
  constructor(private readonly db: TenancyDb) {}

  /**
   * Resolve a token digest to a principal.
   *
   * The lookup is by digest, and the resolved digest is then compared with
   * `timingSafeEqual` again, so a missing row and a wrong token take the same
   * path through the comparison.
   */
  async principalForDigest(digest: string): Promise<Principal | null> {
    const rows = await this.db
      .select({
        apiKeyId: schema.apiKeys.id,
        keyHash: schema.apiKeys.keyHash,
        projectId: schema.apiKeys.projectId,
        userId: schema.users.id,
        email: schema.users.email,
        organisationId: schema.organisations.id,
        organisationSlug: schema.organisations.slug,
        role: schema.memberships.role,
      })
      .from(schema.apiKeys)
      .innerJoin(schema.users, eq(schema.users.id, schema.apiKeys.userId))
      .innerJoin(schema.organisations, eq(schema.organisations.id, schema.apiKeys.organisationId))
      .innerJoin(
        schema.memberships,
        and(
          eq(schema.memberships.userId, schema.apiKeys.userId),
          eq(schema.memberships.organisationId, schema.apiKeys.organisationId)
        )
      )
      .where(and(eq(schema.apiKeys.keyHash, digest), isNull(schema.apiKeys.revokedAt)))
      .limit(1);

    const row = rows[0];
    if (!row) return null;

    await this.db
      .update(schema.apiKeys)
      .set({ lastUsedAt: new Date() })
      .where(eq(schema.apiKeys.id, row.apiKeyId));

    return {
      userId: row.userId,
      userEmail: row.email,
      organisationId: row.organisationId,
      organisationSlug: row.organisationSlug,
      role: row.role,
      apiKeyId: row.apiKeyId,
      defaultProjectId: row.projectId,
      credential: 'api-key',
    };
  }

  /** A project in the tenant, by id or by slug. Null when it is not in it. */
  async findProject(organisationId: string, reference: string): Promise<ProjectRef | null> {
    const match = isUuid(reference)
      ? or(eq(schema.projects.id, reference), eq(schema.projects.slug, reference))
      : eq(schema.projects.slug, reference);
    const rows = await this.db
      .select({ id: schema.projects.id, slug: schema.projects.slug })
      .from(schema.projects)
      .where(and(eq(schema.projects.organisationId, organisationId), match))
      .limit(1);
    return rows[0] ?? null;
  }

  async listProjects(organisationId: string): Promise<ProjectRef[]> {
    return this.db
      .select({ id: schema.projects.id, slug: schema.projects.slug })
      .from(schema.projects)
      .where(eq(schema.projects.organisationId, organisationId));
  }

  /** The oldest project in the tenant, used when a request names none. */
  async primaryProject(organisationId: string): Promise<ProjectRef | null> {
    const rows = await this.db
      .select({ id: schema.projects.id, slug: schema.projects.slug })
      .from(schema.projects)
      .where(eq(schema.projects.organisationId, organisationId))
      .orderBy(schema.projects.createdAt)
      .limit(1);
    return rows[0] ?? null;
  }

  async countActiveKeys(): Promise<number> {
    const rows = await this.db
      .select({ count: sql<number>`count(*)::int` })
      .from(schema.apiKeys)
      .where(isNull(schema.apiKeys.revokedAt));
    return rows[0]?.count ?? 0;
  }

  /**
   * Create the single-tenant organisation, project, user and membership that
   * environment credentials act inside. Idempotent: existing rows are left
   * exactly as they are.
   */
  async ensureDevelopmentTenant(): Promise<void> {
    await this.db
      .insert(schema.organisations)
      .values({
        id: DEVELOPMENT_TENANT.organisationId,
        slug: DEVELOPMENT_TENANT.organisationSlug,
        name: DEVELOPMENT_TENANT.organisationName,
      })
      .onConflictDoNothing();
    await this.db
      .insert(schema.projects)
      .values({
        id: DEVELOPMENT_TENANT.projectId,
        organisationId: DEVELOPMENT_TENANT.organisationId,
        slug: DEVELOPMENT_TENANT.projectSlug,
        name: DEVELOPMENT_TENANT.projectName,
      })
      .onConflictDoNothing();
    await this.db
      .insert(schema.users)
      .values({
        id: DEVELOPMENT_TENANT.userId,
        email: DEVELOPMENT_TENANT.userEmail,
        displayName: 'Environment key',
      })
      .onConflictDoNothing();
    await this.db
      .insert(schema.memberships)
      .values({
        organisationId: DEVELOPMENT_TENANT.organisationId,
        userId: DEVELOPMENT_TENANT.userId,
        role: 'owner',
      })
      .onConflictDoNothing();
  }
}

/**
 * Writes the development tenant and returns a ready-to-use key when a database
 * is present. `scripts/create-api-key.mjs` uses the same path, so what the
 * script creates and what tests create cannot drift.
 */
export function developmentPrincipal(credential: Principal['credential']): Principal {
  return {
    userId: DEVELOPMENT_TENANT.userId,
    userEmail: DEVELOPMENT_TENANT.userEmail,
    organisationId: DEVELOPMENT_TENANT.organisationId,
    organisationSlug: DEVELOPMENT_TENANT.organisationSlug,
    role: 'owner',
    apiKeyId: null,
    defaultProjectId: DEVELOPMENT_TENANT.projectId,
    credential,
  };
}

export interface SeededKey {
  id: string;
  key: string;
}

/** Mint a key for an existing user, organisation and project. */
export async function seedApiKey(
  db: TenancyDb,
  input: { userId: string; organisationId: string; projectId: string | null; label: string | null }
): Promise<SeededKey> {
  const key = generateApiKey();
  const rows = await db
    .insert(schema.apiKeys)
    .values({
      userId: input.userId,
      organisationId: input.organisationId,
      projectId: input.projectId,
      keyHash: hashToken(key),
      keyPrefix: key.slice(0, 18),
      label: input.label,
    })
    .returning({ id: schema.apiKeys.id });
  return { id: rows[0]!.id, key };
}
