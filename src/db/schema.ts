import { sql } from "drizzle-orm";
import {
  bigserial,
  boolean,
  doublePrecision,
  index,
  integer,
  jsonb,
  pgTable,
  text,
  timestamp,
  uniqueIndex,
  uuid,
} from "drizzle-orm/pg-core";
import { relations } from "drizzle-orm";
import type { Role } from "../auth/types.js";

/**
 * Drizzle mirror of `drizzle/`, which is the canonical DDL.
 *
 * Both the orchestrator (drizzle) and the raw-SQL client (`src/db/client.ts`)
 * write these tables, so the definitions here and the migration files must
 * agree column for column. `tests/db-migrations.test.ts` applies the migration
 * files, which are also what `src/db/schema.sql` installs, and runs a full scan
 * through these definitions to keep them honest.
 */

export type ScanStatusValue = "pending" | "running" | "completed" | "failed" | "cancelled";

export const scans = pgTable(
  "arniko_scans",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    userId: text("user_id").notNull(),
    appId: text("app_id"),
    status: text("status").$type<ScanStatusValue>().notNull().default("pending"),
    targetType: text("target_type").notNull(),
    targetId: text("target_id").notNull(),
    tools: text("tools").array().notNull().default(sql`'{}'::text[]`),
    startedAt: timestamp("started_at", { withTimezone: true }),
    completedAt: timestamp("completed_at", { withTimezone: true }),
    durationMs: integer("duration_ms"),
    error: text("error"),
    metadata: jsonb("metadata").$type<Record<string, unknown>>().default({}),
    /**
     * Tenancy. Both stay null for a local CLI scan, which belongs to no tenant
     * and is therefore unreachable through the API. API scans always carry
     * both. Deliberately no foreign key: a scan record outlives the project it
     * was filed into, and the audit log is the record of what existed.
     */
    organisationId: uuid("organisation_id"),
    projectId: uuid("project_id"),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow(),
  },
  (table) => [
    index("arniko_scans_user_id").on(table.userId),
    index("arniko_scans_status").on(table.status),
    index("arniko_scans_created").on(table.createdAt.desc()),
    index("arniko_scans_organisation_id").on(table.organisationId),
    index("arniko_scans_project_id").on(table.projectId),
  ]
);

export const findings = pgTable("arniko_findings", {
  id: uuid("id").primaryKey().defaultRandom(),
  scanId: uuid("scan_id").notNull().references(() => scans.id, { onDelete: "cascade" }),
  tool: text("tool").notNull(),
  severity: text("severity").$type<"critical" | "high" | "medium" | "low" | "info">().notNull(),
  title: text("title").notNull(),
  description: text("description").notNull(),
  remediation: text("remediation"),
  evidence: text("evidence"),
  location: jsonb("location").$type<{ file?: string; line?: number; column?: number } | null>().default({}),
  cwe: text("cwe"),
  owasp: text("owasp"),
  resolved: boolean("resolved").default(false),
  resolvedAt: timestamp("resolved_at", { withTimezone: true }),
  resolvedBy: text("resolved_by"),
  metadata: jsonb("metadata").$type<Record<string, unknown>>().default({}),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
}, (table) => [
  index("arniko_findings_scan_id").on(table.scanId),
  index("arniko_findings_severity").on(table.severity),
  index("arniko_findings_resolved").on(table.resolved),
  index("arniko_findings_tool").on(table.tool),
]);

/**
 * Shield interventions, risk scores, garak results and alert configuration
 * predate this schema.ts and were only ever described in schema.sql. They are
 * here now so the migration files are the one description of the database.
 */
export const shieldEvents = pgTable(
  "arniko_shield_events",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    userId: text("user_id").notNull(),
    eventType: text("event_type").notNull(),
    severity: text("severity").notNull(),
    /** SHA-256 of the intercepted input; the input itself is never stored. */
    inputHash: text("input_hash").notNull(),
    reason: text("reason").notNull(),
    metadata: jsonb("metadata").$type<Record<string, unknown>>().default({}),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    index("arniko_shield_user_id").on(table.userId),
    index("arniko_shield_type").on(table.eventType),
    index("arniko_shield_created").on(table.createdAt.desc()),
  ]
);

export const riskScores = pgTable(
  "arniko_risk_scores",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    userId: text("user_id"),
    appId: text("app_id"),
    overallScore: integer("overall_score").notNull().default(0),
    injectionRisk: integer("injection_risk").notNull().default(0),
    piiRisk: integer("pii_risk").notNull().default(0),
    costRisk: integer("cost_risk").notNull().default(0),
    secretRisk: integer("secret_risk").notNull().default(0),
    trend: text("trend").default("stable"),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [uniqueIndex("arniko_risk_scores_user_app").on(table.userId, table.appId)]
);

export const garakResults = pgTable("arniko_garak_results", {
  id: uuid("id").primaryKey().defaultRandom(),
  findingId: uuid("finding_id")
    .notNull()
    .references(() => findings.id, { onDelete: "cascade" }),
  probeType: text("probe_type").notNull(),
  successRate: doublePrecision("success_rate").notNull().default(0),
  sampleAttacks: text("sample_attacks").array(),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
});

export const alertConfigs = pgTable(
  "arniko_alert_configs",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    userId: text("user_id").notNull(),
    channel: text("channel").notNull(),
    config: jsonb("config").$type<Record<string, unknown>>().notNull(),
    severityMin: text("severity_min").default("high"),
    enabled: boolean("enabled").default(true),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    index("arniko_alert_user").on(table.userId),
    uniqueIndex("arniko_alert_configs_user_channel").on(table.userId, table.channel),
  ]
);

/** A customer boundary. Every credential, project and scan sits inside one. */
export const organisations = pgTable("arniko_organisations", {
  id: uuid("id").primaryKey().defaultRandom(),
  slug: text("slug").notNull().unique(),
  name: text("name").notNull(),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
});

/** A container for scans inside an organisation. */
export const projects = pgTable(
  "arniko_projects",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    organisationId: uuid("organisation_id")
      .notNull()
      .references(() => organisations.id, { onDelete: "cascade" }),
    slug: text("slug").notNull(),
    name: text("name").notNull(),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [uniqueIndex("arniko_projects_organisation_slug").on(table.organisationId, table.slug)]
);

/** A person. Identified by email, never by a client-supplied header. */
export const users = pgTable("arniko_users", {
  id: uuid("id").primaryKey().defaultRandom(),
  email: text("email").notNull().unique(),
  displayName: text("display_name"),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
});

/** Membership of a person in an organisation, with the role they hold there. */
export const memberships = pgTable(
  "arniko_memberships",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    organisationId: uuid("organisation_id")
      .notNull()
      .references(() => organisations.id, { onDelete: "cascade" }),
    userId: uuid("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    role: text("role").$type<Role>().notNull(),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [uniqueIndex("arniko_memberships_organisation_user").on(table.organisationId, table.userId)]
);

/**
 * A bearer credential. Only the SHA-256 digest is stored; the secret itself is
 * shown once by `scripts/create-api-key.mjs` and never persisted.
 */
export const apiKeys = pgTable("arniko_api_keys", {
  id: uuid("id").primaryKey().defaultRandom(),
  userId: uuid("user_id")
    .notNull()
    .references(() => users.id, { onDelete: "cascade" }),
  organisationId: uuid("organisation_id")
    .notNull()
    .references(() => organisations.id, { onDelete: "cascade" }),
  /** The project scans land in when a request names none. */
  projectId: uuid("project_id").references(() => projects.id, { onDelete: "set null" }),
  keyHash: text("key_hash").notNull().unique(),
  keyPrefix: text("key_prefix").notNull(),
  label: text("label"),
  lastUsedAt: timestamp("last_used_at", { withTimezone: true }),
  revokedAt: timestamp("revoked_at", { withTimezone: true }),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
});

/**
 * Append-only record of who did what. `previous_hash`/`current_hash` are the
 * chain `src/integrations/siem.ts` computes; a trigger refuses UPDATE and
 * DELETE so the chain cannot be rewritten in place.
 */
export const auditLog = pgTable(
  "arniko_audit_log",
  {
    id: uuid("id").primaryKey(),
    sequence: bigserial("sequence", { mode: "number" }).notNull().unique(),
    occurredAt: timestamp("occurred_at", { withTimezone: true }).notNull().defaultNow(),
    actorUserId: uuid("actor_user_id"),
    actorApiKeyId: uuid("actor_api_key_id"),
    organisationId: uuid("organisation_id"),
    projectId: uuid("project_id"),
    action: text("action").notNull(),
    resourceType: text("resource_type").notNull(),
    resourceId: text("resource_id"),
    outcome: text("outcome").$type<"success" | "denied" | "error">().notNull(),
    severity: text("severity").$type<"critical" | "high" | "medium" | "low" | "info">().notNull(),
    sourceIp: text("source_ip"),
    userAgent: text("user_agent"),
    details: jsonb("details").$type<Record<string, unknown>>().notNull().default({}),
    previousHash: text("previous_hash").notNull(),
    currentHash: text("current_hash").notNull(),
  },
  (table) => [
    index("arniko_audit_log_organisation_id").on(table.organisationId),
    index("arniko_audit_log_action").on(table.action),
  ]
);

export const scanRelations = relations(scans, ({ many }) => ({
  findings: many(findings),
}));

export const findingRelations = relations(findings, ({ one }) => ({
  scan: one(scans, {
    fields: [findings.scanId],
    references: [scans.id],
  }),
}));

export type Scan = typeof scans.$inferSelect;
export type NewScan = typeof scans.$inferInsert;
export type Finding = typeof findings.$inferSelect;
export type NewFinding = typeof findings.$inferInsert;
export type Organisation = typeof organisations.$inferSelect;
export type Project = typeof projects.$inferSelect;
export type ApiKey = typeof apiKeys.$inferSelect;
export type AuditLogEntry = typeof auditLog.$inferSelect;
