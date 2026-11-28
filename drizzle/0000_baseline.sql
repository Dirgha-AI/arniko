CREATE TABLE IF NOT EXISTS "arniko_alert_configs" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"user_id" text NOT NULL,
	"channel" text NOT NULL,
	"config" jsonb NOT NULL,
	"severity_min" text DEFAULT 'high',
	"enabled" boolean DEFAULT true,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "arniko_api_keys" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"user_id" uuid NOT NULL,
	"organisation_id" uuid NOT NULL,
	"project_id" uuid,
	"key_hash" text NOT NULL,
	"key_prefix" text NOT NULL,
	"label" text,
	"last_used_at" timestamp with time zone,
	"revoked_at" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "arniko_api_keys_key_hash_unique" UNIQUE("key_hash")
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "arniko_audit_log" (
	"id" uuid PRIMARY KEY NOT NULL,
	"sequence" bigserial NOT NULL,
	"occurred_at" timestamp with time zone DEFAULT now() NOT NULL,
	"actor_user_id" uuid,
	"actor_api_key_id" uuid,
	"organisation_id" uuid,
	"project_id" uuid,
	"action" text NOT NULL,
	"resource_type" text NOT NULL,
	"resource_id" text,
	"outcome" text NOT NULL,
	"severity" text NOT NULL,
	"source_ip" text,
	"user_agent" text,
	"details" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"previous_hash" text NOT NULL,
	"current_hash" text NOT NULL,
	CONSTRAINT "arniko_audit_log_sequence_unique" UNIQUE("sequence")
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "arniko_findings" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"scan_id" uuid NOT NULL,
	"tool" text NOT NULL,
	"severity" text NOT NULL,
	"title" text NOT NULL,
	"description" text NOT NULL,
	"remediation" text,
	"evidence" text,
	"location" jsonb DEFAULT '{}'::jsonb,
	"cwe" text,
	"owasp" text,
	"resolved" boolean DEFAULT false,
	"resolved_at" timestamp with time zone,
	"resolved_by" text,
	"metadata" jsonb DEFAULT '{}'::jsonb,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "arniko_garak_results" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"finding_id" uuid NOT NULL,
	"probe_type" text NOT NULL,
	"success_rate" double precision DEFAULT 0 NOT NULL,
	"sample_attacks" text[],
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "arniko_memberships" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"organisation_id" uuid NOT NULL,
	"user_id" uuid NOT NULL,
	"role" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "arniko_organisations" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"slug" text NOT NULL,
	"name" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "arniko_organisations_slug_unique" UNIQUE("slug")
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "arniko_projects" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"organisation_id" uuid NOT NULL,
	"slug" text NOT NULL,
	"name" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "arniko_risk_scores" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"user_id" text,
	"app_id" text,
	"overall_score" integer DEFAULT 0 NOT NULL,
	"injection_risk" integer DEFAULT 0 NOT NULL,
	"pii_risk" integer DEFAULT 0 NOT NULL,
	"cost_risk" integer DEFAULT 0 NOT NULL,
	"secret_risk" integer DEFAULT 0 NOT NULL,
	"trend" text DEFAULT 'stable',
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "arniko_scans" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"user_id" text NOT NULL,
	"app_id" text,
	"status" text DEFAULT 'pending' NOT NULL,
	"target_type" text NOT NULL,
	"target_id" text NOT NULL,
	"tools" text[] DEFAULT '{}'::text[] NOT NULL,
	"started_at" timestamp with time zone,
	"completed_at" timestamp with time zone,
	"duration_ms" integer,
	"error" text,
	"metadata" jsonb DEFAULT '{}'::jsonb,
	"organisation_id" uuid,
	"project_id" uuid,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now()
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "arniko_shield_events" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"user_id" text NOT NULL,
	"event_type" text NOT NULL,
	"severity" text NOT NULL,
	"input_hash" text NOT NULL,
	"reason" text NOT NULL,
	"metadata" jsonb DEFAULT '{}'::jsonb,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "arniko_users" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"email" text NOT NULL,
	"display_name" text,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "arniko_users_email_unique" UNIQUE("email")
);
--> statement-breakpoint
DO $$ BEGIN
  ALTER TABLE "arniko_api_keys" ADD CONSTRAINT "arniko_api_keys_user_id_arniko_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."arniko_users"("id") ON DELETE cascade ON UPDATE no action;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;--> statement-breakpoint
DO $$ BEGIN
  ALTER TABLE "arniko_api_keys" ADD CONSTRAINT "arniko_api_keys_organisation_id_arniko_organisations_id_fk" FOREIGN KEY ("organisation_id") REFERENCES "public"."arniko_organisations"("id") ON DELETE cascade ON UPDATE no action;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;--> statement-breakpoint
DO $$ BEGIN
  ALTER TABLE "arniko_api_keys" ADD CONSTRAINT "arniko_api_keys_project_id_arniko_projects_id_fk" FOREIGN KEY ("project_id") REFERENCES "public"."arniko_projects"("id") ON DELETE set null ON UPDATE no action;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;--> statement-breakpoint
DO $$ BEGIN
  ALTER TABLE "arniko_findings" ADD CONSTRAINT "arniko_findings_scan_id_arniko_scans_id_fk" FOREIGN KEY ("scan_id") REFERENCES "public"."arniko_scans"("id") ON DELETE cascade ON UPDATE no action;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;--> statement-breakpoint
DO $$ BEGIN
  ALTER TABLE "arniko_garak_results" ADD CONSTRAINT "arniko_garak_results_finding_id_arniko_findings_id_fk" FOREIGN KEY ("finding_id") REFERENCES "public"."arniko_findings"("id") ON DELETE cascade ON UPDATE no action;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;--> statement-breakpoint
DO $$ BEGIN
  ALTER TABLE "arniko_memberships" ADD CONSTRAINT "arniko_memberships_organisation_id_arniko_organisations_id_fk" FOREIGN KEY ("organisation_id") REFERENCES "public"."arniko_organisations"("id") ON DELETE cascade ON UPDATE no action;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;--> statement-breakpoint
DO $$ BEGIN
  ALTER TABLE "arniko_memberships" ADD CONSTRAINT "arniko_memberships_user_id_arniko_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."arniko_users"("id") ON DELETE cascade ON UPDATE no action;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;--> statement-breakpoint
DO $$ BEGIN
  ALTER TABLE "arniko_projects" ADD CONSTRAINT "arniko_projects_organisation_id_arniko_organisations_id_fk" FOREIGN KEY ("organisation_id") REFERENCES "public"."arniko_organisations"("id") ON DELETE cascade ON UPDATE no action;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "arniko_alert_user" ON "arniko_alert_configs" USING btree ("user_id");--> statement-breakpoint
--> statement-breakpoint
-- Tenancy columns on a scans table that already existed before this migration.
-- CREATE TABLE IF NOT EXISTS leaves an existing table alone, so the columns are
-- added explicitly; both are nullable because a local CLI scan belongs to no
-- tenant.
ALTER TABLE "arniko_scans" ADD COLUMN IF NOT EXISTS "organisation_id" uuid;
--> statement-breakpoint
ALTER TABLE "arniko_scans" ADD COLUMN IF NOT EXISTS "project_id" uuid;
--> statement-breakpoint
ALTER TABLE "arniko_scans" ADD COLUMN IF NOT EXISTS "updated_at" timestamp with time zone DEFAULT now();
--> statement-breakpoint

CREATE UNIQUE INDEX IF NOT EXISTS "arniko_alert_configs_user_channel" ON "arniko_alert_configs" USING btree ("user_id","channel");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "arniko_audit_log_organisation_id" ON "arniko_audit_log" USING btree ("organisation_id");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "arniko_audit_log_action" ON "arniko_audit_log" USING btree ("action");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "arniko_findings_scan_id" ON "arniko_findings" USING btree ("scan_id");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "arniko_findings_severity" ON "arniko_findings" USING btree ("severity");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "arniko_findings_resolved" ON "arniko_findings" USING btree ("resolved");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "arniko_findings_tool" ON "arniko_findings" USING btree ("tool");--> statement-breakpoint
CREATE UNIQUE INDEX IF NOT EXISTS "arniko_memberships_organisation_user" ON "arniko_memberships" USING btree ("organisation_id","user_id");--> statement-breakpoint
CREATE UNIQUE INDEX IF NOT EXISTS "arniko_projects_organisation_slug" ON "arniko_projects" USING btree ("organisation_id","slug");--> statement-breakpoint
CREATE UNIQUE INDEX IF NOT EXISTS "arniko_risk_scores_user_app" ON "arniko_risk_scores" USING btree ("user_id","app_id");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "arniko_scans_user_id" ON "arniko_scans" USING btree ("user_id");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "arniko_scans_status" ON "arniko_scans" USING btree ("status");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "arniko_scans_created" ON "arniko_scans" USING btree ("created_at" DESC NULLS LAST);--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "arniko_scans_organisation_id" ON "arniko_scans" USING btree ("organisation_id");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "arniko_scans_project_id" ON "arniko_scans" USING btree ("project_id");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "arniko_shield_user_id" ON "arniko_shield_events" USING btree ("user_id");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "arniko_shield_type" ON "arniko_shield_events" USING btree ("event_type");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "arniko_shield_created" ON "arniko_shield_events" USING btree ("created_at" DESC NULLS LAST);

--> statement-breakpoint
-- The audit log is append-only. The rule is enforced by the database, not by
-- convention: a rewritten audit row is a broken audit trail.
CREATE OR REPLACE FUNCTION arniko_audit_log_is_append_only() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'arniko_audit_log is append-only: % is not permitted', TG_OP;
END;
$$ LANGUAGE plpgsql;
--> statement-breakpoint
DROP TRIGGER IF EXISTS arniko_audit_log_append_only ON "arniko_audit_log";
--> statement-breakpoint
CREATE TRIGGER arniko_audit_log_append_only
  BEFORE UPDATE OR DELETE ON "arniko_audit_log"
  FOR EACH ROW EXECUTE FUNCTION arniko_audit_log_is_append_only();
