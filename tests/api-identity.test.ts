/**
 * Identity, authorisation and audit, exercised through the real Hono app.
 *
 * The database is the same PGlite harness the orchestrator tests use, loaded
 * with the shipped DDL, so these assertions cover the middleware, the routers
 * and the audit chain together rather than each in isolation.
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { readFileSync } from 'node:fs';
import { PGlite } from '@electric-sql/pglite';
import { drizzle as drizzlePgLite } from 'drizzle-orm/pglite';
import { createApp } from '../src/app.js';
import { ArnikoOrchestrator } from '../src/orchestrator.js';
import { ArnikoDb } from '../src/db/client.js';
import { AuditService } from '../src/audit/auditService.js';
import { Authenticator } from '../src/auth/authenticator.js';
import { IdentityStore, type TenancyDb } from '../src/auth/store.js';
import { hashToken } from '../src/auth/keys.js';
import * as schema from '../src/db/schema.js';

const SCHEMA_SQL = readFileSync(new URL('../src/db/schema.sql', import.meta.url), 'utf8');

interface Tenant {
  organisationId: string;
  projectId: string;
  userId: string;
  token: string;
  role: string;
}

describe('API identity, tenancy and audit', () => {
  let client: PGlite;
  let app: ReturnType<typeof createApp>;
  let audit: AuditService;
  let acmeOwner: Tenant;
  let acmeViewer: Tenant;
  let betaOwner: Tenant;

  /** Seed an organisation, project, member and key; return the plaintext token. */
  async function seedTenant(options: {
    organisation: string;
    project: string;
    email: string;
    role: string;
  }): Promise<Tenant> {
    const organisation = await client.query<{ id: string }>(
      `INSERT INTO arniko_organisations (slug, name) VALUES ($1, $1)
       ON CONFLICT (slug) DO UPDATE SET name = EXCLUDED.name
       RETURNING id`,
      [options.organisation]
    );
    const organisationId = organisation.rows[0]!.id;
    const project = await client.query<{ id: string }>(
      `INSERT INTO arniko_projects (organisation_id, slug, name) VALUES ($1, $2, $2)
       ON CONFLICT (organisation_id, slug) DO UPDATE SET name = EXCLUDED.name
       RETURNING id`,
      [organisationId, options.project]
    );
    const projectId = project.rows[0]!.id;
    const user = await client.query<{ id: string }>(
      'INSERT INTO arniko_users (email) VALUES ($1) RETURNING id',
      [options.email]
    );
    const userId = user.rows[0]!.id;
    await client.query(
      'INSERT INTO arniko_memberships (organisation_id, user_id, role) VALUES ($1, $2, $3)',
      [organisationId, userId, options.role]
    );
    const token = `arniko_sk_${options.email.replace(/[^a-z0-9]/gi, '')}${Math.random().toString(36).slice(2)}`;
    await client.query(
      `INSERT INTO arniko_api_keys (user_id, organisation_id, project_id, key_hash, key_prefix)
       VALUES ($1, $2, $3, $4, $5)`,
      [userId, organisationId, projectId, hashToken(token), token.slice(0, 18)]
    );
    return { organisationId, projectId, userId, token, role: options.role };
  }

  const bearer = (tenant: Tenant) => ({ Authorization: `Bearer ${tenant.token}` });

  beforeAll(async () => {
    client = new PGlite();
    await client.exec(SCHEMA_SQL);

    const db = drizzlePgLite(client, { schema }) as unknown as TenancyDb;
    const authenticator = new Authenticator(db, { production: false });
    await authenticator.start();
    audit = new AuditService(db);
    await audit.start();

    const orchestrator = new ArnikoOrchestrator({ scanners: {}, concurrency: 1 }, db);
    app = createApp({
      orchestrator,
      db,
      arnikoDb: new ArnikoDb(''),
      identity: new IdentityStore(db),
      authenticator,
      audit,
    });

    acmeOwner = await seedTenant({ organisation: 'acme', project: 'platform', email: 'owner@acme.test', role: 'owner' });
    acmeViewer = await seedTenant({ organisation: 'acme', project: 'platform', email: 'viewer@acme.test', role: 'viewer' });
    betaOwner = await seedTenant({ organisation: 'beta', project: 'core', email: 'owner@beta.test', role: 'owner' });
  });

  afterAll(async () => {
    await client.close();
  });

  async function startScan(tenant: Tenant, body: Record<string, unknown> = {}) {
    return app.request('/api/arniko/scans', {
      method: 'POST',
      headers: { ...bearer(tenant), 'content-type': 'application/json' },
      body: JSON.stringify({ targetType: 'repo', targetId: '/tmp/sample', tools: [], ...body }),
    });
  }

  it('answers 401 without a credential', async () => {
    const coverage = await app.request('/api/arniko/scans/coverage');
    expect(coverage.status).toBe(401);
    expect(coverage.headers.get('www-authenticate')).toContain('Bearer');

    const scan = await app.request('/api/arniko/scans', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ targetType: 'repo', targetId: '/tmp/sample' }),
    });
    expect(scan.status).toBe(401);

    const overview = await app.request('/api/arniko/dashboard/overview');
    expect(overview.status).toBe(401);
  });

  it('does not accept x-user-id as identity', async () => {
    const response = await app.request('/api/arniko/scans/coverage', {
      headers: { 'x-user-id': acmeOwner.userId },
    });
    expect(response.status).toBe(401);

    // A valid credential wins over any header that names someone else.
    const spoofed = await app.request('/api/arniko/scans/coverage', {
      headers: { ...bearer(betaOwner), 'x-user-id': acmeOwner.userId },
    });
    expect(spoofed.status).toBe(200);
  });

  it('refuses an unknown or revoked credential', async () => {
    const unknown = await app.request('/api/arniko/scans/coverage', {
      headers: { Authorization: 'Bearer arniko_sk_not-a-real-key-but-long-enough' },
    });
    expect(unknown.status).toBe(401);

    await client.query(
      `UPDATE arniko_api_keys SET revoked_at = NOW() WHERE key_hash = $1`,
      [hashToken(acmeViewer.token)]
    );
    const revoked = await app.request('/api/arniko/scans/coverage', { headers: bearer(acmeViewer) });
    expect(revoked.status).toBe(401);
    await client.query(`UPDATE arniko_api_keys SET revoked_at = NULL WHERE key_hash = $1`, [
      hashToken(acmeViewer.token),
    ]);
  });

  it('starts a scan for the caller\'s project', async () => {
    const response = await startScan(acmeOwner);
    expect(response.status).toBe(200);
    const body = (await response.json()) as { scanId: string; projectId: string; organisationId: string };
    expect(body.projectId).toBe(acmeOwner.projectId);
    expect(body.organisationId).toBe(acmeOwner.organisationId);
  });

  it('answers 404, not 403, for another tenant\'s scan', async () => {
    const created = (await (await startScan(acmeOwner)).json()) as { scanId: string };
    const scanId = created.scanId;

    // The owner reads it.
    expect((await app.request(`/api/arniko/scans/${scanId}/findings`, { headers: bearer(acmeOwner) })).status).toBe(200);

    for (const path of [`/api/arniko/scans/${scanId}`, `/api/arniko/scans/${scanId}/findings`, `/api/arniko/scans/${scanId}/sarif`]) {
      const response = await app.request(path, { headers: bearer(betaOwner) });
      expect(response.status).toBe(404);
      const body = (await response.json()) as { error: string };
      expect(body.error).toBe('Scan not found');
    }
  });

  it('lets a viewer read but not scan', async () => {
    const attempt = await startScan(acmeViewer);
    expect(attempt.status).toBe(403);
    const body = (await attempt.json()) as { error: string; message: string };
    expect(body.error).toBe('Forbidden');
    expect(body.message).toContain('viewer');

    const created = (await (await startScan(acmeOwner)).json()) as { scanId: string };
    const read = await app.request(`/api/arniko/scans/${created.scanId}/findings`, {
      headers: bearer(acmeViewer),
    });
    expect(read.status).toBe(200);
  });

  it('answers 404 for a project in another tenant', async () => {
    const response = await startScan(acmeOwner, { projectId: betaOwner.projectId });
    expect(response.status).toBe(404);
    const body = (await response.json()) as { error: string };
    expect(body.error).toBe('Project not found');
  });

  it('writes an audit row for the scan and for the read, chained', async () => {
    const created = (await (await startScan(acmeOwner)).json()) as { scanId: string };
    const scanId = created.scanId;
    await app.request(`/api/arniko/scans/${scanId}/findings`, { headers: bearer(acmeOwner) });

    await audit.flush();
    const rows = await client.query<{
      action: string;
      outcome: string;
      resource_id: string;
      actor_user_id: string;
      organisation_id: string;
      project_id: string;
      previous_hash: string;
      current_hash: string;
      details: { tools?: string[] };
    }>(
      `SELECT action, outcome, resource_id, actor_user_id, organisation_id, project_id,
              previous_hash, current_hash, details
         FROM arniko_audit_log
        WHERE resource_id = $1
        ORDER BY sequence`,
      [scanId]
    );

    const actions = rows.rows.map((row) => `${row.action}:${row.outcome}`);
    expect(actions).toContain('scan.create:success');
    expect(actions).toContain('findings.read:success');

    const scanRow = rows.rows.find((row) => row.action === 'scan.create')!;
    expect(scanRow.actor_user_id).toBe(acmeOwner.userId);
    expect(scanRow.organisation_id).toBe(acmeOwner.organisationId);
    expect(scanRow.project_id).toBe(acmeOwner.projectId);

    // Each row names the hash of the row written before it.
    const all = await client.query<{ sequence: number; previous_hash: string; current_hash: string }>(
      'SELECT sequence, previous_hash, current_hash FROM arniko_audit_log ORDER BY sequence'
    );
    for (let i = 1; i < all.rows.length; i += 1) {
      expect(all.rows[i]!.previous_hash).toBe(all.rows[i - 1]!.current_hash);
    }
  });

  it('refuses a viewer a write, and audits the refusal', async () => {
    const response = await app.request(
      '/api/arniko/dashboard/findings/11111111-1111-4111-8111-111111111111/resolve',
      {
        method: 'POST',
        headers: { ...bearer(acmeViewer), 'content-type': 'application/json' },
        body: JSON.stringify({ resolutionNotes: 'attempted by a viewer' }),
      }
    );
    expect(response.status).toBe(403);

    await audit.flush();
    const denied = await client.query<{ outcome: string; details: { role?: string } }>(
      `SELECT outcome, details FROM arniko_audit_log
        WHERE action = 'finding.resolve' AND actor_user_id = $1
        ORDER BY sequence DESC LIMIT 1`,
      [acmeViewer.userId]
    );
    expect(denied.rows[0]?.outcome).toBe('denied');
    expect(denied.rows[0]?.details.role).toBe('viewer');
  });

  it('audits a findings-derived aggregate read', async () => {
    const response = await app.request('/api/arniko/scans/posture', { headers: bearer(acmeOwner) });
    expect(response.status).toBe(200);

    await audit.flush();
    const rows = await client.query<{ details: { source?: string } }>(
      `SELECT details FROM arniko_audit_log
        WHERE action = 'findings.read' AND details->>'source' = 'posture'
          AND actor_user_id = $1
        ORDER BY sequence DESC LIMIT 1`,
      [acmeOwner.userId]
    );
    expect(rows.rows[0]?.details.source).toBe('posture');
  });

  it('records a denied scan attempt', async () => {
    await startScan(acmeViewer);
    await audit.flush();
    const denied = await client.query<{ outcome: string; details: { role?: string } }>(
      `SELECT outcome, details FROM arniko_audit_log
        WHERE action = 'scan.create' AND actor_user_id = $1
        ORDER BY sequence DESC LIMIT 1`,
      [acmeViewer.userId]
    );
    expect(denied.rows[0]?.outcome).toBe('denied');
    expect(denied.rows[0]?.details.role).toBe('viewer');
  });

  it('keeps the audit log append-only', async () => {
    await expect(client.exec(`UPDATE arniko_audit_log SET action = 'rewritten'`)).rejects.toThrow(
      /append-only/
    );
    await expect(client.exec('DELETE FROM arniko_audit_log')).rejects.toThrow(/append-only/);
  });
});
