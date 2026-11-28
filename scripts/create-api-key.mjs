#!/usr/bin/env node
/**
 * Issue and revoke API keys.
 *
 *   node scripts/create-api-key.mjs \
 *     --email salik@dirgha.ai --organisation dirgha --project platform \
 *     --role owner --name "Salik Shah"
 *
 * Creates the organisation, project and user when they do not exist, and
 * prints the new key once. Only the SHA-256 digest is stored, so a lost key is
 * replaced, never recovered.
 *
 *   node scripts/create-api-key.mjs --revoke <key-id-or-prefix>
 *   node scripts/create-api-key.mjs --list
 */
import { createHash, randomBytes } from 'node:crypto';
import pg from 'pg';

const ROLES = ['owner', 'admin', 'member', 'viewer'];

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (!token.startsWith('--')) continue;
    const [flag, inline] = token.slice(2).split('=');
    if (inline !== undefined) {
      args[flag] = inline;
    } else if (argv[i + 1] && !argv[i + 1].startsWith('--')) {
      args[flag] = argv[i + 1];
      i += 1;
    } else {
      args[flag] = true;
    }
  }
  return args;
}

function usage(message) {
  if (message) console.error(`error: ${message}`);
  console.error(
    [
      'usage:',
      '  node scripts/create-api-key.mjs --email <email> --organisation <slug> [--project <slug>] [--role owner|admin|member|viewer] [--name <display name>] [--label <key label>]',
      '  node scripts/create-api-key.mjs --revoke <key id or prefix>',
      '  node scripts/create-api-key.mjs --list',
    ].join('\n')
  );
  process.exit(1);
}

const args = parseArgs(process.argv.slice(2));
const connectionString = process.env.ARNIKO_DATABASE_URL || process.env.DATABASE_URL;
if (!connectionString) usage('ARNIKO_DATABASE_URL (or DATABASE_URL) is not set.');

const client = new pg.Client({ connectionString });
await client.connect();

function digest(token) {
  return createHash('sha256').update(token, 'utf8').digest('hex');
}

try {
  if (args.list) {
    const { rows } = await client.query(
      `SELECT k.id, k.key_prefix, k.label, k.created_at, k.last_used_at, k.revoked_at,
              u.email, o.slug AS organisation, p.slug AS project, m.role
         FROM arniko_api_keys k
         JOIN arniko_users u ON u.id = k.user_id
         JOIN arniko_organisations o ON o.id = k.organisation_id
         LEFT JOIN arniko_projects p ON p.id = k.project_id
         JOIN arniko_memberships m ON m.user_id = k.user_id AND m.organisation_id = k.organisation_id
        ORDER BY k.created_at DESC`
    );
    if (rows.length === 0) {
      console.log('No API keys.');
    } else {
      for (const row of rows) {
        console.log(
          `${row.key_prefix}…  ${row.organisation}/${row.project ?? '-'}  ${row.role}  ${row.email}  ${
            row.revoked_at ? 'revoked' : 'active'
          }  last used ${row.last_used_at ? new Date(row.last_used_at).toISOString() : 'never'}  id ${row.id}`
        );
      }
    }
  } else if (args.revoke) {
    const reference = String(args.revoke);
    const { rows } = await client.query(
      `UPDATE arniko_api_keys
          SET revoked_at = NOW()
        WHERE revoked_at IS NULL
          AND (id::text = $1 OR key_prefix = $1 OR key_hash = $1)
      RETURNING id, key_prefix`,
      [reference]
    );
    if (rows.length === 0) {
      console.error(`No active key matches ${reference}.`);
      process.exitCode = 1;
    } else {
      for (const row of rows) console.log(`Revoked ${row.key_prefix}… (${row.id}).`);
    }
  } else {
    const email = typeof args.email === 'string' ? args.email.trim().toLowerCase() : null;
    const organisationSlug = typeof args.organisation === 'string' ? args.organisation.trim() : null;
    const projectSlug = typeof args.project === 'string' ? args.project.trim() : null;
    const requestedRole = typeof args.role === 'string' ? args.role : null;
    if (!email || !organisationSlug) usage('--email and --organisation are required.');
    if (requestedRole && !ROLES.includes(requestedRole)) {
      usage(`--role must be one of ${ROLES.join(', ')}.`);
    }

    const organisation = await client.query(
      `INSERT INTO arniko_organisations (slug, name)
       VALUES ($1, $1)
       ON CONFLICT (slug) DO UPDATE SET slug = EXCLUDED.slug
       RETURNING id, slug`,
      [organisationSlug]
    );
    const organisationId = organisation.rows[0].id;

    let projectId = null;
    if (projectSlug) {
      const project = await client.query(
        `INSERT INTO arniko_projects (organisation_id, slug, name)
         VALUES ($1, $2, $2)
         ON CONFLICT (organisation_id, slug) DO UPDATE SET slug = EXCLUDED.slug
         RETURNING id, slug`,
        [organisationId, projectSlug]
      );
      projectId = project.rows[0].id;
    }

    const user = await client.query(
      `INSERT INTO arniko_users (email, display_name)
       VALUES ($1, $2)
       ON CONFLICT (email) DO UPDATE SET email = EXCLUDED.email
       RETURNING id, email`,
      [email, typeof args.name === 'string' ? args.name : null]
    );
    const userId = user.rows[0].id;

    // A role is only changed when it is asked for. Issuing a replacement key
    // must not promote a viewer or demote an owner as a side effect: every key
    // that person holds resolves through this one membership row.
    const membership = requestedRole
      ? await client.query(
          `INSERT INTO arniko_memberships (organisation_id, user_id, role)
           VALUES ($1, $2, $3)
           ON CONFLICT (organisation_id, user_id) DO UPDATE SET role = EXCLUDED.role
           RETURNING role`,
          [organisationId, userId, requestedRole]
        )
      : await client.query(
          `INSERT INTO arniko_memberships (organisation_id, user_id, role)
           VALUES ($1, $2, 'member')
           ON CONFLICT (organisation_id, user_id) DO UPDATE SET user_id = EXCLUDED.user_id
           RETURNING role`,
          [organisationId, userId]
        );
    const role = membership.rows[0].role;

    const key = `arniko_sk_${randomBytes(32).toString('base64url')}`;
    const inserted = await client.query(
      `INSERT INTO arniko_api_keys (user_id, organisation_id, project_id, key_hash, key_prefix, label)
       VALUES ($1, $2, $3, $4, $5, $6)
       RETURNING id`,
      [userId, organisationId, projectId, digest(key), key.slice(0, 18), args.label ?? null]
    );

    console.log('');
    console.log('  API key (shown once, store it now):');
    console.log('');
    console.log(`    ${key}`);
    console.log('');
    console.log(`  organisation : ${organisationSlug}`);
    console.log(`  project      : ${projectSlug ?? '(none - requests must name projectId)'}`);
    console.log(`  user         : ${email}`);
    console.log(`  role         : ${role}${requestedRole ? '' : ' (existing membership kept; pass --role to change it)'}`);
    console.log(`  key id       : ${inserted.rows[0].id}`);
    console.log('');
  }
} catch (error) {
  console.error(`failed: ${error.message}`);
  process.exitCode = 1;
} finally {
  await client.end();
}
