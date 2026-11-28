/**
 * The contract's identifier names something that exists.
 *
 * Every document stamps `CONTRACT_SCHEMA_URI`, and that URI used to be
 * `https://arniko.dev/schema/findings/2.json` — a host that does not resolve.
 * A validator, an editor, or an integrator following the stamp got a DNS
 * failure, which is a false claim in every document Arniko wrote. Two things
 * hold now: the identifier is a URN, so it does not assert an address nobody
 * serves, and the bytes are where the schema says they are — in the package and
 * at `GET /schema/findings/2.json` on a running instance.
 */

import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { createApp } from '../../src/app.js';
import { ArnikoOrchestrator } from '../../src/orchestrator.js';
import { ArnikoDb } from '../../src/db/client.js';
import { AuditService } from '../../src/audit/auditService.js';
import { Authenticator } from '../../src/auth/authenticator.js';
import { CONTRACT_SCHEMA_URI } from '../../src/contract/types.js';

const REPO = fileURLToPath(new URL('../..', import.meta.url));
const SCHEMA_PATH = join(REPO, 'schema/findings-2.schema.json');

describe('the contract identifier', () => {
  it('is the one the schema declares, in both the document and the instance stamp', () => {
    const schema = JSON.parse(readFileSync(SCHEMA_PATH, 'utf8')) as {
      $id: string;
      $comment?: string;
      properties: { $schema: { const: string } };
    };
    expect(schema.$id).toBe(CONTRACT_SCHEMA_URI);
    expect(schema.properties.$schema.const).toBe(CONTRACT_SCHEMA_URI);
    // The identifier is a URN: it names the contract without claiming a host.
    // If it becomes a URL again, the comment has to say which host serves it.
    expect(CONTRACT_SCHEMA_URI.startsWith('urn:')).toBe(true);
    expect(schema.$comment ?? '').toMatch(/arniko\.dev/);
  });

  it('serves the schema at the path the identifier names, byte for byte', async () => {
    const app = createApp({
      orchestrator: new ArnikoOrchestrator({ scanners: {} }),
      db: null,
      arnikoDb: new ArnikoDb(''),
      identity: null,
      authenticator: new Authenticator(null, { production: false, envApiKeys: [], developmentKey: null }),
      audit: new AuditService(null),
    });
    const response = await app.request('/schema/findings/2.json');
    expect(response.status).toBe(200);
    expect(response.headers.get('content-type')).toContain('application/schema+json');
    expect(await response.text()).toBe(readFileSync(SCHEMA_PATH, 'utf8'));
  });

  it('leaves no code stamping a URL under a host that does not resolve', () => {
    // A quoted literal is something Arniko writes into a document: a schema
    // id, a SARIF `informationUri`, a link in an exported report. Prose in a
    // document may explain why arniko.dev is not delegated; code may not point
    // anybody at it.
    const offenders: string[] = [];
    const scan = (directory: string): void => {
      for (const entry of readdirSync(directory)) {
        const path = join(directory, entry);
        if (statSync(path).isDirectory()) {
          scan(path);
          continue;
        }
        // A module contract is a document an agent reads before writing code here,
        // so a URL in it is as much a stamp as one in a string literal.
        if (!entry.endsWith('.ts') && !entry.endsWith('.md')) continue;
        if (/['"`]https:\/\/arniko\.dev/.test(readFileSync(path, 'utf8'))) offenders.push(path.slice(REPO.length + 1));
      }
    };
    scan(join(REPO, 'src'));
    // The site is where a reader meets the identifier first.
    scan(join(REPO, 'website/docs'));
    expect(offenders).toEqual([]);
  });
});
