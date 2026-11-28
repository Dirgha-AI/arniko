/**
 * The driver is loaded only when there is somewhere to persist.
 *
 * `drizzle-orm`, its node-postgres binding and the generated schema are the
 * largest module graph in the project, and loading them cost every scan about
 * half a second whether or not it had a database — which, for the CLI, it
 * almost never does. `src/orchestrator.ts` therefore reaches them with
 * `import()` inside `src/db/persistence.ts`.
 *
 * The structural assertion below is the guard that keeps it that way. A static
 * import added back to the orchestrator passes every other test in this suite
 * and silently returns the half second, which is exactly the regression this
 * file exists to catch.
 */

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { openPersistence } from '../../src/db/persistence.js';
import { ArnikoOrchestrator } from '../../src/orchestrator.js';

const orchestratorSource = readFileSync(
  fileURLToPath(new URL('../../src/orchestrator.ts', import.meta.url)),
  'utf8'
);

describe('the database driver stays out of the scan path', () => {
  it('imports no database package at module scope', () => {
    // Value imports only: `import type` costs nothing at runtime and is how the
    // orchestrator names the shapes it holds.
    const staticValueImports = [...orchestratorSource.matchAll(/^\s*import\s+(?!type\b)([^;]+?)\s+from\s+'([^']+)'/gm)];
    const specifiers = staticValueImports.map((match) => match[2]!);

    for (const forbidden of ['drizzle-orm', 'drizzle-orm/node-postgres', 'pg', './db/schema.js']) {
      expect(specifiers).not.toContain(forbidden);
    }
  });

  it('reaches the driver through a dynamic import instead', () => {
    expect(orchestratorSource).toMatch(/import\('\.\/db\/persistence\.js'\)/);
  });

  it('resolves no database when the process has no connection string', async () => {
    const saved = { url: process.env['DATABASE_URL'], arniko: process.env['ARNIKO_DATABASE_URL'] };
    delete process.env['DATABASE_URL'];
    delete process.env['ARNIKO_DATABASE_URL'];
    try {
      const orchestrator = new ArnikoOrchestrator({ scanners: {} });
      // An in-memory scan is the assertion: it runs, records findings and reads
      // them back without a driver, which is what a scan on a laptop does.
      const id = await orchestrator.startScan('user-1', 'repository', '.', []);
      // `startScan` resolves as soon as the scan is accepted, so the drain is
      // what proves it ran to an outcome rather than only being registered.
      const drained = await orchestrator.drain(5000);
      expect(drained.drained).toBe(true);

      const findings = await orchestrator.getFindings(id);
      expect(findings).not.toBeNull();
      expect(findings!.findings).toEqual([]);
      // No scanner was requested, so nothing was checked. That is a failure to
      // report an answer, not a clean scan.
      expect(findings!.status).toBe('failed');
      await orchestrator.close();
    } finally {
      if (saved.url !== undefined) process.env['DATABASE_URL'] = saved.url;
      if (saved.arniko !== undefined) process.env['ARNIKO_DATABASE_URL'] = saved.arniko;
    }
  });
});

describe('openPersistence', () => {
  it('wraps a client the caller owns and leaves it running on close', async () => {
    // A minimal stand-in: the point is which client comes back and that close
    // does not end something this module did not open.
    const client = { marker: 'caller-owned' };
    const store = await openPersistence(null, client as never);

    expect(store.db).toBe(client);
    expect(store.schema.scans).toBeDefined();
    // The operators travel with the client so a query is built against the same
    // drizzle instance the client came from.
    expect(typeof store.eq).toBe('function');
    expect(typeof store.and).toBe('function');
    expect(typeof store.inArray).toBe('function');
    expect(typeof store.desc).toBe('function');

    await expect(store.close()).resolves.toBeUndefined();
  });

  it('refuses to open nothing', async () => {
    await expect(openPersistence(null)).rejects.toThrow(/connection string or a client/);
  });
});

describe('a closed orchestrator', () => {
  it('drops the resolution it would otherwise hand out, and reads from memory after close', async () => {
    // `close()` ends the pool. The memo that `persistenceFor()` hands out next
    // has to go with it: left in place, a reader that arrives after close is
    // given a client whose pool is dead and throws, where the contract for a
    // closed orchestrator is a process with no database.
    //
    // Observed through the memo rather than through a throw, because a client
    // passed in owns its own pool and this module does not end it — so there is
    // no real pool here to end, and a test that waited for the throw would pass
    // on the defect.
    const client = { query: { scans: { findFirst: async () => null } } };
    const orchestrator = new ArnikoOrchestrator({ scanners: {} }, client as never);
    const memo = () => (orchestrator as unknown as { openingPersistence: unknown }).openingPersistence;

    await orchestrator.getStatus('00000000-0000-4000-8000-000000000000');
    expect(memo()).not.toBeNull();

    await orchestrator.close();
    expect(memo()).toBeNull();
    await expect(orchestrator.getStatus('00000000-0000-4000-8000-000000000000')).resolves.toBeNull();
  });
});
