/**
 * The `hasDatabase` memo must not outlive a null open (SAL-241).
 *
 * `openingPersistence` stayed non-null after the promise resolved `null` (no
 * database URL, or a closed orchestrator), so `hasDatabase` said `true` forever
 * and the scan path looked for rows in a database that was never opened.
 */

import { afterEach, describe, expect, it } from 'vitest';
import { ArnikoOrchestrator, type ArnikoConfig } from '../src/orchestrator.js';

interface PersistenceInternals {
  readonly hasDatabase: boolean;
  persistenceFor(): Promise<unknown>;
}

const saved = {
  arniko: process.env.ARNIKO_DATABASE_URL,
  database: process.env.DATABASE_URL,
};

afterEach(() => {
  if (saved.arniko === undefined) delete process.env.ARNIKO_DATABASE_URL;
  else process.env.ARNIKO_DATABASE_URL = saved.arniko;
  if (saved.database === undefined) delete process.env.DATABASE_URL;
  else process.env.DATABASE_URL = saved.database;
});

describe('hasDatabase after the persistence open resolves null', () => {
  it('stays false instead of claiming a database the process never opened', async () => {
    delete process.env.ARNIKO_DATABASE_URL;
    delete process.env.DATABASE_URL;
    const orchestrator = new ArnikoOrchestrator({ scanners: {} } as unknown as ArnikoConfig);
    const internals = orchestrator as unknown as PersistenceInternals;

    expect(internals.hasDatabase).toBe(false);
    expect(await internals.persistenceFor()).toBeNull();
    expect(internals.hasDatabase).toBe(false);
    await orchestrator.close();
  });
});
