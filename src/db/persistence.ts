/**
 * The database layer, loaded on demand.
 *
 * Postgres persistence is one feature of this program and it is not the
 * common one: `arniko scan` on a laptop, in CI, or on an air-gapped box has no
 * database at all and runs entirely in memory. Loading the driver anyway cost
 * every one of those runs about half a second before it did any work, because
 * `drizzle-orm`, its node-postgres binding and the generated schema together
 * are the largest module graph in the project.
 *
 * So the imports live here and this module is reached with `import()` at the
 * moment something actually has to be written. A process with no connection
 * string never loads it, and one with a database pays for it once.
 *
 * The operators are re-exported beside the client so a caller builds a query
 * against the same `drizzle-orm` instance the client came from: two copies of
 * the library on one query object is the kind of mismatch that fails at
 * runtime rather than at compile time.
 */

import { and, desc, eq, gt, inArray, lt, or } from 'drizzle-orm';
import { drizzle, type NodePgDatabase } from 'drizzle-orm/node-postgres';
import { Pool } from 'pg';
import * as schema from './schema.js';

export type DatabaseSchema = typeof schema;
export type DatabaseClient = NodePgDatabase<DatabaseSchema>;

export interface Persistence {
  db: DatabaseClient;
  schema: DatabaseSchema;
  eq: typeof eq;
  desc: typeof desc;
  and: typeof and;
  inArray: typeof inArray;
  /** Comparison operators for keyset paging: a page after a timestamp, not an offset. */
  lt: typeof lt;
  gt: typeof gt;
  or: typeof or;
  /** Ends the pool if this module opened one; a client passed in is left running. */
  close: () => Promise<void>;
}

/**
 * Opens a pool for `connectionString`, or wraps a client the caller owns.
 *
 * `close` ends only a pool opened here. A client passed in belongs to whoever
 * created it, and closing it would take the rest of their process down with a
 * scan.
 */
export async function openPersistence(
  connectionString: string | null,
  existing?: DatabaseClient
): Promise<Persistence> {
  const operators = { eq, desc, and, inArray, lt, gt, or };

  if (existing) {
    return { db: existing, schema, ...operators, close: async () => {} };
  }

  if (!connectionString) throw new Error('openPersistence needs a connection string or a client');

  const pool = new Pool({
    connectionString,
    max: 20,
    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: 2000,
  });
  return {
    db: drizzle(pool, { schema }),
    schema,
    ...operators,
    close: () => pool.end(),
  };
}
