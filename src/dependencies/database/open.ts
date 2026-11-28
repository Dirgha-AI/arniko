/**
 * Opening a built database, and deciding whether it may answer a question.
 *
 * Three refusals live here, and all three produce a named reason rather than an
 * empty result: the file is absent, the file was written by a different schema
 * version, or the file cannot be read at all. Each of those is an `unknown` for
 * every package in the affected ecosystem — which is the whole point, because an
 * empty advisory answer and an unanswerable advisory question look identical to
 * a caller that only reads the findings list.
 */

import { existsSync } from 'node:fs';
import type { DatabaseSync as DatabaseSyncType } from 'node:sqlite';
import { DEPENDENCY_DB_SCHEMA_VERSION, loadDatabaseSync } from './schema.js';
import { ECOSYSTEMS, type Ecosystem } from '../ecosystems.js';
import type { DatabaseAssessment, DatabaseState } from '../types.js';
import type { OsvRange } from '../ranges.js';

export interface SourceRow {
  ecosystem: Ecosystem;
  url: string;
  licence: string;
  attribution: string;
  readAt: string;
  readAtSource: string;
  digest: string | null;
  records: number;
  advisories: number;
  rejected: number;
}

export interface AffectedMatch {
  advisoryId: string;
  summary: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  severitySource: string;
  severityBasis: string | null;
  published: string | null;
  modified: string | null;
  withdrawn: string | null;
  aliases: string[];
  references: string[];
  ranges: OsvRange[];
  versions: string[];
  nameRaw: string;
}

export type OpenOutcome =
  | { kind: 'open'; db: AdvisoryDatabase }
  | { kind: 'unavailable'; reason: Exclude<DatabaseState, 'fresh' | 'stale'>; detail: string };

interface AdvisoryJoinRow {
  advisory_id: string;
  summary: string | null;
  severity: string;
  severity_source: string;
  severity_basis: string | null;
  published: string | null;
  modified: string | null;
  withdrawn: string | null;
  aliases: string;
  reference_urls: string;
  ranges: string;
  versions: string;
  name_raw: string;
}

export class AdvisoryDatabase {
  constructor(
    readonly path: string,
    private readonly handle: DatabaseSyncType,
    readonly builtAt: string | null,
    readonly schemaVersion: number,
    readonly sources: SourceRow[],
  ) {}

  /**
   * Every advisory row for one package, before any version filtering.
   *
   * The query is an index lookup on the normalised name, which is the one thing
   * a scan does per package; version filtering happens in the caller because
   * per-ecosystem version order cannot be expressed in SQLite.
   */
  affectedFor(ecosystem: Ecosystem, nameNorm: string): AffectedMatch[] {
    const rows = this.handle
      .prepare(
        `SELECT a.id AS advisory_id, a.summary, a.severity, a.severity_source, a.severity_basis,
                a.published, a.modified, a.withdrawn, a.aliases, a.reference_urls,
                f.ranges, f.versions, f.name_raw
         FROM affected f JOIN advisory a ON a.id = f.advisory_id
         WHERE f.ecosystem = ? AND f.name_norm = ?`,
      )
      .all(ecosystem, nameNorm) as unknown as AdvisoryJoinRow[];

    return rows.map((row) => ({
      advisoryId: row.advisory_id,
      summary: row.summary ?? '',
      severity: row.severity as AffectedMatch['severity'],
      severitySource: row.severity_source,
      severityBasis: row.severity_basis,
      published: row.published,
      modified: row.modified,
      withdrawn: row.withdrawn,
      aliases: JSON.parse(row.aliases) as string[],
      references: JSON.parse(row.reference_urls) as string[],
      ranges: JSON.parse(row.ranges) as OsvRange[],
      versions: JSON.parse(row.versions) as string[],
      nameRaw: row.name_raw,
    }));
  }

  /** The row describing one ecosystem's feed, when it was part of this build. */
  sourceFor(ecosystem: Ecosystem): SourceRow | null {
    return this.sources.find((source) => source.ecosystem === ecosystem) ?? null;
  }

  /**
   * Freshness for one ecosystem. A read date that cannot be parsed is treated as
   * unknown age, which makes the database stale: a record whose age cannot be
   * established must not license the word "clean".
   */
  assess(ecosystem: Ecosystem, now: Date, maxAgeDays: number): DatabaseAssessment {
    const source = this.sourceFor(ecosystem);
    if (!source) {
      return {
        ecosystem,
        state: 'missing',
        readAt: null,
        ageDays: null,
        records: 0,
        detail: `this database holds no ${ecosystem} records, so ${ecosystem} packages were not checked`,
      };
    }

    /**
     * A feed that yielded nothing is a broken feed, not an empty one. This is the
     * shape a corrupt or truncated archive takes: the reader returns no entries,
     * the build writes a source row with zero records, and every package in that
     * ecosystem would otherwise be answered "no advisories" — the exact
     * false-clean this module exists to prevent.
     */
    if (source.records === 0 || source.advisories === 0) {
      return {
        ecosystem,
        state: 'unreadable',
        readAt: source.readAt,
        ageDays: null,
        records: source.records,
        detail: `the ${ecosystem} feed at ${source.url} contributed ${source.advisories} advisories from ${source.records} record(s), so an absence of matches says nothing`,
      };
    }

    const read = Date.parse(source.readAt);
    if (Number.isNaN(read)) {
      return {
        ecosystem,
        state: 'stale',
        readAt: source.readAt,
        ageDays: null,
        records: source.records,
        detail: `the ${ecosystem} records carry the unparseable read date "${source.readAt}", so their age is unknown`,
      };
    }

    const ageDays = Math.max(0, Math.floor((now.getTime() - read) / 86_400_000));
    const fresh = ageDays <= maxAgeDays;
    return {
      ecosystem,
      state: fresh ? 'fresh' : 'stale',
      readAt: source.readAt,
      ageDays,
      records: source.records,
      detail: fresh
        ? `${ecosystem} records read ${ageDays} day(s) ago from ${source.url}`
        : `the ${ecosystem} records were read ${ageDays} days ago, beyond the ${maxAgeDays}-day limit, so a package they do not mention cannot be called clean`,
    };
  }

  close(): void {
    this.handle.close();
  }
}

/**
 * Opens a database file, or says precisely why it cannot be used.
 *
 * The schema check is a refusal, not a migration. A file built under different
 * derivations (a different name normalisation, a different severity precedence)
 * would answer with the old rules, and a stale answer that looks authoritative is
 * worse than a recorded inability to answer.
 */
export function openAdvisoryDatabase(path: string | null | undefined): OpenOutcome {
  if (!path) {
    return {
      kind: 'unavailable',
      reason: 'missing',
      detail: 'no advisory database path was given, so no package was checked against one',
    };
  }
  if (!existsSync(path)) {
    return {
      kind: 'unavailable',
      reason: 'missing',
      detail: `no advisory database at ${path}; run \`arniko deps update\` to build one`,
    };
  }

  let DatabaseSync: new (path: string) => DatabaseSyncType;
  try {
    DatabaseSync = loadDatabaseSync();
  } catch (error) {
    return {
      kind: 'unavailable',
      reason: 'unreadable',
      detail: error instanceof Error ? error.message : String(error),
    };
  }

  let handle: DatabaseSyncType;
  try {
    handle = new DatabaseSync(path);
  } catch (error) {
    return {
      kind: 'unavailable',
      reason: 'unreadable',
      detail: `${path} could not be opened: ${error instanceof Error ? error.message : String(error)}`,
    };
  }

  try {
    const metaRows = handle.prepare('SELECT key, value FROM meta').all() as unknown as Array<{
      key: string;
      value: string;
    }>;
    const meta = new Map(metaRows.map((row) => [row.key, row.value]));

    const versionText = meta.get('schema_version');
    if (versionText === undefined) {
      handle.close();
      return {
        kind: 'unavailable',
        reason: 'unreadable',
        detail: `${path} has no schema_version: it is not an Arniko advisory database`,
      };
    }
    const schemaVersion = Number(versionText);
    if (schemaVersion !== DEPENDENCY_DB_SCHEMA_VERSION) {
      handle.close();
      return {
        kind: 'unavailable',
        reason: 'schema_mismatch',
        detail:
          `${path} was built at schema ${versionText}, this build reads ${DEPENDENCY_DB_SCHEMA_VERSION}; ` +
          'rebuild it with `arniko deps update` so every derived answer matches the code',
      };
    }

    const sources = (
      handle
        .prepare(
          'SELECT ecosystem, url, licence, attribution, read_at, read_at_source, digest, records, advisories, rejected FROM source ORDER BY ecosystem',
        )
        .all() as unknown as Array<{
        ecosystem: string;
        url: string;
        licence: string;
        attribution: string;
        read_at: string;
        read_at_source: string;
        digest: string | null;
        records: number;
        advisories: number;
        rejected: number;
      }>
    )
      .filter((row): row is typeof row & { ecosystem: Ecosystem } =>
        (ECOSYSTEMS as readonly string[]).includes(row.ecosystem),
      )
      .map((row) => ({
        ecosystem: row.ecosystem,
        url: row.url,
        licence: row.licence,
        attribution: row.attribution,
        readAt: row.read_at,
        readAtSource: row.read_at_source,
        digest: row.digest,
        records: row.records,
        advisories: row.advisories,
        rejected: row.rejected,
      }));

    return {
      kind: 'open',
      db: new AdvisoryDatabase(path, handle, meta.get('built_at') ?? null, schemaVersion, sources),
    };
  } catch (error) {
    try {
      handle.close();
    } catch {
      // The handle is already unusable; the reason below is what a caller needs.
    }
    return {
      kind: 'unavailable',
      reason: 'unreadable',
      detail: `${path} could not be read as an advisory database: ${error instanceof Error ? error.message : String(error)}`,
    };
  }
}
