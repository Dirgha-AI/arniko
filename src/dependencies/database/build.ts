/**
 * Building the advisory database from OSV records.
 *
 * A build takes one input per ecosystem — a source of JSON documents plus the
 * instant they were read and a digest of what was read — and writes one SQLite
 * file. The file is self-describing: `meta` carries the schema version and the
 * build instant, and `source` carries every feed that contributed, its licence,
 * its attribution line, its read date and how many records it produced.
 *
 * Two derivations happen here rather than at query time, deliberately. Names are
 * normalised once (a scan that normalised per lookup would pay for it on every
 * package and could drift from the build). Severity is resolved once, including
 * the alias pass: a PySEC or GO record often states no severity while its GHSA
 * alias does, and inheriting it here is what stops half the Go and PyPI corpus
 * from being reported unrated.
 */

import type { DatabaseSync as DatabaseSyncType } from 'node:sqlite';
import { DEPENDENCY_DB_SCHEMA_VERSION, SCHEMA, loadDatabaseSync } from './schema.js';
import { canonicalId, parseOsvRecord, type SeveritySource } from './osv-record.js';
import { ECOSYSTEM_SOURCES, type Ecosystem } from '../ecosystems.js';

export interface BuildSource {
  ecosystem: Ecosystem;
  /** The upstream URL, or a local path for a build from a directory. */
  url: string;
  /** When the records were read from upstream, ISO-8601. */
  readAt: string;
  /**
   * Where that instant came from: `fetch` for a download Arniko made, or
   * `archive_mtime` for a local archive whose own modification time is the best
   * evidence of when it was read. A build never pretends to have read today what
   * it was handed from a mirror.
   */
  readAtSource?: 'fetch' | 'archive_mtime';
  /** SHA-256 of the archive that was read, when there was one. */
  digest: string | null;
  records: AsyncIterable<{ name: string; data: Buffer }> | Iterable<{ name: string; data: Buffer }>;
}

export interface BuildSourceSummary {
  ecosystem: Ecosystem;
  records: number;
  advisories: number;
  rejected: number;
  /** The first few rejects with their reason, for a caller that prints them. */
  samples: string[];
}

export interface BuildResult {
  path: string;
  builtAt: string;
  schemaVersion: number;
  sources: BuildSourceSummary[];
}

export interface BuildOptions {
  output: string;
  sources: BuildSource[];
  /** The build instant. Defaults to now; tests pin it for a reproducible file. */
  now?: Date;
  /** Arniko's version, recorded so a reader can tell which build wrote the file. */
  toolVersion?: string;
}

const MAX_SAMPLES = 20;

/** Writes a database from already-read records. */
export async function buildAdvisoryDatabase(options: BuildOptions): Promise<BuildResult> {
  const DatabaseSync = loadDatabaseSync();
  const builtAt = (options.now ?? new Date()).toISOString();
  const db = new DatabaseSync(options.output);
  const summaries: BuildSourceSummary[] = [];

  try {
    db.exec('PRAGMA journal_mode = WAL');
    db.exec('PRAGMA synchronous = NORMAL');
    db.exec(SCHEMA);

    const insertMeta = db.prepare('INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)');
    insertMeta.run('schema_version', String(DEPENDENCY_DB_SCHEMA_VERSION));
    insertMeta.run('built_at', builtAt);
    insertMeta.run('tool_version', options.toolVersion ?? '0.0.0');

    const insertSource = db.prepare(
      `INSERT OR REPLACE INTO source (ecosystem, osv_ecosystem, url, licence, attribution, read_at, read_at_source, digest, records, advisories, rejected)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );
    const insertAdvisory = db.prepare(
      `INSERT INTO advisory (id, summary, severity, severity_source, severity_basis, published, modified, withdrawn, aliases, reference_urls)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET
         severity = CASE WHEN excluded.severity_source != 'none' THEN excluded.severity ELSE advisory.severity END,
         severity_source = CASE WHEN excluded.severity_source != 'none' THEN excluded.severity_source ELSE advisory.severity_source END,
         severity_basis = CASE WHEN excluded.severity_source != 'none' THEN excluded.severity_basis ELSE advisory.severity_basis END,
         summary = CASE WHEN excluded.summary != '' THEN excluded.summary ELSE advisory.summary END,
         aliases = excluded.aliases`,
    );
    const insertAffected = db.prepare(
      `INSERT INTO affected (advisory_id, ecosystem, name_raw, name_norm, ranges, versions, purl, ecosystem_specific)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    );

    const seen = new Set<string>();
    const built: BuildSourceSummary[] = [];

    for (const source of options.sources) {
      const supported = new Set<Ecosystem>([source.ecosystem]);
      let records = 0;
      let inserted = 0;
      let rejected = 0;
      const samples: string[] = [];

      db.exec('BEGIN');
      try {
        for await (const record of source.records) {
          records += 1;
          let json: unknown;
          try {
            json = JSON.parse(record.data.toString('utf8'));
          } catch {
            rejected += 1;
            if (samples.length < MAX_SAMPLES) samples.push(`${record.name}: not valid JSON`);
            continue;
          }

          const parsed = parseOsvRecord(json, supported);
          if (parsed.kind === 'rejected') {
            rejected += 1;
            if (samples.length < MAX_SAMPLES) samples.push(`${record.name}: ${parsed.reason}`);
            continue;
          }

          const advisory = parsed.advisory;
          for (const dropped of advisory.dropped) {
            if (samples.length < MAX_SAMPLES) samples.push(`${advisory.id}: ${dropped}`);
          }

          if (!seen.has(advisory.id)) {
            insertAdvisory.run(
              advisory.id,
              advisory.summary,
              advisory.severity,
              advisory.severitySource,
              advisory.severityBasis,
              advisory.published,
              advisory.modified,
              advisory.withdrawn,
              JSON.stringify(advisory.aliases),
              JSON.stringify(advisory.references),
            );
            seen.add(advisory.id);
            inserted += 1;
          }

          for (const row of advisory.affected) {
            if (row.ecosystem !== source.ecosystem) continue;
            insertAffected.run(
              advisory.id,
              row.ecosystem,
              row.nameRaw,
              row.nameNorm,
              JSON.stringify(row.ranges),
              JSON.stringify(row.versions),
              row.purl,
              JSON.stringify(row.ecosystemSpecific ?? null),
            );
          }
        }
        db.exec('COMMIT');
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      }

      const meta = ECOSYSTEM_SOURCES[source.ecosystem];
      insertSource.run(
        source.ecosystem,
        meta.osvEcosystem,
        source.url,
        meta.licence,
        meta.attribution,
        source.readAt,
        source.readAtSource ?? 'fetch',
        source.digest,
        records,
        inserted,
        rejected,
      );
      const summary = { ecosystem: source.ecosystem, records, advisories: inserted, rejected, samples };
      summaries.push(summary);
      built.push(summary);
    }

    /**
     * A feed that contributed nothing is a broken build, not an empty one.
     *
     * This is the difference between "this ecosystem has no advisories" and "we
     * could not read this ecosystem", and only the second is true when a download
     * was truncated, an archive used a compression method the reader does not
     * know, or every record in it failed to parse. Writing a database in that
     * state would let every package in the ecosystem be reported clean, so the
     * build refuses and the previous database stays in place.
     */
    const empty = built.filter((summary) => summary.advisories === 0);
    if (empty.length > 0) {
      throw new Error(
        `refusing to write a database where ${empty
          .map((summary) => `${summary.ecosystem} contributed ${summary.records} record(s) and 0 advisories`)
          .join(', ')}; an ecosystem with no advisories would report every package as clean`,
      );
    }

    inheritSeverityFromAliases(db);
    db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
  } finally {
    db.close();
  }

  return { path: options.output, builtAt, schemaVersion: DEPENDENCY_DB_SCHEMA_VERSION, sources: summaries };
}

/**
 * Severity inheritance across aliases, in one place.
 *
 * A record whose feed states no severity adopts the severity of an alias record
 * that does, and the row records which alias it came from so the number is
 * traceable rather than assumed. Records that name the same CVE as another
 * record are covered by the same pass, since a CVE is what the alias lists.
 */
function inheritSeverityFromAliases(db: DatabaseSyncType): void {
  const rows = db
    .prepare('SELECT id, severity, severity_source, severity_basis, aliases FROM advisory')
    .all() as Array<{ id: string; severity: string; severity_source: string; severity_basis: string | null; aliases: string }>;

  const donor = new Map<string, { severity: string; source: string; basis: string | null }>();
  for (const row of rows) {
    if (row.severity_source === 'none') continue;
    donor.set(row.id, { severity: row.severity, source: row.severity_source, basis: row.severity_basis });
  }
  if (donor.size === 0) return;

  const update = db.prepare(
    'UPDATE advisory SET severity = ?, severity_source = ?, severity_basis = ? WHERE id = ?',
  );
  db.exec('BEGIN');
  try {
    for (const row of rows) {
      if (row.severity_source !== 'none') continue;
      const aliases = JSON.parse(row.aliases) as string[];
      const candidates = [...aliases, canonicalId(row.id, aliases)];
      const found = candidates.find((candidate) => candidate !== row.id && donor.has(candidate));
      if (!found) continue;
      const source = donor.get(found);
      if (!source) continue;
      update.run(source.severity, 'alias' satisfies SeveritySource, found, row.id);
    }
    db.exec('COMMIT');
  } catch (error) {
    db.exec('ROLLBACK');
    throw error;
  }
}
