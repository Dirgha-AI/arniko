/**
 * Loading the energy graph, and everything the loader refuses to do.
 *
 * The graph is a directory of records. This module reads it once, validates
 * every record, and fails closed at every step:
 *
 * - A missing directory, an unreadable file, or a record without a required
 *   field is an issue with a file name and a reason. It is never a skip.
 * - `loaded` is false when no record could be read. A caller that then
 *   annotates findings must report them as unannotated with `reason`, never as
 *   unrecognised repositories — those are different facts and the difference
 *   matters to the reader.
 * - A single bad record among good ones is recorded in `issues` and reported
 *   in the annotation document's corpus block, so a shrunken graph is visible.
 *
 * The digest is computed over the records' identities and content, so an
 * annotation can say which graph produced it.
 */

import { createHash } from 'crypto';
import { readFileSync, readdirSync, statSync } from 'fs';
import { join } from 'path';
import { ENERGY_PROFILE, type SectorProfile } from './sector.js';
import type {
  Basis,
  Concluded,
  Deployment,
  CorpusIssue,
  CorpusLoadResult,
  DependencySet,
  EnergyCorpus,
  EnergyRepoRecord,
  LicenceField,
  StandardTouch,
  TrustBoundary,
} from './types.js';

/** Record schema the energy profile accepts. A newer record is a mismatch, not a warning. */
export const RECORD_SCHEMA = ENERGY_PROFILE.recordSchema;
/** Corpus schema of the energy profile. */
export const CORPUS_SCHEMA = ENERGY_PROFILE.corpusSchema;

const BASES: readonly Basis[] = ['direct', 'documented', 'inferred', 'unknown'];

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * A deployment claim carries the shape its basis requires.
 *
 * `documented` means the repository says it, so it must name the file and line
 * that says it. `likely` means something in the record gives a reason, so it
 * must state the reason and must not claim a source it does not have. A buyer
 * checks this field first, and a claim without either is the one thing here that
 * reads as hollow.
 */
function deploymentClaim(claim: Concluded<string>, file: string): Concluded<string> {
  const value = claim.value;
  if ((value === 'documented' || value === 'no') && claim.source === null) {
    throw new Error(`${file}: operator_deployed is ${value} but names no source`);
  }
  if (value === 'likely' && (claim.rationale === null || claim.rationale.length < 20)) {
    throw new Error(`${file}: operator_deployed is likely but states no reason`);
  }
  if (value === 'likely' && claim.source !== null) {
    throw new Error(`${file}: operator_deployed is likely but carries a source, which makes it documented`);
  }
  if (value === 'unknown' && claim.basis !== 'unknown') {
    throw new Error(`${file}: operator_deployed is unknown but its basis is ${claim.basis}`);
  }
  return claim;
}

function concluded<T>(value: unknown, file: string, field: string, allowed?: readonly string[]): Concluded<T> {
  if (!isRecord(value)) throw new Error(`${file}: ${field} is not an object`);
  if (!('value' in value)) throw new Error(`${file}: ${field} has no value`);
  const basis = value.basis;
  if (typeof basis !== 'string' || !BASES.includes(basis as Basis)) {
    throw new Error(`${file}: ${field}.basis is ${String(basis)}, not one of ${BASES.join(', ')}`);
  }
  if (allowed && typeof value.value === 'string' && !allowed.includes(value.value)) {
    throw new Error(`${file}: ${field}.value is ${JSON.stringify(value.value)}, not one of ${allowed.join(', ')}`);
  }
  const source = value.source ?? null;
  const rationale = value.rationale ?? null;
  if (source !== null && typeof source !== 'string') throw new Error(`${file}: ${field}.source is not a string or null`);
  if (rationale !== null && typeof rationale !== 'string') {
    throw new Error(`${file}: ${field}.rationale is not a string or null`);
  }
  if (basis !== 'unknown' && source === null && rationale === null) {
    throw new Error(`${file}: ${field} claims basis ${basis} with neither a source nor a rationale`);
  }
  if (basis === 'unknown' && value.value !== 'unknown' && value.value !== null) {
    // "unknown" with a value is a claim wearing the word unknown. A reader
    // downstream cannot tell it from a measured fact, so the loader refuses it.
    throw new Error(`${file}: ${field} has basis unknown but names ${JSON.stringify(value.value)}`);
  }
  return { value: value.value as T, basis: basis as Basis, source, rationale };
}

function text(value: unknown, file: string, field: string): string {
  if (typeof value !== 'string' || value.length === 0) throw new Error(`${file}: ${field} is not a non-empty string`);
  return value;
}

function stringList(value: unknown, file: string, field: string): string[] {
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value) || value.some((v) => typeof v !== 'string')) {
    throw new Error(`${file}: ${field} is not a list of strings`);
  }
  return value as string[];
}

function licence(value: unknown, file: string): LicenceField {
  if (!isRecord(value)) throw new Error(`${file}: licence is not an object`);
  const state = value.state;
  if (state !== 'verified' && state !== 'manifest' && state !== 'none') {
    throw new Error(`${file}: licence.state is ${String(state)}, not verified, manifest or none`);
  }
  const spdx = value.spdx ?? null;
  const source = value.file ?? null;
  const note = typeof value.note === 'string' && value.note.length > 0 ? value.note : null;
  if (state === 'verified' && typeof source !== 'string') {
    throw new Error(`${file}: licence is verified but names no file`);
  }
  if (state === 'verified' && typeof spdx !== 'string' && note === null) {
    throw new Error(`${file}: licence is verified but names no spdx identifier and no note`);
  }
  return {
    spdx: typeof spdx === 'string' ? spdx : null,
    file: typeof source === 'string' ? source : null,
    sha256: typeof value.sha256 === 'string' ? value.sha256 : null,
    fetched_from: typeof value.fetched_from === 'string' ? value.fetched_from : null,
    state,
    note,
  };
}

function dependencies(value: unknown, file: string): DependencySet | null {
  if (value === undefined || value === null) return null;
  if (!isRecord(value)) throw new Error(`${file}: dependencies is not an object`);
  const count = value.count;
  if (typeof count !== 'number' || !Number.isFinite(count) || count < 0) {
    throw new Error(`${file}: dependencies.count is not a number`);
  }
  const kind = value.kind === 'lockfile' ? 'lockfile' : 'manifest';
  return {
    file: text(value.file, file, 'dependencies.file'),
    kind,
    count,
    sample: stringList(value.sample, file, 'dependencies.sample'),
    truncated: value.truncated === true,
  };
}

function standards(value: unknown, file: string): StandardTouch[] {
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value)) throw new Error(`${file}: standards is not a list`);
  return value.map((s, i) => {
    if (!isRecord(s)) throw new Error(`${file}: standards[${i}] is not an object`);
    const basis = s.basis;
    if (typeof basis !== 'string' || !BASES.includes(basis as Basis)) {
      throw new Error(`${file}: standards[${i}].basis is ${String(basis)}`);
    }
    return {
      key: text(s.key, file, `standards[${i}].key`),
      occurrences: typeof s.occurrences === 'number' ? s.occurrences : 0,
      example: typeof s.example === 'string' ? s.example : '',
      basis: basis as Basis,
    };
  });
}

/**
 * Parse and validate one record against a sector profile.
 *
 * The profile decides the schema string, the layers and the boundaries. A
 * banking record handed to the energy profile fails on its schema rather than
 * being read with energy meanings attached.
 */
export function parseRecord(raw: unknown, file: string, profile: SectorProfile = ENERGY_PROFILE): EnergyRepoRecord {
  if (!isRecord(raw)) throw new Error(`${file}: not a JSON object`);
  if (raw.schema !== profile.recordSchema) {
    throw new Error(`${file}: schema is ${String(raw.schema)}, expected ${profile.recordSchema}`);
  }
  if (raw.sector !== undefined && raw.sector !== profile.sector) {
    throw new Error(
      `${file}: sector is ${String(raw.sector)}, but this graph is ${profile.sector}`,
    );
  }
  const layer = raw.layer;
  if (typeof layer !== 'string' || !profile.layers.includes(layer)) {
    throw new Error(`${file}: layer is ${String(layer)}, not one of ${profile.layers.join(', ')}`);
  }
  const record: EnergyRepoRecord = {
    schema: profile.recordSchema,
    id: text(raw.id, file, 'id'),
    name: text(raw.name, file, 'name'),
    url: text(raw.url, file, 'url'),
    layer,
    role: text(raw.role, file, 'role'),
    functions: stringList(raw.functions, file, 'functions'),
    licence: licence(raw.licence, file),
    language: concluded<string>(raw.language, file, 'language'),
    operator_use: concluded<string>(raw.operator_use, file, 'operator_use'),
    operator_deployed: deploymentClaim(
      concluded<Deployment>(raw.operator_deployed, file, 'operator_deployed', profile.deployments),
      file,
    ) as Concluded<Deployment>,
    standards: standards(raw.standards, file),
    trust_boundary: concluded<TrustBoundary>(
      raw.trust_boundary,
      file,
      'trust_boundary',
      profile.boundaries,
    ),
    failure_consequence: concluded<string>(raw.failure_consequence, file, 'failure_consequence'),
    dependencies: dependencies(raw.dependencies, file),
    aliases: stringList(raw.aliases, file, 'aliases'),
    head_sha: text(raw.head_sha, file, 'head_sha'),
    read_at: text(raw.read_at, file, 'read_at'),
  };
  return record;
}

/** The file and the reason, without repeating the file name twice. */
function describeIssue(issue: CorpusIssue | undefined): string {
  if (!issue) return 'no issue recorded';
  return issue.reason.startsWith(issue.file) ? issue.reason : `${issue.file}: ${issue.reason}`;
}

/** Normalise a git remote or a bare `owner/name` to `owner/name`. */
export function normaliseRepoId(input: string): string | null {
  let s = input.trim();
  if (!s) return null;
  s = s.replace(/^git\+/, '');
  // Trailing slashes first: `owner/widget.git/` is a repository, and stripping
  // `.git` before the slash would leave `widget.git` as the name.
  s = s.replace(/\/+$/, '');
  s = s.replace(/\.git$/, '');
  s = s.replace(/\/+$/, '');
  const ssh = /^(?:ssh:\/\/)?git@[^:/]+:(.+)$/.exec(s);
  if (ssh?.[1]) s = ssh[1];
  const url = /^[a-z][a-z0-9+.-]*:\/\/[^/]+\/(.+)$/i.exec(s);
  if (url?.[1]) s = url[1];
  s = s.replace(/^\/+/, '');
  const parts = s.split('/').filter(Boolean);
  if (parts.length < 2) return null;
  const owner = parts[parts.length - 2] ?? '';
  const name = parts[parts.length - 1] ?? '';
  if (!owner || !name) return null;
  return `${owner}/${name}`.toLowerCase();
}

/** A digest over the records' content, so an annotation names its graph. */
export function corpusDigest(records: EnergyRepoRecord[]): string {
  const hash = createHash('sha256');
  for (const record of [...records].sort((a, b) => a.id.localeCompare(b.id))) {
    hash.update(JSON.stringify(record));
    hash.update('\n');
  }
  return `sha256:${hash.digest('hex')}`;
}

/**
 * Read every `repos/*.json` under `dir`.
 *
 * One bad file does not stop the load; it is recorded. A directory with no
 * readable record does not load, and says why.
 */
export function loadCorpus(dir: string, profile: SectorProfile = ENERGY_PROFILE): CorpusLoadResult {
  const issues: CorpusIssue[] = [];
  let rejected = 0;
  let entries: string[];
  try {
    const stat = statSync(dir);
    if (!stat.isDirectory()) {
      return { loaded: false, corpus: null, reason: `${dir} is not a directory`, issues, rejected };
    }
    entries = readdirSync(dir).filter((f) => f.endsWith('.json') && f !== 'index.json');
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return { loaded: false, corpus: null, reason: `graph directory unreadable: ${message}`, issues, rejected };
  }
  if (entries.length === 0) {
    return { loaded: false, corpus: null, reason: `${dir} holds no record files`, issues, rejected };
  }

  const records = new Map<string, EnergyRepoRecord>();
  const byAlias = new Map<string, string>();
  for (const entry of entries.sort()) {
    const path = join(dir, entry);
    let raw: unknown;
    try {
      raw = JSON.parse(readFileSync(path, 'utf8'));
    } catch (err) {
      issues.push({ file: entry, reason: `unparseable: ${err instanceof Error ? err.message : String(err)}` });
      rejected += 1;
      continue;
    }
    let record: EnergyRepoRecord;
    try {
      record = parseRecord(raw, entry, profile);
    } catch (err) {
      issues.push({ file: entry, reason: err instanceof Error ? err.message : String(err) });
      rejected += 1;
      continue;
    }
    if (records.has(record.id)) {
      issues.push({ file: entry, reason: `duplicate record id ${record.id}` });
      rejected += 1;
      continue;
    }
    records.set(record.id, record);
  }

  // A record's own id always wins over another record's alias. Two passes, so
  // the order files happen to sort in cannot decide which record holds a
  // repository: an alias that collides with a primary id is refused.
  const primary = new Map<string, string>();
  for (const record of records.values()) {
    const normal = normaliseRepoId(record.id);
    if (normal) primary.set(normal, record.id);
  }
  for (const normal of primary.keys()) byAlias.set(normal, primary.get(normal) as string);

  for (const [id, record] of [...records.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    const aliases = new Set<string>();
    const fromUrl = normaliseRepoId(record.url);
    if (fromUrl) aliases.add(fromUrl);
    for (const alias of record.aliases) {
      const normal = normaliseRepoId(alias);
      if (normal) aliases.add(normal);
    }
    for (const normal of aliases) {
      const owner = primary.get(normal);
      if (owner && owner !== id) {
        issues.push({ file: `${id}.json`, reason: `alias ${normal} is the primary id of ${owner}` });
        continue;
      }
      const holder = byAlias.get(normal);
      if (holder && holder !== id) {
        issues.push({ file: `${id}.json`, reason: `alias ${normal} already claimed by ${holder}` });
        continue;
      }
      byAlias.set(normal, id);
    }
  }

  if (records.size === 0) {
    return {
      loaded: false,
      corpus: null,
      // Name the first refusal. A count alone leaves a reader unable to tell a
      // wrong-sector directory from a corrupt one.
      reason: `no record in ${dir} passed validation (${issues.length} issue${issues.length === 1 ? '' : 's'}); first: ${describeIssue(issues[0])}`,
      issues,
      rejected,
    };
  }

  const corpus: EnergyCorpus = {
    schema: profile.corpusSchema,
    digest: corpusDigest([...records.values()]),
    records,
    byAlias,
    issues,
    rejected,
  };
  return { loaded: true, corpus, reason: null, issues, rejected };
}
