/**
 * Loading Gitleaks-compatible TOML rule packs.
 *
 * A pack is data: `[[rules]]` entries with an id, description, expression,
 * optional entropy floor, capture-group index, keyword prefilter, path scope
 * and allowlists. This module maps that shape into the compiled pack the
 * detector already runs, so a caller can bring a rule pack in the compatible
 * format without a second detection engine.
 *
 * The parser is clean-room (`toml.ts`) and reads only the subset rule packs use.
 * Every field the loader does not understand is refused rather than ignored: a
 * typo in `secretGroup` that silently became zero would change which bytes are
 * reported, and a misspelled allowlist would turn a suppressed placeholder into
 * a finding. A malformed pack throws; it never degrades to an empty rule set.
 */

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { compileAllowlist, compileMatcher, compilePattern, SECRET_PACK_ID, type CompiledAllowlist, type CompiledPack, type CompiledRule } from './pack.js';
import { parseTomlSubset, type TomlTable, type TomlValue } from './toml.js';
import type { SecretConfidence, SecretRule } from './types.js';

export interface TomlPackOptions {
  /** Overrides the pack id in the file. */
  id?: string;
  /** Overrides the pack version in the file. */
  version?: string;
  /** Licence recorded on findings from this pack. */
  licence?: string;
  /** Whether this pack may travel with the product. */
  redistributable?: boolean;
  /** Where the pack came from, for a finding's citation. */
  locator?: string;
}

const TOP_LEVEL_KEYS = new Set(['id', 'version', 'title', 'description', 'rules', 'allowlist', 'allowlists']);
const RULE_KEYS = new Set([
  'id',
  'description',
  'regex',
  'entropy',
  'secretGroup',
  'keywords',
  'path',
  'tags',
  'allowlist',
  'allowlists',
  'severity',
  'confidence',
  'cwe',
  'validate',
  'needsValidation',
]);
const SEVERITIES = new Set(['critical', 'high', 'medium', 'low']);
const CONFIDENCES = new Set(['high', 'medium', 'low']);

const CACHE = new Map<string, CompiledPack>();

function isTable(value: TomlValue | undefined): value is TomlTable {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function fail(message: string): never {
  throw new Error(`${SECRET_PACK_ID}: ${message}`);
}

function stringField(table: TomlTable, field: string, owner: string): string | undefined {
  const value = table[field];
  if (value === undefined) return undefined;
  if (typeof value !== 'string' || value === '') fail(`${owner} has an invalid '${field}'`);
  return value;
}

function stringList(table: TomlTable, field: string, owner: string): string[] {
  const value = table[field];
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.some((item) => typeof item !== 'string')) {
    fail(`${owner} '${field}' must be an array of strings`);
  }
  return value as string[];
}

/** Counts capture groups so a secretGroup past the end can be refused at load. */
function countCaptureGroups(source: string): number {
  let count = 0;
  let inClass = false;
  for (let index = 0; index < source.length; index += 1) {
    const char = source[index];
    if (char === '\\') {
      index += 1;
      continue;
    }
    if (char === '[') {
      inClass = true;
      continue;
    }
    if (char === ']') {
      inClass = false;
      continue;
    }
    if (inClass || char !== '(') continue;
    const next = source[index + 1] ?? '';
    if (next !== '?') {
      count += 1;
      continue;
    }
    // `(?<name>...)` is a capture; `(?:`, `(?=`, `(?!`, `(?<=`, `(?<!`, `(?i)`
    // and flag groups are not.
    if (next === '?') {
      const after = source[index + 2] ?? '';
      if (after === '<' && source[index + 3] !== '=' && source[index + 3] !== '!') count += 1;
    }
  }
  return count;
}

function compileAllowlistsFrom(table: TomlTable, owner: string): CompiledAllowlist[] {
  const out: CompiledAllowlist[] = [];
  const single = table['allowlist'];
  if (single !== undefined) {
    if (Array.isArray(single)) {
      for (const [index, entry] of single.entries()) {
        out.push(compileAllowlist(entry, owner, `${owner}-allowlist-${index + 1}`));
      }
    } else {
      out.push(compileAllowlist(single, owner, `${owner}-allowlist`));
    }
  }
  const many = table['allowlists'];
  if (many !== undefined) {
    if (!Array.isArray(many)) fail(`${owner} 'allowlists' must be an array of tables`);
    for (const [index, entry] of many.entries()) {
      out.push(compileAllowlist(entry, owner, `${owner}-allowlist-${index + 1}`));
    }
  }
  return out;
}

function compileRule(raw: TomlValue, seen: Set<string>): CompiledRule {
  if (!isTable(raw)) fail('every entry in rules must be a table');
  for (const key of Object.keys(raw)) {
    if (!RULE_KEYS.has(key)) fail(`rule has unsupported field '${key}'`);
  }
  const id = stringField(raw, 'id', 'rule');
  if (id === undefined) fail('a rule has no id');
  if (seen.has(id)) fail(`two rules share the id '${id}'`);
  seen.add(id);

  const description = stringField(raw, 'description', `rule '${id}'`);
  if (description === undefined) fail(`rule '${id}' has no description`);
  const regex = stringField(raw, 'regex', `rule '${id}'`);
  if (regex === undefined) fail(`rule '${id}' has no regex`);

  let entropy: number | undefined;
  if (raw['entropy'] !== undefined) {
    if (typeof raw['entropy'] !== 'number' || !Number.isFinite(raw['entropy']) || raw['entropy'] < 0 || raw['entropy'] > 8) {
      fail(`rule '${id}' has an invalid entropy; expected a number between 0 and 8`);
    }
    entropy = raw['entropy'];
  }

  let secretGroup = 0;
  if (raw['secretGroup'] !== undefined) {
    if (typeof raw['secretGroup'] !== 'number' || !Number.isInteger(raw['secretGroup']) || raw['secretGroup'] < 0) {
      fail(`rule '${id}' has an invalid secretGroup; expected a non-negative integer`);
    }
    secretGroup = raw['secretGroup'];
  }
  const groups = countCaptureGroups(regex);
  if (secretGroup > groups) {
    fail(`rule '${id}' names secretGroup ${secretGroup} but its regex has ${groups} capture group${groups === 1 ? '' : 's'}`);
  }

  const keywords = stringList(raw, 'keywords', `rule '${id}'`).map((keyword) => keyword.toLowerCase());
  const path = stringField(raw, 'path', `rule '${id}'`);
  let pathPattern: RegExp | undefined;
  if (path !== undefined) {
    try {
      pathPattern = compileMatcher(path);
    } catch (error) {
      fail(`rule '${id}' has an invalid path expression: ${(error as Error).message}`);
    }
  }

  const severityRaw = raw['severity'] === undefined ? 'high' : raw['severity'];
  if (typeof severityRaw !== 'string' || !SEVERITIES.has(severityRaw)) {
    fail(`rule '${id}' has an invalid severity`);
  }
  const confidenceRaw = raw['confidence'] === undefined ? 'high' : raw['confidence'];
  if (typeof confidenceRaw !== 'string' || !CONFIDENCES.has(confidenceRaw)) {
    fail(`rule '${id}' has an invalid confidence`);
  }
  const cwe = stringList(raw, 'cwe', `rule '${id}'`);
  const tags = stringList(raw, 'tags', `rule '${id}'`);
  const validate = stringField(raw, 'validate', `rule '${id}'`);
  const needsValidation = stringField(raw, 'needsValidation', `rule '${id}'`);
  if (validate !== undefined && needsValidation !== undefined) {
    fail(`rule '${id}' declares both validate and needsValidation`);
  }

  let pattern: RegExp;
  try {
    pattern = compilePattern(regex, regex.includes('\n'));
  } catch (error) {
    fail(`rule '${id}' has an invalid regex: ${(error as Error).message}`);
  }

  const provider =
    typeof raw['tags'] === 'string'
      ? raw['tags']
      : (tags[0] ?? id.split(/[.-]/)[0] ?? 'generic');

  const rule: SecretRule = {
    id,
    provider,
    description,
    severity: severityRaw as SecretRule['severity'],
    confidence: confidenceRaw as SecretConfidence,
    cwe: cwe.length > 0 ? cwe : ['CWE-798'],
    keywords,
    regex,
    multiline: regex.includes('\n'),
    secretGroup,
    ...(entropy !== undefined ? { entropy } : {}),
    ...(path !== undefined ? { path } : {}),
    ...(validate !== undefined
      ? { validate }
      : { needsValidation: needsValidation ?? 'This compatible rule pack declares no provider probe.' }),
  };

  return {
    ...rule,
    pattern,
    allowlists: compileAllowlistsFrom(raw, id),
    ...(pathPattern !== undefined ? { pathPattern } : {}),
  };
}

/**
 * Compiles one Gitleaks-compatible TOML pack into the detector's compiled pack.
 *
 * The pack id comes from `id`, then a slug of `title`, then `gitleaks-compat`;
 * the version comes from `version` or defaults to `1.0.0`. The digest is always
 * the sha256 of the source text, so a finding cites the exact bytes loaded.
 */
export function compileGitleaksPack(text: string, options: TomlPackOptions = {}): CompiledPack {
  const document = parseTomlSubset(text);
  for (const key of Object.keys(document)) {
    if (!TOP_LEVEL_KEYS.has(key)) fail(`unsupported top-level field '${key}'`);
  }

  const rawRules = document['rules'];
  if (!Array.isArray(rawRules) || rawRules.length === 0) fail('the pack holds no rules');
  const seen = new Set<string>();
  const rules = rawRules.map((raw) => compileRule(raw, seen));

  const allowlists: CompiledAllowlist[] = [];
  const globalSingle = document['allowlist'];
  if (globalSingle !== undefined) {
    if (Array.isArray(globalSingle)) {
      for (const [index, entry] of globalSingle.entries()) {
        allowlists.push(compileAllowlist(entry, 'pack', `pack-allowlist-${index + 1}`));
      }
    } else {
      allowlists.push(compileAllowlist(globalSingle, 'pack', 'pack-allowlist'));
    }
  }
  const globalMany = document['allowlists'];
  if (globalMany !== undefined) {
    if (!Array.isArray(globalMany)) fail("'allowlists' must be an array of tables");
    for (const [index, entry] of globalMany.entries()) {
      allowlists.push(compileAllowlist(entry, 'pack', `pack-allowlist-${index + 1}`));
    }
  }

  const title = typeof document['title'] === 'string' ? document['title'] : undefined;
  const slug = title
    ?.toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
  const id = options.id ?? (typeof document['id'] === 'string' && document['id'] !== '' ? document['id'] : slug || 'gitleaks-compat');
  const version =
    options.version ?? (typeof document['version'] === 'string' && document['version'] !== '' ? document['version'] : '1.0.0');

  return {
    id,
    version,
    rules,
    denylist: [],
    allowlists,
    digest: `sha256:${createHash('sha256').update(text).digest('hex')}`,
    licence: options.licence ?? 'LicenseRef-Operator-Supplied',
    redistributable: options.redistributable ?? false,
    locator: options.locator ?? 'gitleaks-compat.toml',
  };
}

/** Loads and compiles a TOML rule pack from disk, cached by path. */
export function loadGitleaksPack(path: string, options: TomlPackOptions = {}): CompiledPack {
  const cached = CACHE.get(path);
  if (cached) return cached;
  const text = readFileSync(path, 'utf8');
  const pack = compileGitleaksPack(text, { ...options, locator: options.locator ?? path });
  CACHE.set(path, pack);
  return pack;
}

/** Forgets compiled TOML packs. Tests use it; a scan never needs to. */
export function resetGitleaksPackCache(): void {
  CACHE.clear();
}
