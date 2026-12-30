/**
 * Loading the credential pack.
 *
 * The pack is a YAML file in `rules/secrets/` with two header lines a result can
 * cite — `# pack:` and `# version:` — because a finding whose rule set cannot be
 * named and versioned cannot be argued with. A caller that gets neither is a
 * caller that cannot say what produced a detection.
 *
 * The file is read once per process and cached by path. A malformed pack throws;
 * it never degrades to "no rules", because a scan with no rules reports a clean
 * tree it never checked.
 */

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { parse } from 'yaml';
import type { DecodePolicy, DenylistEntry, SecretEncoding, SecretPack, SecretRule } from './types.js';

export const SECRET_PACK_LOCATOR = 'rules/secrets/arniko-secrets.yml';

/** The id a finding from this pack records in `ruleSource`. */
export const SECRET_PACK_ID = 'arniko-secrets';

const HEADER = /^\s*#\s*pack:\s*(\S+)\s*$/m;
const VERSION = /^\s*#\s*version:\s*(\S+)\s*$/m;

const COMPILED = new Map<string, CompiledPack>();

export interface CompiledRule extends SecretRule {
  pattern: RegExp;
  /** Compiled `path`, when the rule names one. */
  pathPattern?: RegExp;
  /** Per-rule allowlists, from a compatible rule pack. */
  allowlists: CompiledAllowlist[];
}

export interface CompiledDenylistEntry extends DenylistEntry {
  pattern: RegExp;
  keywords: string[];
}

/**
 * A path/regex/stopword allowlist.
 *
 * Semantics follow the TOML rule packs this loader reads: with `condition: OR`
 * (the default) any criterion that is present and matches suppresses the
 * finding; with `AND` every criterion group that is present must match.
 */
export interface CompiledAllowlist {
  id: string;
  description: string;
  condition: 'OR' | 'AND';
  paths: RegExp[];
  regexes: RegExp[];
  stopwords: string[];
  regexTarget: 'secret' | 'match' | 'line';
}

/**
 * The pack's decode policy, resolved against its own rules.
 *
 * `ruleIds` is derived from `confidence` rather than listed, because a list is a
 * second place to keep in step with the rules and this repository has already
 * paid for drift between two descriptions of the same thing.
 */
export interface CompiledDecodePolicy {
  encodings: SecretEncoding[];
  maxDepth: number;
  /** The rules tried inside a decoded payload, by id. */
  ruleIds: Set<string>;
}

export interface CompiledPack {
  id: string;
  version: string;
  rules: CompiledRule[];
  denylist: CompiledDenylistEntry[];
  /** Present when the pack asks the detector to unwrap encoded values. */
  decode?: CompiledDecodePolicy;
  /** Pack-wide allowlists. */
  allowlists: CompiledAllowlist[];
  /** Citation fields for a pack that came from a file the caller supplied. */
  licence?: string;
  redistributable?: boolean;
  locator?: string;
  /**
   * `sha256:<hex>` of the pack text this was compiled from.
   *
   * The contract records a digest per rule pack, so a finding can be cited
   * against the exact rules that produced it. Computing it here is the only place
   * the text is in hand; reading the file again at report time would let the two
   * disagree if the file changed between.
   */
  digest: string;
}

/**
 * Compiles a pack expression, honouring the `(?i)` marker the file uses.
 *
 * JavaScript's `RegExp` has no inline flags, so the marker is stripped and turned
 * into the `i` flag. Anywhere else in the expression it is left alone, which is
 * also how a reader will interpret it.
 */
export function compilePattern(source: string, multiline = false): RegExp {
  const insensitive = source.startsWith('(?i)');
  const body = insensitive ? source.slice(4) : source;
  const flags = `${multiline ? 'm' : ''}${insensitive ? 'i' : ''}g`;
  return new RegExp(body, flags);
}

/**
 * Compiles a matcher (path or allowlist expression) without the global flag,
 * so calling `.test()` twice never depends on `lastIndex`.
 */
export function compileMatcher(source: string): RegExp {
  const insensitive = source.startsWith('(?i)');
  const body = insensitive ? source.slice(4) : source;
  return new RegExp(body, insensitive ? 'i' : '');
}

function requireString(value: unknown, field: string, id: string): string {
  if (typeof value !== 'string' || value === '') {
    throw new Error(`${SECRET_PACK_ID}: ${id} has no '${field}'`);
  }
  return value;
}

const ENCODINGS: readonly SecretEncoding[] = ['base64', 'base64url', 'hex', 'url'];
const CONFIDENCE_RANK: Record<string, number> = { low: 1, medium: 2, high: 3 };

function confidenceRank(value: unknown): number | undefined {
  return typeof value === 'string' && Object.hasOwn(CONFIDENCE_RANK, value) ? CONFIDENCE_RANK[value] : undefined;
}

function isTable(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function stringArray(value: unknown, field: string, id: string): string[] {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.some((item) => typeof item !== 'string')) {
    throw new Error(`${SECRET_PACK_ID}: ${id} '${field}' must be an array of strings`);
  }
  return value as string[];
}

/**
 * Reads the decode block, or refuses the pack.
 *
 * A malformed policy is not defaulted into place: a pack that asks for decoding
 * and gets a silently empty rule set would scan every base64 blob and report
 * nothing from it, which reads exactly like a tree with no encoded credential.
 */
export function compileDecode(raw: unknown, rules: CompiledRule[]): CompiledDecodePolicy | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (!isTable(raw)) {
    throw new Error(`${SECRET_PACK_ID}: the decode policy must be a table`);
  }
  const policy = raw as Partial<DecodePolicy>;
  if (policy.encodings !== undefined && !Array.isArray(policy.encodings)) {
    throw new Error(`${SECRET_PACK_ID}: the decode policy's encodings must be an array`);
  }

  const encodings: SecretEncoding[] = [];
  for (const encoding of policy.encodings ?? []) {
    if (typeof encoding !== 'string' || !ENCODINGS.includes(encoding as SecretEncoding)) {
      throw new Error(`${SECRET_PACK_ID}: the decode policy names '${String(encoding)}', which this detector cannot unwrap`);
    }
    if (!encodings.includes(encoding as SecretEncoding)) encodings.push(encoding as SecretEncoding);
  }
  if (encodings.length === 0) {
    throw new Error(`${SECRET_PACK_ID}: the decode policy names no encodings, so it would decode nothing`);
  }

  const maxDepth = policy.maxDepth ?? 2;
  if (!Number.isInteger(maxDepth) || maxDepth < 1 || maxDepth > 3) {
    throw new Error(`${SECRET_PACK_ID}: the decode policy's maxDepth must be 1, 2 or 3; it is ${String(maxDepth)}`);
  }

  const confidence = policy.confidence ?? 'high';
  const confidenceLevel = confidenceRank(confidence);
  if (confidenceLevel === undefined) {
    throw new Error(`${SECRET_PACK_ID}: the decode policy's confidence must be high, medium or low`);
  }
  const floor = confidenceLevel;
  const ruleIds = new Set(
    rules
      .filter((rule) => (confidenceRank(rule.confidence) ?? 0) >= floor)
      .map((rule) => rule.id)
  );
  if (ruleIds.size === 0) {
    throw new Error(`${SECRET_PACK_ID}: no rule declares ${confidence} confidence, so the decode policy would match nothing`);
  }

  return { encodings, maxDepth, ruleIds };
}

const ALLOWLIST_KEYS = new Set(['id', 'description', 'condition', 'paths', 'regexes', 'stopwords', 'stops', 'regexTarget']);

/** Compiles one allowlist table, rejecting anything the detector cannot honour. */
export function compileAllowlist(raw: unknown, owner: string, fallbackId: string): CompiledAllowlist {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new Error(`${SECRET_PACK_ID}: ${owner} has an allowlist that is not a table`);
  }
  const entry = raw as Record<string, unknown>;
  for (const key of Object.keys(entry)) {
    if (!ALLOWLIST_KEYS.has(key)) {
      throw new Error(`${SECRET_PACK_ID}: ${owner} allowlist has unsupported field '${key}'`);
    }
  }
  const description = typeof entry['description'] === 'string' ? entry['description'] : '';
  const conditionRaw = entry['condition'] === undefined ? 'OR' : entry['condition'];
  if (conditionRaw !== 'OR' && conditionRaw !== 'AND' && conditionRaw !== 'or' && conditionRaw !== 'and') {
    throw new Error(`${SECRET_PACK_ID}: ${owner} allowlist condition must be OR or AND`);
  }
  const condition = String(conditionRaw).toUpperCase() === 'AND' ? 'AND' : 'OR';
  const regexTargetRaw = entry['regexTarget'] === undefined ? 'secret' : entry['regexTarget'];
  if (regexTargetRaw !== 'secret' && regexTargetRaw !== 'match' && regexTargetRaw !== 'line') {
    throw new Error(`${SECRET_PACK_ID}: ${owner} allowlist regexTarget must be secret, match or line`);
  }
  const list = (field: string): string[] => {
    const value = entry[field];
    if (value === undefined) return [];
    if (!Array.isArray(value) || value.some((item) => typeof item !== 'string' || item === '')) {
      throw new Error(`${SECRET_PACK_ID}: ${owner} allowlist '${field}' must be an array of non-empty strings`);
    }
    return value as string[];
  };
  const pathSources = list('paths');
  const regexSources = list('regexes');
  const stopwordSources = [...list('stopwords'), ...list('stops')];
  if (pathSources.length === 0 && regexSources.length === 0 && stopwordSources.length === 0) {
    throw new Error(`${SECRET_PACK_ID}: ${owner} allowlist names no paths, regexes or stopwords`);
  }
  const compile = (source: string, field: string): RegExp => {
    try {
      return compileMatcher(source);
    } catch (error) {
      throw new Error(`${SECRET_PACK_ID}: ${owner} allowlist has an invalid ${field} expression: ${(error as Error).message}`);
    }
  };
  const id = typeof entry['id'] === 'string' && entry['id'] !== '' ? entry['id'] : fallbackId;
  return {
    id,
    description: description === '' ? 'the rule pack allowlist excludes this match' : description,
    condition,
    paths: pathSources.map((source) => compile(source, 'path')),
    regexes: regexSources.map((source) => compile(source, 'regex')),
    stopwords: stopwordSources.map((word) => word.toLowerCase()),
    regexTarget: regexTargetRaw as 'secret' | 'match' | 'line',
  };
}

/** Compiles a rule's optional allowlist field (one table or a list of them). */
function compileRuleAllowlists(raw: Record<string, unknown>, owner: string): CompiledAllowlist[] {
  const single = raw['allowlist'];
  const many = raw['allowlists'];
  const out: CompiledAllowlist[] = [];
  if (single !== undefined) {
    if (Array.isArray(single)) {
      for (const [index, entry] of single.entries()) {
        out.push(compileAllowlist(entry, owner, `${owner}-allowlist-${index + 1}`));
      }
    } else {
      out.push(compileAllowlist(single, owner, `${owner}-allowlist`));
    }
  }
  if (many !== undefined) {
    if (!Array.isArray(many)) {
      throw new Error(`${SECRET_PACK_ID}: ${owner} 'allowlists' must be an array of tables`);
    }
    for (const [index, entry] of many.entries()) {
      out.push(compileAllowlist(entry, owner, `${owner}-allowlist-${index + 1}`));
    }
  }
  return out;
}

/** Turns the parsed document into rules with ready regexes, or throws. */
export function compilePack(text: string, fallbackId = SECRET_PACK_ID): CompiledPack {
  const id = HEADER.exec(text)?.[1] ?? fallbackId;
  const version = VERSION.exec(text)?.[1];
  if (!version) {
    throw new Error(`${SECRET_PACK_ID}: the pack file declares no '# version:' header, so a finding cannot cite it`);
  }

  const parsedDocument: unknown = parse(text);
  if (parsedDocument !== null && parsedDocument !== undefined && !isTable(parsedDocument)) {
    throw new Error(`${SECRET_PACK_ID}: the pack file must hold a mapping`);
  }
  const document = parsedDocument as { rules?: unknown; denylist?: unknown; decode?: unknown; allowlists?: unknown } | null;
  const rawRules = Array.isArray(document?.rules) ? (document?.rules as unknown[]) : [];
  const rawDenylist = Array.isArray(document?.denylist) ? (document?.denylist as unknown[]) : [];
  if (rawRules.length === 0) {
    throw new Error(`${SECRET_PACK_ID}: the pack holds no rules`);
  }

  const rules: CompiledRule[] = rawRules.map((entry) => {
    if (!isTable(entry)) {
      throw new Error(`${SECRET_PACK_ID}: a rule entry must be a table`);
    }
    const rule = entry as Partial<SecretRule>;
    const ruleId = requireString(rule.id, 'id', '(unnamed rule)');
    const keywords = stringArray(rule.keywords, 'keywords', ruleId);
    const cwe = stringArray(rule.cwe, 'cwe', ruleId);
    const regex = requireString(rule.regex, 'regex', ruleId);
    if (rule.secretGroup !== undefined && (!Number.isInteger(rule.secretGroup) || rule.secretGroup < 0)) {
      throw new Error(`${SECRET_PACK_ID}: ${ruleId} has an invalid secretGroup`);
    }
    let pathPattern: RegExp | undefined;
    if (rule.path !== undefined) {
      const pathSource = requireString(rule.path, 'path', ruleId);
      try {
        pathPattern = compileMatcher(pathSource);
      } catch (error) {
        throw new Error(`${SECRET_PACK_ID}: ${ruleId} has an invalid path expression: ${(error as Error).message}`);
      }
    }
    return {
      ...(rule as SecretRule),
      id: ruleId,
      regex,
      keywords: keywords.map((keyword) => keyword.toLowerCase()),
      cwe,
      pattern: compilePattern(regex, rule.multiline === true),
      allowlists: compileRuleAllowlists(entry as Record<string, unknown>, ruleId),
      ...(pathPattern !== undefined ? { pathPattern } : {}),
    };
  });

  const ids = new Set(rules.map((rule) => rule.id));
  if (ids.size !== rules.length) {
    throw new Error(`${SECRET_PACK_ID}: two rules share an id`);
  }
  for (const rule of rules) {
    if (rule.components !== undefined && !Array.isArray(rule.components)) {
      throw new Error(`${SECRET_PACK_ID}: ${rule.id} 'components' must be an array of tables`);
    }
    const components = rule.components ?? [];
    // The detector keeps one partner per match. A rule that declared two would
    // report with one of them and lose the other silently, so the shape is
    // rejected rather than half-honoured.
    if (components.length > 1) {
      throw new Error(`${SECRET_PACK_ID}: ${rule.id} declares ${components.length} components; the detector pairs one`);
    }
    for (const component of components) {
      if (!isTable(component) || typeof component.id !== 'string') {
        throw new Error(`${SECRET_PACK_ID}: ${rule.id} has a component entry with no id`);
      }
      if (!ids.has(component.id)) {
        throw new Error(`${SECRET_PACK_ID}: ${rule.id} pairs with ${component.id}, which the pack does not declare`);
      }
    }
    // Every rule answers the same question: can this build ask the provider? A
    // rule that answers neither way is the one gap a credentialed scan could
    // not report, so the pack refuses to load with it in.
    const probed = typeof rule.validate === 'string' && rule.validate !== '';
    const marked = typeof rule.needsValidation === 'string' && rule.needsValidation !== '';
    if (probed === marked) {
      throw new Error(
        `${SECRET_PACK_ID}: ${rule.id} must declare exactly one of 'validate' (a probe this build runs) and 'needsValidation' (why it cannot)`
      );
    }
  }

  const denylist: CompiledDenylistEntry[] = rawDenylist.map((entry) => {
    if (!isTable(entry)) {
      throw new Error(`${SECRET_PACK_ID}: a denylist entry must be a table`);
    }
    const item = entry as Partial<DenylistEntry>;
    const denyId = requireString(item.id, 'id', '(unnamed denylist entry)');
    const regex = requireString(item.regex, 'regex', denyId);
    const keywords = stringArray(item.keywords, 'keywords', denyId);
    return {
      id: denyId,
      provider: item.provider ?? 'generic',
      reason: requireString(item.reason, 'reason', denyId),
      regex,
      keywords: keywords.map((keyword) => keyword.toLowerCase()),
      pattern: compilePattern(regex),
    };
  });

  const decode = compileDecode(document?.decode, rules);
  const rawAllowlists = document?.allowlists;
  const allowlists: CompiledAllowlist[] = [];
  if (rawAllowlists !== undefined) {
    if (!Array.isArray(rawAllowlists)) {
      throw new Error(`${SECRET_PACK_ID}: 'allowlists' must be an array of tables`);
    }
    for (const [index, entry] of rawAllowlists.entries()) {
      allowlists.push(compileAllowlist(entry, 'pack', `pack-allowlist-${index + 1}`));
    }
  }

  const digest = `sha256:${createHash('sha256').update(text).digest('hex')}`;
  return {
    id,
    version,
    rules,
    denylist,
    allowlists,
    digest,
    ...(decode !== undefined ? { decode } : {}),
  };
}

/** The pack file's path, resolved from this module in a checkout or an install. */
export function secretPackPath(): string {
  return fileURLToPath(new URL(`../../${SECRET_PACK_LOCATOR}`, import.meta.url));
}

/**
 * The compiled pack, once per path.
 *
 * A caller that cannot read the file gets an error, not an empty pack: an empty
 * pack would scan every file and find nothing, which reads exactly like a clean
 * tree.
 */
export function loadSecretPack(path = secretPackPath()): CompiledPack {
  const cached = COMPILED.get(path);
  if (cached) return cached;
  const text = readFileSync(path, 'utf8');
  const pack = compilePack(text);
  COMPILED.set(path, pack);
  return pack;
}

/** The pack the product ships, as a citation. */
export function packIdentity(): { id: string; version: string; path: string } {
  const pack: CompiledPack = loadSecretPack();
  return { id: pack.id, version: pack.version, path: SECRET_PACK_LOCATOR };
}
