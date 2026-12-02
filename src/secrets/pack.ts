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
import { fileURLToPath } from 'node:url';
import { parseYamlLimited, readFileLimited } from '../safety/input-limits.js';
import type { DecodePolicy, DenylistEntry, SecretEncoding, SecretPack, SecretRule } from './types.js';

export const SECRET_PACK_LOCATOR = 'rules/secrets/arniko-secrets.yml';

/** The id a finding from this pack records in `ruleSource`. */
export const SECRET_PACK_ID = 'arniko-secrets';

const HEADER = /^\s*#\s*pack:\s*(\S+)\s*$/m;
const VERSION = /^\s*#\s*version:\s*(\S+)\s*$/m;

const COMPILED = new Map<string, CompiledPack>();

export interface CompiledRule extends SecretRule {
  pattern: RegExp;
}

export interface CompiledDenylistEntry extends DenylistEntry {
  pattern: RegExp;
  keywords: string[];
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

function requireString(value: unknown, field: string, id: string): string {
  if (typeof value !== 'string' || value === '') {
    throw new Error(`${SECRET_PACK_ID}: ${id} has no '${field}'`);
  }
  return value;
}

const ENCODINGS: readonly SecretEncoding[] = ['base64', 'base64url', 'hex', 'url'];
const CONFIDENCE_RANK: Record<string, number> = { low: 1, medium: 2, high: 3 };

/**
 * Reads the decode block, or refuses the pack.
 *
 * A malformed policy is not defaulted into place: a pack that asks for decoding
 * and gets a silently empty rule set would scan every base64 blob and report
 * nothing from it, which reads exactly like a tree with no encoded credential.
 */
export function compileDecode(raw: unknown, rules: CompiledRule[]): CompiledDecodePolicy | undefined {
  if (raw === undefined || raw === null) return undefined;
  const policy = raw as Partial<DecodePolicy>;

  const encodings: SecretEncoding[] = [];
  for (const encoding of policy.encodings ?? []) {
    if (!ENCODINGS.includes(encoding)) {
      throw new Error(`${SECRET_PACK_ID}: the decode policy names '${String(encoding)}', which this detector cannot unwrap`);
    }
    if (!encodings.includes(encoding)) encodings.push(encoding);
  }
  if (encodings.length === 0) {
    throw new Error(`${SECRET_PACK_ID}: the decode policy names no encodings, so it would decode nothing`);
  }

  const maxDepth = policy.maxDepth ?? 2;
  if (!Number.isInteger(maxDepth) || maxDepth < 1 || maxDepth > 3) {
    throw new Error(`${SECRET_PACK_ID}: the decode policy's maxDepth must be 1, 2 or 3; it is ${String(maxDepth)}`);
  }

  const confidence = policy.confidence ?? 'high';
  if (CONFIDENCE_RANK[confidence] === undefined) {
    throw new Error(`${SECRET_PACK_ID}: the decode policy's confidence must be high, medium or low`);
  }
  const floor = CONFIDENCE_RANK[confidence] ?? 3;
  const ruleIds = new Set(
    rules
      .filter((rule) => (CONFIDENCE_RANK[rule.confidence] ?? 0) >= floor)
      .map((rule) => rule.id)
  );
  if (ruleIds.size === 0) {
    throw new Error(`${SECRET_PACK_ID}: no rule declares ${confidence} confidence, so the decode policy would match nothing`);
  }

  return { encodings, maxDepth, ruleIds };
}

/** Turns the parsed document into rules with ready regexes, or throws. */
export function compilePack(text: string, fallbackId = SECRET_PACK_ID): CompiledPack {
  const id = HEADER.exec(text)?.[1] ?? fallbackId;
  const version = VERSION.exec(text)?.[1];
  if (!version) {
    throw new Error(`${SECRET_PACK_ID}: the pack file declares no '# version:' header, so a finding cannot cite it`);
  }

  const document = parseYamlLimited(text, SECRET_PACK_LOCATOR) as {
    rules?: unknown;
    denylist?: unknown;
    decode?: unknown;
  } | null;
  const rawRules = Array.isArray(document?.rules) ? (document?.rules as unknown[]) : [];
  const rawDenylist = Array.isArray(document?.denylist) ? (document?.denylist as unknown[]) : [];
  if (rawRules.length === 0) {
    throw new Error(`${SECRET_PACK_ID}: the pack holds no rules`);
  }

  const rules: CompiledRule[] = rawRules.map((entry) => {
    const rule = entry as Partial<SecretRule>;
    const ruleId = requireString(rule.id, 'id', '(unnamed rule)');
    const regex = requireString(rule.regex, 'regex', ruleId);
    return {
      ...(rule as SecretRule),
      id: ruleId,
      regex,
      keywords: (rule.keywords ?? []).map((keyword) => keyword.toLowerCase()),
      cwe: rule.cwe ?? [],
      pattern: compilePattern(regex, rule.multiline === true),
    };
  });

  const ids = new Set(rules.map((rule) => rule.id));
  if (ids.size !== rules.length) {
    throw new Error(`${SECRET_PACK_ID}: two rules share an id`);
  }
  for (const rule of rules) {
    const components = rule.components ?? [];
    // The detector keeps one partner per match. A rule that declared two would
    // report with one of them and lose the other silently, so the shape is
    // rejected rather than half-honoured.
    if (components.length > 1) {
      throw new Error(`${SECRET_PACK_ID}: ${rule.id} declares ${components.length} components; the detector pairs one`);
    }
    for (const component of components) {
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
    const item = entry as Partial<DenylistEntry>;
    const denyId = requireString(item.id, 'id', '(unnamed denylist entry)');
    const regex = requireString(item.regex, 'regex', denyId);
    return {
      id: denyId,
      provider: item.provider ?? 'generic',
      reason: requireString(item.reason, 'reason', denyId),
      regex,
      keywords: (item.keywords ?? []).map((keyword) => keyword.toLowerCase()),
      pattern: compilePattern(regex),
    };
  });

  const decode = compileDecode(document?.decode, rules);

  const digest = `sha256:${createHash('sha256').update(text).digest('hex')}`;
  return { id, version, rules, denylist, digest, ...(decode !== undefined ? { decode } : {}) };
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
  const text = readFileLimited(path);
  const pack = compilePack(text);
  COMPILED.set(path, pack);
  return pack;
}

/** The pack the product ships, as a citation. */
export function packIdentity(): { id: string; version: string; path: string } {
  const pack: CompiledPack = loadSecretPack();
  return { id: pack.id, version: pack.version, path: SECRET_PACK_LOCATOR };
}
