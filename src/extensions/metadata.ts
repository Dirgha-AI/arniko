/**
 * Opaque rule authoring data, copied without policy or execution meaning.
 * Only plain data survives. Visitors must not inherit from an authoring key.
 */

import type { RuleMetadataValue } from './types.js';

export type CanonicalRuleMetadata = Readonly<Record<string, RuleMetadataValue>>;
export interface RuleMetadataProblem {
  /** Relative to rules.N; the collection loader adds that prefix and source. */
  path: string;
  message: string;
}
export interface CanonicalRuleMetadataResult {
  metadata: CanonicalRuleMetadata | undefined;
  issues: RuleMetadataProblem[];
}

export const RULE_METADATA_MAX_CONTAINERS = 16;
export const RULE_METADATA_MAX_ENTRIES = 1_024;
export const RULE_METADATA_MAX_KEY_BYTES = 256;

const DERIVED_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const utf8 = new TextEncoder();

interface Context {
  active: WeakSet<object>;
  entries: number;
  containers: number;
  path: string;
}

function memberPath(path: string, key: string): string {
  return /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(key)
    ? `${path}.${key}`
    : `${path}[${JSON.stringify(key)}]`;
}

function key(key: string, path: string): RuleMetadataProblem | undefined {
  if (DERIVED_KEYS.has(key)) return { path: memberPath(path, key), message: `key '${key}' is refused` };
  if (utf8.encode(key).byteLength > RULE_METADATA_MAX_KEY_BYTES) {
    return { path: memberPath(path, key), message: `key exceeds ${RULE_METADATA_MAX_KEY_BYTES} UTF-8 bytes` };
  }
  return undefined;
}

function entry(context: Context, path: string): RuleMetadataProblem | undefined {
  context.entries += 1;
  return context.entries > RULE_METADATA_MAX_ENTRIES
    ? { path, message: `metadata exceeds ${RULE_METADATA_MAX_ENTRIES} total entries and containers` }
    : undefined;
}

function fail(path: string, message: string) {
  return { ok: false as const, issue: { path, message } };
}

type ValueResult = { ok: true; value: RuleMetadataValue } | { ok: false; issue: RuleMetadataProblem };

/** A depth counts containers only; depth sixteen may contain scalar leaves. */
function value(input: unknown, path: string, depth: number, context: Context): ValueResult {
  // Keep the precise location if a Proxy trap throws during inspection.
  context.path = path;
  if (input === null || typeof input === 'string' || typeof input === 'boolean') return { ok: true, value: input };
  if (typeof input === 'number') {
    return Number.isFinite(input)
      ? { ok: true, value: input }
      : fail(path, 'numbers must be finite');
  }
  if (typeof input !== 'object') return fail(path, 'values must be scalar, null, an array or a plain object');
  if (depth > RULE_METADATA_MAX_CONTAINERS) {
    return fail(path, `metadata exceeds ${RULE_METADATA_MAX_CONTAINERS} nested containers`);
  }
  if (context.active.has(input)) return fail(path, 'metadata contains a cycle');
  const prototype = Object.getPrototypeOf(input) as unknown;
  if (prototype !== Object.prototype && prototype !== null && !Array.isArray(input)) {
    return fail(path, 'objects must have Object.prototype or null as their prototype');
  }
  context.containers += 1;
  if (context.containers > RULE_METADATA_MAX_CONTAINERS) {
    return fail(path, `metadata exceeds ${RULE_METADATA_MAX_CONTAINERS} retained containers`);
  }
  // Every retained container, including an empty array, occupies one entry.
  const entryProblem = entry(context, path);
  if (entryProblem) return { ok: false, issue: entryProblem };
  context.active.add(input);
  try {
    // A second key observation catches a Proxy that lies between snapshots.
    // Accessors are never invoked and the descriptor record is not an author object.
    const descriptors = Object.getOwnPropertyDescriptors(input);
    const ownKeys = Reflect.ownKeys(input);
    const descriptorKeys = Reflect.ownKeys(descriptors);
    if (ownKeys.length !== descriptorKeys.length || ownKeys.some((property) => !Object.hasOwn(descriptors, property))) {
      return fail(path, 'metadata property keys changed while they were inspected');
    }
    if (ownKeys.some((property) => typeof property === 'symbol')) {
      return fail(path, 'symbol-keyed properties are refused');
    }
    return Array.isArray(input)
      ? array(descriptors, path, depth, context)
      : object(descriptors, path, depth, context);
  } finally {
    context.active.delete(input);
  }
}

function dataProperty(descriptor: PropertyDescriptor | undefined, path: string): RuleMetadataProblem | undefined {
  return !descriptor || !descriptor.enumerable || !Object.hasOwn(descriptor, 'value') || descriptor.get || descriptor.set
    ? { path, message: 'only enumerable own data properties are accepted; accessors are not invoked' }
    : undefined;
}

function object(
  descriptors: Record<string, PropertyDescriptor>,
  path: string,
  depth: number,
  context: Context
): ValueResult {
  /* The explicit null-prototype factory prevents __proto__/constructor inheritance. */
  const result: Record<string, RuleMetadataValue> = Object.create(null) as Record<
    string,
    RuleMetadataValue
  >;
  for (const property of Object.keys(descriptors).sort()) {
    const descriptor = descriptors[property];
    const propertyPath = memberPath(path, property);
    const descriptorProblem = dataProperty(descriptor, propertyPath);
    if (descriptorProblem) return { ok: false, issue: descriptorProblem };
    const keyProblem = key(property, path);
    if (keyProblem) return { ok: false, issue: keyProblem };
    const entryProblem = entry(context, propertyPath);
    if (entryProblem) return { ok: false, issue: entryProblem };
    const copied = value(descriptor?.value, propertyPath, depth + 1, context);
    if (!copied.ok) return copied;
    result[property] = copied.value;
  }
  return { ok: true, value: result };
}

function array(
  descriptors: Record<string, PropertyDescriptor>,
  path: string,
  depth: number,
  context: Context
): ValueResult {
  const length = descriptors.length?.value;
  if (typeof length !== 'number' || !Number.isSafeInteger(length) || length < 0) {
    return fail(path, 'array length must be a non-negative safe integer');
  }
  // Reserve the array's slots before reading potentially many member descriptors.
  if (context.entries + length > RULE_METADATA_MAX_ENTRIES) {
    return fail(path, `metadata exceeds ${RULE_METADATA_MAX_ENTRIES} total entries and containers`);
  }
  for (const property of Object.keys(descriptors)) {
    if (property === 'length') continue;
    if (!/^(0|[1-9]\d*)$/.test(property) || Number(property) > 4_294_967_294) {
      return fail(path, `array property '${property}' is not a valid array index`);
    }
  }
  const result: RuleMetadataValue[] = [];
  for (let index = 0; index < length; index += 1) {
    const descriptor = descriptors[String(index)];
    const propertyPath = `${path}[${index}]`;
    const descriptorProblem = dataProperty(descriptor, propertyPath);
    if (descriptorProblem) return { ok: false, issue: descriptorProblem };
    const entryProblem = entry(context, propertyPath);
    if (entryProblem) return { ok: false, issue: entryProblem };
    const copied = value(descriptor?.value, propertyPath, depth + 1, context);
    if (!copied.ok) return copied;
    result.push(copied.value);
  }
  return { ok: true, value: result };
}

/** The input may contain any RuleMetadataValue; only a safe root map is returned. */
function isRecord(value: RuleMetadataValue): value is { readonly [key: string]: RuleMetadataValue } {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/** Canonical output always recursively sorts plain-object keys and copies arrays. */
export function canonicalizeRuleMetadata(input: unknown): CanonicalRuleMetadataResult {
  if (input === undefined) return { metadata: undefined, issues: [] };
  if (input === null || typeof input !== 'object' || Array.isArray(input)) {
    return { metadata: undefined, issues: [{ path: 'metadata', message: 'metadata must be a plain object' }] };
  }
  // The root is charged by value(), exactly like every nested container.
  const context: Context = { active: new WeakSet(), entries: 0, containers: 0, path: 'metadata' };
  try {
    const result = value(input, 'metadata', 1, context);
    if (!result.ok) return { metadata: undefined, issues: [result.issue] };
    if (!isRecord(result.value)) return { metadata: undefined, issues: [{ path: 'metadata', message: 'metadata must be a plain object' }] };
    return { metadata: result.value, issues: [] };
  } catch {
    /* A hostile Proxy can throw while its descriptors are inspected; never continue with partial data. */
    return { metadata: undefined, issues: [{ path: context.path, message: 'metadata properties could not be read safely' }] };
  }
}
