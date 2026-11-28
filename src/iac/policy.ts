/**
 * The policy engine: declarative checks over the IaC graph.
 *
 * A check is data, not code. It names the resource types it judges and an
 * AND/OR/NOT tree of leaves; the engine applies it to every resource of those
 * types and reports one outcome per resource, with the attribute paths it read.
 *
 * Three outcomes, not two. A leaf that compares an unresolved value — a
 * Terraform `var.x`, a `local.y`, a module output — returns `unknown`, and
 * `unknown` survives the tree: `and` fails only if a child failed, `or` passes
 * only if a child passed, and anything else that saw an unknown stays unknown.
 * A missing attribute is not unknown: it is a fact about the resource, and a
 * check that requires the attribute fails on it.
 *
 * The leaf vocabulary follows Checkov's, which is the reference this file was
 * written from: `attribute` for a value comparison, `connection` for an edge
 * between two resources, `filter` for selecting the resources a tree applies to.
 */

import { isUnresolved, type HclValue } from './hcl.js';
import type { CheckResult, CheckStatus, IacFramework, IacGraph, IacResource } from './types.js';

export const OPERATORS = [
  'equals',
  'not_equals',
  'exists',
  'not_exists',
  'contains',
  'not_contains',
  'within',
  'not_within',
  'starting_with',
  'ending_with',
  'regex_match',
  'not_regex_match',
  'greater_than',
  'greater_than_or_equal',
  'less_than',
  'less_than_or_equal',
  'is_empty',
  'is_not_empty',
  'length_equals',
  'length_greater_than',
  'length_less_than',
  'is_true',
  'is_false',
  'intersects',
  'not_intersects',
  'subset',
  'not_subset',
  'any',
] as const;

export type Operator = (typeof OPERATORS)[number];

export interface AttributeLeaf {
  cond_type: 'attribute';
  /** Narrows the resources the leaf applies to inside a tree. */
  resource_types?: string[];
  attribute: string;
  operator: Operator;
  value?: unknown;
  /**
   * What an attribute that is not set means for this check.
   *
   * The default is the operator's own reading, which is right when the
   * provider's default for the attribute is the safe one. `fail` is for the
   * checks where the default is the insecure value — AWS leaves a Kinesis stream
   * unencrypted and a GCP firewall open when the attribute is omitted — so
   * silence cannot pass.
   */
  when_missing?: 'pass' | 'fail';
}

export interface ConnectionLeaf {
  cond_type: 'connection';
  resource_types?: string[];
  connected_resource_types: string[];
  operator: 'exists' | 'not_exists';
}

export interface FilterLeaf {
  cond_type: 'filter';
  attribute: 'resource_type';
  operator: 'within' | 'not_within';
  value: string[];
}

export type Condition = AttributeLeaf | ConnectionLeaf | FilterLeaf;
export type Definition = Condition | { and: Definition[] } | { or: Definition[] } | { not: Definition };

export interface CheckDefinition {
  id: string;
  name: string;
  framework: IacFramework;
  severity: CheckResult['severity'];
  category: string;
  /** The resource types the check judges, unless a leaf narrows them further. */
  resource_types: string[];
  guideline?: string;
  /** The upstream check this reimplements, so provenance travels with the result. */
  checkov?: string;
  definition: Definition;
}

type Tri = 'passed' | 'failed' | 'unknown';

interface Evaluation {
  outcome: Tri;
  evaluatedKeys: string[];
  reason?: string;
}

const JSON_PATH = /\.|\[/;

const SEGMENTS = new Map<string, string[]>();

/**
 * A dotted path, split once.
 *
 * The same path is walked for every resource a check judges, so the split was one
 * array allocation per leaf per resource: 2000 resources against a regex check is
 * 2000 splits of one string. The result is a pure function of the path, and the
 * paths come from the pack, so the cache is bounded by the pack.
 */
function segmentsOf(path: string): string[] {
  const cached = SEGMENTS.get(path);
  if (cached) return cached;
  const segments = path.split('.').filter((segment) => segment !== '');
  SEGMENTS.set(path, segments);
  return segments;
}

/**
 * Every value at a dotted path, with `*` as a wildcard over arrays and objects.
 *
 * The third return value is what keeps a check honest. `missing` means the path
 * named no value: not one segment failed to match, because `properties` of `{}`
 * matches and `properties.adminUserEnabled` inside it does not. Defining it as
 * "no segment matched" made `when_missing` silent for every attribute left out of
 * an object the file does carry, which is the ordinary way an ARM template omits
 * a property. `opaque` means the path tried to descend into a value that is not a
 * structure — a wildcard applied to a string, a key applied to a number. Both
 * produce no values, and they are different facts: the first is "the resource
 * does not set this", the second is "this reader cannot see inside it". A check
 * that treated the second as the first would pass on evidence it never read.
 */
export function attributeValues(
  resource: IacResource,
  path: string,
): { values: HclValue[]; unresolved: string[]; missing: boolean; opaque: string | null } {
  const segments = segmentsOf(path);
  let current: HclValue[] = [resource.config as unknown as HclValue];
  const unresolved: string[] = [];
  let opaque: string | null = null;

  for (const segment of segments) {
    const next: HclValue[] = [];
    for (const value of current) {
      if (isUnresolved(value)) {
        unresolved.push(value.expression);
        continue;
      }
      if (Array.isArray(value)) {
        if (segment === '*') {
          for (const entry of value) next.push(entry);
          continue;
        }
        for (const entry of value) {
          if (isUnresolved(entry)) {
            unresolved.push(entry.expression);
            continue;
          }
          if (entry && typeof entry === 'object' && !Array.isArray(entry)) {
            const found = (entry as Record<string, HclValue>)[segment];
            if (found !== undefined) next.push(found);
          }
        }
        continue;
      }
      if (value && typeof value === 'object') {
        if (segment === '*') {
          // A wildcard over an object is the object. A path that reads
          // `policy.*.Statement.*.Action` has to work whether `policy` holds one
          // document or a list of them, and the object case is the one document.
          // Expanding the object's values instead sent `Statement` into a string.
          next.push(value);
          continue;
        }
        const found = (value as Record<string, HclValue>)[segment];
        if (found !== undefined) next.push(found);
        continue;
      }
      // A scalar cannot be walked into. The path resolved to a value this reader
      // cannot see inside, which is `unknown`, never "the attribute is not set".
      opaque ??= `${segment} is not a structure in ${path}`;
    }
    current = next;
    if (current.length === 0) break;
  }

  return { values: current, unresolved, missing: current.length === 0, opaque };
}

/**
 * Compiles a check's regex.
 *
 * Check files are written with Python's inline flags (`(?i)secret`), because that
 * is the shared vocabulary the Checkov definitions use, and JavaScript has no
 * such syntax. A leading `(?i)` becomes the `i` flag instead of an invalid
 * pattern, so a check file reads the same wherever it runs.
 */
const COMPILED = new Map<string, RegExp>();

export function compileRegex(pattern: string): RegExp {
  // A check's pattern is the same string for every resource it judges, and an
  // operator applied to a list compiles once per value. Building the RegExp each
  // time was one allocation per leaf per resource on a tree of any size.
  const cached = COMPILED.get(pattern);
  if (cached) return cached;
  const inline = /^\(\?([a-z]+)\)/.exec(pattern);
  const compiled = inline?.[1]?.includes('i') ? new RegExp(pattern.slice(inline[0].length), 'i') : new RegExp(pattern);
  COMPILED.set(pattern, compiled);
  return compiled;
}

function asList(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [value];
}

function compare(left: unknown, right: unknown): boolean {
  if (left === right) return true;
  if (typeof left === 'number' && typeof right === 'string') return String(left) === right;
  if (typeof left === 'string' && typeof right === 'number') return left === String(right);
  if (typeof left === 'boolean' && typeof right === 'string') return String(left) === right;
  if (typeof left === 'string' && typeof right === 'boolean') return left === String(right);
  if (Array.isArray(left) || Array.isArray(right)) {
    return JSON.stringify(left) === JSON.stringify(right);
  }
  return false;
}

/** One value against one operator. `negative` operators must hold for every value. */
function applyOperator(operator: Operator, values: HclValue[], expected: unknown, missing: boolean): boolean {
  const defined = values.filter((value) => !isUnresolved(value)) as unknown[];
  const flat = defined.flatMap((value) => (Array.isArray(value) && operator === 'within' ? [value] : [value]));

  switch (operator) {
    case 'exists':
      return !missing && values.length > 0;
    case 'not_exists':
      return missing || values.length === 0;
    case 'is_empty':
      return missing || flat.every((value) => value === null || value === '' || (Array.isArray(value) && value.length === 0) || (typeof value === 'object' && value !== null && Object.keys(value).length === 0));
    case 'is_not_empty':
      return !missing && flat.some((value) => !(value === null || value === '' || (Array.isArray(value) && value.length === 0)));
    case 'equals':
      return !missing && flat.some((value) => compare(value, expected));
    case 'not_equals':
      return missing || flat.every((value) => !compare(value, expected));
    case 'within': {
      const allowed = asList(expected);
      return !missing && flat.some((value) => (Array.isArray(value) ? value.some((entry) => allowed.some((candidate) => compare(entry, candidate))) : allowed.some((candidate) => compare(value, candidate))));
    }
    case 'not_within': {
      const allowed = asList(expected);
      return missing || flat.every((value) => (Array.isArray(value) ? !value.some((entry) => allowed.some((candidate) => compare(entry, candidate))) : !allowed.some((candidate) => compare(value, candidate))));
    }
    case 'contains':
      return !missing && flat.some((value) =>
        Array.isArray(value) ? value.some((entry) => compare(entry, expected)) : typeof value === 'string' && value.includes(String(expected)),
      );
    case 'not_contains':
      return missing || flat.every((value) => !(Array.isArray(value) ? value.some((entry) => compare(entry, expected)) : typeof value === 'string' && value.includes(String(expected))));
    case 'starting_with':
      return !missing && flat.some((value) => typeof value === 'string' && value.startsWith(String(expected)));
    case 'ending_with':
      return !missing && flat.some((value) => typeof value === 'string' && value.endsWith(String(expected)));
    case 'regex_match':
      return !missing && flat.some((value) => compileRegex(String(expected)).test(String(value)));
    case 'not_regex_match':
      return missing || flat.every((value) => !compileRegex(String(expected)).test(String(value)));
    case 'greater_than':
      return !missing && flat.some((value) => Number(value) > Number(expected));
    case 'greater_than_or_equal':
      return !missing && flat.some((value) => Number(value) >= Number(expected));
    case 'less_than':
      return !missing && flat.some((value) => Number(value) < Number(expected));
    case 'less_than_or_equal':
      return !missing && flat.some((value) => Number(value) <= Number(expected));
    case 'length_equals':
      return !missing && flat.some((value) => (Array.isArray(value) ? value.length : String(value).length) === Number(expected));
    case 'length_greater_than':
      return !missing && flat.some((value) => (Array.isArray(value) ? value.length : String(value).length) > Number(expected));
    case 'length_less_than':
      return !missing && flat.some((value) => (Array.isArray(value) ? value.length : String(value).length) < Number(expected));
    case 'is_true':
      return !missing && flat.some((value) => value === true || value === 'true');
    case 'is_false':
      return !missing && flat.some((value) => value === false || value === 'false');
    case 'intersects': {
      const allowed = asList(expected);
      return !missing && flat.some((value) => Array.isArray(value) && value.some((entry) => allowed.some((candidate) => compare(entry, candidate))));
    }
    case 'not_intersects': {
      const allowed = asList(expected);
      return missing || flat.every((value) => !(Array.isArray(value) && value.some((entry) => allowed.some((candidate) => compare(entry, candidate)))));
    }
    case 'subset': {
      const allowed = asList(expected).map(String);
      return !missing && flat.some((value) => Array.isArray(value) && value.every((entry) => allowed.includes(String(entry))));
    }
    case 'not_subset': {
      const allowed = asList(expected).map(String);
      return missing || flat.every((value) => !(Array.isArray(value) && value.every((entry) => allowed.includes(String(entry)))));
    }
    case 'any':
      return !missing && flat.some((value) => Array.isArray(value) ? value.length > 0 : value !== null && value !== '' && value !== false);
    default:
      return false;
  }
}

/**
 * The lookups every `connection` leaf needs, built once per graph.
 *
 * A connection leaf asks two questions: what type is the resource at this
 * address, and which addresses are joined to this one. Answering the first built
 * a map of every resource, and answering the second walked every edge, once per
 * leaf per resource. That is quadratic in the graph and it measured so: 2000
 * Terraform resources took 504 ms to judge and 4000 took 1752 ms.
 *
 * The index answers both in constant time. It is built once for a scan and read
 * by every check, so the cost of a check no longer depends on how many other
 * resources are in the tree.
 */
export interface GraphIndex {
  typeAt: Map<string, string>;
  /** Addresses joined by an edge, in either direction. */
  neighbours: Map<string, string[]>;
  /** Resources of one type, in the order the walk found them. */
  byType: Map<string, IacResource[]>;
  /** Document order, so a check naming several types reports in the same order it always did. */
  order: Map<string, number>;
}

export function indexGraph(graph: IacGraph): GraphIndex {
  const typeAt = new Map<string, string>();
  for (const resource of graph.resources) typeAt.set(resource.address, resource.type);

  const neighbours = new Map<string, string[]>();
  const link = (from: string, to: string): void => {
    const existing = neighbours.get(from);
    if (existing) existing.push(to);
    else neighbours.set(from, [to]);
  };
  for (const edge of graph.edges) {
    link(edge.from, edge.to);
    link(edge.to, edge.from);
  }
  const byType = new Map<string, IacResource[]>();
  const order = new Map<string, number>();
  graph.resources.forEach((resource, at) => {
    order.set(resource.address, at);
    const bucket = byType.get(resource.type);
    if (bucket) bucket.push(resource);
    else byType.set(resource.type, [resource]);
  });
  return { typeAt, neighbours, byType, order };
}

/**
 * The resources one check judges, read from the type buckets.
 *
 * Filtering every resource for every check was a comparison per check per
 * resource: 412 checks over 2000 resources is 824,000 of them, and most checks
 * name a type this tree does not hold. A bucket lookup answers the same question
 * for the types the check names. A check naming more than one type takes the
 * union in document order, which is the order the filter returned.
 */
function candidatesFor(check: CheckDefinition, graph: IacGraph, index: GraphIndex): IacResource[] {
  const types = check.resource_types;
  if (types.includes('*')) return graph.resources;
  if (types.length === 1) return index.byType.get(types[0] ?? '') ?? [];
  const candidates: IacResource[] = [];
  for (const type of types) candidates.push(...(index.byType.get(type) ?? []));
  return candidates.sort((a, b) => (index.order.get(a.address) ?? 0) - (index.order.get(b.address) ?? 0));
}

function evaluateLeaf(def: Definition, resource: IacResource, index: GraphIndex): Evaluation {
  if ('and' in def || 'or' in def || 'not' in def) return evaluateTree(def, resource, index);

  if (def.cond_type === 'filter') {
    const matches = def.value.includes(resource.type);
    const outcome: Tri = def.operator === 'within' ? (matches ? 'passed' : 'failed') : matches ? 'failed' : 'passed';
    return { outcome, evaluatedKeys: ['resource_type'] };
  }

  if (def.cond_type === 'connection') {
    // Both orientations count. Terraform writes the association on whichever
    // resource the provider puts it: `aws_s3_bucket_versioning` points at the
    // bucket, and a policy that asked only for edges *from* the bucket would
    // report a versioned bucket as unversioned.
    let connected = false;
    const touch = (address: string): void => {
      const type = index.typeAt.get(address) ?? address.split('.')[0] ?? '';
      if (def.connected_resource_types.includes(type)) connected = true;
    };
    for (const address of index.neighbours.get(resource.address) ?? []) touch(address);
    for (const ref of resource.refs) touch(ref);
    const outcome: Tri = def.operator === 'exists' ? (connected ? 'passed' : 'failed') : connected ? 'failed' : 'passed';
    return {
      outcome,
      evaluatedKeys: resource.refs.length > 0 ? resource.refs : [],
      ...(outcome === 'failed' && def.operator === 'exists'
        ? { reason: `no edge from ${resource.address} to ${def.connected_resource_types.join(' or ')}` }
        : {}),
    };
  }

  const { values, unresolved, missing, opaque } = attributeValues(resource, def.attribute);
  // The unresolved value can arrive either as a leftover path or as the leaf
  // value itself, and the reason has to quote whichever it is so a reader can
  // find the expression in the file.
  const expressions = [
    ...unresolved,
    ...values.filter((value) => isUnresolved(value)).map((value) => (value as { expression: string }).expression),
  ];
  if (expressions.length > 0) {
    return {
      outcome: 'unknown',
      evaluatedKeys: [def.attribute],
      reason: `${def.attribute} is ${expressions[0] ?? 'an unresolved expression'}, which this reader does not evaluate`,
    };
  }
  if (opaque !== null) {
    // The path resolved to something this reader cannot look inside. That is not
    // "the attribute is not set", and a check that answered either way here
    // would be claiming to have read a value it never saw.
    return {
      outcome: 'unknown',
      evaluatedKeys: [def.attribute],
      reason: `${def.attribute}: ${opaque}`,
    };
  }

  if (missing && def.when_missing) {
    return {
      outcome: def.when_missing === 'fail' ? 'failed' : 'passed',
      evaluatedKeys: [def.attribute],
      reason: def.when_missing === 'fail'
        ? `${def.attribute} is not set, and this resource's default for it is the insecure value`
        : `${def.attribute} is not set, and this resource's default for it is the secure value`,
    };
  }

  const passed = applyOperator(def.operator, values, def.value, missing);
  return {
    outcome: passed ? 'passed' : 'failed',
    evaluatedKeys: [def.attribute],
    ...(passed ? {} : { reason: `${def.attribute} ${passed ? 'satisfies' : 'does not satisfy'} ${def.operator}${def.value === undefined ? '' : ` ${JSON.stringify(def.value)}`}${missing ? ' (the attribute is not set)' : ''}` }),
  };
}

function evaluateTree(def: Definition, resource: IacResource, index: GraphIndex): Evaluation {
  if ('not' in def) {
    const inner = evaluateLeaf(def.not, resource, index);
    if (inner.outcome === 'unknown') return { ...inner, outcome: 'unknown' };
    // A `not` that fails means the negated condition held, which is the sentence
    // a reviewer needs; the inner reason describes the opposite outcome.
    return {
      outcome: inner.outcome === 'passed' ? 'failed' : 'passed',
      evaluatedKeys: inner.evaluatedKeys,
      reason: inner.outcome === 'passed' ? `the negated condition held: ${inner.evaluatedKeys.join(', ')}` : `negated: ${inner.reason ?? 'the condition did not hold'}`,
    };
  }
  if ('and' in def) {
    const parts = def.and.map((child) => evaluateLeaf(child, resource, index));
    const keys = [...new Set(parts.flatMap((part) => part.evaluatedKeys))];
    const failed = parts.find((part) => part.outcome === 'failed');
    if (failed) return { outcome: 'failed', evaluatedKeys: keys, ...(failed.reason ? { reason: failed.reason } : {}) };
    const unknown = parts.find((part) => part.outcome === 'unknown');
    if (unknown) return { outcome: 'unknown', evaluatedKeys: keys, ...(unknown.reason ? { reason: unknown.reason } : {}) };
    return { outcome: 'passed', evaluatedKeys: keys };
  }
  const parts = ('or' in def ? def.or : []).map((child) => evaluateLeaf(child, resource, index));
  const keys = [...new Set(parts.flatMap((part) => part.evaluatedKeys))];
  if (parts.some((part) => part.outcome === 'passed')) return { outcome: 'passed', evaluatedKeys: keys };
  const unknown = parts.find((part) => part.outcome === 'unknown');
  if (unknown) return { outcome: 'unknown', evaluatedKeys: keys, ...(unknown.reason ? { reason: unknown.reason } : {}) };
  const failed = parts.find((part) => part.outcome === 'failed');
  return {
    outcome: 'failed',
    evaluatedKeys: keys,
    ...(failed?.reason ? { reason: failed.reason } : { reason: 'no branch of the condition held' }),
  };
}

/**
 * Runs one check over every resource it judges.
 *
 * A resource that is not created is `skipped`: the block describes an object the
 * plan will not build, and judging it would report on nothing. Terraform states
 * that as `count = 0` and ARM as `"condition": false`, and they are the same
 * fact.
 *
 * A resource the reader saw but could not read the body of is `unknown`. An
 * export that carries names and types and no properties is the case that
 * matters: every attribute a check reads is absent, and answering `passed` or
 * `failed` there would be a verdict on a value nobody read.
 */
export function runCheck(check: CheckDefinition, graph: IacGraph, index: GraphIndex = indexGraph(graph)): CheckResult[] {
  const candidates = candidatesFor(check, graph, index);
  if (candidates.length === 0) return [];

  return candidates.map((resource) => {
    const based = {
      checkId: check.id,
      name: check.name,
      framework: check.framework,
      severity: check.severity,
      category: check.category,
      resource: { address: resource.address, type: resource.type, file: resource.file, line: resource.line },
      ...(check.guideline ? { guideline: check.guideline } : {}),
      ...(check.checkov ? { checkovId: check.checkov } : {}),
    };

    const count = resource.config.count;
    const zero = count === 0 || (Array.isArray(count) && count.length === 1 && count[0] === 0);
    if (zero) {
      return { ...based, status: 'skipped' as CheckStatus, evaluatedKeys: ['count'], reason: 'count = 0, so this resource is not created' };
    }
    if (resource.config.condition === false) {
      return { ...based, status: 'skipped' as CheckStatus, evaluatedKeys: ['condition'], reason: 'condition is false, so this resource is not created' };
    }
    if (resource.incomplete) {
      return { ...based, status: 'unknown' as CheckStatus, evaluatedKeys: [], reason: resource.incomplete };
    }

    const evaluation = evaluateLeaf(check.definition, resource, index);
    if (evaluation.outcome === 'unknown') {
      return { ...based, status: 'unknown' as CheckStatus, evaluatedKeys: evaluation.evaluatedKeys, ...(evaluation.reason ? { reason: evaluation.reason } : {}) };
    }
    return {
      ...based,
      status: evaluation.outcome as CheckStatus,
      evaluatedKeys: evaluation.evaluatedKeys,
      ...(evaluation.reason ? { reason: evaluation.reason } : {}),
    };
  });
}

export { JSON_PATH };
