/**
 * The ARM reader: an Azure deployment template, and an exported resource list.
 *
 * Two shapes arrive under this name, and they answer different questions.
 *
 * - A template (`$schema` ending `deploymentTemplate.json#`) is a plan. Its
 *   values are what the deployment *will* set, and a property written as
 *   `"[parameters('httpsOnly')]"` is an expression this reader does not
 *   evaluate. That value becomes unresolved, so the check reading it answers
 *   `unknown` rather than passing on a guess.
 * - An exported resource list is a record of what exists: `az resource list`,
 *   `az resource show`, `az graph query`, or an ARM API list. Every property is
 *   resolved, so a check can decide. `az graph query` writes `properties` as a
 *   JSON *string* because it is a dynamic column, and this reader parses it;
 *   left as a string, every check would descend into a scalar and answer
 *   `unknown` on the export that carries the configuration.
 *
 * A record that holds a name and a type but no properties is not a resource
 * this reader can judge. `az resource list` with no `--query` produces exactly
 * that: an inventory. Such a resource is marked `incomplete`, and every check
 * over it answers `unknown`, because "the export did not carry the body" and
 * "the object does not set this" are the two answers a security tool must never
 * confuse.
 *
 * Type names are lowercased. Resource Graph reports `microsoft.storage/
 * storageaccounts` and a template writes `Microsoft.Storage/storageAccounts`.
 * Both name one resource type, so the reader canonicalises the casing and every
 * ARM check names the lowercase form. One check then reads a template and an
 * export of the same resource.
 */

import { UNRESOLVED, isUnresolved, type HclValue, type UnresolvedValue } from './hcl.js';
import type { IacResource } from './types.js';
import type { ParsedFile } from './parse.js';

/** An ARM expression: `[parameters('x')]`, `[concat(a, b)]`. `[[` escapes a literal bracket. */
const EXPRESSION = /^\[[^[]/;

/** The ARM type of a nested security rule, which is a resource type of its own in the API. */
const NSG_TYPE = 'microsoft.network/networksecuritygroups';
const NSG_RULE_TYPE = 'microsoft.network/networksecuritygroups/securityrules';

/**
 * Whether a file is an ARM template.
 *
 * `$schema` is the documented marker and is written first in every template an
 * editor produces. `contentVersion` beside `resources` is the fallback, because
 * a template pasted through a tool that strips comments from the head may lose
 * the schema line while keeping the two required elements.
 */
export function isArmTemplate(text: string): boolean {
  if (!/"\$schema"\s*:/.test(text)) return /"contentVersion"\s*:/.test(text) && /"resources"\s*:/.test(text);
  if (/deploymentTemplate\.json/i.test(text)) return true;
  return /"contentVersion"\s*:/.test(text) && /"resources"\s*:/.test(text);
}

/** A JSON body that may hold the resource list under a wrapper. */
function recordsIn(document: unknown): Record<string, unknown>[] | null {
  if (Array.isArray(document)) return document.filter((entry): entry is Record<string, unknown> => isObject(entry));
  if (!isObject(document)) return null;
  for (const key of ['data', 'value', 'resources']) {
    const nested = document[key];
    if (Array.isArray(nested)) return nested.filter((entry): entry is Record<string, unknown> => isObject(entry));
  }
  return null;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Whether a file is an exported Azure resource list.
 *
 * The test is on the record's own keys, because `az graph query`, `az resource
 * show` and an ARM API list write the same object under three wrappers. A
 * resource has an `id` that names a provider path and a `type` with a namespace
 * in it. Requiring both, on every sampled record, is what keeps a SBOM, a SARIF
 * log or a package lock from being read as a cloud account.
 */
export function isAzureResourceExport(text: string): boolean {
  // The text gate comes first because this runs for every JSON file in a tree,
  // and a parse is the expensive half of the test.
  if (!/"type"\s*:\s*"microsoft\./i.test(text)) return false;
  let document: unknown;
  try {
    document = JSON.parse(text) as unknown;
  } catch {
    return false;
  }
  const records = recordsIn(document);
  if (!records || records.length === 0) return false;
  const sample = records.slice(0, 20);
  return sample.every((record) => {
    if (typeof record.type !== 'string' || !record.type.includes('/')) return false;
    if (!/^microsoft\./i.test(record.type)) return false;
    // `id` is the provider path. A record without one cannot be pointed at.
    return typeof record.id === 'string' && record.id.startsWith('/');
  });
}

const RULE_TYPE = 'microsoft.network/networksecuritygroups/securityrules';
const WORLD_PREFIX = new Set(['0.0.0.0/0', '::/0']);
const ANY = new Set(['*', 'any', 'internet', '0.0.0.0/0', '::/0']);
/** The protocols that carry no port: ICMP, its IPv6 form, ESP, AH and GRE, by name and by number. */
const NO_PORT_PROTOCOLS = new Set(['icmp', 'icmpv6', 'esp', 'ah', 'gre', '1', '47', '50', '51', '58']);

/**
 * What one security rule allows, as the ports it opens to every address.
 *
 * Whether port 22 is reachable is a question about three fields at once: the
 * direction, the access, and whether the source is every address. A check on
 * `properties.destinationPortRange` cannot see `sourceAddressPrefix` beside it,
 * so the reader answers once, the way `deriveFacts` does for a security group.
 *
 * `*` and `Any` are the two ways Azure writes "every port", and a span
 * (`20-30`) covers the ports inside it, so the value a check reads is a set of
 * port numbers rather than the text the file wrote.
 *
 * A rule that names no direction is read as inbound. Azure requires the field, and
 * a rule that omits it is the one a security check should assume the worst about.
 */
export function deriveSecurityRuleFacts(config: Record<string, HclValue>): Record<string, HclValue> {
  const properties = config.properties;
  // The unresolved check comes first: the sentinel is an object, so an expression
  // in the body would otherwise be walked as a properties map and every field
  // read as absent.
  if (isUnresolved(properties)) return emptyDerivation(properties.expression);
  if (!isObject(properties)) return emptyDerivation('the rule declares no `properties` object');
  const expression = firstExpression(
    properties.direction,
    properties.access,
    properties.protocol,
    properties.sourceAddressPrefix,
    properties.sourceAddressPrefixes,
    properties.sourceApplicationSecurityGroups,
    properties.destinationPortRange,
    properties.destinationPortRanges,
  );
  if (expression) return emptyDerivation(expression);

  const direction = typeof properties.direction === 'string' ? properties.direction.trim().toLowerCase() : 'inbound';
  const access = typeof properties.access === 'string' ? properties.access.trim().toLowerCase() : '';
  const protocol = typeof properties.protocol === 'string' ? properties.protocol.trim().toLowerCase() : '';
  const sources = [
    ...(typeof properties.sourceAddressPrefix === 'string' ? [properties.sourceAddressPrefix] : []),
    ...(Array.isArray(properties.sourceAddressPrefixes) ? properties.sourceAddressPrefixes.filter((entry): entry is string => typeof entry === 'string') : []),
  ].map((source) => source.trim().toLowerCase());
  // A rule scoped by an application security group names its sources there, and
  // that is a narrower source than any prefix. A prefix written beside one still
  // decides the source when it is there, because the reference does not make the
  // two selectors exclusive and reading only the group would pass a rule that also
  // names every address.
  const scoped = Array.isArray(properties.sourceApplicationSecurityGroups) && properties.sourceApplicationSecurityGroups.length > 0;
  // A rule that names no source applies to every source. That is the failing
  // assumption, and the alternative is a rule reported clean because the field
  // that decides it was left out.
  const worldSource = sources.length > 0 ? sources.some((source) => ANY.has(source)) : !scoped;
  // A port means nothing to ICMP, ESP or AH, and Azure still writes a range for
  // them. Reading one as an open TCP port reported SSH on a ping rule. The test is
  // a deny list, so a protocol this reader does not know is read as one that could
  // carry a port.
  const portBearing = !NO_PORT_PROTOCOLS.has(protocol);
  const ports = portBearing
    ? portsOf([
        ...(typeof properties.destinationPortRange === 'string' ? [properties.destinationPortRange] : []),
        ...(Array.isArray(properties.destinationPortRanges) ? properties.destinationPortRanges.filter((entry): entry is string => typeof entry === 'string') : []),
      ])
    : [];
  const open = direction === 'inbound' && access === 'allow' && worldSource;
  return {
    direction,
    allows: access === 'allow',
    world_source: worldSource,
    ports: ports as HclValue,
    world_open_ports: (open ? ports : []) as HclValue,
  };
}

/** A derivation whose deciding field could not be read, so every check answers `unknown`. */
function emptyDerivation(expression: string): Record<string, HclValue> {
  return {
    direction: null,
    allows: false,
    world_source: false,
    ports: [] as HclValue,
    world_open_ports: { [UNRESOLVED]: true, expression } as UnresolvedValue,
  };
}

/** The first ARM expression among the values a derivation reads, if one is there. */
function firstExpression(...values: unknown[]): string | null {
  for (const value of values) {
    if (isUnresolved(value)) return value.expression;
    if (Array.isArray(value)) {
      for (const entry of value) if (isUnresolved(entry)) return entry.expression;
    }
  }
  return null;
}

/** Port numbers from the forms Azure accepts, with `all` for every port. */
function portsOf(written: string[]): string[] {
  if (written.length === 0) return ['all'];
  const ports: string[] = [];
  for (const entry of written) {
    const value = entry.trim();
    if (value === '' || value === '*' || /^any$/i.test(value)) {
      ports.push('all');
      continue;
    }
    const span = /^(\d+)-(\d+)$/.exec(value);
    if (span?.[1] && span[2]) {
      const from = Number(span[1]);
      const to = Number(span[2]);
      if (to - from >= 65_534) {
        ports.push('all');
        continue;
      }
      for (let port = from; port <= to; port++) ports.push(String(port));
      continue;
    }
    if (/^\d+$/.test(value)) ports.push(value);
  }
  return [...new Set(ports)].sort((a, b) => (a === 'all' ? -1 : b === 'all' ? 1 : Number(a) - Number(b)));
}

/**
 * Reads an ARM template into one resource per declared resource.
 *
 * A child is a resource of its own: ARM nests it under `resources`, and a
 * relative child type (`blobServices`) inherits its parent's. Both end at the
 * address Azure reports for the child, so an exported record of the same child
 * lands on the same type.
 */
export function parseArmTemplate(rel: string, text: string): ParsedFile {
  let document: unknown;
  try {
    document = JSON.parse(text) as unknown;
  } catch (error) {
    return unreadable(rel, `the template is not valid JSON: ${error instanceof Error ? error.message : String(error)}`);
  }
  if (!isObject(document)) return unreadable(rel, 'the template is not a JSON object');

  const declared = document.resources;
  let entries: Record<string, unknown>[];
  if (Array.isArray(declared)) entries = declared.filter((entry): entry is Record<string, unknown> => isObject(entry));
  else if (isObject(declared)) entries = Object.values(declared).filter((entry): entry is Record<string, unknown> => isObject(entry));
  else return unreadable(rel, 'the template has no `resources` array or object');

  const lineOf = declarator(text);
  const resources: IacResource[] = [];
  const collect = (list: Record<string, unknown>[], parent: { type: string; name: string; address: string } | null): void => {
    for (const entry of list) {
      const rawType = typeof entry.type === 'string' ? entry.type : null;
      if (!rawType) continue;
      const type = canonicalType(rawType, parent?.type ?? null);
      const rawName = typeof entry.name === 'string' ? armName(entry.name) : type.split('/').pop() ?? type;
      const address = parent ? `${parent.address}/${shortType(type, parent.type)}/${rawName}` : `${type}.${rawName}`;
      const children = Array.isArray(entry.resources) ? entry.resources.filter((child): child is Record<string, unknown> => isObject(child)) : [];

      const config: Record<string, unknown> = {};
      for (const [key, value] of Object.entries(entry)) {
        if (key === 'resources' || key === 'dependsOn' || key === 'copy') continue;
        config[key] = armValue(value);
      }
      if (type === RULE_TYPE) config._derived = deriveSecurityRuleFacts(config as Record<string, HclValue>) as HclValue;
      // The parent-child edge is the one reference a template states without an
      // expression. `dependsOn` is almost always `[resourceId(...)]`, and this
      // reader does not evaluate it.
      resources.push({
        framework: 'arm',
        origin: 'declared',
        type,
        name: rawName,
        address,
        file: rel,
        line: lineOf(rawType),
        config: config as Record<string, HclValue>,
        refs: parent ? [parent.address] : [],
        provider: 'azure',
      });

      // An inline security rule is a resource type of its own in the ARM API,
      // and Resource Graph reports it as one. Flattening it here means one check
      // reads both the template's inline rule and the exported rule.
      if (type === NSG_TYPE) flattenSecurityRules(rel, address, entry, lineOf, resources);
      collect(children, { type, name: rawName, address });
    }
  };
  collect(entries, null);

  if (resources.length === 0) {
    return unreadable(rel, 'the template declares no resource a check can be run against');
  }
  return { resources };
}

/**
 * The `securityRules` an NSG may carry inline.
 *
 * Resource Graph reports each rule as a `…/securityRules` resource and lists
 * only its id on the group, so a check cannot read an inline rule through the
 * group's properties on both paths. The rule entry is a reference on an export
 * and an object in a template; only the object is flattened.
 */
function flattenSecurityRules(
  rel: string,
  groupAddress: string,
  entry: Record<string, unknown>,
  lineOf: (key: string) => number,
  into: IacResource[],
): void {
  const properties = entry.properties;
  if (!isObject(properties) || !Array.isArray(properties.securityRules)) return;
  for (const rule of properties.securityRules) {
    if (!isObject(rule)) continue;
    const name = typeof rule.name === 'string' ? armName(rule.name) : `${into.length}`;
    const body = armValue(rule.properties);
    // A rule the group declares and this reader cannot read is still a rule the
    // deployment will create. Dropping it left the group alone in the graph with
    // nothing recorded against the missing rule.
    if (isUnresolved(body) || !isObject(body)) {
      into.push({
        framework: 'arm',
        origin: 'declared',
        type: NSG_RULE_TYPE,
        name,
        address: `${groupAddress}/${name}`,
        file: rel,
        line: lineOf(NSG_RULE_TYPE) || lineOf('securityRules'),
        config: { name: armValue(rule.name) } as Record<string, HclValue>,
        refs: [groupAddress],
        provider: 'azure',
        incomplete: isUnresolved(body) ? `the rule's properties are ${body.expression}, which this reader does not evaluate` : 'the rule declares no `properties` object',
      });
      continue;
    }
    const config: Record<string, unknown> = { name: armValue(rule.name), properties: body };
    config._derived = deriveSecurityRuleFacts(config as Record<string, HclValue>) as HclValue;
    into.push({
      framework: 'arm',
      origin: 'declared',
      type: NSG_RULE_TYPE,
      name,
      address: `${groupAddress}/${name}`,
      file: rel,
      line: lineOf(NSG_RULE_TYPE) || lineOf('securityRules'),
      config: config as Record<string, HclValue>,
      refs: [groupAddress],
      provider: 'azure',
    });
  }
}

/**
 * Reads an exported Azure resource list.
 *
 * A record without `properties` is `incomplete` rather than empty. The list form
 * of `az resource list` returns names, types and locations with no configuration
 * at all, and a check reading an empty object there would report a compliant
 * storage account it never saw.
 */
export function parseAzureResourceExport(rel: string, text: string): ParsedFile {
  let document: unknown;
  try {
    document = JSON.parse(text) as unknown;
  } catch (error) {
    return unreadable(rel, `the export is not valid JSON: ${error instanceof Error ? error.message : String(error)}`);
  }
  if (isObject(document)) {
    // Resource Graph answers a query larger than its page with `resultTruncated`
    // and a `skip_token`. The page it wrote is real and partial, and a scan that
    // judged it as the whole subscription would report an account it never saw.
    const truncated =
      document.resultTruncated === true ||
      document.resultTruncated === 'true' ||
      (typeof document.skip_token === 'string' && document.skip_token !== '') ||
      (typeof document.nextLink === 'string' && document.nextLink !== '');
    if (truncated) {
      return unreadable(
        rel,
        'the listing is truncated: the export carries `resultTruncated`, a `skip_token` or a `nextLink`, so this file is one page of the subscription and not the subscription. Page through it and scan the whole export',
      );
    }
  }
  const records = recordsIn(document);
  if (!records) return unreadable(rel, 'the export holds no list of resources');
  if (records.length === 0) return unreadable(rel, 'the export is an empty list, which is not evidence that the subscription holds no resource');

  const lineOf = declarator(text);
  const resources: IacResource[] = [];
  for (const record of records) {
    if (typeof record.type !== 'string' || !/^microsoft\./i.test(record.type)) continue;
    const type = canonicalType(record.type, null);
    const name = typeof record.name === 'string' && record.name !== '' ? record.name : lastSegment(record.id);
    const config: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(record)) {
      if (key === 'properties') continue;
      config[key] = armValue(value);
    }
    const properties = propertiesOf(record.properties);
    if (properties.error) {
      resources.push(incomplete(rel, type, name, lineOf(record.type), `${properties.error}`, record));
      continue;
    }
    if (properties.value === null) {
      resources.push(
        incomplete(
          rel,
          type,
          name,
          lineOf(record.type),
          'the record carries no `properties`, so this export is an inventory rather than configuration; project the `properties` column to have it judged',
          record,
        ),
      );
      continue;
    }
    config.properties = properties.value;
    if (type === RULE_TYPE) config._derived = deriveSecurityRuleFacts(config as Record<string, HclValue>) as HclValue;
    resources.push({
      framework: 'arm',
      origin: 'deployed',
      type,
      name,
      address: `${type}.${name}`,
      file: rel,
      line: lineOf(record.type),
      config: config as Record<string, HclValue>,
      refs: [],
      provider: 'azure',
    });
  }

  if (resources.length === 0) return unreadable(rel, 'the export lists no resource with a `microsoft.` type');
  return { resources };
}

/**
 * The `properties` of an exported record.
 *
 * Resource Graph serialises the dynamic `properties` column, so the value is a
 * JSON string there and an object in every other export. A string that is not
 * JSON is an error rather than a value: the reader saw the column and could not
 * read it, and a check over an unreadable body must answer `unknown`.
 */
function propertiesOf(value: unknown): { value: HclValue | null; error?: string } {
  if (value === undefined || value === null) return { value: null };
  if (isObject(value)) return { value: armValue(value) as HclValue };
  if (typeof value === 'string') {
    if (value.trim() === '') return { value: null };
    try {
      const parsed = JSON.parse(value) as unknown;
      if (!isObject(parsed)) return { value: null, error: 'the `properties` column is JSON but not an object' };
      return { value: armValue(parsed) as HclValue };
    } catch {
      return { value: null, error: 'the `properties` column is a string that is not JSON' };
    }
  }
  return { value: null, error: `the \`properties\` column is a ${typeof value}, which no export writes` };
}

function incomplete(rel: string, type: string, name: string, line: number, reason: string, record: Record<string, unknown>): IacResource {
  const config: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(record)) if (key !== 'properties') config[key] = armValue(value);
  return {
    framework: 'arm',
    origin: 'deployed',
    type,
    name,
    address: `${type}.${name}`,
    file: rel,
    line,
    config: config as Record<string, HclValue>,
    refs: [],
    provider: 'azure',
    incomplete: reason,
  };
}

/** A type in the form every ARM check names it, with a relative child type resolved. */
function canonicalType(type: string, parentType: string | null): string {
  const trimmed = type.trim();
  if (!trimmed.includes('/') && parentType) return `${parentType}/${trimmed}`.toLowerCase();
  return trimmed.toLowerCase();
}

/** The child's type segment, so an address reads `…/blobservices/default`. */
function shortType(type: string, parentType: string | null): string {
  if (parentType && type.startsWith(`${parentType}/`)) return type.slice(parentType.length + 1);
  return type;
}

/**
 * A resource name as ARM resolves it.
 *
 * `[[foo]` is a literal `[foo]`, which is how a template writes a name that would
 * otherwise be read as an expression. Everything else that starts with a bracket
 * stays as written, because it is an expression this reader does not evaluate and
 * the name is only a way to point at the resource.
 */
function armName(value: string): string {
  return value.startsWith('[[') ? value.slice(1) : value;
}

function lastSegment(id: unknown): string {
  if (typeof id !== 'string') return 'unnamed';
  const parts = id.split('/').filter((part) => part !== '');
  return parts.at(-1) ?? 'unnamed';
}

/**
 * Converts a JSON value, keeping an ARM expression as its source text.
 *
 * A template's `"[parameters('x')]"` is not a string value; it is an
 * instruction this reader does not evaluate. Marking it unresolved is what makes
 * the check reading it say `unknown` rather than compare an expression to a
 * literal and fail.
 */
function armValue(value: unknown): HclValue {
  if (value === null || value === undefined) return null;
  if (typeof value === 'string') {
    if (EXPRESSION.test(value) && value.endsWith(']')) return { [UNRESOLVED]: true, expression: value } as UnresolvedValue;
    if (value.startsWith('[[')) return value.slice(1);
    return value;
  }
  if (typeof value === 'number' || typeof value === 'boolean') return value;
  if (Array.isArray(value)) return value.map((entry) => armValue(entry)) as HclValue;
  if (isObject(value)) {
    const out: Record<string, HclValue> = {};
    for (const [key, entry] of Object.entries(value)) out[key] = armValue(entry);
    return out;
  }
  return String(value);
}

const TYPE_MARKER = /"type"\s*:\s*"([^"]+)"/g;

/**
 * A resolver from a resource type to the line its entry starts on.
 *
 * JSON has no line for a person to open, and a finding that names line 1 names
 * the opening brace. ARM writes `"type"` at the head of every resource entry, so
 * that occurrence is the closest thing to a declaration line. Entries are
 * matched in document order through a cursor, because one type may appear many
 * times and each entry deserves its own line.
 */
function declarator(text: string): (type: string) => number {
  const matches: Array<{ type: string; line: number }> = [];
  TYPE_MARKER.lastIndex = 0;
  let line = 1;
  let scan = 0;
  let match: RegExpExecArray | null;
  while ((match = TYPE_MARKER.exec(text)) !== null) {
    for (let index = scan; index < match.index; index++) if (text[index] === '\n') line += 1;
    scan = match.index;
    matches.push({ type: match[1] ?? '', line });
  }
  let cursor = 0;
  return (type: string): number => {
    const wanted = type.toLowerCase();
    for (let index = cursor; index < matches.length; index++) {
      if ((matches[index]?.type ?? '').toLowerCase() === wanted) {
        cursor = index + 1;
        return matches[index]?.line ?? 1;
      }
    }
    return matches.find((entry) => entry.type.toLowerCase() === wanted)?.line ?? 1;
  };
}

function unreadable(rel: string, reason: string): ParsedFile {
  return { resources: [], unreadable: { path: rel, framework: 'arm', reason } };
}
