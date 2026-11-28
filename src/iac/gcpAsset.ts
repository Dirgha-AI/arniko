/**
 * The Cloud Asset Inventory reader: a GCP export, line by line.
 *
 * `gcloud asset export` writes newline-delimited JSON to Cloud Storage, and each
 * line is one `google.cloud.asset.v1.Asset`. That format is why a whole-file
 * `JSON.parse` is the wrong reader here: an organisation's export is a file of
 * hundreds of thousands of lines and none of them makes the file valid JSON. A
 * reader that tried would report the export of a whole organisation as
 * unreadable, and the scan would say the tree held no GCP resource.
 *
 * Three shapes hold the same assets and all three are read: the newline-delimited
 * export, the `{"assets": […]}` response of the API, and the bare array
 * `gcloud asset list --format=json` prints.
 *
 * What an asset carries depends on the content type the operator asked for:
 *
 * - `--content-type=resource` fills `resource.data` with the API's own resource
 *   JSON. That is the body every check here reads, and a bucket's `data` is the
 *   bucket resource, so a check names `iamConfiguration.uniformBucketLevelAccess`
 *   exactly as the Storage API documents it.
 * - `--content-type=iam-policy` fills `iamPolicy.bindings` instead, which become
 *   `IamBinding` resources so the same checks judge them as a standalone policy.
 * - With no content type, an asset carries its name and type and nothing else.
 *   That is an inventory. Its resources are marked `incomplete`, and every check
 *   over them answers `unknown`, because an export of names is not evidence
 *   about configuration.
 *
 * Asset type names are lowercased, so `storage.googleapis.com/Bucket` and the
 * `storage.googleapis.com/bucket` a check names are the same type.
 */

import type { HclValue } from './hcl.js';
import { iamBindingResources } from './cloudPolicy.js';
import type { IacResource } from './types.js';
import type { ParsedFile } from './parse.js';

const WORLD = new Set(['0.0.0.0/0', '::/0']);

/** An asset type is `<service>.googleapis.com/<Resource>`; the name is a `//` full resource name. */
const ASSET_TYPE = /^[a-z0-9-]+\.googleapis\.com\/[A-Za-z0-9]+$/i;

/**
 * Whether a file is a Cloud Asset Inventory export.
 *
 * The test looks at content and not at the extension, because an operator names
 * the export whatever they like. A line carrying `assetType` beside `resource`
 * or `iamPolicy` is an asset; `{"assets": […]}` is the API's response to the same
 * question. Either is enough, and a file of AWS or Azure resources has neither.
 */
export function isGcpAssetExport(text: string): boolean {
  if (!/"assetType"\s*:/.test(text)) return false;
  // A whole document first: `gcloud asset list --format=json` writes an indented
  // array, and the API writes `{"assets": […]}`. Neither reaches the line reader,
  // and asking the line reader first reported both as a file that matches no
  // framework.
  const whole = tryParseWhole(text);
  if (whole !== null) {
    if (Array.isArray(whole)) return whole.some((entry) => isObject(entry) && looksLikeAsset(entry));
    if (isObject(whole) && Array.isArray(whole.assets)) return whole.assets.some((entry) => isObject(entry) && (looksLikeAsset(entry) || looksLikeAsset(entry.asset)));
    if (looksLikeAsset(whole)) return true;
  }
  for (const line of text.split('\n')) {
    const trimmed = line.trim();
    if (trimmed === '' || !trimmed.startsWith('{')) continue;
    const parsed = parseLine(trimmed);
    if (parsed && looksLikeAsset(parsed)) return true;
    // The first non-empty line of a newline-delimited export is an asset. A file
    // whose first line is something else is not one, and continuing to look would
    // cost a parse per line of a file that is not an export.
    if (parsed) return false;
  }
  return false;
}

function looksLikeAsset(value: unknown): boolean {
  if (!isObject(value)) return false;
  const asset = isObject(value.asset) ? value.asset : value;
  if (typeof asset.assetType !== 'string' || !ASSET_TYPE.test(asset.assetType)) return false;
  return isObject(asset.resource) || isObject(asset.iamPolicy) || typeof asset.name === 'string';
}

function parseLine(text: string): unknown {
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return null;
  }
}

/**
 * Reads an export into one resource per asset, and one binding per IAM binding.
 *
 * A line that does not parse is named with its line number rather than skipped:
 * a truncated export ends mid-line, and dropping the fragment would make a
 * partial snapshot read as a complete one.
 */
export function parseGcpAssetExport(rel: string, text: string): ParsedFile {
  const whole = tryParseWhole(text);
  const assets: Record<string, unknown>[] = [];
  if (whole !== null) {
    // Three document shapes carry assets: an array, the `{"assets": […]}` response,
    // and a single asset written to a file of its own. One line of an export is
    // also valid JSON on its own, so a file of one asset arrives here rather than
    // at the line reader.
    const list = Array.isArray(whole) ? whole : isObject(whole) && Array.isArray(whole.assets) ? whole.assets : looksLikeAsset(whole) ? [whole] : null;
    if (!list) {
      return {
        resources: [],
        unreadable: { path: rel, framework: 'gcp-asset', reason: 'the document is one JSON value and holds no asset: no array, no `assets` list and no `assetType`' },
      };
    }
    for (const entry of list) {
      if (isObject(entry)) assets.push(isObject(entry.asset) ? entry.asset : entry);
    }
    if (assets.length === 0) {
      return {
        resources: [],
        unreadable: { path: rel, framework: 'gcp-asset', reason: 'the asset list is empty, which is not evidence that the project holds no asset' },
      };
    }
  } else {
    let line = 0;
    for (const raw of text.split('\n')) {
      line += 1;
      const trimmed = raw.trim();
      if (trimmed === '') continue;
      const parsed = parseLine(trimmed);
      const asset = isObject(parsed) && isObject(parsed.asset) ? parsed.asset : parsed;
      if (!isObject(asset)) {
        return {
          resources: [],
          unreadable: { path: rel, framework: 'gcp-asset', reason: `line ${line} of the export is not a JSON object; the export is truncated or was not written by \`gcloud asset export\`` },
        };
      }
      assets.push(asset);
    }
    if (assets.length === 0) {
      return { resources: [], unreadable: { path: rel, framework: 'gcp-asset', reason: 'the export holds no line, so it describes no asset' } };
    }
  }

  const resources: IacResource[] = [];
  for (const asset of assets) {
    const type = typeof asset.assetType === 'string' ? asset.assetType.trim().toLowerCase() : null;
    if (!type) continue;
    const fullName = typeof asset.name === 'string' ? asset.name : '';
    const name = shortName(fullName) ?? `${resources.length + 1}`;
    const line = lineOf(text, fullName) || lineOf(text, name) || 1;

    const bindings = isObject(asset.iamPolicy) && Array.isArray(asset.iamPolicy.bindings) ? asset.iamPolicy.bindings : null;
    if (bindings && bindings.length > 0) {
      resources.push(...iamBindingResources(rel, text, bindings, `IamBinding/${rel}#${name}`));
    }

    const data = isObject(asset.resource) ? asset.resource.data : undefined;
    if (!isObject(data)) {
      resources.push({
        framework: 'gcp-asset',
        origin: 'deployed',
        type,
        name,
        address: `${type}.${name}`,
        file: rel,
        line,
        config: { name: fullName === '' ? null : fullName } as Record<string, HclValue>,
        refs: [],
        provider: 'gcp',
        incomplete:
          'the asset carries no `resource.data`; the export was taken without `--content-type=resource`, so it records the asset and not its configuration',
      });
      continue;
    }
    const config = toHclValue(data) as Record<string, HclValue>;
    if (Object.keys(config).length === 0) {
      resources.push({
        framework: 'gcp-asset',
        origin: 'deployed',
        type,
        name,
        address: `${type}.${name}`,
        file: rel,
        line,
        config,
        refs: [],
        provider: 'gcp',
        incomplete: 'the asset\'s `resource.data` is an empty object, so the export records the asset and not its configuration',
      });
      continue;
    }
    const derived = derivedFacts(type, data);
    if (derived) config._derived = derived as HclValue;
    resources.push({
      framework: 'gcp-asset',
      origin: 'deployed',
      type,
      name,
      address: `${type}.${name}`,
      file: rel,
      line,
      config,
      refs: [],
      provider: 'gcp',
    });
  }

  if (resources.length === 0) {
    return { resources: [], unreadable: { path: rel, framework: 'gcp-asset', reason: 'no asset in the export carries an asset type' } };
  }
  return { resources };
}

const FIREWALL_TYPE = 'compute.googleapis.com/firewall';

/**
 * Facts a firewall states across two lists rather than in one value.
 *
 * Whether port 22 is reachable from the internet is a question about a rule whose
 * `sourceRanges` holds `0.0.0.0/0` **and** whose `allowed` entry names port 22.
 * A check on `allowed.*.ports` cannot see `sourceRanges` beside it, so the parser
 * computes the answer once, the way `deriveFacts` does for a security group.
 *
 * A rule with no `sourceRanges`, no `sourceTags` and no `sourceServiceAccounts`
 * applies to every source. A rule with no `ports` in an `allowed` entry applies
 * to every port on that protocol. Both are the Google-documented readings and
 * both are the insecure one, which is why they are computed here rather than
 * left for a check to guess.
 */
function derivedFacts(type: string, data: Record<string, unknown>): Record<string, HclValue> | null {
  if (type !== FIREWALL_TYPE) return null;
  const direction = typeof data.direction === 'string' ? data.direction.toUpperCase() : 'INGRESS';
  const restrictedBy = ['sourceRanges', 'sourceTags', 'sourceServiceAccounts'].filter((key) => stringsOf(data[key]).length > 0);
  const ranges = stringsOf(data.sourceRanges).map((range) => range.trim());
  const world =
    direction === 'INGRESS' &&
    data.disabled !== true &&
    (ranges.some((range) => WORLD.has(range)) || restrictedBy.length === 0);

  const ports: string[] = [];
  if (world) {
    for (const rule of Array.isArray(data.allowed) ? data.allowed : []) {
      if (!isObject(rule)) continue;
      const protocol = typeof rule.IPProtocol === 'string' ? rule.IPProtocol.toLowerCase() : '';
      const listed = stringsOf(rule.ports).map((port) => port.trim());
      if (protocol === 'all' || listed.length === 0) {
        ports.push('all');
        continue;
      }
      for (const entry of listed) {
        const range = /^(\d+)-(\d+)$/.exec(entry);
        if (range?.[1] && range[2]) {
          const from = Number(range[1]);
          const to = Number(range[2]);
          // The whole set, not the first thousand of it. Stopping at a cap made a
          // rule covering 1024-65535 report port 3389 closed, which is the false
          // clean this derivation exists to prevent.
          if (to - from >= 65_534) {
            ports.push('all');
            continue;
          }
          for (let port = from; port <= to; port++) ports.push(String(port));
          continue;
        }
        if (/^\d+$/.test(entry)) ports.push(entry);
      }
    }
  }
  const unique = [...new Set(ports)].sort((a, b) => (a === 'all' ? -1 : b === 'all' ? 1 : Number(a) - Number(b)));
  return {
    ingress: direction === 'INGRESS',
    disabled: data.disabled === true,
    world_reachable: world,
    world_open_ports: unique as HclValue,
  };
}

/** The last segment of a full resource name, which is the resource's own name. */
function shortName(fullName: string): string | null {
  if (fullName === '') return null;
  const parts = fullName.replace(/^\/+/, '').split('/').filter((part) => part !== '');
  return parts.at(-1) ?? null;
}

function lineOf(text: string, needle: string): number {
  if (needle === '') return 0;
  const at = text.indexOf(needle);
  if (at === -1) return 0;
  let line = 1;
  for (let index = 0; index < at; index++) if (text[index] === '\n') line += 1;
  return line;
}

function tryParseWhole(text: string): unknown {
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return null;
  }
}

function stringsOf(value: unknown): string[] {
  if (typeof value === 'string') return [value];
  if (!Array.isArray(value)) return [];
  return value.filter((entry): entry is string => typeof entry === 'string');
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function toHclValue(value: unknown): HclValue {
  if (value === null || value === undefined) return null;
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') return value;
  if (Array.isArray(value)) return value.map((entry) => toHclValue(entry));
  if (isObject(value)) {
    const out: Record<string, HclValue> = {};
    for (const [key, entry] of Object.entries(value)) out[key] = toHclValue(entry);
    return out;
  }
  return String(value);
}
