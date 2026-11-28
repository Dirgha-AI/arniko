/**
 * The Terraform state reader: what was deployed, as JSON.
 *
 * HCL is a plan. State is the record of what the provider actually holds: an
 * attribute set with every default applied, every list resolved, and no
 * expression left to evaluate. That makes it the one Terraform input a check can
 * judge without guessing, and it is why a scan of exported state needs no
 * credential — the file *is* the answer the control plane gave.
 *
 * Two shapes arrive under this name and both are read:
 *
 * - `terraform.tfstate` (format version 4): `resources[]`, each with `instances[]`.
 * - `terraform show -json` output: `values.root_module`, nested by module.
 *
 * A state attribute is a resolved value, never an expression, so no check answers
 * `unknown` off one. The exception is a document the provider stores as a JSON
 * string — an `aws_iam_policy`'s `policy`, a role's `assume_role_policy` — which
 * this reader parses, because the alternative is `unknown` on the two checks that
 * matter most for a deployed account.
 *
 * A state file can still mislead: no resource of a type in the file is not
 * evidence the account holds none. `origin: 'deployed'` on every resource is how
 * a consumer tells these findings from ones about HCL.
 */

import type { HclValue } from './hcl.js';
import type { IacResource } from './types.js';
import type { ParsedFile } from './parse.js';

interface StateInstance {
  index_key?: string | number;
  attributes?: Record<string, unknown>;
  dependencies?: string[];
  deposed?: string;
}

interface StateResource {
  module?: string;
  mode?: string;
  type?: string;
  name?: string;
  provider?: string;
  instances?: StateInstance[];
}

interface ShowJsonResource {
  address?: string;
  mode?: string;
  type?: string;
  name?: string;
  values?: Record<string, unknown>;
  depends_on?: string[];
}

interface ShowJsonModule {
  address?: string;
  resources?: ShowJsonResource[];
  child_modules?: ShowJsonModule[];
}

/**
 * Whether a file is Terraform state, by name or by what it says.
 *
 * The name is the reliable signal: `terraform.tfstate`, its `.backup`, and a
 * per-workspace copy under `terraform.tfstate.d/`. `terraform show -json` is
 * written under whatever name the operator chose, so that shape is recognised by
 * its own keys — three of them, because `terraform_version` alone appears in a
 * lock file and in the plan JSON this reader does not evaluate.
 */
export function isTerraformState(rel: string, text: string): boolean {
  if (/\.tfstate(\.[^/]*)?$/i.test(rel)) return true;
  if (!text.trimStart().startsWith('{')) return false;
  if (!/"terraform_version"\s*:/.test(text)) return false;
  const v4 = /"serial"\s*:/.test(text) && /"resources"\s*:/.test(text);
  const showJson = /"format_version"\s*:/.test(text) && /"values"\s*:/.test(text) && /"root_module"\s*:/.test(text);
  return v4 || showJson;
}

/**
 * Reads one state file.
 *
 * A file that is JSON and is neither shape is unreadable with the reason, never
 * an empty resource list: "this reader does not read that" and "the account
 * holds nothing" are the two answers a security tool must never confuse.
 */
export function parseTerraformState(rel: string, text: string): ParsedFile {
  let document: Record<string, unknown>;
  try {
    document = JSON.parse(text) as Record<string, unknown>;
  } catch (error) {
    return { resources: [], unreadable: { path: rel, framework: 'terraform', reason: `the state file is not valid JSON: ${error instanceof Error ? error.message : String(error)}` } };
  }

  const lines = declarator(text);
  const declared = document.resources;
  if (Array.isArray(declared)) return fromStateV4(rel, declared as StateResource[], lines);

  const values = document.values;
  const root = values && typeof values === 'object' ? (values as Record<string, unknown>).root_module : undefined;
  if (root && typeof root === 'object') return fromShowJson(rel, root as ShowJsonModule, lines);

  return {
    resources: [],
    unreadable: {
      path: rel,
      framework: 'terraform',
      reason: 'the file is JSON but is neither a version-4 state (no `resources` list) nor `terraform show -json` output (no `values.root_module`)',
    },
  };
}

function fromStateV4(rel: string, entries: StateResource[], lineOf: (key: string) => number): ParsedFile {
  const resources: IacResource[] = [];
  for (const entry of entries) {
    const type = entry.type;
    const name = entry.name;
    if (typeof type !== 'string' || typeof name !== 'string') {
      return {
        resources: [],
        unreadable: { path: rel, framework: 'terraform', reason: 'a resource entry in the state has no type or no name; the state is truncated or hand-edited' },
      };
    }
    const isData = entry.mode === 'data';
    const prefix = entry.module ? `${entry.module}.` : '';
    const instances = Array.isArray(entry.instances) ? entry.instances : [];
    // One resource entry holds the instances of every `count` or `for_each` key,
    // so its declaration line is the line they all start from.
    const line = lineOf(`${type}.${name}`);
    if (instances.length === 0) {
      // A managed resource with no instance describes nothing, and dropping it
      // without a word would make a truncated state read as a smaller complete
      // one.
      return {
        resources: [],
        unreadable: { path: rel, framework: 'terraform', reason: `resource ${type}.${name} has no instance in the state; the state is truncated or hand-edited` },
      };
    }

    for (const instance of instances) {
      // A deposed instance is the object a replace already destroyed. It is in
      // the file only until the apply that removed it finishes, and judging it
      // reports a resource the account no longer holds.
      if (instance.deposed !== undefined) continue;
      const suffix = instance.index_key === undefined ? '' : `[${JSON.stringify(instance.index_key)}]`;
      const address = `${prefix}${isData ? `data.${type}` : type}.${name}${suffix}`;
      const attributes = instance.attributes;
      if (!attributes || typeof attributes !== 'object' || Array.isArray(attributes)) {
        return {
          resources: [],
          unreadable: { path: rel, framework: 'terraform', reason: `resource ${address} has no attributes object in the state; the state is truncated or hand-edited` },
        };
      }
      resources.push({
        framework: 'terraform',
        origin: 'deployed',
        type: isData ? `data.${type}` : type,
        name: suffix ? `${name}${suffix}` : name,
        address,
        file: rel,
        line,
        config: parseDocumentAttributes(attributes) as unknown as Record<string, HclValue>,
        refs: dependenciesOf(instance.dependencies),
      });
    }
  }
  return { resources };
}

function fromShowJson(rel: string, root: ShowJsonModule, lineOf: (key: string) => number): ParsedFile {
  const resources: IacResource[] = [];
  let incomplete: ParsedFile | null = null;
  const walk = (module: ShowJsonModule): void => {
    if (incomplete) return;
    for (const resource of module.resources ?? []) {
      const type = resource.type;
      const name = resource.name;
      const address = resource.address;
      if (typeof type !== 'string' || typeof name !== 'string' || typeof address !== 'string') continue;
      const isData = resource.mode === 'data';
      const values = resource.values;
      if (!values || typeof values !== 'object' || Array.isArray(values)) {
        // The same rule as the version-4 reader: a resource whose values did not
        // survive is named rather than dropped, because the resource list would
        // otherwise read as a complete account.
        incomplete = {
          resources: [],
          unreadable: { path: rel, framework: 'terraform', reason: `resource ${address} has no values object in \`terraform show -json\` output` },
        };
        return;
      }
      resources.push({
        framework: 'terraform',
        origin: 'deployed',
        type: isData ? `data.${type}` : type,
        name,
        address,
        file: rel,
        line: lineOf(`${type}.${name}`),
        config: parseDocumentAttributes(values) as unknown as Record<string, HclValue>,
        refs: dependenciesOf(resource.depends_on),
      });
    }
    for (const child of module.child_modules ?? []) walk(child);
  };
  walk(root);
  return incomplete ?? { resources };
}

/**
 * Attributes with any JSON policy document parsed out of its string.
 *
 * AWS stores a policy as a JSON string in state: `aws_iam_policy.policy`,
 * `aws_iam_role.assume_role_policy`, `aws_kms_key.policy`. Left as a string, a
 * path like `policy.Statement.*.Action` descends into a scalar and the check
 * answers `unknown` on the one document a deployed-account scan most wants read.
 * A string that does not parse is left as it is, so the check still answers
 * `unknown` rather than inventing a value.
 */
function parseDocumentAttributes(attributes: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(attributes)) {
    if (typeof value === 'string' && /policy$/i.test(key) && value.trimStart().startsWith('{')) {
      try {
        const parsed = JSON.parse(value) as unknown;
        // Only a document. A JSON object in a policy slot that holds no statement
        // is not a policy, and turning it into an empty one would answer `passed`
        // where `unknown` is the truth.
        if (parsed && typeof parsed === 'object' && 'Statement' in parsed) {
          out[key] = parsed;
          continue;
        }
      } catch {
        // Not JSON, so it stays a string and the check answers unknown.
      }
    }
    out[key] = value;
  }
  return out;
}

/** Dependencies are addresses of other resources; anything of another shape is dropped. */
function dependenciesOf(list: unknown): string[] {
  if (!Array.isArray(list)) return [];
  return [...new Set(list.filter((entry): entry is string => typeof entry === 'string' && /^[a-z0-9_]+\.[\w-]+/i.test(entry)))];
}

const RESOURCE_HEADER = /"type"\s*:\s*"([^"]+)"\s*,\s*"name"\s*:\s*"([^"]+)"/g;

/**
 * A resolver from a resource key to the line its entry starts on.
 *
 * State is JSON, and JSON has no line for a person to open. Terraform writes
 * `"type"` then `"name"` together at the head of every resource entry, so the
 * offset of that pair is the closest thing to a declaration line the format
 * offers. Entries are matched in document order and consumed through a cursor,
 * because one module instantiated twice writes the same key twice and each
 * instantiation deserves its own line. A key the cursor has passed falls back to
 * its first occurrence rather than to line 1, which would point a finding at the
 * opening brace of a file it has nothing to do with.
 */
function declarator(text: string): (key: string) => number {
  const matches: Array<{ key: string; line: number }> = [];
  RESOURCE_HEADER.lastIndex = 0;
  // One forward pass. Counting newlines from the start of the file for every
  // match made this quadratic, and a state file is the one input large enough
  // for that to matter.
  let line = 1;
  let scan = 0;
  let match: RegExpExecArray | null;
  while ((match = RESOURCE_HEADER.exec(text)) !== null) {
    for (let index = scan; index < match.index; index++) if (text[index] === '\n') line += 1;
    scan = match.index;
    matches.push({ key: `${match[1]}.${match[2]}`, line });
  }
  let cursor = 0;
  return (key: string): number => {
    for (let index = cursor; index < matches.length; index++) {
      if (matches[index]?.key === key) {
        cursor = index + 1;
        return matches[index]?.line ?? 1;
      }
    }
    return matches.find((entry) => entry.key === key)?.line ?? 1;
  };
}
