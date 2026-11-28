/**
 * The readers.
 *
 * Each turns a file into `IacResource`s with the line the resource starts on, so
 * a finding points at something a person can open. Some need more than a YAML or
 * JSON load:
 *
 * - Kubernetes and CloudFormation both allow several documents in one file, and
 *   CloudFormation's shorthand tags (`!Ref`, `!GetAtt`) are not YAML tags at all.
 * - A Dockerfile is not structured data. It is a sequence of instructions, and a
 *   check like "the image defines a healthcheck" is a question about that
 *   sequence, so the whole file becomes one resource holding it.
 * - A Cloud Asset Inventory export is newline-delimited JSON, so the file is not
 *   one JSON document and its reader is asked before the whole-file ones.
 */

import { parseAllDocuments, parseDocument } from 'yaml';
import { parseHcl, referencesIn, type HclValue } from './hcl.js';
import { isArmTemplate, isAzureResourceExport, parseArmTemplate, parseAzureResourceExport } from './arm.js';
import { isAzureRbacExport, isGcpPolicyDocument, parseAzureRbacExport, parseGcpPolicyDocument } from './cloudPolicy.js';
import { isGcpAssetExport, parseGcpAssetExport } from './gcpAsset.js';
import { isPolicyDocument, parsePolicyDocument } from './iamPolicy.js';
import { isTerraformState, parseTerraformState } from './tfstate.js';
import type { IacFramework, IacResource, IacSource, IacUnreadable } from './types.js';

export interface ParsedFile {
  resources: IacResource[];
  unreadable?: IacUnreadable;
}

/** Which framework a path belongs to, or null when it is none of them. */
export function frameworkOf(rel: string, text: string): IacFramework | null {
  const base = rel.split('/').pop() ?? rel;
  // State is named before the extension test: `terraform.tfstate` ends in none of
  // the extensions below, and a state file that the walk skipped entirely is a
  // deployed account reported as an empty one.
  if (/\.tfstate(\.[^/]*)?$/i.test(base)) return 'terraform';
  if (/\.tf$/i.test(base)) return 'terraform';
  if (/\.tf\.json$/i.test(base)) return null;
  // Dockerfile names are case-sensitive on purpose: `dockerfile.yml` is a YAML
  // file about Dockerfiles, and reading it as one produced a Dockerfile with the
  // YAML's lines as instructions.
  if (/^(Dockerfile|Containerfile)([-.][A-Za-z0-9._-]+)?$/.test(base) && !/\.dockerignore$/i.test(base)) return 'dockerfile';
  if (/\.dockerfile$/i.test(base)) return 'dockerfile';
  // A Cloud Asset Inventory export is one JSON object per line. No other reader
  // claims the extension, so the extension decides and the parser reports what is
  // wrong with a line it cannot read. Asking the shape test first reported a
  // truncated export as a file that matches no framework, which named it without
  // saying which line broke.
  if (/\.(jsonl|ndjson)$/i.test(base)) return /"assetType"\s*:/.test(text) ? 'gcp-asset' : null;
  if (/\.ya?ml$/i.test(base) || /\.json$/i.test(base)) {
    // The template marker is case-insensitive: `Resources:` is the documented
    // spelling, and a match on the lowercase word missed it.
    if (/AWSTemplateFormatVersion/.test(text) && /^\s*Resources\s*:/m.test(text)) return 'cloudformation';
    // Azure before Kubernetes, and the order matters: every ARM resource writes
    // an `apiVersion`, and a storage account writes a `kind`, so a template read
    // after the manifest test is reported as a Kubernetes object.
    if (isArmTemplate(text)) return 'arm';
    if (isAzureResourceExport(text)) return 'arm';
    if (isGcpAssetExport(text)) return 'gcp-asset';
    // A manifest is as often JSON as YAML, and the JSON form writes the key with
    // quotes. Matching only the bare key sent `pod.json` through the walk and out
    // of the inventory with nothing recorded against it.
    // The quoted form is matched anywhere, because a minified manifest puts every
    // key on one line. The bare form is matched at a line start, which is what a
    // YAML manifest looks like.
    const apiVersion = /"apiVersion"\s*:/.test(text) || /^apiVersion\s*:/m.test(text);
    const kind = /"kind"\s*:/.test(text) || /^kind\s*:/m.test(text);
    if (apiVersion && kind) return 'kubernetes';
    if (/"AWSTemplateFormatVersion"|'AWSTemplateFormatVersion'/.test(text)) return 'cloudformation';
    // `AWSTemplateFormatVersion` is optional, and a template that omits it holds
    // the same `AWS::` types. Without this, such a template was read as the policy
    // document inside it, which left every other resource in it unjudged — or was
    // dropped from the inventory with nothing recorded against it.
    if (/^\s*Resources\s*:/m.test(text) && /("Type"\s*:\s*|\bType:\s*)["']?(AWS|Custom)::/.test(text)) return 'cloudformation';
    // The authorization readers, before the state and AWS document tests. A GCP
    // policy is `bindings` and an Azure export is `roleName` or
    // `roleDefinitionName`; neither shape holds a `Statement`, so before this
    // order existed both were dropped from the walk with nothing recorded.
    if (isAzureRbacExport(text)) return 'iam';
    if (isGcpPolicyDocument(text)) return 'iam';
    // Ordered after the template markers, because a template may hold a policy
    // document and a state file may hold `Statement`-like keys in a resource's
    // attributes. Only a file that is neither can be a document.
    if (isTerraformState(base, text)) return 'terraform';
    if (isPolicyDocument(text)) return 'iam';
    return null;
  }
  return null;
}

export function parseFile(rel: string, text: string, framework: IacFramework): ParsedFile {
  switch (framework) {
    case 'terraform':
      return isTerraformState(rel, text) ? parseTerraformState(rel, text) : parseTerraform(rel, text);
    case 'iam':
      if (isPolicyDocument(text)) return parsePolicyDocument(rel, text);
      if (isAzureRbacExport(text)) return parseAzureRbacExport(rel, text);
      if (isGcpPolicyDocument(text)) return parseGcpPolicyDocument(rel, text);
      return { resources: [] };
    case 'arm':
      return isArmTemplate(text) ? parseArmTemplate(rel, text) : parseAzureResourceExport(rel, text);
    case 'gcp-asset':
      return parseGcpAssetExport(rel, text);
    case 'kubernetes':
      return parseKubernetes(rel, text);
    case 'dockerfile':
      return parseDockerfile(rel, text);
    case 'cloudformation':
      return parseCloudformation(rel, text);
    default:
      return { resources: [] };
  }
}

/** Line of a byte offset in a text, 1-based. */
function lineAt(text: string, offset: number | undefined): number {
  if (offset === undefined) return 1;
  let line = 1;
  for (let index = 0; index < offset && index < text.length; index++) if (text[index] === '\n') line += 1;
  return line;
}

/**
 * Terraform: `resource "type" "name"` blocks become resources.
 *
 * `variable`, `locals` and `module` blocks are not resources. A module's outputs
 * are references a check can see but not resolve, so a resource that reads one
 * carries the reference and an unresolved value.
 */
function parseTerraform(rel: string, text: string): ParsedFile {
  let blocks;
  try {
    blocks = parseHcl(text);
  } catch (error) {
    return {
      resources: [],
      unreadable: { path: rel, framework: 'terraform', reason: error instanceof Error ? error.message : String(error) },
    };
  }

  const resources: IacResource[] = [];
  for (const block of blocks) {
    if (block.type !== 'resource' && block.type !== 'data') continue;
    const type = block.labels[0];
    const name = block.labels[1];
    if (!type || !name) continue;
    const config = blockToConfig(block);
    resources.push({
      framework: 'terraform',
      type: block.type === 'data' ? `data.${type}` : type,
      name,
      address: block.type === 'data' ? `data.${type}.${name}` : `${type}.${name}`,
      file: rel,
      line: block.line,
      config,
      refs: [...new Set(Object.values(config).flatMap((value) => referencesIn(value)))],
    });
  }
  return { resources };
}

type NestedBlock = { type: string; attributes: Record<string, HclValue>; blocks: NestedBlock[]; line: number };

function blockToConfig(block: { attributes: Record<string, HclValue>; blocks: NestedBlock[] }): Record<string, HclValue> {
  const config: Record<string, HclValue> = { ...block.attributes };
  for (const nested of block.blocks) {
    const value = blockToConfig(nested);
    const existing = config[nested.type];
    // HCL repeats a block; Checkov's shape is a list of instances, and a check
    // that ignored the repetition would judge the first `ingress` and pass.
    if (Array.isArray(existing)) existing.push(value as HclValue);
    else config[nested.type] = [value as HclValue];
  }
  // Derived after the nested blocks are attached: the derivation reads
  // `ingress`/`egress`, which do not exist on `config` until the loop above has
  // put them there.
  const derived = deriveFacts(config);
  if (derived) config._derived = derived as HclValue;
  return config;
}

const WORLD = new Set(['0.0.0.0/0', '::/0', '0.0.0.0/0,::/0']);

/**
 * Facts a check would otherwise have to correlate across a repeated block.
 *
 * `ingress { from_port = 22, cidr_blocks = ["0.0.0.0/0"] }` is one instance of a
 * repeated block, and a condition on `ingress.*.from_port` cannot say "the same
 * ingress that is open to the world". Deriving the set of ports that are open to
 * the world is the same decision Checkov makes with `ENCRYPTION_BY_RESOURCE_TYPE`:
 * compute the fact once, in the parser, and let the check read it.
 *
 * The derivation is written down here rather than in the check file, and a check
 * that uses it names the field `_derived.*` so a reader can find this comment.
 */
function deriveFacts(config: Record<string, HclValue>): Record<string, HclValue> | null {
  const ingressPorts: number[] = [];
  const egressPorts: number[] = [];
  let unrestrictedIngress = false;

  const inspect = (ruleName: string, into: number[], isIngress: boolean): void => {
    const rules = config[ruleName];
    if (!Array.isArray(rules)) return;
    for (const rule of rules) {
      if (!rule || typeof rule !== 'object' || Array.isArray(rule)) continue;
      const object = rule as Record<string, HclValue>;
      const cidrs = [object.cidr_blocks, object.ipv6_cidr_blocks]
        .flatMap((value) => (Array.isArray(value) ? value : [value]))
        .filter((value): value is string => typeof value === 'string');
      const open = cidrs.some((cidr) => WORLD.has(cidr.trim()));
      if (!open) continue;
      if (isIngress) unrestrictedIngress = true;
      // `protocol = "-1"` is every port, which a range from 0 to 0 does not say.
      if (object.protocol === '-1') {
        into.push(-1);
        continue;
      }
      const from = object.from_port;
      const to = object.to_port;
      if (typeof from === 'number' && typeof to === 'number') {
        for (let port = from; port <= Math.min(to, from + 1024); port++) into.push(port);
      } else if (typeof from === 'number') {
        into.push(from);
      } else {
        into.push(-1);
      }
    }
  };

  inspect('ingress', ingressPorts, true);
  inspect('egress', egressPorts, false);

  // `aws_security_group_rule` states one rule at the top level rather than in a
  // repeated block, so its own attributes are a rule too.
  const topLevelCidrs = config.cidr_blocks;
  const topLevelOpen =
    (Array.isArray(topLevelCidrs) && topLevelCidrs.some((cidr) => typeof cidr === 'string' && WORLD.has(cidr.trim()))) ||
    (typeof topLevelCidrs === 'string' && WORLD.has(topLevelCidrs.trim()));
  if (topLevelOpen) {
    const isIngress = config.type !== 'egress';
    if (isIngress) unrestrictedIngress = true;
    const from = config.from_port;
    const target = isIngress ? ingressPorts : egressPorts;
    if (config.protocol === '-1' || from === undefined) target.push(-1);
    else if (typeof from === 'number') target.push(from);
  }

  if (ingressPorts.length === 0 && egressPorts.length === 0 && !unrestrictedIngress) return null;
  return {
    ingress_open_ports: [...new Set(ingressPorts)].sort((a, b) => a - b) as HclValue,
    egress_open_ports: [...new Set(egressPorts)].sort((a, b) => a - b) as HclValue,
    unrestricted_ingress: unrestrictedIngress,
  };
}

/**
 * Kubernetes: one resource per document.
 *
 * `kind: List` and Helm's rendered `items` are flattened, because a check about
 * a container does not care which document held it.
 */
function parseKubernetes(rel: string, text: string): ParsedFile {
  const resources: IacResource[] = [];
  let documents;
  try {
    documents = parseAllDocuments(text);
  } catch (error) {
    return {
      resources: [],
      unreadable: { path: rel, framework: 'kubernetes', reason: error instanceof Error ? error.message : String(error) },
    };
  }

  for (const document of documents) {
    if (document.errors.length > 0) {
      return {
        resources: [],
        unreadable: { path: rel, framework: 'kubernetes', reason: document.errors[0]?.message ?? 'the document did not parse' },
      };
    }
    const value = document.toJS() as Record<string, unknown> | null;
    if (!value || typeof value !== 'object') continue;
    const items = Array.isArray(value.items) ? (value.items as Array<Record<string, unknown>>) : [value];
    const baseLine = lineAt(text, document.contents?.range?.[0]);
    for (const item of items) {
      const kind = typeof item.kind === 'string' ? item.kind : null;
      if (!kind) continue;
      const metadata = (item.metadata ?? {}) as Record<string, unknown>;
      const name = typeof metadata.name === 'string' ? metadata.name : (typeof metadata.generateName === 'string' ? metadata.generateName : 'unnamed');
      const config = toHclValue(item) as Record<string, HclValue>;
      const derived = deriveKubernetesFacts(config);
      if (derived) config._derived = derived;
      resources.push({
        framework: 'kubernetes',
        type: kind,
        name,
        address: `${kind}/${name}`,
        file: rel,
        line: baseLine,
        config,
        refs: kubeRefs(item),
      });
    }
  }
  return { resources };
}

/**
 * Facts a NetworkPolicy states about its own rules.
 *
 * `ingress: []` denies every connection and `ingress: [{}]` admits every source.
 * A dotted path reads both as "no `from` here", because the wildcard has nothing
 * to walk, so the two answers are the same value and only one of them is a
 * finding. The parser decides once: does any rule in the list admit everything?
 */
function deriveKubernetesFacts(config: Record<string, HclValue>): HclValue | null {
  if (config.kind !== 'NetworkPolicy') return null;
  const spec = config.spec;
  if (!spec || typeof spec !== 'object' || Array.isArray(spec)) return null;
  const admitsAll = (rules: HclValue | undefined): boolean => {
    // No list at all is the deny-all default, which is the safe shape.
    if (!Array.isArray(rules) || rules.length === 0) return false;
    return rules.some((rule) => {
      if (rule === null || typeof rule !== 'object') return true;
      if (Array.isArray(rule)) return false;
      const from = (rule as Record<string, HclValue>).from;
      const to = (rule as Record<string, HclValue>).to;
      // An empty selector list is every source, and a rule that names no source
      // states the same thing in a shorter way.
      if (from !== undefined) return Array.isArray(from) && from.length === 0;
      if (to !== undefined) return Array.isArray(to) && to.length === 0;
      return true;
    });
  };
  return {
    ingress_admits_all: admitsAll((spec as Record<string, HclValue>).ingress),
    egress_admits_all: admitsAll((spec as Record<string, HclValue>).egress),
  } as HclValue;
}

/** Kubernetes references: a configMap/secret name in an env block, a volume's claim. */
function kubeRefs(item: Record<string, unknown>): string[] {
  const refs: string[] = [];
  const walk = (value: unknown): void => {
    if (Array.isArray(value)) {
      for (const entry of value) walk(entry);
      return;
    }
    if (!value || typeof value !== 'object') return;
    for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
      if (typeof entry === 'string' && /name$|Name$/.test(key)) refs.push(entry);
      if (typeof entry === 'string' && (key === 'secretName' || key === 'configMapName' || key === 'claimName' || key === 'serviceAccountName')) refs.push(entry);
      walk(entry);
    }
  };
  walk(item);
  return [...new Set(refs)];
}

function toHclValue(value: unknown): HclValue {
  if (value === null || value === undefined) return null;
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') return value;
  if (Array.isArray(value)) return value.map((entry) => toHclValue(entry));
  if (value instanceof Date) return value.toISOString();
  if (typeof value === 'object') {
    const out: Record<string, HclValue> = {};
    for (const [key, entry] of Object.entries(value as Record<string, unknown>)) out[key] = toHclValue(entry);
    return out;
  }
  return String(value);
}

export interface DockerInstruction {
  /** `FROM`, `RUN`, `USER`, … uppercased. */
  instruction: string;
  args: string;
  line: number;
}

/**
 * A Dockerfile is one resource holding its instructions.
 *
 * Checks then ask questions about the sequence: does it define a healthcheck,
 * does it end as a non-root user, does any RUN hand a shell to the network.
 */
function parseDockerfile(rel: string, text: string): ParsedFile {
  const instructions: DockerInstruction[] = [];
  const lines = text.split('\n');
  let pending: DockerInstruction | null = null;

  for (let index = 0; index < lines.length; index++) {
    const raw = lines[index] ?? '';
    const trimmed = raw.trim();
    if (pending && pending.args.endsWith('\\')) {
      pending.args = `${pending.args.slice(0, -1).trimEnd()} ${trimmed.replace(/\\$/, '').trim()}`.trim();
      continue;
    }
    if (!trimmed || trimmed.startsWith('#')) continue;
    const match = /^([A-Za-z]+)\s*(.*)$/.exec(trimmed);
    if (!match?.[1]) continue;
    pending = { instruction: match[1].toUpperCase(), args: match[2] ?? '', line: index + 1 };
    instructions.push(pending);
  }

  if (instructions.length === 0) {
    return { resources: [], unreadable: { path: rel, framework: 'dockerfile', reason: 'no instruction in the file' } };
  }

  const name = rel.split('/').pop() ?? rel;
  return {
    resources: [
      {
        framework: 'dockerfile',
        type: 'Dockerfile',
        name,
        address: `Dockerfile:${rel}`,
        file: rel,
        line: 1,
        config: {
          instructions: instructions as unknown as HclValue,
          ...deriveDockerFacts(instructions),
        },
        refs: [],
      },
    ],
  };
}

/**
 * Facts a Dockerfile's instruction list states, computed once.
 *
 * A condition on `instructions.*.instruction` cannot ask "is there any USER and
 * is the last one non-root", so the parser answers it. Each key names the
 * instructions it was read from, and a check that uses one says `_derived.*` in
 * its attribute path so a reader can find this comment.
 */
const PACKAGE_MANAGER = '\\b(?:apt-get|apt|apk|yum|dnf|zypper)\\b[^\\n]*';
const PACKAGE_INDEX_REFRESH = new RegExp(`${PACKAGE_MANAGER}\\b(?:update|upgrade|dist-upgrade|refresh|makecache)\\b`);
const PACKAGE_INSTALL = new RegExp(`${PACKAGE_MANAGER}\\b(?:install|add|upgrade|dist-upgrade)\\b`);

function deriveDockerFacts(instructions: DockerInstruction[]): Record<string, HclValue> {
  const userLines = instructions.filter((entry) => entry.instruction === 'USER');
  const lastUser = userLines.length > 0 ? (userLines[userLines.length - 1]?.args.split(':')[0]?.trim() ?? null) : null;
  const baseImages = instructions
    .filter((entry) => entry.instruction === 'FROM')
    .map((entry) => {
      // `FROM --platform=linux/amd64 node:20@sha256:abc AS build`
      const parts = entry.args.split(/\s+/).filter((part) => !part.startsWith('--') && part.toUpperCase() !== 'AS');
      const image = parts[0] ?? '';
      const withoutDigest = image.split('@')[0] ?? '';
      const tagIndex = withoutDigest.lastIndexOf(':');
      const tag = tagIndex > withoutDigest.lastIndexOf('/') ? withoutDigest.slice(tagIndex + 1) : '';
      return { image, tag, digest: image.includes('@') ? (image.split('@')[1] ?? '') : '', line: entry.line };
    });
  const envLiterals = instructions
    .filter((entry) => entry.instruction === 'ENV' || entry.instruction === 'ARG')
    .map((entry) => `${entry.instruction} ${entry.args}`);
  const runs = instructions.filter((entry) => entry.instruction === 'RUN');
  const aliases = instructions
    .filter((entry) => entry.instruction === 'FROM')
    .map((entry) => /\sAS\s+([A-Za-z0-9_.-]+)\s*$/i.exec(entry.args)?.[1])
    .filter((alias): alias is string => alias !== undefined);

  return {
    _derived: {
      has_healthcheck: instructions.some((entry) => entry.instruction === 'HEALTHCHECK' && !/^\s*NONE/i.test(entry.args)),
      has_user: userLines.length > 0,
      last_user: lastUser,
      runs_as_root: lastUser === null || lastUser === 'root' || lastUser === '0',
      base_images: baseImages as unknown as HclValue,
      uses_add: instructions.some((entry) => entry.instruction === 'ADD'),
      env_literals: envLiterals as HclValue,
      // The whole RUN sequence as one string, so a check about "any command
      // anywhere in the file" is one condition rather than a list walk that
      // would pass on an empty list.
      run_text: runs.map((entry) => entry.args).join('\n'),
      // A single RUN that refreshes the package index and does not install in the
      // same layer. Correlating the two halves needs one instruction, so the
      // parser answers it rather than a check comparing across the list.
      update_without_install: runs
        .filter((entry) => PACKAGE_INDEX_REFRESH.test(entry.args))
        .filter((entry) => !PACKAGE_INSTALL.test(entry.args))
        .map((entry) => entry.args),
      // Port numbers from EXPOSE, with the protocol dropped. `EXPOSE 22/tcp` is
      // port 22, and a check about SSH has to see it.
      exposed_ports: instructions
        .filter((entry) => entry.instruction === 'EXPOSE')
        .flatMap((entry) => entry.args.split(/\s+/))
        .map((token) => token.split('/')[0] ?? '')
        .filter((port) => /^\d+(-\d+)?$/.test(port)),
      workdirs: instructions.filter((entry) => entry.instruction === 'WORKDIR').map((entry) => entry.args.trim()),
      // A stage alias used twice makes `COPY --from=build` ambiguous, and Docker
      // resolves it to one of them.
      duplicate_from_aliases: aliases.filter((alias, index) => aliases.indexOf(alias) !== index),
    } as HclValue,
  };
}

const CFN_TAGS: Record<string, string> = {
  Ref: 'Ref',
  Condition: 'Condition',
  GetAtt: 'Fn::GetAtt',
  Sub: 'Fn::Sub',
  Join: 'Fn::Join',
  Select: 'Fn::Select',
  Split: 'Fn::Split',
  If: 'Fn::If',
  Equals: 'Fn::Equals',
  Not: 'Fn::Not',
  And: 'Fn::And',
  Or: 'Fn::Or',
  FindInMap: 'Fn::FindInMap',
  Base64: 'Fn::Base64',
  ImportValue: 'Fn::ImportValue',
  Cidr: 'Fn::Cidr',
  GetAZs: 'Fn::GetAZs',
  Transform: 'Fn::Transform',
};

/** `!Ref X` becomes `Ref: X` so the YAML loader does not reject the tag. */
function expandShortTags(text: string): string {
  return text.replace(/!([A-Za-z]+)(\s+[^\n]+)?/g, (_whole, tag: string, rest: string | undefined) => {
    const key = CFN_TAGS[tag];
    if (!key) return _whole;
    const value = (rest ?? '').trim();
    if (value === '') return `{ "${key}": null }`;
    // A sequence form (`!GetAtt [A, B]`) is left as text; the scalar form is the
    // one configuration actually uses.
    if (value.startsWith('[')) return `{ "${key}": ${value.replace(/\b([A-Za-z0-9-]+)\b/g, '"$1"')} }`;
    const quoted = /^["']/.test(value) ? value : JSON.stringify(value);
    return `{ "${key}": ${quoted} }`;
  });
}

/**
 * CloudFormation: `Resources` becomes resources, and `Parameters`/`Conditions`
 * are kept out of it. A `Parameter` is not a resource, and a check that judged
 * one would be reporting on the template's inputs.
 */
function parseCloudformation(rel: string, text: string): ParsedFile {
  let template: Record<string, unknown> | null = null;
  try {
    if (/\.json$/i.test(rel)) {
      template = JSON.parse(text) as Record<string, unknown>;
    } else {
      const document = parseDocument(expandShortTags(text));
      if (document.errors.length > 0) {
        return { resources: [], unreadable: { path: rel, framework: 'cloudformation', reason: document.errors[0]?.message ?? 'the template did not parse' } };
      }
      template = document.toJS() as Record<string, unknown>;
    }
  } catch (error) {
    return { resources: [], unreadable: { path: rel, framework: 'cloudformation', reason: error instanceof Error ? error.message : String(error) } };
  }

  const declared = template?.Resources as Record<string, Record<string, unknown>> | undefined;
  if (!declared || typeof declared !== 'object') {
    return { resources: [], unreadable: { path: rel, framework: 'cloudformation', reason: 'no Resources section in the template' } };
  }

  // A CloudFormation reference names a logical id, and a resource's address is
  // `<type>.<logical id>`. Resolving here means a reference produces an edge;
  // leaving the bare id would make every `!Ref` a dangling name.
  const addressOf = new Map<string, string>();
  for (const [logicalId, definition] of Object.entries(declared)) {
    const type = typeof definition.Type === 'string' ? definition.Type : 'Unknown';
    addressOf.set(logicalId, `${type}.${logicalId}`);
  }

  const resources: IacResource[] = [];
  for (const [logicalId, definition] of Object.entries(declared)) {
    const type = typeof definition.Type === 'string' ? definition.Type : 'Unknown';
    const properties = (definition.Properties ?? {}) as Record<string, unknown>;
    const config = toHclValue(properties) as Record<string, HclValue>;
    const derived = deriveIngressFacts(config);
    if (derived) config._derived = derived as HclValue;
    resources.push({
      framework: 'cloudformation',
      type,
      name: logicalId,
      address: `${type}.${logicalId}`,
      file: rel,
      line: lineAt(text, lineOffsetOf(text, logicalId)),
      config,
      refs: [...new Set(cfnRefs(properties).map((ref) => addressOf.get(ref) ?? ref))],
    });
  }
  return { resources };
}

/**
 * The ports a CloudFormation security group opens to every address.
 *
 * `SecurityGroupIngress` is a list, and a condition on
 * `SecurityGroupIngress.*.FromPort` cannot say "the same entry that is open to
 * the world" — so a group with SSH from a VPC range and HTTP from the world
 * failed the SSH check. The fact is computed once here from whole entries, the
 * same way `deriveFacts` does it for Terraform.
 */
function deriveIngressFacts(config: Record<string, HclValue>): Record<string, HclValue> | null {
  const nested = config.SecurityGroupIngress;
  // `AWS::EC2::SecurityGroupIngress` states one rule at the top level rather than
  // in a list, so the resource's own properties are a rule as well.
  const entries = Array.isArray(nested) ? [...nested, config] : [config];
  if (!Array.isArray(nested) && config.CidrIp === undefined && config.CidrIpv6 === undefined) return null;
  const openPorts: number[] = [];
  let unrestricted = false;
  for (const entry of entries) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
    const rule = entry as Record<string, HclValue>;
    const cidrs = [rule.CidrIp, rule.CidrIpv6]
      .flatMap((value) => (Array.isArray(value) ? value : [value]))
      .filter((value): value is string => typeof value === 'string')
      .map((value) => value.trim());
    if (!cidrs.some((cidr) => WORLD.has(cidr))) continue;
    unrestricted = true;
    const protocol = typeof rule.IpProtocol === 'string' ? rule.IpProtocol : '';
    if (protocol === '-1') {
      openPorts.push(-1);
      continue;
    }
    const from = Number(rule.FromPort);
    const to = Number(rule.ToPort);
    if (Number.isFinite(from) && Number.isFinite(to)) {
      for (let port = from; port <= Math.min(to, from + 1024); port++) openPorts.push(port);
    } else if (Number.isFinite(from)) {
      // A single port states `ToPort` equal to `FromPort`; a missing range is
      // every port on that protocol.
      openPorts.push(from);
    } else {
      openPorts.push(-1);
    }
  }
  if (!unrestricted) return null;
  return {
    ingress_open_ports: [...new Set(openPorts)].sort((a, b) => a - b) as HclValue,
    unrestricted_ingress: unrestricted,
  };
}

function lineOffsetOf(text: string, logicalId: string): number | undefined {
  const patterns = [new RegExp(`^\\s*${logicalId}\\s*:`, 'm'), new RegExp(`"${logicalId}"\\s*:`)];
  for (const pattern of patterns) {
    const match = pattern.exec(text);
    if (match) return match.index;
  }
  return undefined;
}

/** `Ref` and `Fn::GetAtt` name other resources by their logical id. */
function cfnRefs(value: unknown): string[] {
  const refs: string[] = [];
  const walk = (node: unknown): void => {
    if (Array.isArray(node)) {
      for (const entry of node) walk(entry);
      return;
    }
    if (!node || typeof node !== 'object') return;
    for (const [key, entry] of Object.entries(node as Record<string, unknown>)) {
      if (key === 'Ref' && typeof entry === 'string') refs.push(entry);
      else if (key === 'Fn::GetAtt') {
        if (typeof entry === 'string') refs.push(entry.split('.')[0] ?? '');
        else if (Array.isArray(entry) && typeof entry[0] === 'string') refs.push(entry[0]);
      } else walk(entry);
    }
  };
  walk(value);
  return refs.filter((ref) => ref !== '');
}

/** A source row for a parsed file, so the census counts what was read. */
export function sourceOf(path: string, framework: IacFramework, resources: number): IacSource {
  return { path, framework, resources };
}


