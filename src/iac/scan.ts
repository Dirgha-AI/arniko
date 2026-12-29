/**
 * The IaC scan: walk the tree, parse what is IaC, run the pack, account for it.
 *
 * The walk is the accounting. Every file it looks at ends up in `sources` when it
 * was read, in `unreadable` when it should have parsed and did not, or in
 * `excluded` when it is infrastructure in a form this reader does not evaluate.
 * A YAML file that is not IaC is in none of them: it was never in the
 * denominator, and counting it would make the coverage number meaningless.
 */

import fs from 'node:fs';
import path from 'node:path';
import type { CheckPack } from './checks.js';
import { frameworkOf, parseFile } from './parse.js';
import { indexGraph, runCheck } from './policy.js';
import { resolveProbes, type Probe } from './probes.js';
import type { CheckResult, IacEdge, IacExcluded, IacFramework, IacGraph, IacScanResult, IacSource, IacUnreadable } from './types.js';

const SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  '.terraform',
  '.terragrunt-cache',
  'vendor',
  'dist',
  'build',
  'out',
  'coverage',
  'target',
  '__pycache__',
  '.venv',
  'venv',
  '.arniko',
]);

const MAX_FILE_BYTES = 1024 * 1024;

/**
 * A state file is not a configuration file.
 *
 * One `terraform.tfstate` for an account of any size passes a megabyte, because
 * it holds every attribute of every resource with its provider defaults filled
 * in. Refusing it at the configuration limit would report the one input that
 * describes a deployed account as unreadable. The cap stays finite so a runaway
 * file cannot exhaust memory.
 */
const MAX_STATE_BYTES = 64 * 1024 * 1024;

/**
 * The size limit for a cloud provider's export.
 *
 * A Cloud Asset Inventory export of one organisation is a file of hundreds of
 * thousands of lines, and a Resource Graph export of a large subscription is tens
 * of megabytes. Both describe what exists, so refusing them at the configuration
 * limit would drop the input a deployed-account scan is for. The cap is the same
 * as a state file's and stays finite for the same reason.
 */
const MAX_EXPORT_BYTES = MAX_STATE_BYTES;

/** A marker that says the file is a cloud export rather than a configuration file. */
function isExportName(rel: string): boolean {
  return /\.(jsonl|ndjson)$/i.test(rel);
}

/**
 * Head markers of the exports this module reads as deployed records.
 *
 * `$schema` sits at the head of an ARM template. `assetType` is on the first
 * line of a Cloud Asset Inventory export. `"type": "microsoft.` is on the first
 * record of a Resource Graph export, because Azure Resource Graph writes its
 * records with the type first when the query projects it. None of them appears
 * in a random JSON document, so the larger limit costs a read only where the
 * shape is the one it is for.
 */
const EXPORT_HEAD = /\$schema|"assetType"\s*:|"type"\s*:\s*"microsoft\.|"roleName"\s*:|"roleDefinitionName"\s*:/i;

/**
 * The size limit for one file.
 *
 * A state file is large whatever it is called: `terraform show -json` output is
 * usually written under a name the operator chose, so the name alone refuses the
 * shape this module promises to read. The head of an oversized JSON file is
 * enough to tell the two apart, which is cheaper than reading 60 MB to find out.
 */
function isStateName(rel: string): boolean {
  // `terraform.tfstate`, `terraform.tfstate.backup`, and Terraform's timestamped
  // copy, `terraform.tfstate.1741000000.backup`.
  return /\.tfstate(\.[^/]*)?$/i.test(rel);
}

function limitFor(absolute: string, rel: string, size: number): number {
  if (size <= MAX_FILE_BYTES) return MAX_FILE_BYTES;
  if (isStateName(rel) || isExportName(rel)) return MAX_EXPORT_BYTES;
  if (!/\.json$/i.test(rel)) return MAX_FILE_BYTES;
  try {
    const head = Buffer.alloc(8192);
    const handle = fs.openSync(absolute, 'r');
    try {
      const read = fs.readSync(handle, head, 0, head.length, 0);
      const text = head.subarray(0, read).toString('utf8');
      // `terraform_version` alone is the marker. Terraform writes `outputs`
      // before `resources`, and show-json writes `values.outputs` before
      // `root_module`, so an account with a few thousand outputs pushes the
      // deciding key past any window worth reading. Granting the larger limit to a
      // file that turns out not to be state costs a read; refusing one that is
      // costs the account.
      if (/"terraform_version"\s*:/.test(text)) return MAX_STATE_BYTES;
      return EXPORT_HEAD.test(text) ? MAX_EXPORT_BYTES : MAX_FILE_BYTES;
    } finally {
      fs.closeSync(handle);
    }
  } catch {
    return MAX_FILE_BYTES;
  }
}

export interface ScanOptions {
  target: string;
  /** Directory holding the YAML check files. */
  checks: CheckPack;
  /** Restrict to one framework, when a caller asks for it. */
  framework?: IacFramework;
  /**
   * The live probes to resolve against this tree.
   *
   * Omitted by tests that want one check judged and nothing else reported. A
   * caller that runs no credential runs these, and they answer
   * `needs_credentials` rather than silence.
   */
  probes?: Probe[];
  /** Check ids this run skips. */
  excludeRules?: string[];
  /** Absolute files a target selection chose; when set, only these are read. */
  files?: string[];
}

/**
 * Text that says a file is infrastructure even though no reader claimed it.
 *
 * This is what turns a dropped file into a named one. An ARM template that is
 * truncated, a Resource Graph export that lost its brackets and a Cloud Asset
 * Inventory line that is not JSON are all infrastructure this scan could not
 * read, and silence about them is the false-clean class.
 */
const INFRASTRUCTURE_MARKER = /"?apiVersion"?\s*:|AWSTemplateFormatVersion|^\s*kind\s*:|deploymentTemplate\.json|"assetType"\s*:|"type"\s*:\s*"microsoft\./m;

/** Files that can be IaC, by name. */
function isCandidate(rel: string): boolean {
  const base = path.basename(rel);
  if (/\.tf$/i.test(base)) return true;
  // A state file has no extension the other readers claim, and a walk that
  // skipped it reported a deployed account as an empty tree.
  if (/\.tfstate(\.[^/]*)?$/i.test(base)) return true;
  if (/^(Dockerfile|Containerfile)(\.[\w.-]+)?$/i.test(base)) return true;
  // A Cloud Asset Inventory export is one JSON object per line, and no other
  // reader claims the extension.
  if (/\.(ya?ml|json|jsonl|ndjson|dockerfile)$/i.test(base)) return true;
  return false;
}

export function scanIac(options: ScanOptions): IacScanResult {
  const target = path.resolve(options.target);
  const excludedChecks = new Set(options.excludeRules ?? []);
  const selected = options.files ? new Set(options.files.map((file) => path.resolve(file))) : null;
  // A selected file under a directory this walker skips on its own (a hidden
  // directory, `build/`) still has to be read: the selection is the contract.
  const selectedDirs = new Set<string>();
  if (selected) {
    for (const file of selected) {
      for (let dir = path.dirname(file); dir.length >= target.length && !selectedDirs.has(dir); dir = path.dirname(dir)) {
        selectedDirs.add(dir);
        if (dir === target) break;
      }
    }
  }
  const resources: IacGraph['resources'] = [];
  const sources: IacSource[] = [];
  const unreadable: IacUnreadable[] = [];
  const excluded: IacExcluded[] = [];
  const edges: IacEdge[] = [];
  let filesSeen = 0;

  const walk = (directory: string, rel: string): void => {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(directory, { withFileTypes: true });
    } catch (error) {
      unreadable.push({ path: rel || '.', framework: null, reason: `the directory could not be read: ${error instanceof Error ? error.message : String(error)}` });
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const absolute = path.join(directory, entry.name);
      const relPath = rel ? `${rel}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        if (selected ? !selectedDirs.has(absolute) : entry.name.startsWith('.') || SKIP_DIRS.has(entry.name)) continue;
        walk(absolute, relPath);
        continue;
      }
      if (!entry.isFile() || !isCandidate(relPath)) continue;
      if (selected && !selected.has(path.resolve(absolute))) continue;
      // Terraform's JSON syntax is not read here. Counting it in `files` and
      // naming it nowhere left CDKTF output out of the accounting entirely.
      if (/\.tf\.json$/i.test(relPath)) {
        filesSeen += 1;
        excluded.push({ path: relPath, framework: null, reason: "Terraform's JSON syntax is not read by this pack; `terraform` HCL is" });
        continue;
      }
      filesSeen += 1;
      let text: string;
      try {
        const size = fs.statSync(absolute).size;
        const limit = limitFor(absolute, relPath, size);
        if (size > limit) {
          unreadable.push({ path: relPath, framework: null, reason: `the file is ${size} bytes, over the ${limit}-byte limit` });
          continue;
        }
        text = fs.readFileSync(absolute, 'utf8');
      } catch (error) {
        unreadable.push({ path: relPath, framework: null, reason: `the file could not be read: ${error instanceof Error ? error.message : String(error)}` });
        continue;
      }

      const framework = frameworkOf(relPath, text);
      if (!framework) {
        // A `package.json` or a CI workflow is named like a candidate and is not
        // infrastructure. It was never in the denominator, and listing every one
        // of them would bury the files that matter. A file that carries an
        // infrastructure marker and still parses as nothing is named.
        if (INFRASTRUCTURE_MARKER.test(text)) {
          excluded.push({ path: relPath, framework: null, reason: 'the file carries an infrastructure marker but its content matches no framework this reader parses' });
        }
        continue;
      }
      if (options.framework && framework !== options.framework) continue;
      // `charts/` holds Helm templates, which have Go template actions where YAML
      // expects a value. Reading one as YAML produces a document that is not the
      // one the cluster will run, so it is named rather than judged.
      if (framework !== 'dockerfile' && framework !== 'terraform' && /\{\{/.test(text)) {
        excluded.push({ path: relPath, framework, reason: 'the file is an unrendered template; its Go template actions have no value until rendering' });
        continue;
      }
      const parsed = parseFile(relPath, text, framework);
      if (parsed.unreadable) {
        unreadable.push(parsed.unreadable);
        continue;
      }
      if (parsed.resources.length === 0) {
        // The file parsed and declares nothing to check. That is not an unreadable
        // file — the parser read it — and it is not a pass either, so it is named
        // as excluded and the scan reports that it had nothing to judge.
        excluded.push({ path: relPath, framework, reason: 'the file parsed and declares no resource a check can be run against' });
        continue;
      }
      resources.push(...parsed.resources);
      sources.push({ path: relPath, framework, resources: parsed.resources.length, ...(parsed.resources[0]?.origin ? { origin: parsed.resources[0].origin } : {}) });
    }
  };

  const stat = fs.statSync(target);
  if (stat.isDirectory()) walk(target, '');
  else if (selected && !selected.has(target)) {
    // The target selection excluded this file; nothing is read.
  } else {
    const rel = path.basename(target);
    const text = fs.readFileSync(target, 'utf8');
    const framework = frameworkOf(rel, text);
    if (!framework) {
      if (INFRASTRUCTURE_MARKER.test(text)) {
        excluded.push({ path: rel, framework: null, reason: 'the file carries an infrastructure marker but its content matches no framework this reader parses' });
      }
    } else if (/\{\{/.test(text) && framework !== 'dockerfile' && framework !== 'terraform') {
      excluded.push({ path: rel, framework, reason: 'the file is an unrendered template; its Go template actions have no value until rendering' });
    } else {
      const parsed = parseFile(rel, text, framework);
      if (parsed.unreadable) unreadable.push(parsed.unreadable);
      resources.push(...parsed.resources);
      if (parsed.resources.length > 0) {
        sources.push({ path: rel, framework, resources: parsed.resources.length, ...(parsed.resources[0]?.origin ? { origin: parsed.resources[0].origin } : {}) });
      }
    }
  }

  const graph: IacGraph = { resources, sources, unreadable, excluded, edges };

  // Edges from the references each resource carries, resolved against addresses
  // that exist in the same graph. A reference to a resource outside the tree is
  // kept as text on the resource and produces no edge.
  const byAddress = new Map(resources.map((resource) => [resource.address, resource]));
  for (const resource of resources) {
    for (const ref of resource.refs) {
      const target = byAddress.get(ref);
      if (!target || target.address === resource.address) continue;
      const attribute = Object.entries(resource.config).find(([, value]) => JSON.stringify(value).includes(ref))?.[0] ?? 'reference';
      edges.push({ from: resource.address, to: target.address, attribute });
    }
  }

  // One index for the whole scan. Building it per check, and a map of every
  // resource per connection leaf, made a scan quadratic in the size of the tree.
  const index = indexGraph(graph);
  const results: CheckResult[] = [];
  for (const check of options.checks.checks) {
    if (excludedChecks.has(check.id)) continue;
    if (options.framework && check.framework !== options.framework) continue;
    results.push(...runCheck(check, graph, index));
  }

  // A probe is resolved, never guessed: it fires only for a provider and service
  // this tree actually holds a resource for, and it answers `needs_credentials`
  // with the call that would answer it. Probes that match nothing are not in the
  // results, and `probesConsidered` records how many were asked about, so a
  // reader can tell a quiet scan from a short catalogue.
  const catalogue = options.probes ?? [];
  const probes = resolveProbes(catalogue, resources);

  const counts = {
    checks: options.checks.checks.filter((check) => !excludedChecks.has(check.id) && (!options.framework || check.framework === options.framework)).length,
    passed: results.filter((result) => result.status === 'passed').length,
    failed: results.filter((result) => result.status === 'failed').length,
    unknown: results.filter((result) => result.status === 'unknown').length,
    skipped: results.filter((result) => result.status === 'skipped').length,
    needsCredentials: probes.length,
    resources: resources.length,
    files: filesSeen,
  };

  return { results, probes, probesConsidered: catalogue.length, graph, counts };
}
