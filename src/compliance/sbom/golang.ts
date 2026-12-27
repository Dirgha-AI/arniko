/**
 * Go modules.
 *
 * `go.mod` states the module path, the required modules and whether each one is
 * direct or indirect. It does not state which module requires which, so the
 * document's edges run from the project to its requirements and no further; that
 * is the whole of what the file can support, and `go mod graph` is what a reader
 * needs for the rest.
 *
 * `go.sum` is where the digests are. Go writes `h1:` values, which are a SHA-256
 * over the module's file list encoded in base64, so decoding to hex gives the
 * SHA-256 CycloneDX and SPDX take.
 */

import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { purlFor } from './purl.js';
import type { ResolverResult, SbomHash, SbomPackage, UnresolvedPackage } from './types.js';

export interface GolangOptions {
  root: string;
  present: Set<string>;
}

export async function resolveGolang(options: GolangOptions): Promise<ResolverResult> {
  const { root, present } = options;
  if (!present.has('go.mod')) return { packages: [], unresolved: [], sources: [] };

  const file = 'go.mod';
  let text: string;
  try {
    text = await readFile(join(root, file), 'utf8');
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    return { packages: [], unresolved: [], sources: [{ file, ecosystem: 'golang', status: 'unreadable', packages: 0, detail }] };
  }

  const sums = present.has('go.sum') ? await readGoSum(root) : new Map<string, SbomHash>();

  const modulePath = /^module\s+(\S+)/m.exec(text)?.[1] ?? null;
  const requirements = parseRequires(text);
  const packages: SbomPackage[] = [];
  const unresolved: UnresolvedPackage[] = [];
  const direct: string[] = [];

  for (const requirement of requirements) {
    if (requirement.replaced) {
      unresolved.push({
        name: requirement.module,
        version: requirement.version,
        ecosystem: 'golang',
        source: file,
        reason: 'no_version',
        detail: `go.mod replaces ${requirement.module} with ${requirement.replaced}; the tree ships the replacement, not this module`,
      });
      continue;
    }
    if (!requirement.version) {
      unresolved.push({
        name: requirement.module,
        ecosystem: 'golang',
        source: file,
        reason: 'no_version',
        detail: `go.mod requires ${requirement.module} with no version; a vendor tree or go.sum would state one`,
      });
      continue;
    }
    const hash = sums.get(`${requirement.module}@${requirement.version}`);
    if (!requirement.indirect) direct.push(purlFor('golang', requirement.module, requirement.version));
    packages.push({
      name: requirement.module,
      version: requirement.version,
      purl: purlFor('golang', requirement.module, requirement.version),
      ecosystem: 'golang',
      licences: [],
      hashes: hash ? [hash] : [],
      scope: requirement.indirect ? 'optional' : 'required',
      dependsOn: [],
      source: file,
      foundBy: 'golang:go-mod',
    });
  }

  const warnings: string[] = [];
  const withoutHash = packages.filter((pkg) => pkg.hashes.length === 0).length;
  if (withoutHash > 0 && present.has('go.sum')) {
    warnings.push(`${withoutHash} of ${packages.length} Go modules have no matching go.sum entry, so no digest is recorded for them`);
  }
  if (!present.has('go.sum')) {
    warnings.push('no go.sum beside go.mod, so no Go module carries a digest');
  }
  warnings.push('go.mod does not record which module requires which, so dependency edges run from this project to its requirements only');

  const result: ResolverResult = {
    packages,
    unresolved,
    direct: [...new Set(direct)].sort(),
    sources: [{ file, ecosystem: 'golang', status: 'read', packages: packages.length }],
    warnings,
  };
  if (modulePath) {
    // A Go module has no version in `go.mod`; the version is a repository tag,
    // which the tree on disk does not know.
    result.root = { name: modulePath, version: 'unknown', purl: purlFor('golang', modulePath, 'unknown'), ecosystem: 'golang' };
    warnings.push('the project component records version unknown because go.mod states no version; the version is the repository tag at build time');
  }
  if (present.has('go.sum')) result.sources.push({ file: 'go.sum', ecosystem: 'golang', status: 'read', packages: sums.size });
  return result;
}

interface Requirement {
  module: string;
  version?: string;
  indirect: boolean;
  replaced?: string;
}

/**
 * `require` blocks and single-line requires, including Go's `// indirect`
 * marker and `replace` directives, which change what the tree actually ships.
 */
function parseRequires(text: string): Requirement[] {
  const requirements: Requirement[] = [];
  const replacements = new Map<string, string>();
  const lines = text.split('\n');
  let inRequire = false;

  for (const raw of lines) {
    const line = raw.trim();
    if (!line || line.startsWith('//')) continue;
    if (/^require\s*\($/.test(line)) {
      inRequire = true;
      continue;
    }
    if (inRequire && line === ')') {
      inRequire = false;
      continue;
    }
    const single = /^require\s+(\S+)\s+(\S+)/.exec(line);
    const inline = inRequire ? /^(\S+)\s+(\S+)(.*)$/.exec(line) : null;
    const match = single ?? inline;
    if (match?.[1] && match[2]) {
      const indirect = /\/\/\s*indirect/.test(match[3] ?? line);
      requirements.push({ module: match[1], version: match[2], indirect });
      continue;
    }
    const replace = /^replace\s+(\S+)(?:\s+\S+)?\s+=>\s+(\S+)/.exec(line);
    if (replace?.[1] && replace[2]) replacements.set(replace[1], replace[2]);
  }

  for (const requirement of requirements) {
    const replaced = replacements.get(requirement.module) ?? replacements.get(`${requirement.module} ${requirement.version}`);
    if (replaced) requirement.replaced = replaced;
  }
  return requirements;
}

/** `module version h1:<base64>` lines; the `/go.mod` variant is a different file. */
async function readGoSum(root: string): Promise<Map<string, SbomHash>> {
  const sums = new Map<string, SbomHash>();
  let text: string;
  try {
    text = await readFile(join(root, 'go.sum'), 'utf8');
  } catch {
    return sums;
  }
  for (const line of text.split('\n')) {
    const match = /^(\S+)\s+(\S+)\s+h1:([A-Za-z0-9+/=]+)$/.exec(line.trim());
    if (!match?.[1] || !match[2] || !match[3]) continue;
    if (match[2].endsWith('/go.mod')) continue;
    sums.set(`${match[1]}@${match[2]}`, { alg: 'SHA-256', content: Buffer.from(match[3], 'base64').toString('hex') });
  }
  return sums;
}
