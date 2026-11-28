/**
 * Go: `go.mod`.
 *
 * `go.mod` is the resolved set — `go mod tidy` writes exact versions, and
 * `vendor/modules.txt` mirrors it — so no separate lockfile is needed. Two things
 * are handled because they change what is actually built: `// indirect` markers
 * are ignored (they do not affect identity), and a `replace` directive is
 * followed, because the module a binary contains is the replacement, not the
 * original. A replacement to a local path has no registry identity and is
 * reported.
 */

import { asString, readOptional } from './common.js';
import { scanTomlTables } from './common.js';
import type { AdapterOutput, PackageRef, UnresolvedDependency } from '../types.js';

const GO_VERSION = /^v\d+\.\d+\.\d+/;

interface Replacement {
  path: string;
  version: string | null;
  local: boolean;
}

/** Parses `require` and `replace` directives, block and single-line forms. */
export function parseGoMod(text: string): {
  modules: Array<{ path: string; version: string; indirect: boolean }>;
  replacements: Map<string, Replacement>;
} {
  const modules: Array<{ path: string; version: string; indirect: boolean }> = [];
  const replacements = new Map<string, Replacement>();

  let block: 'require' | 'replace' | null = null;
  for (const rawLine of text.split(/\r?\n/)) {
    const commentAt = rawLine.indexOf('//');
    const indirect = commentAt >= 0 && /\/\/\s*indirect\b/.test(rawLine.slice(commentAt));
    const line = (commentAt >= 0 ? rawLine.slice(0, commentAt) : rawLine).trim();
    if (line === '') continue;

    if (line === ')') {
      block = null;
      continue;
    }
    if (line === 'require (') {
      block = 'require';
      continue;
    }
    if (line === 'replace (') {
      block = 'replace';
      continue;
    }
    if (line.startsWith('require ')) {
      recordRequire(line.slice('require '.length), indirect, modules);
      continue;
    }
    if (line.startsWith('replace ')) {
      recordReplace(line.slice('replace '.length), replacements);
      continue;
    }
    if (block === 'require') {
      recordRequire(line, indirect, modules);
      continue;
    }
    if (block === 'replace') {
      recordReplace(line, replacements);
    }
  }

  return { modules, replacements };
}

function recordRequire(line: string, indirect: boolean, out: Array<{ path: string; version: string; indirect: boolean }>): void {
  const [path, version] = line.split(/\s+/);
  if (!path || !version || !GO_VERSION.test(version)) return;
  out.push({ path, version, indirect });
}

function recordReplace(line: string, out: Map<string, Replacement>): void {
  const parts = line.split(/\s+/);
  const arrow = parts.indexOf('=>');
  if (arrow <= 0) return;
  const left = parts[0];
  if (!left) return;
  const target = parts.slice(arrow + 1);
  const targetPath = target[0];
  if (!targetPath) return;
  const targetVersion = target[1] ?? null;
  const local = /^\.{0,2}\//.test(targetPath) || /^[a-zA-Z]:[\\/]/.test(targetPath);
  out.set(left, { path: targetPath, version: targetVersion, local });
}

export async function readGo(root: string): Promise<AdapterOutput> {
  const packages: PackageRef[] = [];
  const unresolved: UnresolvedDependency[] = [];
  const files: string[] = [];
  const text = await readOptional(`${root}/go.mod`);

  if (text !== null) {
    files.push('go.mod');
    const { modules, replacements } = parseGoMod(text);
    const seen = new Set<string>();

    for (const module of modules) {
      const replacement = replacements.get(module.path);
      if (replacement?.local) {
        unresolved.push({
          ecosystem: 'Go',
          name: module.path,
          declaration: `${module.path} ${module.version}`,
          reason: 'non_registry_source',
          detail: `${module.path} is replaced by the local path ${replacement.path}, so no advisory can describe what is built`,
          origin: { file: 'go.mod', locator: `replace ${module.path} => ${replacement.path}` },
        });
        continue;
      }

      const path = replacement?.path ?? module.path;
      const version = replacement?.version ?? module.version;
      if (replacement && replacement.version === null) {
        // A replace to another module with no version is a module-level directive
        // Go resolves elsewhere; treating it as a version would invent one.
        unresolved.push({
          ecosystem: 'Go',
          name: module.path,
          declaration: `${module.path} ${module.version}`,
          reason: 'unsupported_specifier',
          detail: `${module.path} is replaced by ${replacement.path} with no version, so the resolved version is unknown`,
          origin: { file: 'go.mod', locator: `replace ${module.path} => ${replacement.path}` },
        });
        continue;
      }

      const key = `${path}@${version}`;
      if (seen.has(key)) continue;
      seen.add(key);
      packages.push({
        ecosystem: 'Go',
        name: path,
        version,
        purl: `pkg:golang/${path}@${version}`,
        // An indirect requirement is still linked into the binary, so the
        // marker changes nothing about whether an advisory applies.
        scope: 'runtime',
        origin: {
          file: 'go.mod',
          locator: replacement ? `require ${module.path} ${module.version} (replaced by ${path} ${version})` : `require ${module.path} ${module.version}`,
        },
      });
    }

    const modulesTxt = await readOptional(`${root}/vendor/modules.txt`);
    if (modulesTxt !== null) files.push('vendor/modules.txt');
  }

  return {
    packages,
    unresolved,
    report: {
      ecosystem: 'Go',
      files,
      packages: packages.length,
      unresolved: unresolved.length,
      reason: files.length === 0 ? 'no go.mod in the scanned directory' : null,
    },
  };
}

/** Exposed for the Cargo adapter: `Cargo.lock` is also an array-of-tables document. */
export { scanTomlTables, asString };
