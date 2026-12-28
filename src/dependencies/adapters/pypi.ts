/**
 * PyPI: `poetry.lock`, `Pipfile.lock`, and pinned `requirements*.txt`.
 *
 * A `requirements.txt` is included because it is what most Python trees actually
 * commit, but only its `==` pins become packages. A floating specifier
 * (`requests>=2`, `django~=4.2`) cannot be resolved to a version offline, so it
 * is reported with the specifier in the detail rather than dropped: an operator
 * who reads "312 packages checked, 9 declarations unpinned" knows something the
 * operator who reads "312 packages checked" does not.
 */

import { readdir } from 'node:fs/promises';
import { parse as parseToml } from 'smol-toml';
import { asString, readOptional, scanTomlTables } from './common.js';
import type { AdapterOutput, PackageRef, UnresolvedDependency } from '../types.js';

const NAME = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;

function purl(name: string, version: string): string {
  return `pkg:pypi/${name.toLowerCase().replace(/_/g, '-')}@${version}`;
}

export async function readPypi(root: string): Promise<AdapterOutput> {
  const packages: PackageRef[] = [];
  const unresolved: UnresolvedDependency[] = [];
  const files: string[] = [];
  const seen = new Set<string>();

  const add = (name: string, version: string, file: string, locator: string, scope: PackageRef['scope']): void => {
    const key = `${name.toLowerCase()}@${version}`;
    if (seen.has(key)) return;
    seen.add(key);
    packages.push({
      ecosystem: 'PyPI',
      name,
      version,
      purl: purl(name, version),
      scope,
      origin: { file, locator },
    });
  };

  const reject = (
    name: string | null,
    declaration: string,
    reason: UnresolvedDependency['reason'],
    detail: string,
    file: string,
    locator: string,
  ): void => {
    unresolved.push({ ecosystem: 'PyPI', name, declaration, reason, detail, origin: { file, locator } });
  };

  const poetry = await readOptional(`${root}/poetry.lock`);
  if (poetry !== null) {
    files.push('poetry.lock');
    for (const table of scanTomlTables(poetry, ['package'])) {
      const name = asString(table.values.name);
      const version = asString(table.values.version);
      if (!name) {
        reject(null, '[[package]]', 'malformed_entry', 'a poetry.lock package entry has no name', 'poetry.lock', '[[package]]');
        continue;
      }
      if (!version) {
        reject(name, name, 'missing_version', `${name} has no version in poetry.lock`, 'poetry.lock', name);
        continue;
      }
      const groups = table.values.groups;
      const category = asString(table.values.category);
      const development =
        (Array.isArray(groups) && groups.length > 0 && groups.every((group) => group !== 'main')) ||
        category === 'dev';
      add(name, version, 'poetry.lock', `[[package]] ${name}`, development ? 'development' : 'runtime');
    }
  }

  const pipfile = await readOptional(`${root}/Pipfile.lock`);
  if (pipfile !== null) {
    files.push('Pipfile.lock');
    let lock: { default?: Record<string, { version?: string }>; develop?: Record<string, { version?: string }> };
    try {
      lock = JSON.parse(pipfile) as typeof lock;
    } catch (error) {
      reject(null, 'Pipfile.lock', 'unreadable_lockfile', `Pipfile.lock is not valid JSON: ${error instanceof Error ? error.message : String(error)}`, 'Pipfile.lock', 'Pipfile.lock');
      lock = {};
    }
    for (const [section, scope] of [
      ['default', 'runtime'],
      ['develop', 'development'],
    ] as const) {
      for (const [name, entry] of Object.entries(lock[section] ?? {})) {
        const declared = entry?.version;
        if (typeof declared !== 'string' || declared === '') {
          reject(name, `${name}: ${JSON.stringify(entry ?? null)}`, 'missing_version', `${name} is in Pipfile.lock without a version`, 'Pipfile.lock', `[${section}] ${name}`);
          continue;
        }
        const pinned = /^==\s*([^,;\s]+)$/.exec(declared.trim());
        if (!pinned?.[1]) {
          reject(name, `${name}: ${declared}`, 'unsupported_specifier', `${name} is pinned as "${declared}", which is not a single version`, 'Pipfile.lock', `[${section}] ${name}`);
          continue;
        }
        add(name, pinned[1], 'Pipfile.lock', `[${section}] ${name}`, scope);
      }
    }
  }

  const requirementFiles = (await readdir(root).catch(() => [] as string[]))
    .filter((entry) => /^requirements.*\.txt$/i.test(entry))
    .sort();
  for (const file of requirementFiles) {
    const text = await readOptional(`${root}/${file}`);
    if (text === null) continue;
    files.push(file);
    // A requirements file named for development or test tooling is not part of
    // the shipped artifact; its findings are excluded by default like any other
    // development-only dependency.
    const development = /^requirements[-_.]?(dev|develop|development|test|tests|testing|lint|docs?|ci)\.txt$/i.test(file);
    for (const rawLine of text.split(/\r?\n/)) {
      const line = rawLine.split('#')[0]?.trim() ?? '';
      if (line === '' || line.startsWith('-')) continue;
      const hashIndex = line.indexOf('--hash');
      const declaration = (hashIndex >= 0 ? line.slice(0, hashIndex) : line).trim();
      if (declaration === '') continue;
      if (/^(git\+|https?:|svn\+|hg\+|bzr\+)/i.test(declaration) || /^\.{0,2}\//.test(declaration)) {
        reject(null, declaration, 'non_registry_source', `"${declaration}" installs from a URL or a path, so it has no registry identity`, file, declaration);
        continue;
      }
      const pinned = /^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*===\s*([^\s;]+)/.exec(declaration)
        ?? /^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*==\s*([^\s;]+)/.exec(declaration);
      if (pinned?.[1] && pinned[3] && NAME.test(pinned[1])) {
        add(pinned[1], pinned[3], file, declaration, development ? 'development' : 'runtime');
        continue;
      }
      const named = /^([A-Za-z0-9][A-Za-z0-9._-]*)/.exec(declaration);
      const name = named?.[1] ?? null;
      reject(
        name,
        declaration,
        'missing_version',
        `${declaration} does not pin a single version, so no advisory can be matched against it offline`,
        file,
        declaration,
      );
    }
  }

  // With no lockfile or requirements file beside it, pyproject.toml is still a
  // manifest: an exact pin names an installed version, while a range does not
  // and is reported as unresolved rather than guessed at.
  if (files.length === 0) {
    const pyproject = await readOptional(`${root}/pyproject.toml`);
    if (pyproject !== null) {
      files.push('pyproject.toml');
      let doc: Record<string, unknown>;
      try {
        doc = parseToml(pyproject) as Record<string, unknown>;
      } catch (error) {
        reject(
          null,
          'pyproject.toml',
          'unreadable_lockfile',
          `pyproject.toml is not valid TOML: ${error instanceof Error ? error.message : String(error)}`,
          'pyproject.toml',
          'pyproject.toml',
        );
        doc = {};
      }
      const requirements: Array<{ text: string; scope: PackageRef['scope']; locator: string }> = [];
      const project = doc.project as
        | {
            dependencies?: unknown;
            'optional-dependencies'?: Record<string, unknown>;
            optionalDependencies?: Record<string, unknown>;
          }
        | undefined;
      for (const entry of Array.isArray(project?.dependencies) ? project.dependencies : []) {
        if (typeof entry === 'string') {
          requirements.push({ text: entry, scope: 'runtime', locator: `project.dependencies: ${entry}` });
        }
      }
      for (const [group, entries] of Object.entries(
        project?.['optional-dependencies'] ?? project?.optionalDependencies ?? {},
      )) {
        if (!Array.isArray(entries)) continue;
        for (const entry of entries) {
          if (typeof entry === 'string') {
            requirements.push({
              text: entry,
              scope: 'optional',
              locator: `project.optional-dependencies.${group}: ${entry}`,
            });
          }
        }
      }
      const groups = doc['dependency-groups'] as Record<string, unknown> | undefined;
      for (const [group, entries] of Object.entries(groups ?? {})) {
        if (!Array.isArray(entries)) continue;
        for (const entry of entries) {
          if (typeof entry === 'string') {
            requirements.push({
              text: entry,
              scope: 'development',
              locator: `dependency-groups.${group}: ${entry}`,
            });
          }
        }
      }
      const poetry = (
        doc.tool as
          | {
              poetry?: {
                dependencies?: Record<string, unknown>;
                'dev-dependencies'?: Record<string, unknown>;
                group?: Record<string, { dependencies?: Record<string, unknown> }>;
              };
            }
          | undefined
      )?.poetry;
      const constraintText = (constraint: unknown): string => {
        if (typeof constraint === 'string') return constraint;
        if (constraint && typeof constraint === 'object') {
          const version = (constraint as { version?: unknown }).version;
          if (typeof version === 'string') return version;
        }
        return '';
      };
      // Poetry writes an exact pin as a bare version (`requests = "2.19.0"`),
      // where PEP 508 requires `==`; normalise it so the pin is read as one.
      const poetryRequirement = (name: string, constraint: unknown): string => {
        const text = constraintText(constraint).trim();
        if (text === '') return name;
        return /^[0-9]/.test(text) ? `${name} ==${text}` : `${name} ${text}`;
      };
      for (const [name, constraint] of Object.entries(poetry?.dependencies ?? {})) {
        if (name.toLowerCase() === 'python') continue;
        requirements.push({
          text: poetryRequirement(name, constraint),
          scope: 'runtime',
          locator: `tool.poetry.dependencies.${name}`,
        });
      }
      for (const [name, constraint] of Object.entries(poetry?.['dev-dependencies'] ?? {})) {
        requirements.push({
          text: poetryRequirement(name, constraint),
          scope: 'development',
          locator: `tool.poetry.dev-dependencies.${name}`,
        });
      }
      for (const [group, table] of Object.entries(poetry?.group ?? {})) {
        for (const [name, constraint] of Object.entries(table?.dependencies ?? {})) {
          if (name.toLowerCase() === 'python') continue;
          requirements.push({
            text: poetryRequirement(name, constraint),
            scope: group === 'main' ? 'runtime' : 'development',
            locator: `tool.poetry.group.${group}.dependencies.${name}`,
          });
        }
      }

      for (const { text, scope, locator } of requirements) {
        const match = /^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(.*)$/.exec(text.trim());
        if (!match?.[1]) continue;
        const name = match[1];
        const rest = (match[3] ?? '').split(';')[0]?.trim() ?? '';
        const pinned = /^(?:===?|=)\s*([0-9][0-9A-Za-z.+!-]*)$/.exec(rest);
        if (pinned?.[1]) {
          add(name, pinned[1], 'pyproject.toml', locator, scope);
          continue;
        }
        reject(
          name,
          text.trim(),
          'missing_version',
          `${text.trim()} does not pin a single version, so no advisory can be matched against it offline`,
          'pyproject.toml',
          locator,
        );
      }
    }
  }

  return {
    packages,
    unresolved,
    report: {
      ecosystem: 'PyPI',
      files,
      packages: packages.length,
      unresolved: unresolved.length,
      reason:
        files.length === 0
          ? 'no poetry.lock, Pipfile.lock, requirements*.txt or pyproject.toml in the scanned directory'
          : null,
    },
  };
}
