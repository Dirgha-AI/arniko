/**
 * Loading DAST packs from disk.
 *
 * A pack directory holds one `pack.yaml` (or `pack.yml`) and the fixture
 * trees it declares. Loading is refusal-shaped, like `src/iac/checks.ts`: a
 * pack that does not validate, or whose declared fixtures are not on disk
 * holding non-empty files, fails the load with every named reason attached.
 * Nothing is silently dropped — a fixture directory that exists but is empty
 * satisfies no assertion, so it is reported as missing rather than read as
 * the case it was meant to be.
 *
 * YAML because the repository already parses it this way: `yaml` is a
 * dependency, `src/safety/input-limits.ts` is the one limited reader, and
 * every other pack in `rules/` is YAML. No second format, no new dependency.
 */

import { existsSync, readdirSync, statSync, type Dirent } from 'node:fs';
import { isAbsolute, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseYamlLimited, readFileLimited } from '../safety/input-limits.js';
import type { AttackProbe } from '../oracle/types.js';
import { DAST_FIXTURE_KINDS, type DastFixtureKind, type DastFixtureSet, type DastPack, type DastPackIssue } from './types.js';
import { DastPackError, validateDastPack } from './validate.js';

/** The attack packs that ship with the product, relative to the package root. */
export const DAST_PACK_DIR = 'rules/dast';

const PACK_FILES = ['pack.yaml', 'pack.yml'] as const;

/** The directory the shipped attack packs live in, resolved from this module. */
export function dastPackDirectory(): string {
  return fileURLToPath(new URL(`../../${DAST_PACK_DIR}`, import.meta.url));
}

function packFileIn(directory: string): string | null {
  for (const name of PACK_FILES) {
    const candidate = join(directory, name);
    if (existsSync(candidate) && statSync(candidate).isFile()) return candidate;
  }
  return null;
}

/** Non-empty files under a fixture directory, recursively, sorted. */
function fixtureFiles(directory: string): string[] {
  const found: string[] = [];
  const walk = (current: string): void => {
    let entries: Dirent[];
    try {
      entries = readdirSync(current, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const path = join(current, entry.name);
      if (entry.isDirectory()) {
        walk(path);
      } else if (entry.isFile()) {
        try {
          if (statSync(path).size > 0) found.push(path);
        } catch {
          // A file that vanished between listing and statting holds nothing.
        }
      }
    }
  };
  walk(directory);
  return found.sort();
}

/** Whether `candidate` sits strictly inside `root` — fixture paths must not escape the pack. */
function insideDirectory(root: string, candidate: string): boolean {
  const rel = relative(root, candidate);
  return rel !== '' && rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel);
}

/**
 * Load one pack directory.
 *
 * Throws `DastPackError` carrying every named reason when the pack declares
 * no oracle, declares an oracle outside the closed list, omits a fixture
 * kind, or declares a fixture that is missing or empty on disk.
 */
export function loadDastPack(directory: string): DastPack {
  const dir = resolve(directory);
  const found = PACK_FILES.filter((name) => {
    const candidate = join(dir, name);
    return existsSync(candidate) && statSync(candidate).isFile();
  });
  if (found.length === 0) {
    throw new DastPackError([
      {
        code: 'invalid-pack',
        message: `no pack.yaml or pack.yml in ${dir}; a DAST pack directory holds exactly one.`,
      },
    ]);
  }
  if (found.length > 1) {
    throw new DastPackError([
      {
        code: 'invalid-pack',
        message: `${dir} declares both pack.yaml and pack.yml. Keep one, so the pack has one source of truth.`,
      },
    ]);
  }

  const file = join(dir, found[0] as string);
  const label = found[0] as string;
  let parsed: unknown;
  try {
    parsed = parseYamlLimited(readFileLimited(file, label), label);
  } catch (error) {
    throw new DastPackError([
      {
        code: 'invalid-pack',
        message: `${label} could not be read as YAML: ${error instanceof Error ? error.message : String(error)}`,
      },
    ]);
  }

  const validation = validateDastPack(parsed, label);
  if (!validation.ok) throw new DastPackError([...validation.issues]);
  const declared = validation.pack;

  const issues: DastPackIssue[] = [];
  const fixtures = {} as Record<DastFixtureKind, DastFixtureSet>;
  for (const kind of DAST_FIXTURE_KINDS) {
    const declaredPath = declared.fixtures[kind];
    const resolved = resolve(dir, declaredPath);
    if (!insideDirectory(dir, resolved)) {
      issues.push({
        code: 'missing-fixture',
        fixture: kind,
        path: `fixtures.${kind}`,
        message: `${label}: the '${kind}' fixture path '${declaredPath}' escapes the pack directory. Fixtures ship inside the pack, so declare a path under it.`,
      });
      continue;
    }
    let isDirectory = false;
    try {
      isDirectory = statSync(resolved).isDirectory();
    } catch {
      isDirectory = false;
    }
    const files = isDirectory ? fixtureFiles(resolved) : [];
    if (!isDirectory || files.length === 0) {
      issues.push({
        code: 'missing-fixture',
        fixture: kind,
        path: `fixtures.${kind}`,
        message: `${label}: the '${kind}' fixture at '${declaredPath}' ${isDirectory ? 'holds no non-empty file' : 'is not a directory in the pack'}. An empty fixture satisfies every assertion written against it and tests nothing, so it counts as missing.`,
      });
      continue;
    }
    fixtures[kind] = { declared: declaredPath, resolved, files };
  }
  if (issues.length > 0) throw new DastPackError(issues);

  const probes: AttackProbe[] = declared.probes.map((probe) => ({
    id: probe.id,
    class: declared.class,
    oracle: probe.oracle,
    request: probe.request,
    ...(probe.comparison !== undefined ? { comparison: probe.comparison } : {}),
    ...(probe.timingThresholdMs !== undefined ? { timingThresholdMs: probe.timingThresholdMs } : {}),
    ...(probe.expectedDifference !== undefined
      ? { expectedDifference: probe.expectedDifference }
      : {}),
    ...(probe.expectedLiteral !== undefined ? { expectedLiteral: probe.expectedLiteral } : {}),
  }));

  return {
    id: declared.id,
    version: declared.version,
    class: declared.class,
    ...(declared.name !== undefined ? { name: declared.name } : {}),
    cwe: declared.cwe,
    ...(declared.owasp !== undefined ? { owasp: declared.owasp } : {}),
    ...(declared.description !== undefined ? { description: declared.description } : {}),
    probes,
    fixtures,
    directory: dir,
    file,
  };
}

/**
 * Load every pack under a root directory.
 *
 * Subdirectories holding a `pack.yaml`/`pack.yml` are packs; everything else
 * (the format README, `schema.json`) is skipped. A malformed pack is not
 * skipped — it fails the load with its named reasons, because a catalogue
 * that quietly dropped a pack would report coverage over a smaller set than
 * the one on disk.
 */
export function loadDastPacks(root: string): { packs: DastPack[]; files: string[] } {
  const dir = resolve(root);
  let entries: string[];
  try {
    entries = readdirSync(dir).sort();
  } catch (error) {
    throw new DastPackError([
      {
        code: 'invalid-pack',
        message: `the DAST pack directory ${dir} could not be read: ${error instanceof Error ? error.message : String(error)}`,
      },
    ]);
  }

  const packs: DastPack[] = [];
  const ids = new Map<string, string>();
  for (const entry of entries) {
    const candidate = join(dir, entry);
    let isDirectory = false;
    try {
      isDirectory = statSync(candidate).isDirectory();
    } catch {
      continue;
    }
    if (!isDirectory || !packFileIn(candidate)) continue;
    const pack = loadDastPack(candidate);
    const prior = ids.get(pack.id);
    if (prior) {
      throw new DastPackError([
        {
          code: 'duplicate-pack-id',
          message: `pack id '${pack.id}' is declared by both ${prior} and ${pack.file}. Pack ids are how a finding cites the pack that produced it, so they must be unique.`,
        },
      ]);
    }
    ids.set(pack.id, pack.file);
    packs.push(pack);
  }

  return { packs, files: packs.map((pack) => pack.file) };
}

/** The shipped attack packs, loaded and validated. */
export function shippedDastPacks(): DastPack[] {
  return loadDastPacks(dastPackDirectory()).packs;
}
