/**
 * Finding every rule's fixtures, and saying which ones are not there.
 *
 * A rule is tested by three files it has to tell apart, all under one directory
 * named for the rule:
 *
 * ```
 * fixtures/
 *   ecb-cipher/
 *     vulnerable/  a defect the rule must report
 *     safe/        the same code with the weakness removed, which it must not
 *     negative/    code that looks wrong and is not, which nothing may report
 * ```
 *
 * `safe` is the twin the rule must stay silent on. `negative` is the file that
 * catches a rule which is really a grep with a severity: a string that names a
 * weak algorithm, a request value only compared and never passed on.
 *
 * A directory with no non-empty file does not count as a fixture. An empty
 * `safe/` file satisfies every assertion written against it and tests nothing,
 * which is the failure mode this module exists to convert into a named fault.
 */

import { readdirSync, statSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { fixtureDirectoryName, type Pack, type RuleDeclaration } from './pack.js';

export const FIXTURE_KINDS = ['vulnerable', 'safe', 'negative'] as const;
export type FixtureKind = (typeof FIXTURE_KINDS)[number];

export function isFixtureKind(value: string): value is FixtureKind {
  return (FIXTURE_KINDS as readonly string[]).includes(value);
}

export interface RuleFixtures {
  ruleId: string;
  /** Directory name under the fixture root. */
  directory: string;
  /**
   * The other rule ids that resolve to this same directory, or null.
   *
   * Two rules that read one directory each pass on the other's fixtures, and
   * neither has a `vulnerable/` file of its own. The run says so, and neither
   * rule counts as covered.
   */
  shared: string[] | null;
  /** Every non-empty file under the rule's directory, absolute and sorted. */
  files: string[];
  /** Files per kind, absolute and sorted. */
  byKind: Record<FixtureKind, string[]>;
  /** Kinds with no directory, or with no non-empty file in it. */
  missing: FixtureKind[];
  /** Paths inside the rule's directory that could not be opened. */
  unreadable: string[];
}

export interface FixtureTree {
  rules: RuleFixtures[];
  /** Directories under the fixture root that no rule claims. */
  orphans: string[];
  /** What is wrong with the fixture tree, in the words a person reads. */
  problems: string[];
}

/**
 * Every non-empty file under a directory, recursively, sorted.
 *
 * A directory that does not exist is nothing to read, and returns empty. One
 * that cannot be opened is reported through `onUnreadable`, because a directory
 * this walk skips in silence holds fixtures the run would then report as read
 * and silent.
 */
export function filesUnder(directory: string, onUnreadable?: (path: string, error: unknown) => void): string[] {
  const found: string[] = [];
  const walk = (current: string): void => {
    let entries: import('node:fs').Dirent<string>[];
    try {
      entries = readdirSync(current, { withFileTypes: true, encoding: 'utf8' });
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') onUnreadable?.(current, error);
      return;
    }
    for (const entry of entries) {
      const path = join(current, entry.name);
      if (entry.isDirectory()) walk(path);
      else if (entry.isFile() && statSync(path).size > 0) found.push(path);
    }
  };
  walk(directory);
  return found.sort();
}

/** The first path segment after the rule's directory, when it names a kind. */
export function kindOf(file: string, ruleDirectory: string): FixtureKind | null {
  const inside = relative(ruleDirectory, file).split(sep);
  const first = inside[0];
  return first !== undefined && inside.length > 1 && isFixtureKind(first) ? first : null;
}

function fixturesFor(pack: Pack, rule: RuleDeclaration, problems: string[]): RuleFixtures | null {
  const named = fixtureDirectoryName(rule, pack.fixtureNaming);
  if ('problem' in named) {
    problems.push(`${pack.id || pack.file}: ${named.problem}.`);
    return null;
  }
  const directory = join(pack.fixturesRoot, named.name);
  const unreadable: string[] = [];
  const note = (path: string, error: unknown): void => {
    unreadable.push(path);
    problems.push(
      `${pack.id || pack.file}: ${path} could not be read: ${error instanceof Error ? error.message : String(error)}. A fixture nobody could open is not a fixture the rule was tested on.`
    );
  };
  const files = filesUnder(directory, note);
  const byKind: Record<FixtureKind, string[]> = { vulnerable: [], safe: [], negative: [] };
  for (const file of files) {
    const kind = kindOf(file, directory);
    if (kind !== null) byKind[kind].push(file);
  }
  const missing = FIXTURE_KINDS.filter((kind) => byKind[kind].length === 0);
  return { ruleId: rule.id, directory: named.name, files, byKind, missing, unreadable, shared: null };
}

/**
 * Every rule's fixtures, and the directories that belong to no rule.
 *
 * An orphan directory is a fixture nothing tests. It is reported rather than
 * ignored because the alternative reading — that it covers a rule which was
 * removed — is indistinguishable from a rule whose fixtures were renamed, and
 * the second one hides a rule that is no longer covered at all.
 */
export function collectFixtures(pack: Pack): FixtureTree {
  const problems: string[] = [];
  const rules: RuleFixtures[] = [];
  const unreadable = (path: string, error: unknown): void => {
    problems.push(
      `${pack.id || pack.file}: ${path} could not be read: ${error instanceof Error ? error.message : String(error)}.`
    );
  };
  const rootExists = statSync(pack.fixturesRoot, { throwIfNoEntry: false })?.isDirectory() === true;

  if (!rootExists) {
    problems.push(
      `${pack.id || pack.file}: no fixture directory at ${pack.fixturesRoot}. Every rule needs <fixtures>/<rule>/vulnerable, safe and negative.`
    );
  }

  for (const rule of pack.rules) {
    const fixtures = fixturesFor(pack, rule, problems);
    if (fixtures === null) continue;
    if (rootExists && fixtures.files.length === 0) {
      // A directory under the other naming is named, not used: a pack whose ids
      // end in the language needs one header line, and the operator can add it
      // in a second. Switching naming here would test a directory the pack's
      // author did not ask for.
      const other = fixtureDirectoryName(rule, pack.fixtureNaming === 'rule' ? 'class' : 'rule');
      const hint =
        'name' in other &&
        filesUnder(join(pack.fixturesRoot, other.name), (path, error) => {
          unreadable(path, error);
        }).length > 0
          ? ` The ${pack.fixtureNaming === 'rule' ? 'class' : 'last'} segment of that id names ${other.name}/, which has fixtures: declare '# fixture-name: ${pack.fixtureNaming === 'rule' ? 'class' : 'rule'}' if that is what this pack means.`
          : '';
      problems.push(
        `${pack.id || pack.file}: '${rule.id}' has no fixture under ${join(pack.fixturesRoot, fixtures.directory)}. A rule nobody tested is a rule nobody can cite.${hint}`
      );
    }
    rules.push(fixtures);
  }

  const byDirectory = new Map<string, RuleFixtures[]>();
  for (const fixtures of rules) {
    byDirectory.set(fixtures.directory, [...(byDirectory.get(fixtures.directory) ?? []), fixtures]);
  }
  for (const [directory, sharing] of byDirectory) {
    if (sharing.length < 2) continue;
    for (const fixtures of sharing) {
      fixtures.shared = sharing.filter((other) => other !== fixtures).map((other) => other.ruleId);
    }
    problems.push(
      `${pack.id || pack.file}: ${sharing.map((fixtures) => `'${fixtures.ruleId}'`).join(' and ')} all name their fixtures ${directory}/. A rule tested on another rule's fixtures is not tested.`
    );
  }

  const orphans: string[] = [];
  if (rootExists) {
    const claimed = new Set(rules.map((rule) => rule.directory));
    for (const entry of readdirSync(pack.fixturesRoot, { withFileTypes: true })) {
      if (entry.isDirectory() && !claimed.has(entry.name)) orphans.push(entry.name);
    }
  }

  return { rules, orphans: orphans.sort(), problems };
}
