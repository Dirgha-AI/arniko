/**
 * Reading a rule pack: the id and version it declares, the rules it holds, and
 * where each rule's fixtures live.
 *
 * A pack is one YAML file in Opengrep's rule format, because that is the format
 * a third party's rules already arrive in and the format the engine reads. Two
 * comment lines make it a pack a result can cite:
 *
 * ```yaml
 * # pack: arniko-python-web
 * # version: 1.0.0
 * rules:
 *   - id: arniko.path-traversal.python
 *     ...
 * ```
 *
 * They are comments, so the engine never sees them and the file stays a valid
 * ruleset. `arniko rules test` finds packs by the header rather than by a
 * filename or directory convention, which is the only way it can find a pack in
 * a repository it has never seen. A rules file without a header is reported by
 * name at the end of the run, never skipped: a rule file this command quietly
 * ignored would leave a pack looking tested.
 *
 * Fixture naming is declared, never deduced. A rule's fixture directory is the
 * last segment of its id by default — `arniko-crypto.ecb-cipher` reads
 * `fixtures/ecb-cipher/`. A pack whose ids read `namespace.class.language`,
 * where the last segment is the language, sets `# fixture-name: class` and the
 * second segment is the directory name instead. Two conventions exist in this
 * repository and the command supports both by name; a command that guessed
 * between them would file a rule's findings under a neighbour's fixture, and
 * the neighbour would then fail a test it passed.
 */

import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { parse } from 'yaml';

/**
 * How a rule's fixture directory is named: `rule` is the last dot-separated
 * segment of the id, `class` is the second.
 */
export type FixtureNaming = 'rule' | 'class';

export interface RuleDeclaration {
  id: string;
  languages: string[];
}

export interface Pack {
  /** Absolute path of the pack file. */
  file: string;
  /** The id the header declares, or '' when the header is missing. */
  id: string;
  /** The version the header declares, or '' when missing or not a version. */
  version: string;
  /** Absolute path of the fixture root. */
  fixturesRoot: string;
  fixtureNaming: FixtureNaming;
  rules: RuleDeclaration[];
  /** What is wrong with the pack file itself, in the words a person reads. */
  problems: string[];
}

const PACK_HEADER = /^#\s*pack:\s*(.+?)\s*$/m;
const VERSION_HEADER = /^#\s*version:\s*(.+?)\s*$/m;
const FIXTURES_HEADER = /^#\s*fixtures:\s*(.+?)\s*$/m;
const FIXTURE_NAME_HEADER = /^#\s*fixture-name:\s*(.+?)\s*$/m;
const SEMANTIC_VERSION = /^\d+\.\d+\.\d+$/;

/**
 * Whether a file carries a pack header.
 *
 * A substring test on the whole file would be cheaper and would also match a
 * `# pack:` line quoted inside a rule's message. The header is anchored to the
 * start of a line for that reason, and this is the only place that decides.
 */
export function isPackFile(text: string): boolean {
  return PACK_HEADER.test(text);
}

/** The file's text, or the reason it could not be read, for discovery to report. */
export function readPackText(file: string): { text: string } | { error: string } {
  try {
    return { text: readFileSync(file, 'utf8') };
  } catch (error) {
    return { error: `could not be read: ${error instanceof Error ? error.message : String(error)}` };
  }
}

/** The id and version a pack file declares, without parsing its rules. */
export function readPackHeader(file: string): { id: string; version: string } {
  const text = readFileSync(file, 'utf8');
  return {
    id: PACK_HEADER.exec(text)?.[1] ?? '',
    version: VERSION_HEADER.exec(text)?.[1] ?? '',
  };
}

/**
 * Everything a run needs about one pack, and every problem with the file.
 *
 * Problems are collected rather than thrown, so a pack with three faults
 * reports three lines instead of the first one, and a pack whose header is
 * missing still yields its rules — the run can then say what it could not cite
 * rather than failing before it looked.
 */
export function readPack(file: string): Pack {
  const absolute = resolve(file);
  const problems: string[] = [];
  const read = readPackText(absolute);
  if ('error' in read) {
    return {
      file: absolute,
      id: '',
      version: '',
      fixturesRoot: join(dirname(absolute), 'fixtures'),
      fixtureNaming: 'rule',
      rules: [],
      problems: [`${absolute} ${read.error}`],
    };
  }
  const text = read.text;

  const declaredId = PACK_HEADER.exec(text)?.[1] ?? '';
  if (declaredId === '') {
    problems.push(
      `${absolute} declares no pack id. Add '# pack: <id>' above the rules, so a result can cite the pack it came from.`
    );
  }

  const declaredVersion = VERSION_HEADER.exec(text)?.[1] ?? '';
  if (declaredVersion === '') {
    problems.push(
      `${absolute} declares no version. Add '# version: <major.minor.patch>' above the rules, so a rule change is visible in the number a result cites.`
    );
  } else if (!SEMANTIC_VERSION.test(declaredVersion)) {
    problems.push(
      `${absolute} declares version '${declaredVersion}', which is not a semantic version. Use <major.minor.patch>, so a changed rule changes the number.`
    );
  }

  const declaredNaming = FIXTURE_NAME_HEADER.exec(text)?.[1] ?? '';
  let fixtureNaming: FixtureNaming = 'rule';
  if (declaredNaming !== '') {
    if (declaredNaming === 'rule' || declaredNaming === 'class') {
      fixtureNaming = declaredNaming;
    } else {
      problems.push(
        `${absolute} declares fixture-name '${declaredNaming}'; the two names are 'rule' (last segment of the id) and 'class' (second segment).`
      );
    }
  }

  const declaredFixtures = FIXTURES_HEADER.exec(text)?.[1] ?? '';
  const fixturesRoot =
    declaredFixtures === '' ? join(dirname(absolute), 'fixtures') : resolve(dirname(absolute), declaredFixtures);

  let document: unknown;
  try {
    document = parse(text);
  } catch (error) {
    problems.push(`${absolute} is not valid YAML: ${error instanceof Error ? error.message : String(error)}`);
    return { file: absolute, id: declaredId, version: declaredVersion, fixturesRoot, fixtureNaming, rules: [], problems };
  }

  const declared = (document as { rules?: unknown } | null)?.rules;
  if (!Array.isArray(declared)) {
    problems.push(`${absolute} holds no 'rules:' list of rules to test.`);
    return { file: absolute, id: declaredId, version: declaredVersion, fixturesRoot, fixtureNaming, rules: [], problems };
  }
  if (declared.length === 0) {
    problems.push(`${absolute} declares an empty 'rules:' list. A pack with no rules has nothing to test.`);
  }

  const rules: RuleDeclaration[] = [];
  const seen = new Map<string, number>();
  for (const [index, entry] of declared.entries()) {
    const rule = entry as { id?: unknown; languages?: unknown } | null;
    const id = typeof rule?.id === 'string' ? rule.id.trim() : '';
    if (id === '') {
      problems.push(`${absolute} has a rule at position ${index + 1} with no id, so no finding could cite it.`);
      continue;
    }
    seen.set(id, (seen.get(id) ?? 0) + 1);
    const languages = Array.isArray(rule?.languages)
      ? rule.languages.filter((entry): entry is string => typeof entry === 'string')
      : [];
    rules.push({ id, languages });
  }
  for (const [id, count] of seen) {
    if (count > 1) problems.push(`${absolute} declares '${id}' ${count} times; a rule id is cited by a result and has to be unique.`);
  }

  return { file: absolute, id: declaredId, version: declaredVersion, fixturesRoot, fixtureNaming, rules, problems };
}

/**
 * The directory name a rule's fixtures live under, or null when the pack's
 * naming cannot produce one for this rule.
 *
 * `class` naming on an id with no second segment is a fault in the pack, not a
 * reason to fall back to the last segment: the fallback would test a directory
 * the pack's author did not name.
 */
export function fixtureDirectoryName(
  rule: RuleDeclaration,
  naming: FixtureNaming
): { name: string } | { problem: string } {
  const segments = rule.id.split('.').filter((segment) => segment !== '');
  const name = naming === 'class' ? segments[1] : segments[segments.length - 1];
  if (!name) {
    return {
      problem:
        naming === 'class'
          ? `the pack names fixtures by class and '${rule.id}' has no second dot-separated segment, so there is no class to name them by`
          : `'${rule.id}' has no segment to name a fixture directory by`,
    };
  }
  return { name };
}
