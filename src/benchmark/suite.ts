/**
 * An external suite, as data.
 *
 * A suite is a corpus we did not write: its labels are in a format we did not
 * choose and its target is a tree we did not assemble. Three facts decide
 * everything a run can do with it, so all three are committed beside the id
 * rather than being inferred at run time:
 *
 * - **where the target comes from**, pinned to a commit, because a suite that
 *   silently changed is not the suite that was scored;
 * - **how its own metadata becomes cases**, so the ground truth is read rather
 *   than re-derived;
 * - **how a detection is matched to a case**, so two runs are comparable only
 *   when they agree on it.
 *
 * Descriptors live in `benchmark/suites/<id>.json` and are validated here for
 * the same reason the corpus loader validates: a suite whose descriptor is
 * wrong produces a number that means nothing, and it must fail before the scan
 * rather than after it.
 */

import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

/** How many scans a suite costs: one per case, or one for the whole tree. */
export type SuiteShape = 'per-case' | 'whole-tree';

/** Where a suite's target comes from. Both carry evidence of what was read. */
export type SuiteSource =
  | { kind: 'git'; repo: string; commit: string }
  | { kind: 'directory'; path: string };

/**
 * A rule pack, pinned the same way, so the configuration is part of the number.
 *
 * `subdirs` is how a suite names a *security* rule pack rather than everything a
 * rules repository happens to contain: maintainability and style rules have no
 * business in a security score, and a suite whose every file carries an unused
 * variable would otherwise measure a linter.
 */
export type SuiteRules = SuiteSource & {
  subdirs?: string[];
  /**
   * Packs committed in this repository that the suite runs beside its pinned
   * registry pack, as `path` relative to the repository root.
   *
   * A registry pack is somebody else's coverage, and a suite's number then says
   * what that project happened to write. Our own rules are the ones we can
   * defend rule by rule, so a suite that wants to measure Arniko names them
   * here and the result records each pack's digest beside the pinned commit.
   */
  extra?: Array<{ id: string; version: string; path: string }>;
};

/**
 * A rule pack fetched from a registry at scan time rather than checked out at a
 * commit. Kept as its own kind because it is the one configuration a run cannot
 * pin: the number is real, the pack behind it may not be the same next week, and
 * the report has to say so instead of printing a digest it does not have.
 */
export type RegistryRules = { kind: 'registry'; locator: string };

/** What one named configuration runs. */
export type SuiteRuleSpec = SuiteRules | RegistryRules;

/**
 * One rule configuration a suite publishes a number for.
 *
 * A suite used to carry exactly one, and that one was a registry pack plus a
 * first-party one — a configuration no install gets. The number beside it was
 * then quoted as the product's. A configuration is now a named row with its own
 * rules, its own result file and its own command, and the configuration a
 * default install runs is the first row rather than an omission.
 */
export interface RuleConfiguration {
  /** Filename-safe: the results file and the table row are named by it. */
  id: string;
  /** One line saying exactly what ran, in words a reader can act on. */
  label: string;
  /** True for the configuration a default install runs. Exactly one, first. */
  shipped: boolean;
  /** Why a reader does or does not get this one: licence, network, opt-in. */
  note?: string;
  /**
   * Variables a run of this configuration needs, recorded so the command the
   * report prints is the one that works. They are printed, never applied: an
   * acceptance of somebody else's licence is the operator's to give, and a run
   * that let the harness give it would be the gate quietly opening itself.
   */
  env?: Record<string, string>;
  /**
   * Settings that change the answer without changing the rule pack.
   *
   * Taint depth and the CWE tag comparison both move the score on identical
   * output, and both were once quoted in prose as though they were the pack's
   * doing. A configuration that differs only by one of them says so here, and
   * the run records it beside the number it produced.
   */
  options?: {
    /** False runs `--taint-intrafile` only, what `arniko scan --fast` does. */
    interprocedural?: boolean;
    /** Overrides the suite's own `matching.cweTagMode` for this row. */
    cweTagMode?: CweTagMode;
  };
  rules: SuiteRuleSpec;
}

/**
 * The label formats the harness can read. Each one is a suite's own published
 * convention, not a shape we invented: adding a suite that uses a new one is
 * the only reason to add an entry here.
 */
export type LabelKind = 'owasp-expected-results' | 'case-json';

/**
 * `first` is what OWASP's own `SarifReader` does — only a rule's first CWE tag
 * counts. `any` lets any tag match. They are different numbers on the same
 * output, so the choice is recorded in the result rather than left to a reader.
 */
export type CweTagMode = 'any' | 'first';

export interface SuiteDescriptor {
  id: string;
  title: string;
  /** The suite's own version, as its metadata states it. */
  version: string;
  shape: SuiteShape;
  licence: string;
  source: SuiteSource;
  /**
   * Every rule configuration this suite publishes a number for, in the order
   * the report prints them. The first is the one a default install runs.
   */
  configurations: RuleConfiguration[];
  labels: {
    kind: LabelKind;
    /** Path inside the suite tree that holds the labels. */
    path: string;
    /** Directory holding the case files, relative to the suite root. */
    codeRoot?: string;
    /** File extension appended to a case name to find its file. */
    extension?: string;
  };
  matching: { rule: string; cweTagMode: CweTagMode };
  /** Scanners the suite runs. One configuration per suite, named in the output. */
  scanners: string[];
  /** Languages the suite's targets are written in. */
  languages: string[];
}

/** Where a detection has to land for a case to count as caught. */
export interface WhereSpec {
  /** Paths relative to the target root. */
  files: string[];
  /** Optional line sets per file. Absent means any line in the file. */
  lines?: Record<string, number[]>;
  /** CWEs that count as detecting this case. */
  cwes: string[];
}

/**
 * One case of an external suite.
 *
 * Deliberately smaller than `CaseLabel`: on an external suite Arniko has made
 * no per-scanner claim, so there is no `expect` to honour and no safe twin we
 * authored. `positive` is the suite's own answer, read from its metadata.
 */
export interface SuiteCase {
  id: string;
  category: string;
  positive: boolean;
  where: WhereSpec;
}

export interface SuiteLoad {
  descriptor: SuiteDescriptor | null;
  problems: string[];
}

const ID_PATTERN = /^[a-z0-9][a-z0-9-]*$/;

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function sourceOf(raw: unknown, field: string, problems: string[]): SuiteSource {
  if (!isObject(raw)) {
    problems.push(`'${field}' must be an object`);
    return { kind: 'directory', path: '' };
  }
  const kind = raw['kind'];
  if (kind === 'git') {
    const repo = raw['repo'];
    const commit = raw['commit'];
    if (typeof repo !== 'string' || repo === '') problems.push(`'${field}.repo' must be a git URL`);
    if (typeof commit !== 'string' || !/^[0-9a-f]{7,40}$/.test(commit)) {
      problems.push(`'${field}.commit' must be a commit sha; a suite that is not pinned is not scorable`);
    }
    return { kind: 'git', repo: String(repo ?? ''), commit: String(commit ?? '') };
  }
  if (kind === 'directory') {
    const path = raw['path'];
    if (typeof path !== 'string' || path === '') problems.push(`'${field}.path' must be a directory`);
    return { kind: 'directory', path: String(path ?? '') };
  }
  problems.push(`'${field}.kind' must be 'git' or 'directory'`);
  return { kind: 'directory', path: '' };
}

/**
 * One rule pack inside a configuration, validated the same way.
 *
 * `subdirs` is how a suite names a *security* rule pack rather than everything
 * a rules repository happens to contain, and `extra` names packs committed here.
 * A registry reference has no commit to pin, so it is a kind of its own: the
 * run records that the pack was resolved at scan time instead of claiming a
 * digest it cannot have.
 */
function ruleSpecOf(raw: unknown, field: string, problems: string[]): SuiteRuleSpec {
  if (!isObject(raw)) {
    problems.push(`'${field}' must be an object`);
    return { kind: 'directory', path: '' };
  }
  if (raw['kind'] === 'registry') {
    const locator = raw['locator'];
    if (typeof locator !== 'string' || !/^(p|r|s)\/.+/.test(locator)) {
      problems.push(`'${field}.locator' must be a registry reference such as p/security-audit`);
    }
    if (raw['subdirs'] !== undefined || raw['extra'] !== undefined) {
      problems.push(`'${field}' is a registry pack; a registry reference has no subdirectories and takes no packs of ours`);
    }
    return { kind: 'registry', locator: String(locator ?? '') };
  }

  const rules = sourceOf(raw, field, problems) as SuiteRules;
  const subdirs = raw['subdirs'];
  if (subdirs !== undefined) {
    if (!Array.isArray(subdirs) || subdirs.length === 0 || subdirs.some((entry) => typeof entry !== 'string' || entry === '')) {
      problems.push(`'${field}.subdirs' must be a non-empty array of paths inside the rule pack`);
    } else {
      rules.subdirs = subdirs as string[];
    }
  }
  const extra = raw['extra'];
  if (extra !== undefined) {
    if (!Array.isArray(extra) || extra.length === 0) {
      problems.push(`'${field}.extra' must be a non-empty array of packs`);
    } else {
      const packs: Array<{ id: string; version: string; path: string }> = [];
      for (const [index, entry] of extra.entries()) {
        if (!isObject(entry)) {
          problems.push(`'${field}.extra[${index}]' must be an object`);
          continue;
        }
        const packId = entry['id'];
        const version = entry['version'];
        const path = entry['path'];
        if (typeof packId !== 'string' || packId === '') problems.push(`'${field}.extra[${index}].id' must name the pack`);
        if (typeof version !== 'string' || !/^\d+\.\d+\.\d+$/.test(version)) {
          problems.push(`'${field}.extra[${index}].version' must be a semantic version; an unversioned pack cannot be cited`);
        }
        if (typeof path !== 'string' || path === '' || path.startsWith('/') || path.split(/[\\/]/).includes('..')) {
          problems.push(`'${field}.extra[${index}].path' must be a path inside this repository`);
        }
        packs.push({ id: String(packId ?? ''), version: String(version ?? ''), path: String(path ?? '') });
      }
      rules.extra = packs;
    }
  }
  return rules;
}

/**
 * Every configuration a suite publishes, validated together.
 *
 * Two rules are enforced here rather than left to the report, because a report
 * is prose and this is the only place a bad descriptor is stopped: exactly one
 * configuration is the one a default install runs, and it is the first row.
 */
function configurationsOf(raw: unknown, problems: string[]): RuleConfiguration[] | null {
  if (!Array.isArray(raw) || raw.length === 0) {
    problems.push(
      `'configurations' must be a non-empty array: every number a suite publishes is named by one, and the first is the configuration a default install runs`,
    );
    return null;
  }
  const configurations: RuleConfiguration[] = [];
  const seen = new Set<string>();
  for (const [index, entry] of raw.entries()) {
    const field = `configurations[${index}]`;
    if (!isObject(entry)) {
      problems.push(`'${field}' must be an object`);
      continue;
    }
    const id = entry['id'];
    if (typeof id !== 'string' || !ID_PATTERN.test(id)) {
      problems.push(`'${field}.id' must match ${ID_PATTERN}; it names a results file and a table row`);
      continue;
    }
    if (seen.has(id)) {
      problems.push(`'${field}.id' repeats '${id}'; two rows named the same cannot be told apart`);
      continue;
    }
    seen.add(id);
    const label = entry['label'];
    if (typeof label !== 'string' || label === '') problems.push(`'${field}.label' must say in one line what runs`);
    const shipped = entry['shipped'];
    if (typeof shipped !== 'boolean') problems.push(`'${field}.shipped' must be true or false`);
    const note = entry['note'];
    if (note !== undefined && (typeof note !== 'string' || note === '')) problems.push(`'${field}.note' must be a sentence when present`);
    const env = entry['env'];
    if (env !== undefined) {
      if (!isObject(env) || Object.values(env).some((variable) => typeof variable !== 'string' || variable === '')) {
        problems.push(`'${field}.env' must map variable names to the values a run needs`);
      } else if (Object.keys(env).some((name) => !/^[A-Z][A-Z0-9_]*$/.test(name))) {
        problems.push(`'${field}.env' keys must be environment variable names`);
      }
    }
    const rules = ruleSpecOf(entry['rules'], `${field}.rules`, problems);
    const options = entry['options'];
    let parsedOptions: RuleConfiguration['options'];
    if (options !== undefined) {
      if (!isObject(options)) {
        problems.push(`'${field}.options' must be an object when present`);
      } else {
        parsedOptions = {};
        const depth = options['interprocedural'];
        if (depth !== undefined) {
          if (typeof depth !== 'boolean') problems.push(`'${field}.options.interprocedural' must be true or false`);
          else parsedOptions.interprocedural = depth;
        }
        const mode = options['cweTagMode'];
        if (mode !== undefined) {
          if (mode !== 'any' && mode !== 'first') problems.push(`'${field}.options.cweTagMode' must be 'any' or 'first'`);
          else parsedOptions.cweTagMode = mode;
        }
        const unknown = Object.keys(options).filter((key) => key !== 'interprocedural' && key !== 'cweTagMode');
        if (unknown.length > 0) {
          problems.push(`'${field}.options' does not know ${unknown.join(', ')}; an option a run ignores is a row that lies about what produced it`);
        }
      }
    }
    configurations.push({
      id,
      label: String(label ?? ''),
      shipped: shipped === true,
      ...(typeof note === 'string' && note !== '' ? { note } : {}),
      ...(isObject(env) ? { env: Object.fromEntries(Object.entries(env).map(([name, variable]) => [name, String(variable)])) } : {}),
      ...(parsedOptions && Object.keys(parsedOptions).length > 0 ? { options: parsedOptions } : {}),
      rules,
    });
  }

  if (problems.length === 0) {
    const shipped = configurations.filter((configuration) => configuration.shipped);
    if (shipped.length !== 1) {
      problems.push(
        `exactly one configuration must set 'shipped': true, because a suite has one answer to "what does a default install run"; ${shipped.length} are marked`,
      );
    } else if (!configurations[0]?.shipped) {
      problems.push(
        `the shipped configuration must be the first row: '${configurations[0]?.id}' is first but '${shipped[0]?.id}' is the one a default install runs`,
      );
    }
  }
  return problems.length === 0 ? configurations : null;
}

/**
 * One descriptor, validated. Every problem is reported at once, so a broken
 * descriptor takes one edit rather than one per field.
 */
export function readSuite(value: unknown, expectedId: string | null): SuiteLoad {
  const problems: string[] = [];
  if (!isObject(value)) return { descriptor: null, problems: ['a suite descriptor must be an object'] };

  const id = value['id'];
  if (typeof id !== 'string' || !ID_PATTERN.test(id)) problems.push(`'id' must match ${ID_PATTERN}`);
  else if (expectedId !== null && id !== expectedId) problems.push(`'id' is '${id}' but the file is '${expectedId}.json'`);

  const shape = value['shape'];
  if (shape !== 'per-case' && shape !== 'whole-tree') problems.push(`'shape' must be 'per-case' or 'whole-tree'`);

  const labels = value['labels'];
  if (!isObject(labels)) problems.push(`'labels' must be an object`);
  const labelKind = isObject(labels) ? labels['kind'] : undefined;
  if (labelKind !== 'owasp-expected-results' && labelKind !== 'case-json') {
    problems.push(`'labels.kind' must be one of owasp-expected-results, case-json`);
  }
  const labelPath = isObject(labels) ? labels['path'] : undefined;
  if (typeof labelPath !== 'string' || labelPath === '') problems.push(`'labels.path' must name the suite's label file`);

  const matching = value['matching'];
  const tagMode = isObject(matching) ? matching['cweTagMode'] : undefined;
  if (tagMode !== 'any' && tagMode !== 'first') problems.push(`'matching.cweTagMode' must be 'any' or 'first'`);
  const matchRule = isObject(matching) ? matching['rule'] : undefined;
  if (typeof matchRule !== 'string' || matchRule === '') problems.push(`'matching.rule' must name the matching rule`);

  const scanners = value['scanners'];
  if (!Array.isArray(scanners) || scanners.length === 0 || scanners.some((entry) => typeof entry !== 'string' || entry === '')) {
    problems.push(`'scanners' must be a non-empty array of scanner ids`);
  }
  const languages = value['languages'];
  if (!Array.isArray(languages) || languages.length === 0 || languages.some((entry) => typeof entry !== 'string' || entry === '')) {
    problems.push(`'languages' must be a non-empty array of language names`);
  }

  for (const field of ['title', 'version', 'licence'] as const) {
    const entry = value[field];
    if (typeof entry !== 'string' || entry === '') problems.push(`'${field}' must be a non-empty string`);
  }

  if (problems.length > 0) return { descriptor: null, problems };

  const configurations = configurationsOf(value['configurations'], problems);
  const source = sourceOf(value['source'], 'source', problems);
  if (problems.length > 0 || configurations === null) return { descriptor: null, problems };

  const descriptor: SuiteDescriptor = {
    id: id as string,
    title: value['title'] as string,
    version: value['version'] as string,
    shape: shape as SuiteShape,
    licence: value['licence'] as string,
    source,
    configurations,
    labels: {
      kind: labelKind as LabelKind,
      path: labelPath as string,
      ...(isObject(labels) && typeof labels['codeRoot'] === 'string' ? { codeRoot: labels['codeRoot'] as string } : {}),
      ...(isObject(labels) && typeof labels['extension'] === 'string' ? { extension: labels['extension'] as string } : {}),
    },
    matching: { rule: matchRule as string, cweTagMode: tagMode as CweTagMode },
    scanners: [...new Set(scanners as string[])],
    languages: [...new Set(languages as string[])],
  };
  return { descriptor, problems: [] };
}

/** The descriptors committed in a checkout, keyed by id. */
export function suiteDirectory(corpusRoot: string): string {
  return join(corpusRoot, '..', 'suites');
}

/** Every descriptor id in a directory, sorted. */
export function idsIn(directory: string): string[] {
  try {
    return readdirSync(directory)
      .filter((name) => name.endsWith('.json'))
      .map((name) => name.slice(0, -'.json'.length))
      .sort();
  } catch {
    return [];
  }
}

/**
 * Loads one descriptor by id.
 *
 * A missing file is a problem with a sentence rather than an exception: the
 * answer to "why can't I run owasp-java" is usually "there is no descriptor",
 * and a stack trace hides that.
 */
export function loadSuite(directory: string, id: string): SuiteLoad {
  const path = join(directory, `${id}.json`);
  if (!existsSync(path)) {
    return { descriptor: null, problems: [`no suite descriptor at ${path}; available: ${idsIn(directory).join(', ') || 'none'}`] };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(path, 'utf8'));
  } catch (error) {
    return { descriptor: null, problems: [`${path} is not valid JSON: ${error instanceof Error ? error.message : String(error)}`] };
  }
  return readSuite(parsed, id);
}
