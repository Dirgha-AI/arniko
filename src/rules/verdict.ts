/**
 * The verdict: what each rule did when the real engine ran it over its own
 * fixtures, and what that means for the pack.
 *
 * Six states, and none of them is an absence. A rule is only `pass` when a
 * finding landed in its own `vulnerable/` file, the engine read that file, and
 * nothing from the pack landed in any `safe/` or `negative/` file. The other
 * five name the reason a reader needs:
 *
 * - `never-fires`  the file it must report produced nothing from it;
 * - `false-positive` it fired on a file that has to stay silent;
 * - `not-read`     the engine never read its fixture, so its silence there is
 *                  not an answer — a `.txt` fixture, or an extension the engine
 *                  does not claim, produces this instead of a pass;
 * - `untested`     a fixture kind is missing or empty, so one of the three
 *                  questions above cannot be asked;
 * - `unmeasured`   the engine did not produce a report for this pack at all.
 *
 * A safe twin nobody fired on and a safe twin nobody read have the same finding
 * count and are not the same fact. This module exists to keep them apart.
 */

import { createHash } from 'node:crypto';
import { copyFileSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { parseAllDocuments } from 'yaml';
import type { EngineRequest, EngineRun } from './engine.js';
import { runEngine } from './engine.js';
import { collectFixtures, isFixtureKind, type FixtureKind, type RuleFixtures } from './fixtures.js';
import { findAnnotationFiles, runAnnotationTests, type AnnotationReport } from './annotations.js';
import { isPackFile, readPack, type Pack, type RuleDeclaration } from './pack.js';

export type RuleState = 'pass' | 'never-fires' | 'false-positive' | 'not-read' | 'untested' | 'unmeasured';

export interface RuleVerdict {
  id: string;
  state: RuleState;
  /** One sentence, naming the file it is about. */
  detail: string;
  /** How many findings the rule produced anywhere in the fixture tree. */
  fires: number;
}

export interface PackReport {
  id: string;
  version: string;
  /** Path of the pack file, relative to the run root. */
  file: string;
  /** Fixture root, relative to the run root. */
  fixtureRoot: string;
  engine: { status: 'ok' | 'not-run' | 'skipped'; version?: string; reason?: string };
  rules: RuleVerdict[];
  problems: string[];
  coverage: { rules: number; passed: number; percent: number };
  /** Semgrep-style inline annotation tests and fix tests, when the pack has them. */
  annotations?: AnnotationReport;
}

export interface RulesReport {
  status: 'passed' | 'failed' | 'not-run';
  root: string;
  engine: { binary: string; version: string | null };
  packs: PackReport[];
  /** Packs this command cannot run, named so a reader knows what it skipped. */
  notTested: Array<{ file: string; format: string }>;
  problems: string[];
  totals: {
    packs: number;
    rules: number;
    passed: number;
    percent: number;
    measured: boolean;
    /** Rules the engine never reported on, whose pass is unknown rather than zero. */
    unmeasured: number;
    /** Inline annotation checks and fix tests, when any pack carries them. */
    annotations: {
      files: number;
      checks: number;
      passed: number;
      failed: number;
      todo: number;
      fixes: number;
      fixesPassed: number;
    };
  };
}

/** Directories a pack search never descends into. */
const SKIPPED_DIRECTORIES = new Set(['node_modules', '.git', 'dist', 'coverage', '.arniko', 'target']);

export interface PackSearch {
  packs: string[];
  /**
   * Files that declare a pack id and are not in the engine's rule format, such
   * as Arniko's own `checks:` packs. Named so a run says what it did not test
   * instead of reporting nine hundred IaC checks as a pack with no rules.
   */
  otherFormats: Array<{ file: string; format: string }>;
  /** YAML files that hold rules and declare no pack id, which nothing can cite. */
  undeclared: string[];
  problems: string[];
}

/**
 * Every pack under a directory, found by the header it declares.
 *
 * A YAML file that holds a list of rules and no header is reported, not
 * skipped. The reason is the one this whole command is built on: a rule file
 * the run never looked at leaves its rules looking tested, and the output gives
 * an operator no way to see the difference.
 */
export function findPacks(root: string): PackSearch {
  const packs: string[] = [];
  const candidates: string[] = [];
  const otherFormats: Array<{ file: string; format: string }> = [];
  const problems: string[] = [];

  const walk = (directory: string): void => {
    let entries: string[];
    try {
      entries = readdirSync(directory);
    } catch {
      return;
    }
    for (const entry of entries) {
      const path = join(directory, entry);
      let directoryEntry: boolean;
      try {
        directoryEntry = statSync(path).isDirectory();
      } catch (error) {
        // A rule file that cannot be looked at is reported. Skipping it would
        // leave its rules out of the run while the summary said the tree was
        // covered.
        if (/\.ya?ml$/.test(entry)) {
          problems.push(`${path} could not be read: ${error instanceof Error ? error.message : String(error)}`);
        }
        continue;
      }
      if (directoryEntry) {
        if (!SKIPPED_DIRECTORIES.has(entry)) walk(path);
        continue;
      }
      if (!/\.ya?ml$/.test(entry)) continue;
      let text: string;
      try {
        text = readFileSync(path, 'utf8');
      } catch (error) {
        problems.push(`${path} could not be read: ${error instanceof Error ? error.message : String(error)}`);
        continue;
      }
      if (isPackFile(text)) {
        const format = declaredFormat(text);
        if (format === 'rules') packs.push(path);
        else otherFormats.push({ file: path, format });
      } else if (/^rules:/m.test(text)) candidates.push(path);
    }
  };

  walk(resolve(root));

  const fixturesRoots = packs.map((file) => readPack(file).fixturesRoot);
  const undeclared = candidates.filter((file) => {
    // A file inside a pack's fixture tree is a fixture, whatever it holds. A
    // Kubernetes Role has a top-level `rules:` key too, and a pack of YAML
    // rules cannot pass while its own fixtures are read as packs.
    if (fixturesRoots.some((fixturesRoot) => file.startsWith(fixturesRoot + sep))) return false;
    return looksLikeRuleset(file, problems);
  });

  return {
    packs: packs.sort(),
    otherFormats: otherFormats.sort((a, b) => a.file.localeCompare(b.file)),
    undeclared: undeclared.sort(),
    problems,
  };
}

/**
 * The list a pack file holds at the top level: `rules`, or something else.
 *
 * Read from the first top-level key rather than from a list of the formats we
 * know, so an unrecognised one is named as what it calls itself. An empty
 * `rules: []` is still `rules`, and a pack that declares nothing is a pack with
 * a fault rather than a file this command may skip.
 */
function declaredFormat(text: string): string {
  return /^([a-z][a-z0-9-]*)\s*:/m.exec(text)?.[1] ?? 'unknown';
}

/** The keys that make a YAML mapping a rule rather than a manifest's `rules:`. */
const RULE_KEYS = ['pattern', 'patterns', 'pattern-either', 'pattern-regex', 'mode', 'languages', 'pattern-not'];

/**
 * Whether a file that declares no pack id still holds rules.
 *
 * The test is the shape of the document, not its filename or the word `rules`:
 * a Kubernetes Role, a GitHub workflow job and a Prometheus alert file all carry
 * a `rules:` key and are not rulesets. A ruleset holds entries with an id and at
 * least one key the engine reads. A rule file where every rule is missing both
 * is indistinguishable from a manifest, and is not reported.
 */
function looksLikeRuleset(file: string, problems: string[]): boolean {
  let text: string;
  try {
    text = readFileSync(file, 'utf8');
  } catch (error) {
    problems.push(`${file} could not be read: ${error instanceof Error ? error.message : String(error)}`);
    return false;
  }
  // `parseAllDocuments`, because a manifest file holds several documents and one
  // of them carries a `rules:` key. A single-document parse reports the whole
  // file as broken, which is what `deploy/operator/rbac.yaml` produced.
  let documents: ReturnType<typeof parseAllDocuments>;
  try {
    documents = parseAllDocuments(text);
  } catch (error) {
    problems.push(
      `${file} mentions rules and is not valid YAML, so nothing in it was tested: ${error instanceof Error ? error.message : String(error)}`
    );
    return false;
  }
  const broken = documents.flatMap((document) => document.errors);
  if (broken.length > 0) {
    problems.push(
      `${file} mentions rules and is not valid YAML, so nothing in it was tested: ${broken.map((error) => error.message).join('; ')}`
    );
    return false;
  }
  return documents.some((document) => {
    const rules = (document.toJS() as { rules?: unknown } | null)?.rules;
    if (!Array.isArray(rules)) return false;
    return rules.some((entry) => {
      const rule = entry as Record<string, unknown> | null;
      return typeof rule?.id === 'string' && RULE_KEYS.some((key) => key in (rule ?? {}));
    });
  });
}

/** A runner the caller can replace, so the verdict can be tested without a binary. */
export type EngineRunner = (request: EngineRequest) => Promise<EngineRun>;

export interface TestOptions {
  root: string;
  binary: string;
  timeoutMs: number;
  /** Pack files to test. Defaults to every pack found under the root. */
  packs?: string[];
  runner?: EngineRunner;
  /** Parent directory for the copies the engine reads. Defaults to a temporary one. */
  scratchRoot?: string;
  /** An explicit file or directory of Semgrep-style annotated test files. */
  annotations?: string;
}

/** `a/b/c.ts` relative to the run root, or the absolute path when outside it. */
function shown(path: string, root: string): string {
  const rel = relative(root, path);
  return rel.startsWith('..') || rel === '' ? path : rel.split(sep).join('/');
}

function plural(count: number, one: string, many: string): string {
  return `${count} ${count === 1 ? one : many}`;
}

/** The first few of a list, so a detail line stays one sentence. */
function some(files: string[], limit = 2): string {
  const named = files.slice(0, limit).join(', ');
  return files.length > limit ? `${named} and ${files.length - limit} more` : named;
}

interface Finding {
  rule: RuleDeclaration;
  /** Path inside the fixture tree: `<rule>/<kind>/<file>`. */
  file: string;
  kind: FixtureKind;
  directory: string;
}

/**
 * The rule a finding's id belongs to, and whether more than one rule claims it.
 *
 * Opengrep prefixes a rule id with the path of the config it read, so the id a
 * result carries ends with the id written in the pack. Two declared rules where
 * one id is a dotted suffix of the other would both match, and taking the first
 * is the kind of guess that files a failure against the wrong rule.
 */
function owners(checkId: string, rules: RuleDeclaration[]): RuleDeclaration[] {
  return rules.filter((rule) => checkId === rule.id || checkId.endsWith(`.${rule.id}`));
}

function verdictFor(
  rule: RuleDeclaration,
  fixtures: RuleFixtures,
  findings: Finding[],
  unread: string[],
  root: string,
  ambiguous: boolean
): RuleVerdict {
  const own = findings.filter((finding) => finding.rule.id === rule.id);

  if (fixtures.missing.length > 0) {
    return {
      id: rule.id,
      state: 'untested',
      detail: `no ${fixtures.missing.join(', ')} fixture in ${fixtures.directory}/, so it cannot be tested`,
      fires: own.length,
    };
  }

  if (fixtures.shared !== null) {
    return {
      id: rule.id,
      state: 'untested',
      detail: `its ${fixtures.directory}/ fixtures are also ${fixtures.shared.join(' and ')}'s, so neither rule was tested on its own`,
      fires: own.length,
    };
  }

  if (ambiguous) {
    // The engine fired, and two declared rule ids both answer to the id it
    // reported. The finding is dropped, so calling this rule silent would
    // state something the run does not know.
    return {
      id: rule.id,
      state: 'unmeasured',
      detail: 'a finding matched more than one rule id, so what it says about this rule is unknown',
      fires: own.length,
    };
  }

  if (fixtures.unreadable.length > 0) {
    // A directory nobody could open holds fixtures that were never read. It is
    // the same fact as an unread file and reaches the same state.
    return {
      id: rule.id,
      state: 'not-read',
      detail: `${some(fixtures.unreadable.map((path) => shown(path, root)), 2)} could not be opened, so nothing inside it was tested`,
      fires: own.length,
    };
  }

  if (unread.length > 0) {
    return {
      id: rule.id,
      state: 'not-read',
      detail: `the engine did not read ${some(unread, 3)}, so its silence there is not an answer`,
      fires: own.length,
    };
  }

  const vulnerable = own.filter((finding) => finding.kind === 'vulnerable' && finding.directory === fixtures.directory);
  const wrong = own.filter((finding) => finding.kind === 'safe' || finding.kind === 'negative');

  if (vulnerable.length === 0) {
    const asked = some(
      fixtures.byKind.vulnerable.map((file) => shown(file, root)),
      2
    );
    const also =
      wrong.length === 0
        ? ''
        : ` It also fired on ${wrong[0]?.file as string}, which has to stay silent.`;
    return { id: rule.id, state: 'never-fires', detail: `no finding on ${asked}.${also}`, fires: own.length };
  }

  if (wrong.length > 0) {
    const named = wrong
      .slice(0, 3)
      .map((finding) => finding.file)
      .join(', ');
    return {
      id: rule.id,
      state: 'false-positive',
      // Every offending file is named, up to three: fixing one and leaving the
      // next is what a single path in this line invites.
      detail: `fired on ${named}${wrong.length > 3 ? ` and ${wrong.length - 3} more` : ''}, which ${
        wrong.length === 1 ? 'has' : 'all have'
      } to produce no finding`,
      fires: own.length,
    };
  }

  return {
    id: rule.id,
    state: 'pass',
    detail: `${plural(vulnerable.length, 'finding', 'findings')} on its vulnerable fixture, none on its ${plural(
      fixtures.byKind.safe.length,
      'safe file',
      'safe files'
    )} or ${plural(fixtures.byKind.negative.length, 'negative file', 'negative files')}`,
    fires: own.length,
  };
}

function coverageOf(rules: RuleVerdict[]): { rules: number; passed: number; percent: number } {
  const passed = rules.filter((rule) => rule.state === 'pass').length;
  const percent = rules.length === 0 ? 0 : Math.round((1000 * passed) / rules.length) / 10;
  return { rules: rules.length, passed, percent };
}

/** One pack, from its file to its verdict. */
async function testPack(pack: Pack, options: TestOptions, scratch: string): Promise<PackReport> {
  const root = options.root;
  const tree = collectFixtures(pack);
  // Every problem reads as a path a reader can open, so the run root comes off.
  const problems = [...pack.problems, ...tree.problems].map((problem) => problem.split(`${root}${sep}`).join(''));
  for (const orphan of tree.orphans) {
    problems.push(`${join(shown(pack.fixturesRoot, root), orphan)} tests no rule in this pack.`);
  }

  const report: PackReport = {
    id: pack.id,
    version: pack.version,
    file: shown(pack.file, root),
    fixtureRoot: shown(pack.fixturesRoot, root),
    engine: { status: 'skipped', reason: 'this pack has no fixtures to run it against' },
    rules: [],
    problems,
    coverage: { rules: pack.rules.length, passed: 0, percent: 0 },
  };

  const unmeasured = (state: 'untested' | 'unmeasured', detail: string): PackReport => {
    report.rules = pack.rules.map((rule) => ({ id: rule.id, state, detail, fires: 0 }));
    report.coverage = coverageOf(report.rules);
    return report;
  };

  const annotationFiles = findAnnotationFiles(pack, options.annotations);
  const annotationReport =
    annotationFiles.length > 0
      ? await runAnnotationTests(pack, annotationFiles, {
          binary: options.binary,
          timeoutMs: options.timeoutMs,
          ...(options.runner ? { runner: options.runner } : {}),
          root,
          scratchRoot: scratch,
        })
      : undefined;

  if (!tree.rules.some((rule) => rule.files.length > 0)) {
    if (annotationReport === undefined) return unmeasured('untested', 'there are no fixtures to run it against');
    // Annotations stand in for the fixture directories, so the missing
    // directory is not a problem for a pack that has them.
    const missingFixtures = `${pack.id || pack.file}: no fixture directory at `;
    for (let index = problems.length - 1; index >= 0; index -= 1) {
      if (problems[index]!.startsWith(missingFixtures)) problems.splice(index, 1);
    }
    report.annotations = annotationReport;
    if (annotationReport.engine.status === 'not-run') {
      report.engine = { status: 'not-run', reason: annotationReport.engine.reason ?? 'the engine did not run' };
      return unmeasured('unmeasured', report.engine.reason ?? 'the engine did not run');
    }
    report.engine = { status: 'ok', version: annotationReport.engine.version ?? '' };
    report.rules = pack.rules.map((rule) => {
      const checks = annotationReport.checks.filter((check) => check.ruleId === rule.id);
      const failed = checks.filter((check) => check.state === 'missing' || check.state === 'unexpected');
      if (checks.length === 0) {
        return {
          id: rule.id,
          state: 'untested' as const,
          detail: 'no fixture directory and no annotation names this rule',
          fires: 0,
        };
      }
      if (failed.length > 0) {
        const first = failed[0]!;
        return {
          id: rule.id,
          state: first.state === 'unexpected' ? ('false-positive' as const) : ('never-fires' as const),
          detail: first.detail,
          fires: checks.filter((check) => check.state === 'pass').length,
        };
      }
      return {
        id: rule.id,
        state: 'pass' as const,
        detail: `${checks.length} annotation check${checks.length === 1 ? '' : 's'} passed`,
        fires: checks.filter((check) => check.state === 'pass').length,
      };
    });
    report.coverage = coverageOf(report.rules);
    return report;
  }

  // A copy, rather than a scan in place: Opengrep skips `tests/` and `vendor/`,
  // and a fixture tree under either is read as nothing with no error to show it.
  // Named by the pack's own path, so two packs called `rules.yml` in different
  // directories cannot be scanned out of one copy and answer for each other.
  const copy = join(scratch, `pack-${createHash('sha256').update(pack.file).digest('hex').slice(0, 12)}`);
  // Copied file by file from the list this module already read, rather than by
  // `cpSync` over the tree: `cpSync` on a directory it cannot open throws a C++
  // exception that ends the process, and a fixture that could not be copied has
  // to arrive as a rule that was not read rather than as no output at all.
  for (const file of tree.rules.flatMap((fixtures) => fixtures.files)) {
    const into = join(copy, relative(pack.fixturesRoot, file));
    try {
      mkdirSync(dirname(into), { recursive: true });
      copyFileSync(file, into);
    } catch (error) {
      problems.push(
        `${shown(file, root)} could not be copied for the engine to read: ${error instanceof Error ? error.message : String(error)}`
      );
    }
  }

  const runner = options.runner ?? runEngine;
  const run = await runner({ binary: options.binary, packFile: pack.file, tree: copy, timeoutMs: options.timeoutMs });

  if (run.status === 'not-run') {
    report.engine = { status: 'not-run', reason: run.reason };
    return unmeasured('unmeasured', run.reason);
  }

  report.engine = { status: 'ok', version: run.version };

  const scanned = new Set(run.scanned);
  const directories = new Map(tree.rules.map((entry) => [entry.directory, entry]));
  const findings: Finding[] = [];
  const ambiguous = new Set<string>();
  for (const finding of run.findings) {
    const matched = owners(finding.rule, pack.rules);
    if (matched.length !== 1) {
      for (const rule of matched) ambiguous.add(rule.id);
      problems.push(
        matched.length === 0
          ? `${finding.rule} reported a finding and no rule in this pack declares it.`
          : `${finding.rule} matches ${matched.map((rule) => `'${rule.id}'`).join(' and ')}; a finding has to name one rule.`
      );
      continue;
    }
    const [directory = '', kind = ''] = finding.file.split('/');
    const owner = matched[0] as RuleDeclaration;
    if (!isFixtureKind(kind)) {
      problems.push(`${owner.id} fired on ${finding.file}, which is not under vulnerable/, safe/ or negative/.`);
      continue;
    }
    if (!directories.has(directory)) {
      problems.push(`${owner.id} fired on ${finding.file}, and no rule in this pack has fixtures in ${directory}/.`);
      continue;
    }
    findings.push({ rule: owner, file: finding.file, kind, directory });
  }

  report.rules = pack.rules.map((rule) => {
    const fixtures = tree.rules.find((entry) => entry.ruleId === rule.id);
    if (fixtures === undefined) {
      return { id: rule.id, state: 'untested' as const, detail: 'no fixture directory is named for this rule', fires: 0 };
    }
    // The copy has the fixture root's own layout, so the engine's tree-relative
    // paths and this list share one form: the path below the fixture root. Only
    // the three kinds are checked: a README beside them is not a fixture and
    // the engine is not expected to read it.
    const unread = [fixtures.byKind.vulnerable, fixtures.byKind.safe, fixtures.byKind.negative]
      .flat()
      .filter((file) => !scanned.has(relative(pack.fixturesRoot, file).split(sep).join('/')))
      .map((file) => shown(file, root));
    return verdictFor(rule, fixtures, findings, unread, root, ambiguous.has(rule.id));
  });
  if (annotationReport !== undefined) report.annotations = annotationReport;
  report.coverage = coverageOf(report.rules);
  return report;
}

/** Every pack under the root, each one's verdict, and what the run as a whole establishes. */
export async function testPacks(options: TestOptions): Promise<RulesReport> {
  const root = resolve(options.root);
  const search = findPacks(root);
  const problems = options.packs === undefined ? [...search.problems] : [];

  const notTested = options.packs === undefined ? search.otherFormats : [];

  for (const file of options.packs === undefined ? search.undeclared : []) {
    problems.push(
      `${shown(file, root)} holds rules and declares no pack id. Add '# pack: <id>' and '# version: <major.minor.patch>', or its rules are a ruleset nothing tested.`
    );
  }

  const named = options.packs ?? search.packs;
  const packs: PackReport[] = [];

  // Two packs whose rules name the same fixture directory scan one set of files
  // and answer for each other. A shared *root* is fine and this repository uses
  // it: one directory of pack files, one fixtures directory beside them, and a
  // directory per rule. Only a repeated rule directory is a collision.
  const claim = new Map<string, string[]>();
  for (const file of named) {
    const pack = readPack(file);
    for (const fixtures of collectFixtures(pack).rules) {
      const key = `${pack.fixturesRoot}${sep}${fixtures.directory}`;
      claim.set(key, [...(claim.get(key) ?? []), `${shown(pack.file, root)} ('${fixtures.ruleId}')`]);
    }
  }
  for (const [directory, claimants] of claim) {
    // Only when the directory holds files. Two rules that both name a directory
    // which does not exist are already reported one by one, with the naming hint
    // that would separate them, and a collision on nothing is noise.
    if (claimants.length > 1 && statSync(directory, { throwIfNoEntry: false })?.isDirectory() === true) {
      problems.push(
        `${claimants.join(' and ')} all read ${shown(directory, root)}. Two rules sharing one fixture directory are tested on each other's files; give one pack '# fixtures: <dir>' or rename a rule.`
      );
    }
  }

  if (named.length === 0) {
    problems.push(`no rule pack under ${root}. A pack is a YAML ruleset that declares '# pack: <id>'.`);
  } else {
    const owned = options.scratchRoot === undefined;
    const scratchRoot = options.scratchRoot ?? mkdtempSync(join(tmpdir(), 'arniko-rules-test-'));
    try {
      for (const file of named) packs.push(await testPack(readPack(file), { ...options, root }, scratchRoot));
    } finally {
      if (owned) rmSync(scratchRoot, { recursive: true, force: true });
    }
  }

  const rules = packs.flatMap((pack) => pack.rules);
  const passed = rules.filter((rule) => rule.state === 'pass').length;
  const annotationReports = packs.flatMap((pack) => (pack.annotations ? [pack.annotations] : []));
  const annotationChecks = annotationReports.flatMap((report) => report.checks);
  const annotationFixes = annotationReports.flatMap((report) => report.fixes);
  const annotationProblems = annotationReports.flatMap((report) => report.problems);
  const annotationFailed =
    annotationChecks.filter((check) => check.state === 'missing' || check.state === 'unexpected').length +
    annotationFixes.filter((fix) => fix.state !== 'pass').length +
    annotationProblems.length;
  const annotationNotRun = annotationReports.some((report) => report.engine.status === 'not-run');
  const measured =
    packs.some((pack) => pack.engine.status === 'ok') ||
    annotationReports.some((report) => report.engine.status === 'ok');
  const failed =
    problems.length > 0 ||
    packs.some((pack) => pack.problems.length > 0) ||
    rules.some((rule) => rule.state !== 'pass') ||
    annotationFailed > 0 ||
    annotationNotRun;
  // A pack that is wrong is something to fix, and the engine answering it is
  // not required for that: zero rules, no fixtures and a missing header are all
  // faults the run can see without measuring anything.
  const structural =
    packs.some(
      (pack) =>
        pack.problems.length > 0 || pack.rules.some((rule) => rule.state !== 'pass' && rule.state !== 'unmeasured')
    ) || annotationFailed > 0;

  // `not-run` is not a gentler `failed`: it says nothing was measured, so no
  // pack's rules were tested at all, and a reader must not read it as a pass.
  const status: RulesReport['status'] = !failed
    ? 'passed'
    : packs.length === 0 || (!measured && !structural)
      ? 'not-run'
      : 'failed';
  const version = packs.find((pack) => pack.engine.version !== undefined)?.engine.version ?? null;

  return {
    status,
    root,
    engine: { binary: options.binary, version },
    packs,
    notTested: notTested.map((entry) => ({ file: shown(entry.file, root), format: entry.format })),
    problems,
    totals: {
      packs: packs.length,
      rules: rules.length,
      passed,
      percent: rules.length === 0 ? 0 : Math.round((1000 * passed) / rules.length) / 10,
      measured,
      unmeasured: rules.filter((rule) => rule.state === 'unmeasured').length,
      annotations: {
        files: annotationReports.reduce((total, report) => total + report.files.length, 0),
        checks: annotationChecks.length,
        passed: annotationChecks.filter((check) => check.state === 'pass').length,
        failed: annotationChecks.filter((check) => check.state === 'missing' || check.state === 'unexpected').length,
        todo: annotationChecks.filter((check) => check.state === 'todo').length,
        fixes: annotationFixes.length,
        fixesPassed: annotationFixes.filter((fix) => fix.state === 'pass').length,
      },
    },
  };
}
