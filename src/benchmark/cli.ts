/**
 * `arniko benchmark` — score the corpus and publish the numbers.
 *
 * Kept out of `src/cli.ts` beyond one dispatch line, the way `arniko graph` is,
 * so the command has a place for its own usage text and exit codes.
 *
 *   arniko benchmark [--corpus <dir>] [--rules <dir>] [--output <file>]
 *                    [--report <file>] [--baseline <file>] [--only <category>]
 *                    [--jobs <n>] [--format json|table] [--no-graph] [--keep]
 *
 * Exit: 0 scored, 1 a detection the baseline had is gone, 2 the corpus or the
 * run could not be scored.
 */

import { existsSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { CorpusError, lostDetections, runBenchmark } from './run.js';
import { renderReport, renderSuiteReport } from './report.js';
import { toSarif } from './sarif.js';
import {
  FREEZE_SCHEMA,
  displayPath,
  runFreeze,
  writeFreezeBoard,
  writeFreezeJson,
  type FreezeDocument,
} from './freeze.js';
import { SuiteError, runSuite, type SuiteResult } from './suiteRun.js';
import { idsIn, loadSuite, suiteDirectory, type RuleConfiguration, type SuiteDescriptor } from './suite.js';
import { canonicalJsonPretty } from '../contract/canonical.js';
import type { BenchmarkResult, Detection } from './types.js';

interface Flags {
  [key: string]: string | boolean;
}

/**
 * Every flag `arniko benchmark` accepts.
 *
 * The parser takes any `--key`, which means `--corpuss corpus/` scores the
 * default corpus and reports success. An unrecognised flag is refused before a
 * run starts.
 */
/** Every option `arniko benchmark` accepts, so a page can be checked against it. */
export const BENCHMARK_FLAGS = new Set([
  'all-configurations',
  'allow-incomparable',
  'allow-partial',
  'baseline',
  'board',
  'cache',
  'configuration',
  'corpus',
  'format',
  'freeze',
  'from',
  'from-dir',
  'help',
  'html',
  'jobs',
  'keep',
  'list-suites',
  'no-graph',
  'only',
  'output',
  'output-dir',
  'report',
  'rules',
  'sample',
  'seed',
  'suite',
  'target',
  'token-price',
  'verify',
  'verify-limit',
]);

function unknown(flags: Flags): string[] {
  return Object.keys(flags)
    .filter((key) => !BENCHMARK_FLAGS.has(key))
    .map((key) => `--${key}`);
}

function parse(argv: string[]): { flags: Flags } {
  const flags: Flags = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg) continue;
    if (!arg.startsWith('--')) continue;
    const eq = arg.indexOf('=');
    if (eq > 0) {
      flags[arg.slice(2, eq)] = arg.slice(eq + 1);
      continue;
    }
    const key = arg.slice(2);
    const next = argv[i + 1];
    if (next && !next.startsWith('--')) {
      flags[key] = next;
      i += 1;
    } else {
      flags[key] = true;
    }
  }
  return { flags };
}

function str(value: string | boolean | undefined): string | undefined {
  return typeof value === 'string' ? value : undefined;
}

function percent(value: number | null): string {
  return value === null ? '—' : `${(value * 100).toFixed(1)}%`;
}

function table(result: BenchmarkResult): string {
  const pad = (text: string, width: number) => text.padEnd(width);
  const rows: string[] = [];
  const width = Math.max(13, ...result.scanners.map((scanner) => scanner.scanner.length));
  const line = (name: string, detection: Detection) =>
    `${pad(name, width)}  ${String(detection.caught).padStart(3)}/${String(detection.expected).padEnd(3)} ${percent(detection.recall).padStart(6)}  ${percent(
      detection.precision,
    ).padStart(6)}  ${String(detection.missed).padStart(3)}  ${percent(detection.unknown_rate).padStart(6)}`;
  rows.push(`${pad('SCANNER', width)}  RECALL      PRECISION  FN   UNKNOWN`);
  rows.push(`${'-'.repeat(width)}  ---------   --------  ---  -------`);
  for (const scanner of result.scanners) rows.push(line(scanner.scanner, scanner));
  rows.push(line('all scanners', result.overall));
  rows.push(line('arniko', result.product));
  const state = result.states;
  const verdicts = [
    ['exploitable', state.exploitable],
    ['reachable', state.reachable],
    ['present', state.present],
    ['unknown', state.unknown],
    ['other', state.other],
  ] as const;
  rows.push('');
  rows.push(
    `states on ${state.judged} reachable cases: ${verdicts.map(([name, count]) => `${name} ${count}`).join(' · ')}`,
  );
  rows.push(`false negatives: ${result.false_negatives.length}   excluded trees: ${result.exclusions.length}`);
  return rows.join('\n');
}

/**
 * The rule roots a `--rules` argument names, as absolute paths.
 *
 * Blanks are dropped before they are resolved, because `resolve('')` is the
 * working directory: a trailing comma would add the repository root as a third
 * `--config` and the run would still write a file that named four packs. Each
 * remaining entry becomes one root, which the adapter passes as its own
 * `--config`, the same way the product loads a pack.
 */
export function parseRuleRoots(argument: string): string[] {
  return argument
    .split(',')
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0)
    .map((entry) => resolve(entry));
}

export async function handleBenchmarkCommand(argv: string[]): Promise<number> {
  const { flags } = parse(argv);
  const rejected = unknown(flags);
  if (rejected.length > 0) {
    for (const flag of rejected) console.error(`arniko benchmark: unknown option '${flag}'`);
    console.error(`Known options: ${[...BENCHMARK_FLAGS].map((key) => `--${key}`).join(', ')}`);
    return 2;
  }
  if (flags['help']) {
    process.stdout.write(usage());
    return 0;
  }

  if (flags['list-suites']) {
    const directory = suiteDirectory(resolve(str(flags['corpus']) ?? 'benchmark/corpus'));
    const ids = idsIn(directory);
    process.stdout.write(`${ids.length === 0 ? `no suite descriptors in ${directory}` : ids.join('\n')}\n`);
    return ids.length === 0 ? 2 : 0;
  }

  // A freeze is the run plus its provenance and a board. It is a separate verb
  // because it writes two artifacts an ordinary run does not, and because a
  // baseline that disagrees must refuse the board rather than print a table.
  if (argv[0] === 'freeze' || flags['freeze'] === true) return handleFreeze(flags);

  // An external suite: one scan of one tree, scored against the suite's own
  // labels. A suite with its own scorer is re-rendered from its results the same
  // way the corpus is, so a published number can be rebuilt without rescanning.
  const suiteId = str(flags['suite']);
  if (suiteId && suiteId !== 'corpus') return handleSuite(suiteId, flags);

  // Re-render a report from a results file, without scanning anything: the
  // document is the source, and a report can always be rebuilt from it.
  const from = str(flags['from']);
  if (from) {
    const result = JSON.parse(readFileSync(resolve(from), 'utf8')) as BenchmarkResult;
    const report = str(flags['report']);
    if (!report) {
      process.stdout.write(renderReport(result));
      return 0;
    }
    mkdirSync(dirname(resolve(report)), { recursive: true });
    writeFileSync(resolve(report), renderReport(result));
    process.stdout.write(`report written to ${report}\n`);
    return 0;
  }

  const corpus = resolve(str(flags['corpus']) ?? 'benchmark/corpus');
  // One or more packs, comma-separated. A suite can be measured against the
  // rule plan a default install applies — `--rules rules/first-party,rules/python-web`
  // — which is the only way to publish a number a user can reproduce, because
  // the product loads each pack as its own `--config` and a directory holding
  // both is a different load the engine may resolve differently.
  const rulePacks = parseRuleRoots(str(flags['rules']) ?? `${corpus}/../rules`);
  const output = str(flags['output']);
  const report = str(flags['report']);
  const baseline = str(flags['baseline']);
  const only = str(flags['only'])?.split(',').map((category) => category.trim());
  const jobs = Number(str(flags['jobs']) ?? '2');
  const graph: 'on' | 'off' = flags['no-graph'] ? 'off' : 'on';

  if (!existsSync(corpus)) {
    process.stderr.write(`no corpus at ${corpus}; pass --corpus <dir>\n`);
    return 2;
  }
  const missingPack = rulePacks.find((entry) => !existsSync(entry));
  if (rulePacks.length === 0 || missingPack) {
    process.stderr.write(
      `no rule pack at ${missingPack ?? '(none given)'}; opengrep would have nothing to apply, so pass --rules <dir>[,<dir>]\n`,
    );
    return 2;
  }

  let result: BenchmarkResult;
  try {
    if (rulePacks.length > 1 && !str(flags['suite'])) {
      process.stderr.write(
        `the corpus benchmark takes one rule pack; ${rulePacks.length} were given. A suite measures several, each as its own --config.\n`,
      );
      return 2;
    }
    result = await runBenchmark({
      corpus,
      rules: rulePacks[0] as string,
      graph,
      jobs: Number.isFinite(jobs) && jobs > 0 ? jobs : 2,
      ...(only ? { only } : {}),
      ...(flags['keep'] ? { keep: true } : {}),
      onProgress: (done, total, label) => {
        if (flags['format'] === 'json') process.stderr.write(`\r${done}/${total} ${label}`.padEnd(60));
      },
    });
  } catch (error) {
    if (error instanceof CorpusError) {
      process.stderr.write(`the corpus cannot be scored:\n${error.problems.map((problem) => `  ${problem}`).join('\n')}\n`);
      return 2;
    }
    throw error;
  }
  if (flags['format'] === 'json') process.stderr.write('\n');

  if (output) {
    mkdirSync(dirname(resolve(output)), { recursive: true });
    // The same record the suite path writes: the numbers, the labels and the
    // false negatives, with the per-finding array replaced by its count, so the
    // file a page names is the file this command wrote. `--format json` still
    // prints the whole document.
    const { findings, ...record } = result;
    writeFileSync(resolve(output), `${canonicalJsonPretty({ ...record, findingsOmitted: findings.length })}\n`);
  }
  if (report) {
    mkdirSync(dirname(resolve(report)), { recursive: true });
    writeFileSync(resolve(report), renderReport(result));
  }

  if (flags['format'] === 'json') {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  } else {
    process.stdout.write(`${table(result)}\n`);
    if (output) process.stdout.write(`results written to ${output}\n`);
    if (report) process.stdout.write(`report written to ${report}\n`);
    for (const miss of result.false_negatives.slice(0, 10)) {
      process.stdout.write(`missed: ${miss.case} — expected from ${miss.scanner}: ${miss.detail}\n`);
    }
    if (result.false_negatives.length > 10) {
      process.stdout.write(`… ${result.false_negatives.length - 10} more in the report\n`);
    }
  }

  if (baseline) {
    const previous = JSON.parse(readFileSync(resolve(baseline), 'utf8')) as BenchmarkResult;
    const lost = lostDetections(previous, result);
    if (lost.length > 0) {
      process.stderr.write(`\n${lost.length} detection(s) the baseline had are gone:\n`);
      for (const miss of lost) process.stderr.write(`  ${miss.case} — ${miss.scanner}\n`);
      return 1;
    }
    process.stderr.write('baseline: nothing that was caught before is missing\n');
  }

  return 0;
}

function suiteTable(result: SuiteResult): string {
  const percent = (value: number | null) => (value === null ? '—' : `${(value * 100).toFixed(1)}%`);
  const rows: string[] = [];
  rows.push(`${result.suite.title} ${result.suite.version} — ${result.suite.digest}`);
  rows.push(
    `cases ${result.completeness.labelled} labelled · ${result.completeness.scored} scored · ${result.completeness.excluded} excluded · ${result.completeness.unscored} unscored`,
  );
  rows.push('');
  rows.push(`TP ${result.standard.tp}  FN ${result.standard.fn}  TN ${result.standard.tn}  FP ${result.standard.fp}  unlabelled ${result.standard.unlabelled}`);
  rows.push(
    `TPR ${percent(result.standard.tpr)}  FPR ${percent(result.standard.fpr)}  precision ${percent(result.standard.precision)}  score ${percent(
      result.standard.score,
    )}`,
  );
  rows.push(
    `by file only: TPR ${percent(result.standardByFile.tpr)}  FPR ${percent(result.standardByFile.fpr)}  score ${percent(result.standardByFile.score)}`,
  );
  rows.push('');
  rows.push('');
  rows.push(`detection   ${result.standard.tp}/${result.standard.tp + result.standard.fn} positives seen, ${result.standard.fp} safe cases flagged`);
  rows.push(
    `claims      ${percent(result.claims.accuracy)} accurate (${result.claims.confirmed}/${result.claims.asserted}) · over-claim ${percent(
      result.claims.overclaimRate,
    )} · false denials ${result.claims.falseDenial} · unclaimed ${result.claims.unclaimed}`,
  );
  rows.push(`evidence    ${percent(result.evidence.evidenceCaseRate)} on caught cases (${result.evidence.evidenceCases}) · proof rate ${percent(result.evidence.proofRate)}`);
  if (result.proof) {
    rows.push(
      `proofs      attempted ${result.proof.attempted}${result.proof.capped ? ` of ${result.proof.reachableFindings}` : ''} · proven ${result.proof.proven} · refuted ${result.proof.refuted} · inconclusive ${result.proof.inconclusive}`,
    );
  } else {
    rows.push('proofs      not attempted (pass --verify)');
  }
  rows.push(
    `ambiguity   ${result.ambiguous.pairs} (file, state) pair(s) holding both a right and a wrong finding, across ${result.ambiguous.files} file(s)`,
  );
  rows.push(`states ${Object.entries(result.evidence.byState).map(([state, count]) => `${state} ${count}`).join(' · ')}`);
  if (!result.comparable) rows.push('comparable: false — the run excluded cases');
  return rows.join('\n');
}

/** One token of a reproducing command, quoted only when a shell would split it. */
function shellToken(value: string): string {
  return /^[A-Za-z0-9_./:=@+-]+$/.test(value) ? value : `'${value.replace(/'/g, `'\\''`)}'`;
}

/**
 * The command a reader types to rebuild this freeze.
 *
 * Output paths are deliberately absent: they do not change a number, and two
 * runs that write to different files are the same measurement. Everything that
 * does change the answer — the corpus, the pack, the category filter, the graph
 * and the pool size — is here, because this string is part of the comparability
 * fingerprint.
 */
function freezeCommand(
  corpus: string,
  rules: string,
  only: string[] | undefined,
  graph: 'on' | 'off',
  jobs: number,
): string {
  const parts = [
    'arniko',
    'benchmark',
    'freeze',
    '--corpus',
    displayPath(corpus),
    '--rules',
    displayPath(rules),
  ];
  if (only && only.length > 0) parts.push('--only', only.join(','));
  if (graph === 'off') parts.push('--no-graph');
  if (jobs !== 2) parts.push('--jobs', String(jobs));
  return parts.map(shellToken).join(' ');
}

function freezeTable(document: FreezeDocument): string {
  const percent = (value: number | null) => (value === null ? '—' : `${(value * 100).toFixed(1)}%`);
  const cost = document.costPerReview;
  const rows: string[] = [];
  rows.push(`freeze ${document.digest}`);
  rows.push(`corpus ${document.corpus.digest} (content ${document.corpus.contentDigest})`);
  rows.push(`engine ${document.engine.version} · ${document.git.commit ?? 'no commit'} · ${document.generatedAt}`);
  rows.push(
    `cases ${document.aggregates.cases} · caught ${document.aggregates.caught}/${document.aggregates.expected} · recall ${percent(
      document.aggregates.recall,
    )} · precision ${percent(document.aggregates.precision)}`,
  );
  rows.push(
    `false negatives ${document.aggregates.falseNegatives} · false positives ${document.aggregates.falsePositives} · unknown ${document.aggregates.unknownFindings} · excluded ${document.aggregates.excluded}`,
  );
  rows.push(
    `cost per review ${
      cost.status === 'unknown'
        ? `unknown (${cost.reason ?? 'no reason'})`
        : `${cost.cpuSecondsPerReview?.low}–${cost.cpuSecondsPerReview?.high} CPU s, ${cost.modelTokensPerReview?.low}–${cost.modelTokensPerReview?.high} tokens${
            cost.usdPerReview === null ? '' : `, $${cost.usdPerReview.low}–$${cost.usdPerReview.high}`
          }`
    }`,
  );
  rows.push(
    document.comparability.comparable === null
      ? 'comparable: no baseline supplied'
      : document.comparability.comparable
        ? `comparable: yes (${document.comparability.baseline ?? 'baseline'})`
        : `comparable: false — ${document.comparability.differences.join('; ')}`,
  );
  return rows.join('\n');
}

function readFreezeBaseline(path: string): FreezeDocument {
  const document = JSON.parse(readFileSync(path, 'utf8')) as { schema?: unknown };
  if (document.schema !== FREEZE_SCHEMA) {
    throw new Error(`${path} is a '${String(document.schema ?? 'unversioned')}' document, not ${FREEZE_SCHEMA}`);
  }
  return document as FreezeDocument;
}

async function handleFreeze(flags: Flags): Promise<number> {
  const corpus = resolve(str(flags['corpus']) ?? 'benchmark/corpus');
  if (!existsSync(corpus)) {
    process.stderr.write(`no corpus at ${corpus}; pass --corpus <dir>\n`);
    return 2;
  }

  const ruleRoots = parseRuleRoots(str(flags['rules']) ?? `${corpus}/../rules`);
  const missingPack = ruleRoots.find((entry) => !existsSync(entry));
  if (ruleRoots.length === 0 || missingPack) {
    process.stderr.write(
      `no rule pack at ${missingPack ?? '(none given)'}; opengrep would have nothing to apply, so pass --rules <dir>\n`,
    );
    return 2;
  }
  if (ruleRoots.length > 1) {
    process.stderr.write(
      `the corpus benchmark takes one rule pack; ${ruleRoots.length} were given. A freeze of a corpus is one measurement.\n`,
    );
    return 2;
  }

  const baselinePath = str(flags['baseline']);
  let baseline: FreezeDocument | null = null;
  if (baselinePath) {
    const path = resolve(baselinePath);
    if (!existsSync(path)) {
      process.stderr.write(`no baseline freeze at ${path}\n`);
      return 2;
    }
    try {
      baseline = readFreezeBaseline(path);
    } catch (error) {
      process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
      return 2;
    }
  }

  const only = str(flags['only'])
    ?.split(',')
    .map((category) => category.trim())
    .filter((category) => category !== '');
  const jobs = Number(str(flags['jobs']) ?? '2');
  const graph: 'on' | 'off' = flags['no-graph'] ? 'off' : 'on';
  const tokenPriceRaw = str(flags['token-price']);
  const tokenPrice = tokenPriceRaw === undefined ? null : Number(tokenPriceRaw);
  if (tokenPrice !== null && !Number.isFinite(tokenPrice)) {
    process.stderr.write(`--token-price must be a number, not '${tokenPriceRaw}'\n`);
    return 2;
  }

  const rulePack = ruleRoots[0];
  if (rulePack === undefined) {
    process.stderr.write('no rule pack was named\n');
    return 2;
  }

  let document: FreezeDocument;
  try {
    document = await runFreeze({
      corpus,
      rules: rulePack,
      graph,
      jobs: Number.isFinite(jobs) && jobs > 0 ? jobs : 2,
      ...(only && only.length > 0 ? { only } : {}),
      ...(flags['keep'] ? { keep: true } : {}),
      command: freezeCommand(corpus, rulePack, only, graph, Number.isFinite(jobs) && jobs > 0 ? jobs : 2),
      ...(baseline ? { baseline } : {}),
      ...(baselinePath ? { baselinePath } : {}),
      ...(tokenPrice !== null ? { tokenPricePerMillion: tokenPrice } : {}),
    });
  } catch (error) {
    if (error instanceof CorpusError) {
      process.stderr.write(`the corpus cannot be scored:\n${error.problems.map((problem) => `  ${problem}`).join('\n')}\n`);
      return 2;
    }
    throw error;
  }

  const output = str(flags['output']) ?? 'benchmark/results/freeze/freeze.json';
  const html = str(flags['html']) ?? str(flags['board']) ?? 'benchmark/results/freeze/index.html';
  const jsonPath = writeFreezeJson(document, output);

  // A board is a publication. A run comparable to nothing is not a row in one,
  // so the JSON (the record of what happened) is written and the board is not,
  // until the caller says that is what they meant.
  if (document.comparability.comparable === false && !flags['allow-incomparable']) {
    process.stderr.write(
      `the run is not comparable to ${document.comparability.baseline ?? 'the baseline'}:\n${document.comparability.differences
        .map((difference) => `  ${difference}`)
        .join('\n')}\nno board was written. Fix the difference, or pass --allow-incomparable to publish the board marked not comparable.\n`,
    );
    process.stderr.write(`freeze written to ${jsonPath}\n`);
    return 2;
  }

  const htmlPath = writeFreezeBoard(document, html);
  if (flags['format'] === 'json') {
    process.stdout.write(`${canonicalJsonPretty(document)}\n`);
  } else {
    process.stdout.write(`${freezeTable(document)}\n`);
    process.stdout.write(`freeze written to ${jsonPath}\n`);
    process.stdout.write(`board written to ${htmlPath}\n`);
  }
  return 0;
}


/**
 * Where a suite's per-configuration result documents live.
 *
 * One file per configuration, named by its id, so a row in the report points at
 * a document that can be read back without rerunning the suite.
 */
function resultsDirectory(flags: Flags, suiteId: string): string {
  return resolve(str(flags['output-dir']) ?? `benchmark/results/${suiteId}`);
}

/**
 * One configuration's result, as the record that goes in the repository.
 *
 * The per-finding array is left out and its length recorded instead. Nine
 * megabytes of findings would make every regeneration a diff nobody can review,
 * and nothing that quotes a number reads them; the full document is one
 * `--output` away. A document that dropped them silently would read as a run
 * that found nothing, so the count is written beside the omission.
 */
function writeSuiteResult(directory: string, result: SuiteResult): string {
  mkdirSync(directory, { recursive: true });
  const path = resolve(directory, `${result.configuration.id}.json`);
  const { findings, ...record } = result;
  writeFileSync(path, `${canonicalJsonPretty({ ...record, findingsOmitted: findings.length })}\n`);
  return path;
}

/**
 * The committed results for every configuration a descriptor publishes.
 *
 * A missing file is an error rather than a shorter table: a report that
 * silently drops the row it cannot find publishes a suite as if that
 * configuration had never been measured.
 */
/** The `rules.source` a configuration's document must carry, as the run records it. */
function sourceFor(configuration: RuleConfiguration): string {
  const rules = configuration.rules;
  if (rules.kind === 'registry') return `registry:${rules.locator}`;
  const packs = (rules.extra ?? []).map((pack) => `+pack:${pack.id}@${pack.version}`).join('');
  if (rules.kind === 'git') return `gitsha:${rules.commit}${packs}`;
  return `path:${rules.path}${packs}`;
}

function readSuiteResults(directory: string, descriptor: SuiteDescriptor): { results: SuiteResult[]; missing: string[] } {
  const results: SuiteResult[] = [];
  const missing: string[] = [];
  const digests = new Set<string>();
  for (const configuration of descriptor.configurations) {
    const path = resolve(directory, `${configuration.id}.json`);
    if (!existsSync(path)) {
      missing.push(configuration.id);
      continue;
    }
    let document: SuiteResult;
    try {
      document = JSON.parse(readFileSync(path, 'utf8')) as SuiteResult;
    } catch (error) {
      throw new SuiteError([`${path} is not valid JSON: ${error instanceof Error ? error.message : String(error)}`]);
    }
    // A document filed under one configuration's name and produced by another is
    // the defect this whole page exists to prevent: a number beside the wrong
    // pack. The three facts that must agree with the descriptor are checked here,
    // where the page is rendered, and not left to a reader to notice.
    if (document.configuration?.id !== configuration.id) {
      throw new SuiteError([
        `${path} is filed as configuration '${configuration.id}' but records '${document.configuration?.id ?? 'none'}'`,
      ]);
    }
    if (document.suite?.id !== descriptor.id) {
      throw new SuiteError([`${path} records suite '${document.suite?.id ?? 'none'}', not '${descriptor.id}'`]);
    }
    if (document.configuration.rules?.source !== sourceFor(configuration)) {
      throw new SuiteError([
        `${path} records rule source '${document.configuration.rules?.source ?? 'none'}' but configuration '${configuration.id}' names '${sourceFor(configuration)}'; the page would print a commit that did not run`,
      ]);
    }
    digests.add(document.suite.digest);
    results.push(document);
  }
  if (digests.size > 1) {
    throw new SuiteError([
      `the documents in ${directory} scored ${digests.size} different trees (${[...digests].join(', ')}); rows over different trees are not comparable and a table that prints them together says they are`,
    ]);
  }
  return { results, missing };
}

/** One line per configuration, for a terminal, in the order the report prints. */
function configurationLines(results: SuiteResult[]): string {
  const pct = (value: number | null) => (value === null ? '—' : `${(value * 100).toFixed(1)}%`);
  const lines = ['configuration                      TPR(CWE)  FPR(CWE)   score   TPR(file)  FPR(file)'];
  for (const result of results) {
    lines.push(
      `${result.configuration.id.padEnd(32)} ${pct(result.standard.tpr).padStart(8)} ${pct(result.standard.fpr).padStart(9)} ${pct(result.standard.score).padStart(7)} ${pct(
        result.standardByFile.tpr,
      ).padStart(10)} ${pct(result.standardByFile.fpr).padStart(9)}${result.configuration.shipped ? '  <- the product' : ''}`,
    );
  }
  return lines.join('\n');
}

async function handleSuite(id: string, flags: Flags): Promise<number> {
  const directory = suiteDirectory(resolve(str(flags['corpus']) ?? 'benchmark/corpus'));

  const fromDir = str(flags['from-dir']);
  if (fromDir) {
    const loaded = loadSuite(directory, id);
    if (!loaded.descriptor) {
      process.stderr.write(`suite '${id}' cannot be read:\n${loaded.problems.map((problem) => `  ${problem}`).join('\n')}\n`);
      return 3;
    }
    let read: ReturnType<typeof readSuiteResults>;
    try {
      read = readSuiteResults(resolve(fromDir), loaded.descriptor);
    } catch (error) {
      if (error instanceof SuiteError) {
        process.stderr.write(`the result documents in ${fromDir} cannot be rendered:\n${error.problems.map((problem) => `  ${problem}`).join('\n')}\n`);
        return 3;
      }
      throw error;
    }
    const { results, missing } = read;
    if (missing.length > 0) {
      process.stderr.write(
        `no result document for ${missing.join(', ')} in ${fromDir}; a report is rendered from every configuration a descriptor publishes, so a missing one is a refusal rather than a shorter table\n`,
      );
      return 3;
    }
    const document = renderSuiteReport(results);
    const report = str(flags['report']);
    if (!report) {
      process.stdout.write(document);
      return 0;
    }
    mkdirSync(dirname(resolve(report)), { recursive: true });
    writeFileSync(resolve(report), document);
    process.stdout.write(`report written to ${report}\n`);
    return 0;
  }

  const from = str(flags['from']);
  if (from) {
    const result = JSON.parse(readFileSync(resolve(from), 'utf8')) as SuiteResult;
    const document = renderSuiteReport([result]);
    const report = str(flags['report']);
    if (!report) {
      process.stdout.write(document);
      return 0;
    }
    mkdirSync(dirname(resolve(report)), { recursive: true });
    writeFileSync(resolve(report), document);
    process.stdout.write(`report written to ${report}\n`);
    return 0;
  }

  const loaded = loadSuite(directory, id);
  if (!loaded.descriptor) {
    process.stderr.write(`suite '${id}' cannot be run:\n${loaded.problems.map((problem) => `  ${problem}`).join('\n')}\n`);
    return 3;
  }
  const descriptor = loaded.descriptor;

  const suitePacks = str(flags['rules']) ? parseRuleRoots(str(flags['rules']) as string) : [];
  const missingPack = suitePacks.find((entry) => !existsSync(entry));
  if (missingPack) {
    process.stderr.write(`no rule pack at ${missingPack}; opengrep would have nothing to apply, so pass --rules <dir>[,<dir>]\n`);
    return 2;
  }

  const sampleSize = Number(str(flags['sample']) ?? '0');
  const seed = Number(str(flags['seed']) ?? '1');
  const verify = flags['verify'] ? { limit: Number(str(flags['verify-limit']) ?? '250') } : undefined;

  const runOne = async (configurationId: string, onProgress: (stage: string, detail: string) => void): Promise<SuiteResult> =>
    runSuite({
      descriptor,
      configuration: configurationId,
      graph: flags['no-graph'] ? 'off' : 'on',
      ...(str(flags['cache']) ? { cache: resolve(str(flags['cache']) as string) } : {}),
      ...(str(flags['target']) ? { target: resolve(str(flags['target']) as string) } : {}),
      ...(suitePacks.length > 0 ? { rules: suitePacks.join(',') } : {}),
      ...(Number.isFinite(sampleSize) && sampleSize > 0 ? { sample: { n: sampleSize, seed: Number.isFinite(seed) ? seed : 1 } } : {}),
      // One server per tree means one boot for the whole prefix, so the default
      // cap is set where a suite's reachable set usually fits inside it. It is
      // still a cap, and the run publishes `capped` when it bites.
      ...(verify ? { verify } : {}),
      onProgress,
    });

  const formatting = str(flags['format']) ?? 'table';
  const progressInto = (label: string) => (stage: string, detail: string) => {
    if (!flags['format']) return;
    process.stderr.write(`\r${label.padEnd(28)} ${stage.padEnd(12)} ${detail}`.padEnd(110));
  };

  const outputs: string[] = [];
  const results: SuiteResult[] = [];

  if (flags['all-configurations']) {
    const into = resultsDirectory(flags, descriptor.id);
    for (const configuration of descriptor.configurations) {
      if (flags['format'] !== 'json') process.stderr.write(`${configuration.id}: ${configuration.label}\n`);
      let result: SuiteResult;
      try {
        result = await runOne(configuration.id, progressInto(configuration.id));
      } catch (error) {
        if (error instanceof SuiteError) {
          process.stderr.write(
            `suite '${id}' configuration '${configuration.id}' could not be materialised or scored:\n${error.problems.map((problem) => `  ${problem}`).join('\n')}\n`,
          );
          return 3;
        }
        throw error;
      }
      if (flags['format'] !== 'json') process.stderr.write('\n');
      outputs.push(writeSuiteResult(into, result));
      results.push(result);
    }
  } else {
    const requested = str(flags['configuration']);
    let result: SuiteResult;
    try {
      result = await runOne(requested ?? descriptor.configurations[0]!.id, progressInto(requested ?? descriptor.configurations[0]!.id));
    } catch (error) {
      if (error instanceof SuiteError) {
        process.stderr.write(`suite '${id}' could not be materialised or scored:\n${error.problems.map((problem) => `  ${problem}`).join('\n')}\n`);
        return 3;
      }
      throw error;
    }
    if (flags['format'] === 'json') process.stderr.write('\n');
    results.push(result);
    const output = str(flags['output']);
    if (output) {
      mkdirSync(dirname(resolve(output)), { recursive: true });
      writeFileSync(resolve(output), `${canonicalJsonPretty(result)}\n`);
      outputs.push(resolve(output));
    }
  }
  if (flags['format'] === 'json') process.stderr.write('\n');

  // A page is a publication. A run that excluded cases is not a score, so the
  // page is not written until the caller has said that is what they want; the
  // per-configuration documents are already written, because they are the record
  // of what happened and a refusal is no reason to lose it.
  const partial = results.filter((result) => !result.comparable);
  if (partial.length > 0 && !flags['allow-partial']) {
    process.stderr.write(
      `${partial.map((result) => result.configuration.id).join(', ')} excluded case(s), so ${partial.length === 1 ? 'that run is' : 'those runs are'} not a score; no page was written. Fix the scan, or pass --allow-partial to publish ${partial.length === 1 ? 'it' : 'them'} marked as not a score.\n`,
    );
    for (const output of outputs) process.stderr.write(`results written to ${output}\n`);
    return 2;
  }

  const report = str(flags['report']);
  if (report) {
    mkdirSync(dirname(resolve(report)), { recursive: true });
    writeFileSync(resolve(report), renderSuiteReport(results));
  }

  const headline = results.find((result) => result.configuration.shipped) ?? results[0]!;
  if (formatting === 'sarif') {
    if (outputs.length === 0) process.stdout.write(`${JSON.stringify(toSarif(headline), null, 2)}\n`);
  } else if (formatting === 'json') {
    if (outputs.length === 0) process.stdout.write(`${canonicalJsonPretty(results.length === 1 ? headline : results)}\n`);
  } else {
    process.stdout.write(`${results.length === 1 ? suiteTable(headline) : configurationLines(results)}\n`);
    for (const output of outputs) process.stdout.write(`results written to ${output}\n`);
    if (report) process.stdout.write(`report written to ${report}\n`);
  }

  for (const result of results) if (result.failure) process.stderr.write(`${result.configuration.id}: ${result.failure}\n`);
  return 0;
}

function usage(): string {
  return `arniko benchmark — score a fixed corpus, or an external suite, and publish the numbers

USAGE:
  arniko benchmark [options]                     the corpus (see --corpus)
  arniko benchmark freeze [options]              freeze the run and write a JSON document and a static HTML board
  arniko benchmark --suite <id> [options]        an external suite
  arniko benchmark --list-suites                 the suites this checkout knows

OPTIONS:
  --corpus <dir>     Corpus root (default: benchmark/corpus)
  --suite <id>       An external suite: one scan of one tree, scored against the
                     suite's own labels. Descriptors live in benchmark/suites/
  --rules <dir>[,..] Opengrep rule packs, comma-separated and each passed as its
                     own --config, as a default install does; overrides the
                     configuration's own pack (default: <corpus>/../rules, or the
                     configuration's pack)
  --configuration <id>
                     Which of the suite's rule configurations to run. The
                     descriptor lists them; the first is the one a default
                     install runs, and it is the one whose number is Arniko's.
  --all-configurations
                     Run every configuration the descriptor publishes, write one
                     results document per configuration, and render one report
                     with a row for each. This is the command the published
                     benchmark pages are generated by.
  --output-dir <dir> Where --all-configurations writes its per-configuration
                     results (default: benchmark/results/<suite>)
  --output <file>    Write the results JSON (or SARIF with --format sarif); for
                     freeze, the frozen document (default:
                     benchmark/results/freeze/freeze.json)
  --html <file>      freeze only: the static board (default:
                     benchmark/results/freeze/index.html)
  --report <file>    Write the markdown report
  --from <file>      Render the report from a results JSON instead of scanning
  --from-dir <dir>   Re-render the report from a directory of per-configuration
                     results written by --all-configurations
  --baseline <file>  Compare with an earlier results JSON; exit 1 if a case
                     that was caught there is not caught now. For freeze, the
                     earlier frozen document; a run whose corpus, command or
                     engine version differs is refused as not comparable
  --allow-incomparable
                     freeze only: write the board beside a baseline it does not
                     match, marked not comparable
  --token-price <n>  freeze only: USD per million model tokens, to price the
                     cost-per-review estimate
  --only <list>      Only these categories, comma-separated
  --sample <n>       Score a per-category sample of n cases (external suites)
  --seed <n>         The sample's seed, recorded in the result
  --target <dir>     Scan a tree already on disk instead of fetching the suite
  --cache <dir>      Where suites and rule packs are fetched (default: ~/.arniko/suites)
  --verify           Attempt an executable proof for each reachable finding;
                     the four counters and the reason for each verdict land in
                     the result. Nothing here is ever counted as a pass unless
                     the check ran and the effect happened.
  --verify-limit <n> How many reachable findings to attempt (default: 250).
                     A capped set is published as capped, never extrapolated.
                     Python findings in a web handler are attempted by starting
                     the target once and making the request; the rest fall back
                     to a function-level template.
  --allow-partial    Publish a run that excluded cases, marked comparable: false
  --jobs <n>         Trees scanned at once (default: 2)
  --format <type>    json, table or sarif (default: table)
  --no-graph         Score scanner output alone; no state can be reachable
  --keep             Keep the scratch trees

Exit: 0 scored, 1 a baselined detection is gone, 2 cases were excluded from the
run (or the corpus is unusable, or a freeze is not comparable), 3 the suite
could not be materialised.
`;
}
