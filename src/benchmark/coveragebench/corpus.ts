/**
 * Loading the CoverageBench corpus and pinning it with a digest.
 *
 * The corpus is data: `scenarios.json` plus the fixture repositories under
 * `repos/`. Loading refuses a corpus whose expectations cannot be checked —
 * a scenario naming a repository that is not there, a scanner expectation that
 * does not match the requested tools, coverage counts that do not add up, a
 * nothing-completed run that expects exit zero — and reports every problem at
 * once rather than skipping the scenario.
 */

import { createHash } from 'node:crypto';
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { FAILURE_KINDS, SCANNER_STATUSES, SKIP_REASONS, UNANALYSED_REASONS } from '../../contract/types.js';
import { isSourceFile, shouldSkipDir, shouldSkipFile } from '../../graph/languages.js';
import { COVERAGEBENCH_SCHEMA, SHIM_KINDS, type ScenarioCorpus } from './types.js';

export interface LoadedCorpus {
  root: string;
  corpus: ScenarioCorpus;
  digest: string;
}

type Json = Record<string, unknown>;

function isObject(value: unknown): value is Json {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((entry) => typeof entry === 'string');
}

function isNonNegativeInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0;
}

function includes<T extends string>(values: readonly T[], value: unknown): value is T {
  return typeof value === 'string' && (values as readonly string[]).includes(value);
}

/** The fixture's source files, counted the way the scanner's own census counts them. */
function countSourceFiles(dir: string, prefix = ''): number {
  let count = 0;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
    if (entry.isDirectory()) {
      if (!shouldSkipDir(entry.name)) count += countSourceFiles(join(dir, entry.name), rel);
    } else if (entry.isFile() && isSourceFile(rel) && !shouldSkipFile(rel)) {
      count += 1;
    }
  }
  return count;
}

export function loadCorpus(root: string): LoadedCorpus {
  const file = join(root, 'scenarios.json');
  if (!existsSync(file)) throw new Error(`coveragebench: no scenarios.json under ${root}`);
  const parsed = JSON.parse(readFileSync(file, 'utf8')) as unknown;
  const problems: string[] = [];
  if (!isObject(parsed)) throw new Error('coveragebench corpus is not an object');
  if (parsed['schema'] !== COVERAGEBENCH_SCHEMA) {
    problems.push(`schema is ${String(parsed['schema'])}, expected ${COVERAGEBENCH_SCHEMA}`);
  }
  const scenarios = parsed['scenarios'];
  if (!Array.isArray(scenarios) || scenarios.length === 0) {
    problems.push('no scenarios are defined');
  }
  const ids = new Set<string>();
  for (const scenario of Array.isArray(scenarios) ? scenarios : []) {
    const id = isObject(scenario) && typeof scenario['id'] === 'string' ? scenario['id'] : null;
    if (id !== null) {
      if (ids.has(id)) problems.push(`duplicate scenario id '${id}'`);
      ids.add(id);
    }
    validateScenario(root, scenario, problems);
  }
  if (problems.length > 0) {
    throw new Error(
      `coveragebench corpus has ${problems.length} problem${problems.length === 1 ? '' : 's'}:\n- ${problems.join('\n- ')}`
    );
  }
  const corpus = parsed as unknown as ScenarioCorpus;
  return { root, corpus, digest: corpusDigest(root, corpus) };
}

function validateScenario(root: string, value: unknown, problems: string[]): void {
  if (!isObject(value)) {
    problems.push('a scenario is not an object');
    return;
  }
  const id = typeof value['id'] === 'string' && value['id'].length > 0 ? value['id'] : null;
  if (id === null) {
    problems.push('a scenario has no id');
    return;
  }
  const fail = (message: string): void => {
    problems.push(`${id}: ${message}`);
  };
  for (const field of ['title', 'description', 'repo'] as const) {
    if (typeof value[field] !== 'string' || (value[field] as string).length === 0) fail(`${field} is missing`);
  }
  const repoName = typeof value['repo'] === 'string' ? value['repo'] : null;
  const repo = repoName ? join(root, 'repos', repoName) : null;
  if (repo && (!existsSync(repo) || !statSync(repo).isDirectory())) {
    fail(`repo '${repoName}' is not a directory under repos/`);
  }
  const tools = value['tools'];
  if (!isStringArray(tools) || tools.length === 0) {
    fail('no tools are requested');
    return;
  }
  if (new Set(tools).size !== tools.length) fail('tools lists a scanner more than once');
  const shims = value['shims'];
  if (!isObject(shims)) {
    fail('shims is missing');
  } else {
    for (const [tool, kind] of Object.entries(shims)) {
      if (!tools.includes(tool)) fail(`a shim is defined for '${tool}', which is not a requested tool`);
      if (!includes(SHIM_KINDS, kind)) fail(`shim '${tool}' has unknown kind ${JSON.stringify(kind)}`);
    }
  }
  if (value['timeoutMs'] !== undefined && !(typeof value['timeoutMs'] === 'number' && value['timeoutMs'] > 0)) {
    fail('timeoutMs must be a positive number');
  }
  const expect = value['expect'];
  if (!isObject(expect)) {
    fail('expect is missing');
    return;
  }
  const scanners = expect['scanners'];
  const coverage = expect['coverage'];
  const analysis = expect['analysis'];
  if (!isObject(scanners)) {
    fail('expect.scanners is missing');
    return;
  }
  if (!isObject(coverage)) {
    fail('expect.coverage is missing');
    return;
  }
  if (!isObject(analysis)) {
    fail('expect.analysis is missing');
    return;
  }

  const expectedIds = Object.keys(scanners).sort();
  const requested = [...tools].sort();
  if (JSON.stringify(expectedIds) !== JSON.stringify(requested)) {
    fail(`expect.scanners (${expectedIds.join(', ')}) does not match tools (${requested.join(', ')})`);
  }

  const statusCounts = { completed: 0, skipped: 0, failed: 0 };
  for (const [tool, raw] of Object.entries(scanners)) {
    if (!isObject(raw)) {
      fail(`expect.scanners.${tool} is not an object`);
      continue;
    }
    const status = raw['status'];
    if (!includes(SCANNER_STATUSES, status)) {
      fail(
        `expect.scanners.${tool}.status is ${JSON.stringify(status)}, expected one of ${SCANNER_STATUSES.join(', ')}`
      );
      continue;
    }
    statusCounts[status] += 1;
    const skipReason = raw['skipReason'];
    const failureKind = raw['failureKind'];
    if (status === 'skipped') {
      if (!includes(SKIP_REASONS, skipReason)) {
        fail(
          `expect.scanners.${tool}.skipReason is ${JSON.stringify(skipReason)}, expected one of ${SKIP_REASONS.join(', ')}`
        );
      }
      if (failureKind !== undefined && failureKind !== null) {
        fail(`expect.scanners.${tool} is skipped but names failureKind ${JSON.stringify(failureKind)}`);
      }
    } else if (status === 'failed') {
      if (!includes(FAILURE_KINDS, failureKind)) {
        fail(
          `expect.scanners.${tool}.failureKind is ${JSON.stringify(failureKind)}, expected one of ${FAILURE_KINDS.join(', ')}`
        );
      }
      if (skipReason !== undefined && skipReason !== null) {
        fail(`expect.scanners.${tool} failed but names skipReason ${JSON.stringify(skipReason)}`);
      }
    } else {
      if (skipReason !== undefined && skipReason !== null) {
        fail(`expect.scanners.${tool} completed but names skipReason ${JSON.stringify(skipReason)}`);
      }
      if (failureKind !== undefined && failureKind !== null) {
        fail(`expect.scanners.${tool} completed but names failureKind ${JSON.stringify(failureKind)}`);
      }
    }
    if (raw['version'] !== undefined && raw['version'] !== null && typeof raw['version'] !== 'string') {
      fail(`expect.scanners.${tool}.version must be a string or null`);
    }
    if (raw['reasonIncludes'] !== undefined && !isStringArray(raw['reasonIncludes'])) {
      fail(`expect.scanners.${tool}.reasonIncludes must be an array of strings`);
    }
  }

  const counts = {
    requested: coverage['requested'],
    completed: coverage['completed'],
    skipped: coverage['skipped'],
    failed: coverage['failed'],
  };
  for (const [key, count] of Object.entries(counts)) {
    if (!isNonNegativeInteger(count)) fail(`expect.coverage.${key} is not a non-negative integer`);
  }
  if (isNonNegativeInteger(counts.requested) && counts.requested !== tools.length) {
    fail(`coverage.requested is ${counts.requested}, tools.length is ${tools.length}`);
  }
  if (
    isNonNegativeInteger(counts.requested) &&
    isNonNegativeInteger(counts.completed) &&
    isNonNegativeInteger(counts.skipped) &&
    isNonNegativeInteger(counts.failed) &&
    counts.completed + counts.skipped + counts.failed !== counts.requested
  ) {
    fail('coverage counts do not add up to requested');
  }
  if (
    isNonNegativeInteger(counts.completed) &&
    isNonNegativeInteger(counts.skipped) &&
    isNonNegativeInteger(counts.failed) &&
    (counts.completed !== statusCounts.completed ||
      counts.skipped !== statusCounts.skipped ||
      counts.failed !== statusCounts.failed)
  ) {
    fail(
      `coverage counts (${counts.completed} completed, ${counts.skipped} skipped, ${counts.failed} failed) do not match expect.scanners (${statusCounts.completed}, ${statusCounts.skipped}, ${statusCounts.failed})`
    );
  }

  const nothingCompleted = expect['nothingCompleted'];
  if (typeof nothingCompleted !== 'boolean') fail('expect.nothingCompleted must be a boolean');
  const completed = isNonNegativeInteger(counts.completed) ? counts.completed : null;
  if (typeof nothingCompleted === 'boolean' && completed !== null && nothingCompleted !== (completed === 0)) {
    fail(`nothingCompleted is ${nothingCompleted} but coverage.completed is ${completed}`);
  }
  const scanStatus = expect['scanStatus'];
  if (scanStatus !== 'completed' && scanStatus !== 'failed') {
    fail(`expect.scanStatus is ${JSON.stringify(scanStatus)}, expected 'completed' or 'failed'`);
  } else if (typeof nothingCompleted === 'boolean') {
    const expectedStatus = nothingCompleted ? 'failed' : 'completed';
    if (scanStatus !== expectedStatus) {
      fail(`scanStatus is '${scanStatus}', expected '${expectedStatus}' for nothingCompleted=${nothingCompleted}`);
    }
  }
  const findings = expect['findings'];
  if (!isNonNegativeInteger(findings)) fail('expect.findings must be a non-negative integer');
  const exitCode = expect['exitCode'];
  if (!isNonNegativeInteger(exitCode) || exitCode > 3) {
    fail(`expect.exitCode is ${JSON.stringify(exitCode)}, expected 0, 1, 2 or 3`);
  } else if (nothingCompleted === true && exitCode !== 2) {
    fail(`exitCode is ${exitCode}, expected 2 (inconclusive) when nothing completed`);
  } else if (
    nothingCompleted === false &&
    findings === 0 &&
    completed !== null &&
    isNonNegativeInteger(counts.requested)
  ) {
    const expectedExit = completed === counts.requested ? 0 : 2;
    if (exitCode !== expectedExit) {
      fail(
        `exitCode is ${exitCode}, expected ${expectedExit} for ${completed} of ${counts.requested} scanners completed with no findings`
      );
    }
  }

  const coverageLine = expect['coverageLine'];
  if (typeof coverageLine !== 'string' || !coverageLine.startsWith('Coverage: ')) {
    fail('expect.coverageLine must start with "Coverage: "');
  } else if (isNonNegativeInteger(counts.completed) && isNonNegativeInteger(counts.requested)) {
    const sentence = `${counts.completed} of ${counts.requested} scanners completed`;
    if (!coverageLine.includes(sentence)) fail(`expect.coverageLine does not contain "${sentence}"`);
  }
  const headline = expect['headline'];
  if (headline !== null && typeof headline !== 'string') {
    fail('expect.headline must be a string or null');
  } else if (nothingCompleted === true && headline !== null) {
    fail('expect.headline must be null when nothing completed');
  } else if (
    typeof headline === 'string' &&
    isNonNegativeInteger(counts.completed) &&
    isNonNegativeInteger(counts.requested)
  ) {
    const sentence = `${counts.completed} of ${counts.requested} scanners completed`;
    if (!headline.includes(sentence)) fail(`expect.headline does not contain "${sentence}"`);
  }

  const seen = analysis['seen'];
  const indexed = analysis['indexed'];
  const reasons = analysis['reasons'];
  if (!isNonNegativeInteger(seen)) fail('expect.analysis.seen must be a non-negative integer');
  if (!isNonNegativeInteger(indexed)) fail('expect.analysis.indexed must be a non-negative integer');
  if (isNonNegativeInteger(seen) && isNonNegativeInteger(indexed) && indexed > seen) {
    fail(`expect.analysis.indexed (${indexed}) is greater than seen (${seen})`);
  }
  if (!isStringArray(reasons) || reasons.some((reason) => !includes(UNANALYSED_REASONS, reason))) {
    fail(`expect.analysis.reasons must be drawn from ${UNANALYSED_REASONS.join(', ')}`);
  }
  if (repo && repoName && existsSync(repo) && isNonNegativeInteger(seen)) {
    const fixtureFiles = countSourceFiles(repo);
    if (seen !== fixtureFiles) {
      fail(`expect.analysis.seen is ${seen}, but repos/${repoName} holds ${fixtureFiles} source file(s)`);
    }
  }
  if (analysis['lineIncludes'] !== undefined && !isStringArray(analysis['lineIncludes'])) {
    fail('expect.analysis.lineIncludes must be an array of strings');
  }
  for (const field of ['scanErrorIncludes', 'stderrIncludes', 'stderrExcludes', 'gateIncludes'] as const) {
    if (expect[field] !== undefined && !isStringArray(expect[field])) {
      fail(`expect.${field} must be an array of strings`);
    }
  }
  if (!isStringArray(expect['gateIncludes']) || expect['gateIncludes'].length === 0) {
    fail('expect.gateIncludes must name at least one gate sentence');
  }

  const table = value['table'];
  if (table !== undefined) {
    if (!isObject(table)) {
      fail('table must be an object');
    } else {
      if (table['exitCode'] !== exitCode) {
        fail(`table.exitCode is ${JSON.stringify(table['exitCode'])}, expected ${JSON.stringify(exitCode)}`);
      }
      if (!isStringArray(table['includes'])) fail('table.includes must be an array of strings');
      if (!isStringArray(table['excludes'])) fail('table.excludes must be an array of strings');
    }
  }
}

/** A digest over the scenario definitions and every fixture file they name. */
export function corpusDigest(root: string, corpus: ScenarioCorpus): string {
  const hash = createHash('sha256');
  hash.update(readFileSync(join(root, 'scenarios.json')));
  for (const scenario of [...corpus.scenarios].sort((a, b) => a.id.localeCompare(b.id))) {
    const repo = join(root, 'repos', scenario.repo);
    for (const file of listFiles(repo)) {
      hash.update(`\0${scenario.repo}/${file}\0`);
      hash.update(readFileSync(join(repo, file)));
    }
  }
  return `sha256:${hash.digest('hex')}`;
}

function listFiles(dir: string, prefix = ''): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
    if (entry.isDirectory()) out.push(...listFiles(join(dir, entry.name), rel));
    else if (entry.isFile()) out.push(rel);
  }
  return out;
}
