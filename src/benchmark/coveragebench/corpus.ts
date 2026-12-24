/**
 * Loading the CoverageBench corpus and pinning it with a digest.
 *
 * The corpus is data: `scenarios.json` plus the fixture repositories under
 * `repos/`. Loading refuses a corpus whose expectations cannot be checked —
 * a scenario naming a repository that is not there, a scanner expectation that
 * does not match the requested tools, coverage counts that do not add up — and
 * reports every problem at once rather than skipping the scenario.
 */

import { createHash } from 'node:crypto';
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { COVERAGEBENCH_SCHEMA, type ScenarioCorpus } from './types.js';

export interface LoadedCorpus {
  root: string;
  corpus: ScenarioCorpus;
  digest: string;
}

export function loadCorpus(root: string): LoadedCorpus {
  const file = join(root, 'scenarios.json');
  if (!existsSync(file)) throw new Error(`coveragebench: no scenarios.json under ${root}`);
  const parsed = JSON.parse(readFileSync(file, 'utf8')) as ScenarioCorpus;
  const problems: string[] = [];
  if (parsed.schema !== COVERAGEBENCH_SCHEMA) {
    problems.push(`schema is ${String(parsed.schema)}, expected ${COVERAGEBENCH_SCHEMA}`);
  }
  if (!Array.isArray(parsed.scenarios) || parsed.scenarios.length === 0) {
    problems.push('no scenarios are defined');
  }
  const ids = new Set<string>();
  for (const scenario of parsed.scenarios ?? []) {
    if (ids.has(scenario.id)) problems.push(`duplicate scenario id '${scenario.id}'`);
    ids.add(scenario.id);
    const repo = join(root, 'repos', scenario.repo);
    if (!existsSync(repo) || !statSync(repo).isDirectory()) {
      problems.push(`${scenario.id}: repo '${scenario.repo}' is not a directory under repos/`);
    }
    if (!Array.isArray(scenario.tools) || scenario.tools.length === 0) {
      problems.push(`${scenario.id}: no tools are requested`);
    }
    const expected = Object.keys(scenario.expect.scanners).sort();
    const requested = [...scenario.tools].sort();
    if (JSON.stringify(expected) !== JSON.stringify(requested)) {
      problems.push(
        `${scenario.id}: expect.scanners (${expected.join(', ')}) does not match tools (${requested.join(', ')})`
      );
    }
    for (const tool of Object.keys(scenario.shims)) {
      if (!scenario.tools.includes(tool)) {
        problems.push(`${scenario.id}: a shim is defined for '${tool}', which is not a requested tool`);
      }
    }
    const counts = scenario.expect.coverage;
    if (counts.requested !== scenario.tools.length) {
      problems.push(`${scenario.id}: coverage.requested is ${counts.requested}, tools.length is ${scenario.tools.length}`);
    }
    if (counts.completed + counts.skipped + counts.failed !== counts.requested) {
      problems.push(`${scenario.id}: coverage counts do not add up to requested`);
    }
  }
  if (problems.length > 0) {
    throw new Error(
      `coveragebench corpus has ${problems.length} problem${problems.length === 1 ? '' : 's'}:\n- ${problems.join('\n- ')}`
    );
  }
  return { root, corpus: parsed, digest: corpusDigest(root, parsed) };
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
