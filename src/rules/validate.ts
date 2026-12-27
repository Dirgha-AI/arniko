/**
 * `arniko rules validate` — check rule files without running the engine.
 *
 * `arniko rules test` answers whether a rule does what its author says; this
 * answers whether the file is a ruleset the engine could read at all. It checks
 * the pack header when one is present, the YAML, the rule ids, and the fields
 * every rule needs: languages, a message, a severity and at least one pattern
 * (or both taint sources and sinks).
 */

import { readFileSync } from 'node:fs';
import { parse } from 'yaml';
import { readPack } from './pack.js';
import { findPacks } from './verdict.js';

export const VALIDATION_SCHEMA = 'arniko.rules-validate/1';

export interface ValidatedPack {
  id: string;
  version: string;
  file: string;
  rules: number;
  problems: string[];
}

export interface ValidationReport {
  schema: typeof VALIDATION_SCHEMA;
  status: 'valid' | 'invalid' | 'empty';
  packs: ValidatedPack[];
  problems: string[];
  totals: { packs: number; rules: number; problems: number };
}

const SEVERITIES = new Set(['ERROR', 'WARNING', 'INFO', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW']);
const PATTERN_KEYS = ['pattern', 'patterns', 'pattern-either', 'pattern-regex', 'pattern-sources', 'pattern-sinks'] as const;

function nonEmptyString(value: unknown): boolean {
  return typeof value === 'string' && value.trim() !== '';
}

function ruleProblems(file: string, rule: unknown, index: number): string[] {
  const problems: string[] = [];
  const entry = (rule ?? {}) as Record<string, unknown>;
  const id = nonEmptyString(entry['id']) ? String(entry['id']) : `#${index + 1}`;
  const where = `${file}: rule '${id}'`;
  if (!Array.isArray(entry['languages']) || entry['languages'].length === 0) {
    problems.push(`${where} declares no languages, so the engine cannot know what to parse.`);
  }
  if (!nonEmptyString(entry['message'])) {
    problems.push(`${where} has no message, so a finding would have nothing to say.`);
  }
  const severity = typeof entry['severity'] === 'string' ? entry['severity'].toUpperCase() : '';
  if (!SEVERITIES.has(severity)) {
    problems.push(`${where} has severity '${String(entry['severity'] ?? '')}'; use ERROR, WARNING or INFO.`);
  }
  const hasPattern = PATTERN_KEYS.some((key) => entry[key] !== undefined);
  if (!hasPattern) {
    problems.push(`${where} has no pattern, so it can never match.`);
  }
  for (const key of ['patterns', 'pattern-either'] as const) {
    const value = entry[key];
    if (value !== undefined && (!Array.isArray(value) || value.length === 0)) {
      problems.push(`${where} has an empty '${key}' list.`);
    }
  }
  const isTaint =
    String(entry['mode'] ?? '').toLowerCase() === 'taint' ||
    entry['pattern-sources'] !== undefined ||
    entry['pattern-sinks'] !== undefined;
  if (isTaint) {
    if (entry['pattern-sources'] === undefined) problems.push(`${where} is a taint rule with no pattern-sources.`);
    if (entry['pattern-sinks'] === undefined) problems.push(`${where} is a taint rule with no pattern-sinks.`);
  }
  return problems;
}

function validateFile(file: string, requireHeader: boolean): ValidatedPack {
  const problems: string[] = [];
  let id = '';
  let version = '';
  let rules = 0;

  if (requireHeader) {
    const pack = readPack(file);
    id = pack.id;
    version = pack.version;
    rules = pack.rules.length;
    problems.push(...pack.problems);
  } else {
    const text = readFileSync(file, 'utf8');
    const header = /^#\s*pack:\s*(.+?)\s*$/m.exec(text)?.[1] ?? '';
    const declaredVersion = /^#\s*version:\s*(.+?)\s*$/m.exec(text)?.[1] ?? '';
    id = header;
    version = declaredVersion;
    if (header !== '' && declaredVersion === '') {
      problems.push(`${file} declares '# pack: ${header}' with no '# version: <major.minor.patch>'.`);
    }
  }

  let document: unknown;
  try {
    document = parse(readFileSync(file, 'utf8'));
  } catch (error) {
    problems.push(`${file} is not valid YAML: ${error instanceof Error ? error.message : String(error)}`);
    return { id, version, file, rules: 0, problems };
  }
  const declared = (document as { rules?: unknown } | null)?.rules;
  if (!Array.isArray(declared)) {
    if (problems.length === 0) problems.push(`${file} holds no 'rules:' list of rules.`);
    return { id, version, file, rules: 0, problems };
  }
  if (declared.length === 0) problems.push(`${file} declares an empty 'rules:' list.`);
  rules = declared.length;
  const seen = new Map<string, number>();
  for (const [index, rule] of declared.entries()) {
    const entry = (rule ?? {}) as Record<string, unknown>;
    const ruleId = nonEmptyString(entry['id']) ? String(entry['id']) : '';
    if (ruleId !== '') seen.set(ruleId, (seen.get(ruleId) ?? 0) + 1);
    problems.push(...ruleProblems(file, rule, index));
  }
  for (const [ruleId, count] of seen) {
    if (count > 1) problems.push(`${file} declares '${ruleId}' ${count} times; a rule id has to be unique.`);
  }
  return { id, version, file, rules, problems: [...new Set(problems)] };
}

export function validatePacks(options: { root: string; packs?: string[] }): ValidationReport {
  const problems: string[] = [];
  const files: Array<{ file: string; requireHeader: boolean }> = [];
  if (options.packs !== undefined) {
    for (const file of options.packs) files.push({ file, requireHeader: false });
  } else {
    const search = findPacks(options.root);
    problems.push(...search.problems);
    for (const file of search.packs) files.push({ file, requireHeader: true });
    for (const file of search.undeclared) files.push({ file, requireHeader: false });
  }

  const packs = files.map((entry) => validateFile(entry.file, entry.requireHeader));
  const totalProblems = problems.length + packs.reduce((total, pack) => total + pack.problems.length, 0);
  const status: ValidationReport['status'] =
    packs.length === 0 ? 'empty' : totalProblems > 0 ? 'invalid' : 'valid';
  return {
    schema: VALIDATION_SCHEMA,
    status,
    packs,
    problems,
    totals: {
      packs: packs.length,
      rules: packs.reduce((total, pack) => total + pack.rules, 0),
      problems: totalProblems,
    },
  };
}
