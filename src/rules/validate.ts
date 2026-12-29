/**
 * Validating rule configuration YAML without running a search.
 *
 * `arniko scan --validate` checks the rule files a scan would load: the YAML
 * parses, every rule carries the fields the engine needs, ids are unique across
 * the files, and the lint checks catch a duplicate pattern and a rule with no
 * pattern at all. It checks configuration, not match recall or semantic
 * correctness on a repository, and it starts no scanner.
 */

import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { parse } from 'yaml';

export interface RuleValidationIssue {
  file: string;
  rule?: string;
  message: string;
}

export interface RuleValidationResult {
  files: number;
  rules: number;
  issues: RuleValidationIssue[];
}

const SEVERITIES = new Set(['ERROR', 'WARNING', 'INFO', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW']);
const PATTERN_KEYS = [
  'pattern',
  'patterns',
  'pattern-either',
  'pattern-regex',
  'pattern-sources',
  'pattern-sinks',
  'pattern-inside',
  'pattern-not',
];
const SKIP_DIRS = new Set(['fixtures', 'node_modules', '.git']);

function collectYaml(path: string, out: string[], issues: RuleValidationIssue[]): void {
  let stat;
  try {
    stat = statSync(path);
  } catch (error) {
    issues.push({ file: path, message: `could not be read: ${error instanceof Error ? error.message : String(error)}` });
    return;
  }
  if (stat.isFile()) {
    if (!/\.ya?ml$/i.test(path)) {
      issues.push({ file: path, message: 'not a YAML rule file (.yml or .yaml)' });
      return;
    }
    out.push(path);
    return;
  }
  if (!stat.isDirectory()) {
    issues.push({ file: path, message: 'not a file or directory' });
    return;
  }
  const before = out.length;
  let entries;
  try {
    entries = readdirSync(path, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  } catch (error) {
    issues.push({ file: path, message: `could not be read: ${error instanceof Error ? error.message : String(error)}` });
    return;
  }
  for (const entry of entries) {
    const abs = join(path, entry.name);
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) collectYaml(abs, out, issues);
      continue;
    }
    if (entry.isFile() && /\.ya?ml$/i.test(entry.name)) out.push(abs);
  }
  if (out.length === before) issues.push({ file: path, message: 'no rule files found' });
}

/** Validates every rule file under `paths`; returns the issues rather than throwing. */
export function validateRuleFiles(paths: readonly string[]): RuleValidationResult {
  const found: string[] = [];
  const issues: RuleValidationIssue[] = [];
  if (paths.length === 0) issues.push({ file: '.', message: 'no rule files to validate' });
  for (const path of paths) collectYaml(resolve(path), found, issues);
  const files = [...new Set(found)].sort();
  const seenIds = new Map<string, string>();
  let rules = 0;

  for (const file of files) {
    let text: string;
    try {
      text = readFileSync(file, 'utf8');
    } catch (error) {
      issues.push({ file, message: `could not be read: ${error instanceof Error ? error.message : String(error)}` });
      continue;
    }
    let doc: unknown;
    try {
      doc = parse(text);
    } catch (error) {
      issues.push({ file, message: `YAML parse error: ${error instanceof Error ? error.message : String(error)}` });
      continue;
    }
    if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
      issues.push({ file, message: 'the document is not a YAML mapping' });
      continue;
    }
    const record = doc as Record<string, unknown>;
    if (!Array.isArray(record['rules'])) {
      issues.push({ file, message: "no top-level 'rules' list" });
      continue;
    }
    const list = record['rules'] as unknown[];
    if (list.length === 0) {
      issues.push({ file, message: "the top-level 'rules' list is empty" });
      continue;
    }
    for (const [index, raw] of list.entries()) {
      rules += 1;
      if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
        issues.push({ file, message: `rule ${index + 1} is not a mapping` });
        continue;
      }
      const rule = raw as Record<string, unknown>;
      const id = typeof rule['id'] === 'string' ? rule['id'].trim() : '';
      const label = id === '' ? undefined : id;
      if (id === '') {
        issues.push({ file, message: `rule ${index + 1} has no id` });
      } else if (seenIds.has(id)) {
        issues.push({ file, rule: label, message: `duplicate rule id '${id}' (also in ${seenIds.get(id)})` });
      } else {
        seenIds.set(id, file);
      }
      if (typeof rule['message'] !== 'string' || rule['message'].trim() === '') {
        issues.push({ file, ...(label ? { rule: label } : {}), message: 'missing message' });
      }
      const severity = typeof rule['severity'] === 'string' ? rule['severity'].toUpperCase() : '';
      if (!SEVERITIES.has(severity)) {
        issues.push({
          file,
          ...(label ? { rule: label } : {}),
          message: `severity '${String(rule['severity'] ?? '')}' is not one of ERROR, WARNING, INFO, CRITICAL, HIGH, MEDIUM, LOW`,
        });
      }
      const languages = rule['languages'];
      if (
        !Array.isArray(languages) ||
        languages.length === 0 ||
        languages.some((language) => typeof language !== 'string' || language.trim() === '')
      ) {
        issues.push({ file, ...(label ? { rule: label } : {}), message: 'languages must be a non-empty list' });
      }
      if (!PATTERN_KEYS.some((key) => rule[key] !== undefined)) {
        issues.push({
          file,
          ...(label ? { rule: label } : {}),
          message: 'no pattern, patterns, pattern-either or pattern-regex',
        });
      }
      if (Array.isArray(rule['patterns'])) {
        const serialized = (rule['patterns'] as unknown[]).map((entry) => JSON.stringify(entry));
        if (new Set(serialized).size !== serialized.length) {
          issues.push({ file, ...(label ? { rule: label } : {}), message: 'duplicate pattern in patterns' });
        }
      }
    }
  }
  return { files: files.length, rules, issues };
}
