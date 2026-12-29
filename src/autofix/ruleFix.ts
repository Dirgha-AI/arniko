/**
 * Rule-defined local fixes: a rule document names a replacement (`fix`, literal,
 * or `fix-regex`, a regex and replacement), and this module turns it into a
 * validated edit on the finding's line. An edit is applied only when it changes
 * the text, does not overlap another edit in the file, and the patched source
 * parses again. `fix` is literal: metavariable substitution is not supported.
 */

import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { parse as parseYaml } from 'yaml';
import { applyEdits, editsCollide, languageOfFile, parseSource } from './source.js';
import type { Edit } from './types.js';

export interface RuleFixRegex {
  regex: string;
  replacement: string;
  count?: number;
}

export interface RuleFixRule {
  id: string;
  fix?: string;
  fixRegex?: RuleFixRegex;
}

/** The finding fields a rule fix needs. A contract finding satisfies this. */
export interface RuleFixFinding {
  id: string;
  rule: string | null;
  location: { file: string; line: number | null; column: number | null } | null;
}

export interface RuleFixRegion {
  startLine: number;
  startColumn: number;
  endLine: number;
  endColumn: number;
}

export interface RuleFixEdit {
  findingId: string;
  ruleId: string;
  file: string;
  start: number;
  end: number;
  deletedRegion: RuleFixRegion;
  insertedContent: string;
  description: string;
}

export type RuleFixStatus = 'patched' | 'no-rule' | 'not-located' | 'file-unreadable' | 'declined' | 'rejected';

export interface RuleFixOutcome {
  findingId: string;
  ruleId: string | null;
  file: string | null;
  line: number | null;
  status: RuleFixStatus;
  reason?: string;
}

export interface RuleFixReport {
  edits: RuleFixEdit[];
  outcomes: RuleFixOutcome[];
  summary: Record<RuleFixStatus, number>;
  complete: boolean;
}

export class RuleFixError extends Error {}

const messageOf = (error: unknown): string => (error instanceof Error ? error.message : String(error));

/** Parse one rule document and return the rules that define a fix. */
export function parseRuleFixDocument(text: string, source: string): RuleFixRule[] {
  let document: unknown;
  try {
    document = parseYaml(text);
  } catch (error) {
    throw new RuleFixError(`${source}: not valid YAML: ${messageOf(error)}`);
  }
  if (!document || typeof document !== 'object' || Array.isArray(document)) throw new RuleFixError(`${source}: a rule fix document must be a mapping with a rules list`);
  const rules = (document as { rules?: unknown }).rules;
  if (!Array.isArray(rules)) throw new RuleFixError(`${source}: a rule fix document must carry a rules list`);
  const out: RuleFixRule[] = [];
  const seen = new Set<string>();
  for (const [index, raw] of rules.entries()) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new RuleFixError(`${source}: rule ${index} is not a mapping`);
    const entry = raw as Record<string, unknown>;
    const id = entry.id;
    if (typeof id !== 'string' || id.trim().length === 0) throw new RuleFixError(`${source}: rule ${index} has no id`);
    const fix = entry.fix;
    const fixRegex = entry['fix-regex'];
    if (fix === undefined && fixRegex === undefined) continue;
    if (seen.has(id)) throw new RuleFixError(`${source}: rule ${id} is defined twice`);
    seen.add(id);
    if (fix !== undefined && fixRegex !== undefined) throw new RuleFixError(`${source}: rule ${id} defines both fix and fix-regex; give one`);
    if (fix !== undefined) {
      if (typeof fix !== 'string' || fix.length === 0) throw new RuleFixError(`${source}: rule ${id} fix must be a non-empty string`);
      out.push({ id, fix });
      continue;
    }
    if (!fixRegex || typeof fixRegex !== 'object' || Array.isArray(fixRegex)) throw new RuleFixError(`${source}: rule ${id} fix-regex must be a mapping with regex and replacement`);
    const { regex, replacement, count } = fixRegex as Record<string, unknown>;
    if (typeof regex !== 'string' || regex.length === 0) throw new RuleFixError(`${source}: rule ${id} fix-regex.regex must be a non-empty string`);
    if (typeof replacement !== 'string') throw new RuleFixError(`${source}: rule ${id} fix-regex.replacement must be a string`);
    if (count !== undefined && (typeof count !== 'number' || !Number.isInteger(count) || count < 1)) throw new RuleFixError(`${source}: rule ${id} fix-regex.count must be a positive integer`);
    try {
      new RegExp(regex, 'u');
    } catch (error) {
      throw new RuleFixError(`${source}: rule ${id} fix-regex.regex does not compile: ${messageOf(error)}`);
    }
    out.push({ id, fixRegex: { regex, replacement, ...(count !== undefined ? { count } : {}) } });
  }
  return out;
}

/** Load every rule document named on the command line, refusing duplicate rule ids. */
export function loadRuleFixDocuments(paths: readonly string[]): RuleFixRule[] {
  const rules: RuleFixRule[] = [];
  const seen = new Map<string, string>();
  for (const file of paths) {
    let text: string;
    try {
      text = readFileSync(file, 'utf8');
    } catch (error) {
      throw new RuleFixError(`${file}: could not be read: ${messageOf(error)}`);
    }
    for (const rule of parseRuleFixDocument(text, file)) {
      const prior = seen.get(rule.id);
      if (prior) throw new RuleFixError(`${file}: rule ${rule.id} is already defined in ${prior}`);
      seen.set(rule.id, file);
      rules.push(rule);
    }
  }
  return rules;
}

function lineBounds(text: string, line: number): { start: number; end: number } | null {
  if (!Number.isInteger(line) || line < 1) return null;
  let current = 1;
  let start = 0;
  for (let i = 0; i < text.length; i += 1) {
    if (current === line) {
      let end = i;
      while (end < text.length && text[end] !== '\n' && text[end] !== '\r') end += 1;
      return { start, end };
    }
    if (text[i] === '\n') {
      current += 1;
      start = i + 1;
    }
  }
  return current === line ? { start, end: text.length } : null;
}

function replaceWithCount(span: string, rule: RuleFixRegex): { text: string; matched: boolean } {
  const regex = new RegExp(rule.regex, rule.count === undefined ? 'u' : 'gu');
  let remaining = rule.count ?? 1;
  let matched = false;
  const text = span.replace(regex, (...args) => {
    if (remaining <= 0) return String(args[0]);
    remaining -= 1;
    matched = true;
    const groups = args.slice(0, -2);
    return rule.replacement.replace(/\$(\$|&|\d{1,2})/g, (whole, token: string) => {
      if (token === '$') return '$';
      if (token === '&') return String(groups[0] ?? '');
      const index = Number(token);
      if (index >= 1 && index < groups.length) return String(groups[index] ?? '');
      if (token.length === 2) {
        const first = Number(token[0]);
        if (first >= 1 && first < groups.length) return String(groups[first] ?? '') + token[1];
      }
      return whole;
    });
  });
  return { text, matched };
}

interface Candidate {
  finding: RuleFixFinding;
  rule: RuleFixRule;
  file: string;
  line: number;
  column: number;
  start: number;
  end: number;
  insertedContent: string;
}

function candidateFor(
  finding: RuleFixFinding,
  rule: RuleFixRule,
  text: string,
): { ok: true; candidate: Candidate } | { ok: false; status: RuleFixStatus; reason: string } {
  const file = finding.location?.file ?? null;
  const line = typeof finding.location?.line === 'number' ? finding.location.line : null;
  if (!file || line === null) {
    const reason = !file ? 'the finding names no file, so there is no source to patch' : 'the finding names no line, so the site inside the file is unknown';
    return { ok: false, status: 'not-located', reason };
  }
  const bounds = lineBounds(text, line);
  if (!bounds) return { ok: false, status: 'not-located', reason: `line ${line} is outside ${file}` };
  const column =
    typeof finding.location?.column === 'number' && Number.isFinite(finding.location.column) && finding.location.column >= 1
      ? Math.trunc(finding.location.column)
      : 1;
  const start = Math.min(bounds.start + (column - 1), bounds.end);
  const span = text.slice(start, bounds.end);
  if (span.length === 0) {
    const reason = bounds.end === bounds.start ? `line ${line} of ${file} is empty, so there is no text to replace` : `column ${column} is past the end of line ${line} of ${file}, so there is no text to replace`;
    return { ok: false, status: 'declined', reason };
  }
  let insertedContent: string;
  if (rule.fix !== undefined) {
    insertedContent = rule.fix;
  } else if (rule.fixRegex) {
    const replaced = replaceWithCount(span, rule.fixRegex);
    if (!replaced.matched) return { ok: false, status: 'declined', reason: `fix-regex for rule ${rule.id} did not match line ${line} of ${file}` };
    insertedContent = replaced.text;
  } else {
    return { ok: false, status: 'no-rule', reason: `rule ${rule.id} defines no fix` };
  }
  if (insertedContent === span) return { ok: false, status: 'rejected', reason: `the fix for rule ${rule.id} would not change ${file}:${line}` };
  return { ok: true, candidate: { finding, rule, file, line, column, start, end: bounds.end, insertedContent } };
}

export interface RuleFixOptions {
  root?: string;
  write?: boolean;
}

/**
 * Compute, validate and optionally apply the rule-defined fixes for a run.
 * Every finding gets one outcome; `patched` requires a changed text, no overlap
 * in the file, and a patched source that parses again.
 */
export async function ruleFixesFor(
  findings: readonly RuleFixFinding[],
  rules: readonly RuleFixRule[],
  options: RuleFixOptions = {},
): Promise<RuleFixReport> {
  const root = options.root ?? process.cwd();
  const byRule = new Map(rules.map((rule) => [rule.id, rule]));
  const outcomes: RuleFixOutcome[] = [];
  const edits: RuleFixEdit[] = [];
  const summary: Record<RuleFixStatus, number> = { patched: 0, 'no-rule': 0, 'not-located': 0, 'file-unreadable': 0, declined: 0, rejected: 0 };
  const record = (finding: RuleFixFinding, ruleId: string | null, status: RuleFixStatus, reason?: string): void => {
    outcomes.push({ findingId: finding.id, ruleId, file: finding.location?.file ?? null, line: finding.location?.line ?? null, status, ...(reason ? { reason } : {}) });
    summary[status] += 1;
  };

  const files = new Map<string, { text: string; byteLength: number; candidates: Candidate[] }>();
  for (const finding of findings) {
    const rule = finding.rule ? byRule.get(finding.rule) : undefined;
    if (!rule) {
      record(finding, finding.rule, 'no-rule', `no rule fix is defined for ${finding.rule ?? '(no rule)'}`);
      continue;
    }
    const file = finding.location?.file ?? null;
    const line = typeof finding.location?.line === 'number' ? finding.location.line : null;
    if (!file || line === null) {
      record(finding, rule.id, 'not-located', !file ? 'the finding names no file, so there is no source to patch' : 'the finding names no line, so the site inside the file is unknown');
      continue;
    }
    const absolute = path.isAbsolute(file) ? file : path.resolve(root, file);
    let state = files.get(absolute);
    if (!state) {
      try {
        const bytes = readFileSync(absolute);
        state = { text: bytes.toString('utf8'), byteLength: bytes.length, candidates: [] };
      } catch (error) {
        record(finding, rule.id, 'file-unreadable', `the file could not be read: ${messageOf(error)}`);
        continue;
      }
      files.set(absolute, state);
    }
    const result = candidateFor(finding, rule, state.text);
    if (!result.ok) {
      record(finding, rule.id, result.status, result.reason);
      continue;
    }
    state.candidates.push(result.candidate);
  }

  for (const [absolute, state] of files) {
    if (state.candidates.length === 0) continue;
    const file = state.candidates[0]?.file ?? absolute;
    const language = languageOfFile(file);
    const accepted: Candidate[] = [];
    const owners = new Set<Candidate>();
    const fileEdits: Edit[] = [];
    for (const candidate of state.candidates) {
      const edit: Edit = { start: candidate.start, end: candidate.end, text: candidate.insertedContent };
      const duplicate = fileEdits.some((existing) => existing.start === edit.start && existing.end === edit.end && existing.text === edit.text);
      if (duplicate) {
        accepted.push(candidate);
        continue;
      }
      if (editsCollide([...fileEdits, edit])) {
        record(candidate.finding, candidate.rule.id, 'rejected', `the fix for rule ${candidate.rule.id} overlaps another rule fix in ${file}, so it was not applied`);
        continue;
      }
      fileEdits.push(edit);
      owners.add(candidate);
      accepted.push(candidate);
    }
    if (accepted.length === 0) continue;
    if (!language) {
      for (const candidate of accepted) {
        record(candidate.finding, candidate.rule.id, 'rejected', `no parser for ${path.extname(file) || 'a file with no extension'}, so the patched source could not be re-parsed`);
      }
      continue;
    }
    if (Buffer.byteLength(state.text, 'utf8') !== state.byteLength) {
      for (const candidate of accepted) {
        record(candidate.finding, candidate.rule.id, 'rejected', 'the file is not valid UTF-8, so the bytes written back would differ from the bytes on disk');
      }
      continue;
    }
    let patched: string;
    try {
      patched = applyEdits(state.text, fileEdits);
    } catch (error) {
      for (const candidate of accepted) {
        record(candidate.finding, candidate.rule.id, 'rejected', `the edits could not be applied: ${messageOf(error)}`);
      }
      continue;
    }
    const reparsed = await parseSource(file, patched);
    if (!reparsed.ok) {
      for (const candidate of accepted) {
        record(candidate.finding, candidate.rule.id, 'rejected', `the patched source did not parse (${reparsed.reason}), so the patch was discarded`);
      }
      continue;
    }
    if (options.write) {
      const relative = path.relative(root, absolute);
      if (relative.startsWith('..') || path.isAbsolute(relative)) {
        for (const candidate of accepted) {
          record(candidate.finding, candidate.rule.id, 'rejected', `${file} is outside the root, so it was not written`);
        }
        continue;
      }
      try {
        writeFileSync(absolute, patched);
      } catch (error) {
        for (const candidate of accepted) {
          record(candidate.finding, candidate.rule.id, 'rejected', `${absolute} could not be written (${messageOf(error)}), so the patch was not applied`);
        }
        continue;
      }
    }
    for (const candidate of accepted) {
      if (owners.has(candidate)) {
        edits.push({
          findingId: candidate.finding.id,
          ruleId: candidate.rule.id,
          file: candidate.file,
          start: candidate.start,
          end: candidate.end,
          deletedRegion: {
            startLine: candidate.line,
            startColumn: candidate.column,
            endLine: candidate.line,
            endColumn: candidate.column + (candidate.end - candidate.start),
          },
          insertedContent: candidate.insertedContent,
          description: `Apply the rule-defined fix for ${candidate.rule.id}`,
        });
      }
      record(candidate.finding, candidate.rule.id, 'patched');
    }
  }

  const unread: RuleFixStatus[] = ['no-rule', 'file-unreadable', 'not-located', 'rejected'];
  return { edits, outcomes, summary, complete: outcomes.every((outcome) => !unread.includes(outcome.status)) };
}
