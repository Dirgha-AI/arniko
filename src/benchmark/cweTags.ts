/**
 * The CWE tags a rule declares, all of them.
 *
 * A semgrep rule names the weaknesses it covers in `metadata.cwe`, and it is
 * usually a list: `[CWE-328: Use of a Weak Hash, CWE-327: Broken Crypto]`. The
 * scanner reports one finding, and the field a normalised finding carries is a
 * single string, so everything past the first tag is lost before the scorer
 * sees it.
 *
 * That loss is not cosmetic on an external suite. OWASP labels a case with the
 * CWE its own author chose, and a rule that names the same defect under a
 * neighbouring identifier — CWE-327 where the label says CWE-328, CWE-95 where
 * it says CWE-94 — was a real detection that the harness counted as a miss.
 * Reading the tags a second time from the packs the run actually configured is
 * what lets the scorer answer the other question: *any* of the rule's tags, not
 * just whichever one it happened to report first.
 *
 * The tags are read from the rule packs on disk rather than from the scanner's
 * report because that is the only place the full list survives, and because a
 * tag set read from the same files the engine ran is the set the engine ran.
 */

import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { parse } from 'yaml';

/** `CWE-89: SQL Injection` and `89` both become `CWE-89`; anything else is dropped. */
export function normaliseTag(tag: unknown): string | null {
  if (typeof tag === 'number') return `CWE-${tag}`;
  if (typeof tag !== 'string') return null;
  const match = /(\d+)/.exec(tag);
  return match ? `CWE-${match[1]}` : null;
}

function tagsOf(value: unknown): string[] {
  const raw = Array.isArray(value) ? value : [value];
  const out: string[] = [];
  for (const entry of raw) {
    const tag = normaliseTag(entry);
    if (tag && !out.includes(tag)) out.push(tag);
  }
  return out;
}

/**
 * Every `.yml`/`.yaml` file under a root, recursively.
 *
 * A root may be a file: the packs a suite pins with `rules.extra` reach
 * `rules.roots` as the path to one `.yml`, not to a directory, and walking only
 * directories dropped every one of them — which made the `any` tag mode inert
 * exactly where it was written for (our own multi-tag rules) while the unit
 * tests, which hand it a directory, passed.
 */
function ruleFiles(root: string, depth = 0): string[] {
  if (depth > 12) return [];
  if (root.endsWith('.yml') || root.endsWith('.yaml')) {
    try {
      return statSync(root).isFile() ? [root] : [];
    } catch {
      return [];
    }
  }
  let entries;
  try {
    entries = readdirSync(root, { withFileTypes: true });
  } catch {
    return [];
  }
  const out: string[] = [];
  for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
    const path = join(root, entry.name);
    if (entry.isDirectory()) {
      out.push(...ruleFiles(path, depth + 1));
      continue;
    }
    if (!entry.isFile() && !statSync(path).isFile()) continue;
    if (entry.name.endsWith('.yml') || entry.name.endsWith('.yaml')) out.push(path);
  }
  return out;
}

/**
 * Rule id → every CWE it declares.
 *
 * A file that does not parse, or does not hold a `rules:` list, contributes
 * nothing and is not an error: a rule pack may contain a YAML file that is not
 * a rule pack, and refusing to score because of one would make the whole number
 * hostage to an unrelated file. What it must never do is *invent* a tag.
 */
export function loadCweTags(roots: string[]): Map<string, string[]> {
  const tags = new Map<string, string[]>();
  for (const root of roots) {
    for (const file of ruleFiles(root)) {
      let document: unknown;
      try {
        document = parse(readFileSync(file, 'utf8'));
      } catch {
        continue;
      }
      const rules = (document as { rules?: unknown } | null)?.rules;
      if (!Array.isArray(rules)) continue;
      for (const entry of rules) {
        if (typeof entry !== 'object' || entry === null) continue;
        const rule = entry as { id?: unknown; metadata?: { cwe?: unknown } };
        if (typeof rule.id !== 'string' || rule.id === '') continue;
        const found = tagsOf(rule.metadata?.cwe);
        if (found.length === 0) continue;
        const merged = tags.get(rule.id) ?? [];
        for (const tag of found) if (!merged.includes(tag)) merged.push(tag);
        tags.set(rule.id, merged);
      }
    }
  }
  return tags;
}

/**
 * The tags for one scanner finding.
 *
 * The scanner names a rule `<config path>.<rule id>`, and the config path is
 * wherever the pack was checked out, so the identity is the longest declared
 * rule id the check id ends with — on a segment boundary, so `weak-crypto` does
 * not answer for `weak-cryptography`. A finding whose rule is not in any
 * configured pack keeps the one tag it reported: nothing is invented, and the
 * absence is visible as a short list rather than as a wrong one.
 */
export function tagsFor(checkId: string | null, reported: string | null, tags: Map<string, string[]>): string[] {
  const fallback = reported ? tagsOf(reported) : [];
  if (checkId === null) return fallback;
  let best: string[] | null = null;
  let bestLength = 0;
  for (const [id, declared] of tags) {
    if (!checkId.endsWith(id)) continue;
    if (checkId.length > id.length && !checkId.slice(0, checkId.length - id.length).endsWith('.')) continue;
    if (id.length > bestLength) {
      best = declared;
      bestLength = id.length;
    }
  }
  if (best === null) return fallback;
  // The tag the scanner reported is the rule's own first tag; it belongs in the
  // set even when the pack on disk has been edited since the scan.
  const union = [...best];
  for (const tag of fallback) if (!union.includes(tag)) union.push(tag);
  return union;
}
