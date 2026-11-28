/**
 * One rule id, one rule. Across every pack the product ships.
 *
 * A rule id is not a label, it is the key three things are answered from: the
 * finding a consumer triages (`arniko.path-traversal.python`), the pack a
 * provenance record points at, and the CWE tags a suite scores by. Two packs
 * declaring the same id makes all three ambiguous, and the engine's own
 * behaviour then decides what the product detects:
 *
 * - two `--config` arguments keep both rules, so one line carries two findings
 *   under one id and a count looks like a detection;
 * - one `--config` over the same directory keeps one, so the wider rule can
 *   vanish and the same tree scores lower.
 *
 * That was real: `arniko.path-traversal.python` was in `rules/first-party`
 * and in `rules/python-web` with different bodies, 17 rules loaded as two
 * configs and 16 as one, and the corpus detected 38 more findings one way than
 * the other. The product loads one `--config` per pack, so a duplicate is not
 * theoretical — it is how a benchmark and an install come to disagree.
 */

import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';

const REPO = fileURLToPath(new URL('../..', import.meta.url));
const RULES = join(REPO, 'rules');

function packFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((entry) => {
    const path = join(dir, entry);
    if (statSync(path).isDirectory()) return packFiles(path);
    return path.endsWith('.yml') || path.endsWith('.yaml') ? [path] : [];
  });
}

function ruleIds(file: string): string[] {
  const parsed: unknown = parse(readFileSync(file, 'utf8'));
  const rules = (parsed as { rules?: Array<{ id?: unknown }> } | null)?.rules ?? [];
  return rules.map((rule) => String(rule.id ?? '(unidentified)'));
}

describe('the shipped rule packs', () => {
  it('give every rule its own id, across all packs taken together', () => {
    const seen = new Map<string, string[]>();
    for (const file of packFiles(RULES)) {
      for (const id of ruleIds(file)) {
        const where = relative(REPO, file);
        seen.set(id, [...(seen.get(id) ?? []), where]);
      }
    }

    const duplicated = [...seen.entries()].filter(([, files]) => files.length > 1).map(([id, files]) => `${id} in ${files.join(' and ')}`);

    expect(duplicated).toEqual([]);
  });
});
