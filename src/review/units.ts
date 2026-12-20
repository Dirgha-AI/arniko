/**
 * The change, cut into units a reviewer can read.
 *
 * One unit is one file. That is deliberate: a reviewer that is handed a
 * repository wanders, and a reviewer that is handed a file with the hunk, the
 * symbols and the candidates already in it answers a bounded question. The
 * structural summary comes from the same tree-sitter grammars the graph uses, so
 * a file the graph cannot read is a file this loop says it cannot summarise
 * rather than one it silently describes as empty.
 */

import path from 'node:path';
import { getParser, hasErrorDeep, isSourceFile, langOf, type TsNode } from '../graph/languages.js';
import type { LineDelta } from './change.js';
import type { ReviewUnit } from './types.js';
import type { Snapshot } from './snapshot.js';

/** Files that are text even though no grammar in `src/graph` models them. */
const TEXT_EXT = new Set([
  '.md',
  '.markdown',
  '.json',
  '.jsonc',
  '.yml',
  '.yaml',
  '.toml',
  '.xml',
  '.txt',
  '.sql',
  '.sh',
  '.bash',
  '.ps1',
  '.ini',
  '.cfg',
  '.conf',
  '.env',
  '.gradle',
  '.properties',
  '.lock',
  '.csv',
  '.html',
  '.htm',
  '.css',
  '.rst',
]);

/** True when the file is something a reviewer reads as text. */
export function isReviewable(file: string): boolean {
  return isSourceFile(file) || TEXT_EXT.has(path.extname(file).toLowerCase());
}

function symbolNames(root: TsNode): string[] {
  const names: string[] = [];
  for (const child of root.namedChildren) {
    const name = child.childForFieldName('name');
    if (name) {
      names.push(`${child.type} ${name.text}`);
      continue;
    }
    // A top-level `const handler = () => {}` has no name on the declaration; the
    // declarator does. Reading only the declaration would call a file with one
    // exported handler empty.
    if (child.type === 'lexical_declaration' || child.type === 'variable_declaration') {
      for (const declarator of child.namedChildren) {
        if (declarator.type !== 'variable_declarator') continue;
        const declared = declarator.childForFieldName('name');
        if (declared) names.push(`variable ${declared.text}`);
      }
    }
    if (names.length >= 40) break;
  }
  return names.slice(0, 40);
}

/**
 * One file, as the brief sees it. Returns null for a binary or an unreadable
 * path: a file nobody can read is not a unit with zero lines.
 */
export async function buildUnit(
  snapshot: Snapshot,
  file: string,
  delta: LineDelta | null,
): Promise<ReviewUnit | null> {
  if (!isReviewable(file)) return null;
  const text = snapshot.read(file);
  if (text === null) return null;

  const language = langOf(file);
  let syntax: ReviewUnit['syntax'] = 'not_modelled';
  let symbols: string[] = [];
  if (language) {
    try {
      const parser = await getParser(language);
      const root = parser.parse(text).rootNode;
      syntax = hasErrorDeep(root) ? 'unparseable' : 'parsed';
      if (syntax === 'parsed') symbols = symbolNames(root);
    } catch {
      syntax = 'not_modelled';
    }
  }

  return {
    path: file,
    language,
    syntax,
    lines: text.split('\n').length,
    addedLines: delta?.addedLines ?? [],
    removedLines: delta?.removedLines ?? 0,
    symbols,
    candidates: 0,
  };
}

export interface BuildUnitsOptions {
  paths: string[];
  /** Git's line numbers for one path; null when the sides are not two commits. */
  deltaFor: (path: string) => LineDelta | null;
}

/** Every readable file in the change, in path order, with its structural summary. */
export async function buildUnits(
  snapshot: Snapshot,
  options: BuildUnitsOptions,
): Promise<ReviewUnit[]> {
  const units: ReviewUnit[] = [];
  for (const file of [...options.paths].sort()) {
    const unit = await buildUnit(snapshot, file, options.deltaFor(file));
    if (unit) units.push(unit);
  }
  return units;
}
