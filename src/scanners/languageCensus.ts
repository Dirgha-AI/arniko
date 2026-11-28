/**
 * Which languages a scan's target actually holds, asked before the engine runs.
 *
 * The default rule set now carries packs that only one language can fire on:
 * `arniko-python-web` and `arniko-java-web`. The adapter runs one engine
 * invocation per source, so a Python scan would pay roughly 120 ms for a Java
 * pack that cannot match a byte of it — measured at 119–127 ms on a one-file
 * tree, against 0.1–6 ms for the walk below over 1,200–2,800 files.
 *
 * The answer here decides whether a bundled pack is applied. It is deliberately
 * one-sided: `absent` is the only answer that drops a pack, and it is only given
 * after the whole tree was read. A walk that was cut short, a directory that
 * could not be listed, or a target that is not a directory all answer
 * `unknown`, and `unknown` keeps the pack. Skipping a pack we could not rule
 * out would turn a scan that never looked into a scan that found nothing, which
 * is the one failure this product exists to avoid.
 */

import { readdirSync, statSync } from 'node:fs';
import { extname, join } from 'node:path';
import { shouldSkipDir } from '../graph/languages.js';
import type { LanguageId } from './ruleSources.js';

/** The extensions that make a tree count as holding a language. */
export const LANGUAGE_EXTENSIONS: Readonly<Record<LanguageId, readonly string[]>> = {
  python: ['.py', '.pyi'],
  java: ['.java'],
};

/**
 * How many directory entries the walk may read before it gives up.
 *
 * A tree larger than this is answered `unknown` rather than `absent`, so a
 * monorepo pays one engine invocation it might not need instead of losing a
 * pack. 50,000 entries is well past any tree these packs are pointed at today.
 */
export const CENSUS_ENTRY_CAP = 50_000;

export type LanguagePresence = 'present' | 'absent' | 'unknown';

/**
 * Whether a scan target holds a file of this language.
 *
 * One `readdirSync` per directory and no content reads, because the question is
 * only whether a matching name exists. Directories the graph skips are skipped
 * here too, so the answer matches what the engine will actually read.
 */
export function languagePresence(root: string, language: LanguageId, cap = CENSUS_ENTRY_CAP): LanguagePresence {
  const extensions = LANGUAGE_EXTENSIONS[language];
  let stats;
  try {
    stats = statSync(root);
  } catch {
    return 'unknown';
  }
  if (stats.isFile()) {
    return extensions.includes(extname(root)) ? 'present' : 'absent';
  }
  if (!stats.isDirectory()) return 'unknown';

  const pending: string[] = [root];
  let read = 0;
  while (pending.length > 0) {
    const directory = pending.pop() as string;
    let entries;
    try {
      entries = readdirSync(directory, { withFileTypes: true });
    } catch {
      // A directory the scan cannot list is a directory the engine may still
      // read; the only safe answer is that this language might be in there.
      return 'unknown';
    }
    for (const entry of entries) {
      read += 1;
      if (read > cap) return 'unknown';
      if (entry.isDirectory()) {
        if (!shouldSkipDir(entry.name)) pending.push(join(directory, entry.name));
        continue;
      }
      if (entry.isFile() && extensions.includes(extname(entry.name))) return 'present';
    }
  }
  return 'absent';
}
