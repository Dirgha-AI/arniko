/**
 * Where a graph lives when the caller names no directory.
 *
 * Both graphs ship with the package as data, so `arniko energy annotate` and
 * `arniko banking annotate` work from an install with no setup. The override
 * stays: a caller with a newer graph or a fork passes `--graph` or sets the
 * environment variable, and that wins.
 *
 * The path is resolved from this module rather than from the working directory,
 * so it holds for `dist/knowledge/*.js` inside an installed package and for
 * `src/knowledge/*.ts` in a checkout. A missing bundle is reported as missing,
 * never as an empty graph.
 */

import { existsSync } from 'fs';
import { dirname, resolve } from 'path';
import { fileURLToPath } from 'url';

export type GraphSector = 'energy' | 'banking';

/** The package root, which holds `data/` in a checkout and in an install alike. */
function packageRoot(): string {
  return resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
}

/**
 * `<package root>/data/<sector>-graph`. The root is a parameter so a test can
 * ask what happens on an install where the bundle is missing, which is the one
 * case a shipped package cannot reach by accident.
 */
export function bundledGraphDir(sector: GraphSector, root: string = packageRoot()): string {
  return resolve(root, 'data', `${sector}-graph`);
}

export interface GraphLocation {
  /** The directory to load, or null when nothing was named and no bundle exists. */
  dir: string | null;
  /** Which of the four answered: `flag`, `environment`, `bundled`, or `none`. */
  source: 'flag' | 'environment' | 'bundled' | 'none';
  /** Why no directory was found, when `dir` is null. */
  reason: string | null;
}

/**
 * Resolve the graph directory: the flag, then the environment variable, then
 * the shipped corpus.
 */
export function resolveGraphDir(
  sector: GraphSector,
  flag: string | undefined,
  envName: string,
  envValue: string | undefined,
  root?: string,
): GraphLocation {
  if (flag) return { dir: resolve(flag), source: 'flag', reason: null };
  if (envValue) return { dir: resolve(envValue), source: 'environment', reason: null };
  const bundled = bundledGraphDir(sector, root);
  if (existsSync(bundled)) return { dir: bundled, source: 'bundled', reason: null };
  return {
    dir: null,
    source: 'none',
    reason: `no --graph given, ${envName} is unset, and the shipped corpus is missing at ${bundled}`,
  };
}
